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

pub use host::{
    PinnedBulkWorkloadConfig, PinnedHostConfig, PinnedHostStats, PrestartedMonitorCapture,
    VtDataRateLimitsMode, run_desktop_host, run_desktop_host_with_camera,
    run_desktop_host_with_mic, run_pinned_host_streamer, run_pinned_host_streamer_prestarted,
    run_pinned_host_with_audio, run_pinned_host_with_camera, run_pinned_host_with_media,
};
pub use legs::{accept_pinned_leg, dial_pinned_leg, dial_pinned_leg_with_scope_ids};
pub use viewer::{
    PinnedViewerBulkStats, PinnedViewerConfig, PinnedViewerHandle, PinnedViewerTransport,
    ViewerEndpointAdvertisement, spawn_pinned_viewer, spawn_pinned_viewer_audio_unavailable,
    spawn_pinned_viewer_with_audio, spawn_pinned_viewer_with_camera,
    spawn_pinned_viewer_with_media,
};

use std::time::Duration;

use bytes::Bytes;
use plugged_in_media::now_monotonic_us;
use plugged_in_protocol::{
    INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, ScrollPhase, unpack_gesture_code,
};
use plugged_in_transport::TransportSession;

/// Headstart of the first dial wave over the Tailscale fallback wave.
pub(crate) const PINNED_HAPPY_EYEBALLS_HEADSTART: Duration = crate::three_tier::TIER2_HEADSTART;
/// Headstart of routable Direct LAN over locally scoped `fe80::/10` Direct LAN candidates.
pub(crate) const PINNED_LINK_LOCAL_HEADSTART: Duration = Duration::from_millis(15);
/// Bound on establishing + binding both legs of a pinned screen session.
pub const PINNED_VIEWER_DIAL_DEADLINE: Duration = Duration::from_secs(10);
pub(crate) const MAGIC_PIIN: [u8; 4] = *b"PIIN";
pub(crate) const PINNED_INPUT_WIRE_LEN: usize = 4 + INPUT_EVENT_WIRE_LEN;
/// Text-commit fence datagram (`VO`, viewer -> host) ordering disruptive HID input after `PITX`.
pub const MAGIC_PTXF: [u8; 4] = *b"PTXF";
/// Fixed byte length of a `PTXF` text-commit fence datagram (`MAGIC_PTXF` + little-endian `u64`).
pub const PTXF_DATAGRAM_LEN: usize = 12;
/// Atomic fenced input datagram (`VO`, viewer -> host) pairing a `PTXF` fence sequence with an
/// [`InputEvent`] so QUIC reordering or loss cannot split fencing from disruptive HID input.
pub const MAGIC_PIFN: [u8; 4] = *b"PIFN";
/// Fixed byte length of a `PIFN` fenced input datagram (`MAGIC_PIFN` + LE `u64` + `InputEvent`).
pub const PINNED_FENCED_INPUT_WIRE_LEN: usize = 4 + 8 + plugged_in_protocol::INPUT_EVENT_WIRE_LEN;
pub(crate) const PINNED_DEADMAN_TIMEOUT_US: u64 = 750_000;
pub(crate) const PINNED_INJECTOR_INIT_TIMEOUT: Duration = Duration::from_secs(6);

/// Encode a `PTXF` text-commit fence datagram.
#[must_use]
pub fn encode_ptxf_datagram(fence_seq: u64) -> [u8; PTXF_DATAGRAM_LEN] {
    let mut out = [0u8; PTXF_DATAGRAM_LEN];
    out[0..4].copy_from_slice(&MAGIC_PTXF);
    out[4..12].copy_from_slice(&fence_seq.to_le_bytes());
    out
}

/// Decode a `PTXF` text-commit fence datagram, returning `fence_seq` if well-formed.
#[must_use]
pub fn decode_ptxf_datagram(dgram: &[u8]) -> Option<u64> {
    if dgram.len() != PTXF_DATAGRAM_LEN || dgram[0..4] != MAGIC_PTXF {
        return None;
    }
    Some(u64::from_le_bytes(dgram[4..12].try_into().ok()?))
}

/// Encode a `PIFN` atomic fenced input datagram.
#[must_use]
pub fn encode_pifn_datagram(
    fence_seq: u64,
    ev: &plugged_in_protocol::InputEvent,
) -> [u8; PINNED_FENCED_INPUT_WIRE_LEN] {
    let mut out = [0u8; PINNED_FENCED_INPUT_WIRE_LEN];
    out[0..4].copy_from_slice(&MAGIC_PIFN);
    out[4..12].copy_from_slice(&fence_seq.to_le_bytes());
    let mut body = [0u8; INPUT_EVENT_WIRE_LEN];
    ev.encode(&mut body);
    out[12..].copy_from_slice(&body);
    out
}

/// Decode a `PIFN` atomic fenced input datagram, returning `(fence_seq, ev)` if well-formed.
#[must_use]
pub fn decode_pifn_datagram(dgram: &[u8]) -> Option<(u64, plugged_in_protocol::InputEvent)> {
    if dgram.len() != PINNED_FENCED_INPUT_WIRE_LEN || dgram[0..4] != MAGIC_PIFN {
        return None;
    }
    let fence_seq = u64::from_le_bytes(dgram[4..12].try_into().ok()?);
    let ev = InputEvent::decode(&dgram[12..])?;
    Some((fence_seq, ev))
}

/// Offer id of the synthetic bulk workload streamed on the `VO` leg's `-10` uni-stream.
pub const PINNED_BULK_WORKLOAD_OFFER_ID: u64 = 0xB01C_0001;
/// MIME type of the synthetic bulk workload.
pub const PINNED_BULK_WORKLOAD_MIME: &str = "application/octet-stream";

/// Streaming chunk size used when hashing the synthetic bulk workload.
const BULK_WORKLOAD_HASH_CHUNK_BYTES: usize = 64 * 1024;
/// Seed mixed into every workload word so the pattern is not a bare counter hash.
const BULK_WORKLOAD_SEED: u64 = 0x5EED_B01C_0001_C0DE;

/// `splitmix64` finaliser: a cheap, well-mixed 64-bit bijection.
#[inline]
fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Little-endian bytes of the workload word covering byte offsets `8 * index .. 8 * index + 8`.
#[inline]
fn bulk_workload_word(index: u64) -> [u8; 8] {
    splitmix64(index ^ BULK_WORKLOAD_SEED).to_le_bytes()
}

/// Fill `buf` with bytes `offset .. offset + buf.len()` of the deterministic synthetic bulk
/// workload.
///
/// Every byte depends only on its absolute offset, so any chunking yields the same stream. The
/// pattern is `splitmix64` per 8-byte word (incompressible in practice) and allocates nothing.
pub fn fill_bulk_workload_chunk(offset: usize, buf: &mut [u8]) {
    let mut pos = offset as u64;
    let mut i = 0usize;
    // Leading bytes up to the next 8-byte boundary.
    while i < buf.len() && !pos.is_multiple_of(8) {
        buf[i] = bulk_workload_word(pos / 8)[(pos % 8) as usize];
        i += 1;
        pos += 1;
    }
    let (words, tail) = buf[i..].as_chunks_mut::<8>();
    for word in words {
        *word = bulk_workload_word(pos / 8);
        pos += 8;
    }
    if !tail.is_empty() {
        let last = bulk_workload_word(pos / 8);
        tail.copy_from_slice(&last[..tail.len()]);
    }
}

/// Lowercase hex encoding of a digest.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

/// Lowercase 64-hex SHA-256 of the first `total_bytes` of the synthetic bulk workload, hashed
/// in 64 KiB streaming chunks (never allocates `total_bytes`).
#[must_use]
pub fn expected_bulk_workload_sha256_hex(total_bytes: usize) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BULK_WORKLOAD_HASH_CHUNK_BYTES.min(total_bytes)];
    let mut offset = 0usize;
    while offset < total_bytes {
        let len = (total_bytes - offset).min(BULK_WORKLOAD_HASH_CHUNK_BYTES);
        let chunk = &mut buf[..len];
        fill_bulk_workload_chunk(offset, chunk);
        hasher.update(&*chunk);
        offset += len;
    }
    hex_lower(&hasher.finalize())
}

pub(crate) fn encode_pinned_input(ev: &InputEvent) -> Bytes {
    let mut wire = [0u8; PINNED_INPUT_WIRE_LEN];
    wire[0..4].copy_from_slice(&MAGIC_PIIN);
    let mut body = [0u8; INPUT_EVENT_WIRE_LEN];
    ev.encode(&mut body);
    wire[4..].copy_from_slice(&body);
    Bytes::copy_from_slice(&wire)
}

pub(crate) fn pinned_input_copies(ev: &InputEvent) -> usize {
    match ev.kind {
        InputKind::KeyDown | InputKind::KeyUp | InputKind::MouseButton => 2,
        InputKind::GesturePinch => {
            let (phase, _) = ScrollPhase::unpack(ev.code);
            if matches!(phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
                2
            } else {
                1
            }
        }
        InputKind::GestureSwipe => {
            let (phase, _) = unpack_gesture_code(ev.code);
            if matches!(phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
                2
            } else {
                1
            }
        }
        InputKind::ReleaseAll => 3,
        _ => 1,
    }
}

pub(crate) fn send_pinned_input_datagram<S: TransportSession>(session: &S, ev: &InputEvent) {
    let pkt = encode_pinned_input(ev);
    let copies = pinned_input_copies(ev);
    for _ in 0..copies {
        let _ = session.send_raw_datagram(pkt.clone());
    }
}

pub(crate) fn send_pinned_release_all<S: TransportSession>(session: &S) {
    let ev = InputEvent::new(0, now_monotonic_us(), InputKind::ReleaseAll, 0, 0, 0);
    send_pinned_input_datagram(session, &ev);
}

/// Teardown join budget for the viewer's `plugged-in-pinned-decoder` thread (F-13).
pub(crate) const VIEWER_DECODER_JOIN_BUDGET: Duration = Duration::from_millis(1_000);
/// Teardown join budget for the `plugged-in-pinned-viewer` thread from the last handle drop.
pub(crate) const VIEWER_THREAD_JOIN_BUDGET: Duration = Duration::from_millis(2_000);
/// Teardown join budget for the host's `plugged-in-screen-host` capture/encode thread.
pub(crate) const HOST_ENCODER_JOIN_BUDGET: Duration = Duration::from_millis(1_500);

/// Maximum per-session teardown faults retained in a [`FaultCollector`].
pub(crate) const MAX_COLLECTED_FAULTS: usize = 32;

/// Why a native worker or async task did not finish cleanly at teardown (F-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkerFaultDisposition {
    TimedOut,
    Panicked,
    SpawnFailed,
    #[allow(dead_code)]
    RestoreFailed,
    #[allow(dead_code)]
    IncompleteRelease,
    Cancelled,
}

impl WorkerFaultDisposition {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::TimedOut => "timed_out",
            Self::Panicked => "panicked",
            Self::SpawnFailed => "spawn_failed",
            Self::RestoreFailed => "restore_failed",
            Self::IncompleteRelease => "incomplete_release",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Extract a readable string from a thread or task panic payload.
pub(crate) fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// A native worker thread or async task that did not exit cleanly within teardown bounds (F-13).
///
/// A detached worker keeps running until its wedged call returns. Nothing joins it later, so it
/// must own every resource it still touches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AbandonedWorker {
    /// OS thread or task name (e.g. `plugged-in-pinned-decoder`).
    pub(crate) name: &'static str,
    /// Actual instant when the worker was spawned.
    #[allow(dead_code)]
    pub(crate) started_at: std::time::Instant,
    /// Time since the worker was spawned when the fault was recorded.
    pub(crate) age: Duration,
    /// Time teardown waited before giving up or observing failure.
    pub(crate) waited: Duration,
    /// Failure/abandonment disposition.
    pub(crate) disposition: WorkerFaultDisposition,
    /// Optional detail (e.g. panic message or spawn error).
    pub(crate) detail: Option<String>,
}

impl AbandonedWorker {
    pub(crate) fn new(
        name: &'static str,
        started_at: std::time::Instant,
        waited: Duration,
        disposition: WorkerFaultDisposition,
        detail: Option<String>,
    ) -> Self {
        Self {
            name,
            started_at,
            age: started_at.elapsed(),
            waited,
            disposition,
            detail,
        }
    }

    /// Operator-facing fault line (`fault:` prefix so hosts never show it as a clean stop).
    pub(crate) fn notice(&self) -> String {
        let extra = self
            .detail
            .as_deref()
            .map(|d| format!(": {d}"))
            .unwrap_or_default();
        match self.disposition {
            WorkerFaultDisposition::TimedOut => format!(
                "fault: abandoned wedged worker {} after {} ms teardown wait (age {} ms){}; teardown continued",
                self.name,
                self.waited.as_millis(),
                self.age.as_millis(),
                extra,
            ),
            WorkerFaultDisposition::SpawnFailed => format!(
                "fault: abandoned wedged worker {} (reaper spawn failed after {} ms, age {} ms){}; teardown continued",
                self.name,
                self.waited.as_millis(),
                self.age.as_millis(),
                extra,
            ),
            WorkerFaultDisposition::Panicked => format!(
                "fault: worker {} panicked at teardown after {} ms (age {} ms){}",
                self.name,
                self.waited.as_millis(),
                self.age.as_millis(),
                extra,
            ),
            WorkerFaultDisposition::Cancelled => format!(
                "fault: worker {} cancelled/aborted after {} ms teardown wait (age {} ms){}",
                self.name,
                self.waited.as_millis(),
                self.age.as_millis(),
                extra,
            ),
            WorkerFaultDisposition::RestoreFailed => format!(
                "fault: worker {} restore failed after {} ms (age {} ms){}",
                self.name,
                self.waited.as_millis(),
                self.age.as_millis(),
                extra,
            ),
            WorkerFaultDisposition::IncompleteRelease => format!(
                "fault: worker {} incomplete release after {} ms (age {} ms){}",
                self.name,
                self.waited.as_millis(),
                self.age.as_millis(),
                extra,
            ),
        }
    }
}

/// Shared, bounded teardown fault collector carrying exact worker identities, spawn times,
/// waits, and dispositions across host workers and Seat teardown (F-13).
#[derive(Debug, Default, Clone)]
pub(crate) struct FaultCollector {
    inner: std::sync::Arc<std::sync::Mutex<Vec<AbandonedWorker>>>,
}

impl FaultCollector {
    pub(crate) fn record(&self, worker: AbandonedWorker) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_COLLECTED_FAULTS {
            guard.remove(0);
        }
        guard.push(worker);
    }

    pub(crate) fn snapshot(&self) -> Vec<AbandonedWorker> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Outcome of a bounded thread join.
pub(crate) enum BoundedJoin<T> {
    /// Worker returned cleanly with `T`.
    Joined(T),
    /// Worker finished by panicking within the teardown budget.
    Panicked {
        worker: AbandonedWorker,
        #[allow(dead_code)]
        payload: Box<dyn std::any::Any + Send + 'static>,
    },
    /// Worker missed the deadline (or its reaper thread could not spawn) and was detached.
    Abandoned(AbandonedWorker),
    /// The caller is the worker itself (last handle dropped on its own thread): detached.
    SelfDetached,
}

/// Join `handle` within `budget` via a dedicated reaper thread (`mpsc::sync_channel(1)`),
/// blocking the calling thread at most `budget`.
///
/// Performing `handle.join()` on a reaper thread prevents blocking the caller inside `handle`'s
/// thread-local (`TLS`) destructors after `is_finished()` flips `true`. If spawning the reaper
/// fails, returns [`BoundedJoin::Abandoned`] with [`WorkerFaultDisposition::SpawnFailed`] and
/// NEVER falls back to an inline `handle.join()`. Never joins the current thread.
pub(crate) fn join_bounded_blocking<T: Send + 'static>(
    handle: std::thread::JoinHandle<T>,
    name: &'static str,
    spawned_at: std::time::Instant,
    budget: Duration,
) -> BoundedJoin<T> {
    if handle.thread().id() == std::thread::current().id() {
        // Joining ourselves would deadlock: detach, but this is not a wedge.
        drop(handle);
        return BoundedJoin::SelfDetached;
    }
    let started = std::time::Instant::now();
    let (tx, rx) = std::sync::mpsc::sync_channel::<std::thread::Result<T>>(1);
    let reaper_spawn = std::thread::Builder::new()
        .name("f13-join-reaper".into())
        .spawn(move || {
            let res = handle.join();
            let _ = tx.send(res);
        });
    if let Err(err) = reaper_spawn {
        return BoundedJoin::Abandoned(AbandonedWorker::new(
            name,
            spawned_at,
            started.elapsed(),
            WorkerFaultDisposition::SpawnFailed,
            Some(format!("reaper thread spawn failed: {err}")),
        ));
    }
    match rx.recv_timeout(budget) {
        Ok(Ok(val)) => BoundedJoin::Joined(val),
        Ok(Err(payload)) => {
            let msg = panic_payload_message(payload.as_ref());
            BoundedJoin::Panicked {
                worker: AbandonedWorker::new(
                    name,
                    spawned_at,
                    started.elapsed(),
                    WorkerFaultDisposition::Panicked,
                    Some(msg),
                ),
                payload,
            }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            BoundedJoin::Abandoned(AbandonedWorker::new(
                name,
                spawned_at,
                started.elapsed(),
                WorkerFaultDisposition::TimedOut,
                None,
            ))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            BoundedJoin::Abandoned(AbandonedWorker::new(
                name,
                spawned_at,
                started.elapsed(),
                WorkerFaultDisposition::Panicked,
                Some("join reaper thread exited unexpectedly".to_owned()),
            ))
        }
    }
}

/// Async twin of [`join_bounded_blocking`]: runs `handle.join()` on a dedicated reaper thread
/// delivering the result via `tokio::sync::oneshot` + `tokio::time::timeout`, so neither a
/// wedged worker nor a blocking TLS destructor can block a Tokio worker thread.
pub(crate) async fn join_bounded_async<T: Send + 'static>(
    handle: std::thread::JoinHandle<T>,
    name: &'static str,
    spawned_at: std::time::Instant,
    budget: Duration,
) -> BoundedJoin<T> {
    if handle.thread().id() == std::thread::current().id() {
        drop(handle);
        return BoundedJoin::SelfDetached;
    }
    let started = std::time::Instant::now();
    let (tx, rx) = tokio::sync::oneshot::channel::<std::thread::Result<T>>();
    let reaper_spawn = std::thread::Builder::new()
        .name("f13-join-reaper".into())
        .spawn(move || {
            let res = handle.join();
            let _ = tx.send(res);
        });
    if let Err(err) = reaper_spawn {
        return BoundedJoin::Abandoned(AbandonedWorker::new(
            name,
            spawned_at,
            started.elapsed(),
            WorkerFaultDisposition::SpawnFailed,
            Some(format!("reaper thread spawn failed: {err}")),
        ));
    }
    match tokio::time::timeout(budget, rx).await {
        Ok(Ok(Ok(val))) => BoundedJoin::Joined(val),
        Ok(Ok(Err(payload))) => {
            let msg = panic_payload_message(payload.as_ref());
            BoundedJoin::Panicked {
                worker: AbandonedWorker::new(
                    name,
                    spawned_at,
                    started.elapsed(),
                    WorkerFaultDisposition::Panicked,
                    Some(msg),
                ),
                payload,
            }
        }
        Ok(Err(_closed)) => BoundedJoin::Abandoned(AbandonedWorker::new(
            name,
            spawned_at,
            started.elapsed(),
            WorkerFaultDisposition::Panicked,
            Some("join reaper thread exited unexpectedly".to_owned()),
        )),
        Err(_elapsed) => BoundedJoin::Abandoned(AbandonedWorker::new(
            name,
            spawned_at,
            started.elapsed(),
            WorkerFaultDisposition::TimedOut,
            None,
        )),
    }
}

#[cfg(test)]
mod bounded_join_tests {
    use super::*;
    use std::cell::RefCell;
    use std::time::Instant;

    /// A worker parked on `rx` until the test releases it (or 10 s pass).
    fn wedged_worker(name: &str) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<u32>) {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                let _ = rx.recv_timeout(Duration::from_secs(10));
                7
            })
            .expect("spawn wedged worker");
        (tx, handle)
    }

    struct BlockingTlsGuard {
        entered_tx: std::sync::mpsc::Sender<()>,
        release_rx: std::sync::mpsc::Receiver<()>,
    }

    impl Drop for BlockingTlsGuard {
        fn drop(&mut self) {
            let _ = self.entered_tx.send(());
            let _ = self.release_rx.recv_timeout(Duration::from_secs(10));
        }
    }

    thread_local! {
        static BLOCKING_TLS: RefCell<Option<BlockingTlsGuard>> = const { RefCell::new(None) };
    }

    /// Spawn a worker whose closure returns immediately (so `is_finished()` becomes `true`)
    /// while its TLS destructor blocks on the returned sender.
    fn tls_wedged_worker(
        name: &str,
    ) -> (
        std::sync::mpsc::Sender<()>,
        std::sync::mpsc::Receiver<()>,
        std::thread::JoinHandle<u32>,
    ) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                BLOCKING_TLS.with(|slot| {
                    *slot.borrow_mut() = Some(BlockingTlsGuard {
                        entered_tx,
                        release_rx,
                    });
                });
                99_u32
            })
            .expect("spawn tls-wedged worker");
        (release_tx, entered_rx, handle)
    }

    #[test]
    fn f13_bounded_join_returns_a_healthy_worker_result() {
        let spawned_at = Instant::now();
        let handle = std::thread::spawn(|| 42_u32);
        match join_bounded_blocking(handle, "healthy", spawned_at, Duration::from_millis(500)) {
            BoundedJoin::Joined(v) => assert_eq!(v, 42),
            BoundedJoin::Panicked { worker, .. } => {
                panic!("healthy worker panicked: {}", worker.notice())
            }
            BoundedJoin::Abandoned(w) => panic!("healthy worker abandoned: {}", w.notice()),
            BoundedJoin::SelfDetached => panic!("not the current thread"),
        }
    }

    #[test]
    fn f13_bounded_join_abandons_a_wedged_worker_with_name_and_age() {
        let (release, handle) = wedged_worker("f13-wedged");
        let spawned_at = Instant::now();
        std::thread::sleep(Duration::from_millis(30));
        let budget = Duration::from_millis(120);
        let start = Instant::now();
        let BoundedJoin::Abandoned(worker) =
            join_bounded_blocking(handle, "f13-wedged", spawned_at, budget)
        else {
            panic!("a wedged worker must be abandoned at the deadline");
        };
        let took = start.elapsed();
        assert!(took >= budget, "gave up early: {took:?}");
        assert!(
            took < budget + Duration::from_millis(400),
            "overran: {took:?}"
        );
        assert_eq!(worker.name, "f13-wedged");
        assert_eq!(worker.started_at, spawned_at);
        assert_eq!(worker.disposition, WorkerFaultDisposition::TimedOut);
        assert!(worker.waited >= budget);
        assert!(worker.age >= worker.waited + Duration::from_millis(30));
        let notice = worker.notice();
        assert!(notice.starts_with("fault: abandoned wedged worker f13-wedged"));
        assert!(notice.contains("(age "), "{notice}");
        drop(release);
    }

    /// Blocker 1 (sync): `is_finished()` turns `true` before TLS destructors complete;
    /// `join_bounded_blocking` must still return within budget without hanging in `Drop`.
    #[test]
    fn f13_bounded_join_blocking_returns_within_budget_when_tls_destructor_blocks() {
        let spawned_at = Instant::now();
        let (release_tx, entered_rx, handle) = tls_wedged_worker("f13-tls-sync");
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("TLS destructor must enter");
        let budget = Duration::from_millis(120);
        let start = Instant::now();
        let BoundedJoin::Abandoned(worker) =
            join_bounded_blocking(handle, "f13-tls-sync", spawned_at, budget)
        else {
            panic!("worker blocked in TLS destructor must be abandoned at budget");
        };
        let took = start.elapsed();
        assert!(took >= budget, "returned early: {took:?}");
        assert!(
            took < budget + Duration::from_millis(400),
            "TLS destructor overran sync join budget: {took:?}"
        );
        assert_eq!(worker.name, "f13-tls-sync");
        assert_eq!(worker.disposition, WorkerFaultDisposition::TimedOut);
        // Release destructor strictly AFTER bounded join has already returned.
        let _ = release_tx.send(());
    }

    /// Blocker 1 (async): a worker blocked in a TLS destructor must not block Tokio or overrun.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f13_bounded_join_async_returns_within_budget_when_tls_destructor_blocks() {
        let spawned_at = Instant::now();
        let (release_tx, entered_rx, handle) = tls_wedged_worker("f13-tls-async");
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("TLS destructor must enter");
        let budget = Duration::from_millis(120);
        let start = Instant::now();
        let BoundedJoin::Abandoned(worker) =
            join_bounded_async(handle, "f13-tls-async", spawned_at, budget).await
        else {
            panic!("worker blocked in TLS destructor must be abandoned at budget");
        };
        let took = start.elapsed();
        assert!(took >= budget, "returned early: {took:?}");
        assert!(
            took < budget + Duration::from_millis(400),
            "TLS destructor overran async join budget: {took:?}"
        );
        assert_eq!(worker.name, "f13-tls-async");
        assert_eq!(worker.disposition, WorkerFaultDisposition::TimedOut);
        let _ = release_tx.send(());
    }

    /// The shutdown-guard case: the last viewer handle drops on the viewer thread itself.
    #[test]
    fn f13_bounded_join_never_joins_the_current_thread() {
        let (handle_tx, handle_rx) = std::sync::mpsc::channel::<std::thread::JoinHandle<()>>();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let me = handle_rx.recv().expect("own handle");
            let start = Instant::now();
            let detached = matches!(
                join_bounded_blocking(me, "self", start, Duration::from_secs(5)),
                BoundedJoin::SelfDetached
            );
            let _ = result_tx.send((detached, start.elapsed()));
        });
        handle_tx
            .send(worker)
            .expect("send the worker its own handle");
        let (detached, took) = result_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("a self-join must not deadlock");
        assert!(detached, "a self-join must detach, not wait");
        assert!(
            took < Duration::from_millis(100),
            "self-join waited {took:?}"
        );
    }

    #[test]
    fn f13_async_bounded_join_never_joins_the_current_thread() {
        let (handle_tx, handle_rx) = std::sync::mpsc::channel::<std::thread::JoinHandle<()>>();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let me = handle_rx.recv().expect("own handle");
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("rt");
            let start = Instant::now();
            let detached = rt.block_on(async move {
                matches!(
                    join_bounded_async(me, "self-async", start, Duration::from_secs(5)).await,
                    BoundedJoin::SelfDetached
                )
            });
            let _ = result_tx.send((detached, start.elapsed()));
        });
        handle_tx
            .send(worker)
            .expect("send the worker its own handle");
        let (detached, took) = result_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("async self-join must not deadlock");
        assert!(detached, "async self-join must detach, not wait");
        assert!(
            took < Duration::from_millis(100),
            "async self-join waited {took:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f13_bounded_joins_preserve_panic_disposition() {
        let spawned_sync = Instant::now();
        let h_sync = std::thread::spawn(|| -> u32 { panic!("sync-boom") });
        let BoundedJoin::Panicked {
            worker: sync_worker,
            ..
        } = join_bounded_blocking(
            h_sync,
            "panic-sync",
            spawned_sync,
            Duration::from_millis(500),
        )
        else {
            panic!("panicking thread must report BoundedJoin::Panicked");
        };
        assert_eq!(sync_worker.name, "panic-sync");
        assert_eq!(sync_worker.disposition, WorkerFaultDisposition::Panicked);
        assert!(
            sync_worker.notice().contains("sync-boom")
                && sync_worker.notice().starts_with("fault:"),
            "{}",
            sync_worker.notice()
        );

        let spawned_async = Instant::now();
        let h_async = std::thread::spawn(|| -> u32 { panic!("async-boom") });
        let BoundedJoin::Panicked {
            worker: async_worker,
            ..
        } = join_bounded_async(
            h_async,
            "panic-async",
            spawned_async,
            Duration::from_millis(500),
        )
        .await
        else {
            panic!("panicking thread must report BoundedJoin::Panicked");
        };
        assert_eq!(async_worker.name, "panic-async");
        assert_eq!(async_worker.disposition, WorkerFaultDisposition::Panicked);
        assert!(
            async_worker.notice().contains("async-boom")
                && async_worker.notice().starts_with("fault:"),
            "{}",
            async_worker.notice()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f13_async_bounded_join_abandons_a_wedged_worker_without_blocking_tokio() {
        let (release, handle) = wedged_worker("f13-async-wedged");
        let spawned_at = Instant::now();
        let budget = Duration::from_millis(120);
        // A concurrent Tokio timer keeps ticking while the reaper waits.
        let ticker = tokio::spawn(async {
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Instant::now()
        });
        let start = Instant::now();
        let BoundedJoin::Abandoned(worker) =
            join_bounded_async(handle, "f13-async-wedged", spawned_at, budget).await
        else {
            panic!("a wedged worker must be abandoned at the deadline");
        };
        let joined_at = Instant::now();
        assert!(joined_at - start < budget + Duration::from_millis(400));
        assert_eq!(worker.name, "f13-async-wedged");
        let ticked_at = ticker.await.expect("ticker");
        assert!(
            ticked_at < joined_at,
            "the bounded join starved the runtime"
        );
        drop(release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::{
        BindLegRole, SingleUseBindSlot, generate_session_binding_token, send_bind_proof,
    };
    use crate::{
        CursorUpdate, FramePresentation, HostSourceMode, MAGIC_CLKP, ScreenShareHost, VideoFrame,
    };
    use plugged_in_media::NullDecoderFactory;
    use plugged_in_platform::{BufferProfile, InputInjector, PlatformError, TrafficClass};
    use plugged_in_protocol::{
        CandidateAddr, CandidateKind, PinScheme, ReceiverKeyState, ScreenDialDirection,
        ScreenPermission, ViewerSessionGrant,
    };
    use plugged_in_transport::{BulkPressureFeed, BulkYieldMode};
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
        notices: Mutex<Vec<String>>,
        cursors: Mutex<Vec<CursorUpdate>>,
    }

    impl PinnedUnitSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                frames: AtomicU64::new(0),
                connected: AtomicBool::new(false),
                disconnected: AtomicBool::new(false),
                notices: Mutex::new(Vec::new()),
                cursors: Mutex::new(Vec::new()),
            })
        }

        fn cursors(&self) -> Vec<CursorUpdate> {
            self.cursors.lock().expect("cursors").clone()
        }

        fn notices_containing(&self, needle: &str) -> Vec<String> {
            self.notices
                .lock()
                .expect("notices")
                .iter()
                .filter(|n| n.contains(needle))
                .cloned()
                .collect()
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

        fn on_notice(&self, message: String) {
            self.notices.lock().expect("notices").push(message);
        }

        fn on_cursor(&self, cursor: CursorUpdate) {
            self.cursors.lock().expect("cursors").push(cursor);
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
            pin_scheme: PinScheme::SpkiDerSha256V2,
            direction,
            permissions,
            control_candidates,
            media_candidates,
            session_binding_token: token.into(),
            expires_at_unix_s: future_unix_s(),
            carrier_tier: None,
            iroh: None,
            relay: None,
            negotiated_chroma: None,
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

    #[cfg(feature = "iroh-wan")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quinn_commits_both_legs_and_cancels_pending_iroh_bind() {
        use crate::three_tier::{QuinnTierDial, accept_quinn_tier, dial_with_iroh_prep};
        use plugged_in_transport_iroh::{IrohDualRig, IrohDualRigConfig};

        let (transport, advert) = PinnedViewerTransport::bind_for_direction(
            LOOPBACK,
            ScreenDialDirection::ViewerDialsHost,
        )
        .expect("viewer");
        let PinnedViewerTransport::Dial {
            control_peer,
            media_peer,
        } = transport
        else {
            panic!("expected client endpoints");
        };
        let (ctrl, media) = bind_host_listeners(advert.control_node_id, advert.media_node_id);
        let quinn = QuinnTierDial {
            control_peer: &control_peer,
            media_peer: &media_peer,
            control_candidates: &[(ctrl.local_addr().unwrap(), PathKind::DirectLan)],
            media_candidates: &[(media.local_addr().unwrap(), PathKind::DirectLan)],
            expected_control: ctrl.node_id(),
            expected_media: media.node_id(),
            local_scope_ids: &[],
        };
        let sid = "scr-quinn-before-bind";
        let token = generate_session_binding_token().unwrap();
        let slot = Arc::new(SingleUseBindSlot::new(sid, &token).unwrap());
        let host = IrohDualRig::bind(IrohDualRigConfig::loopback_direct())
            .await
            .unwrap();
        let ticket = plugged_in_transport_iroh::IrohPeerTicket::from_session_endpoints(
            &host.session_endpoints(None),
            &token,
            future_unix_s(),
        )
        .unwrap();
        let (started, mut observed) = tokio::sync::oneshot::channel();
        let (release, blocked) = tokio::sync::oneshot::channel();
        let prepare = async move {
            started.send(()).unwrap();
            blocked.await.unwrap()
        };
        let deadline = Duration::from_secs(5);
        let (accepted, dialed) = tokio::join!(
            accept_quinn_tier(&ctrl, &media, Arc::clone(&slot), deadline),
            dial_with_iroh_prep(Some(quinn), prepare, ticket, sid, &token, deadline),
        );
        let (pair, rig) = dialed.expect("Quinn must succeed while bind is blocked");
        assert!(!pair.is_iroh() && rig.is_none());
        observed.try_recv().expect("bind was polled");
        assert!(release.is_closed(), "losing bind future must be dropped");
        assert!(slot.is_consumed(BindLegRole::Control) && slot.is_consumed(BindLegRole::Media));
        accepted.unwrap().close();
        pair.close();
        host.close().await;
    }

    async fn accept_both(
        ctrl: &QuicPeer,
        media: &QuicPeer,
        slot: &Arc<SingleUseBindSlot>,
    ) -> (PeerSession, PeerSession) {
        tokio::try_join!(
            accept_pinned_leg(
                ctrl,
                BindLegRole::Control,
                Arc::clone(slot),
                Duration::from_secs(8)
            ),
            accept_pinned_leg(
                media,
                BindLegRole::Media,
                Arc::clone(slot),
                Duration::from_secs(8)
            ),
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
            recovery: None,
            control_session: control_session.into(),
            media_session: media_session.into(),
            source: HostSourceMode::Synthetic,
            permissions,
            seat_lease: None,
            use_noop_injector: true,
            custom_injector: Some(Box::new(RecordingInjector(injector))),
            telemetry: None,
            shutdown,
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
            target_bitrate_kbps: None,
            high_entropy_synthetic: false,
            vt_data_rate_limits_mode: VtDataRateLimitsMode::Default,
            receiver_video_capability: None,
            pixel_format: None,
            diagnostics_stress: false,
            relay_clamp: None,
            iroh_rig: None,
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
        InputEvent::new(
            seq,
            now_monotonic_us(),
            kind,
            code,
            i32::from(kind == InputKind::KeyDown),
            0,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_viewer_dials_host_dual_channel_interactive_with_happy_eyeballs() {
        let (transport, advert) = PinnedViewerTransport::bind_for_direction(
            LOOPBACK,
            ScreenDialDirection::ViewerDialsHost,
        )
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
            let (slot, stats, injector) =
                (Arc::clone(&slot), Arc::clone(&stats), Arc::clone(&injector));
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
            wait_until(Duration::from_secs(8), || sink
                .connected
                .load(Ordering::SeqCst))
            .await,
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
            assert!(
                st.release_all_calls >= 1 && st.held.is_empty(),
                "0 stuck keys"
            );
        }
        assert!(
            wait_until(Duration::from_secs(3), || sink
                .disconnected
                .load(Ordering::SeqCst))
            .await,
            "viewer must observe host closing both legs"
        );
        handle.shutdown();
    }

    /// SHA-256 of the workload produced with an arbitrary chunk size (independent of the
    /// helper's own 64 KiB streaming).
    fn workload_sha256_with_chunk(total: usize, chunk: usize) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; chunk];
        let mut offset = 0;
        while offset < total {
            let len = chunk.min(total - offset);
            fill_bulk_workload_chunk(offset, &mut buf[..len]);
            hasher.update(&buf[..len]);
            offset += len;
        }
        hex_lower(&hasher.finalize())
    }

    #[test]
    fn bulk_workload_is_deterministic_across_chunk_sizes() {
        // Odd total so the final word is partial; odd chunk sizes hit unaligned offsets.
        let total = 4 * 1024 * 1024 + 13;
        let expected = expected_bulk_workload_sha256_hex(total);
        assert_eq!(expected.len(), 64);
        assert!(
            expected
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        for chunk in [1_021, 16 * 1024, 64 * 1024, 64 * 1024 + 7, 1024 * 1024] {
            assert_eq!(
                workload_sha256_with_chunk(total, chunk),
                expected,
                "chunk={chunk}"
            );
        }
        assert_eq!(
            expected_bulk_workload_sha256_hex(total),
            expected,
            "repeatable"
        );
        assert_ne!(expected_bulk_workload_sha256_hex(total - 1), expected);

        // Unaligned fills match the aligned stream byte-for-byte.
        let mut whole = vec![0u8; 4096];
        fill_bulk_workload_chunk(0, &mut whole);
        for (start, end) in [(0, 1), (3, 11), (5, 4096), (7, 8), (8, 4093)] {
            let mut part = vec![0u8; end - start];
            fill_bulk_workload_chunk(start, &mut part);
            assert_eq!(part, whole[start..end], "range {start}..{end}");
        }
        // Non-trivial: no long runs of identical bytes, and a spread of byte values.
        assert!(whole.windows(8).all(|w| w.iter().any(|&b| b != w[0])));
        let distinct: BTreeSet<u8> = whole.iter().copied().collect();
        assert!(
            distinct.len() > 200,
            "distinct byte values: {}",
            distinct.len()
        );
        // Empty inputs are harmless.
        fill_bulk_workload_chunk(17, &mut []);
        assert_eq!(
            expected_bulk_workload_sha256_hex(0),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_bulk_workload_streams_concurrently_with_video_and_verifies_digest() {
        const PAYLOAD: usize = 4 * 1024 * 1024;
        let (transport, advert) = PinnedViewerTransport::bind_for_direction(
            LOOPBACK,
            ScreenDialDirection::ViewerDialsHost,
        )
        .expect("bind viewer legs");
        let (host_ctrl, host_media) =
            bind_host_listeners(advert.control_node_id, advert.media_node_id);
        let host_ctrl_addr = host_ctrl.local_addr().expect("ctrl addr");
        let host_media_addr = host_media.local_addr().expect("media addr");
        let (host_ctrl_id, host_media_id) = (host_ctrl.node_id(), host_media.node_id());
        let token = generate_session_binding_token().expect("token");
        let sid = "scr-bulk-workload";
        let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));

        let stats = Arc::new(PinnedHostStats::new());
        let feed = BulkPressureFeed::new();
        let injector = Arc::new(Mutex::new(InjectorState::default()));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let host_task = {
            let (slot, stats, feed) = (Arc::clone(&slot), Arc::clone(&stats), feed.clone());
            tokio::spawn(async move {
                let (cs, ms) = accept_both(&host_ctrl, &host_media, &slot).await;
                let cfg = host_cfg(
                    cs,
                    ms,
                    ScreenPermission::ViewOnly,
                    injector,
                    shutdown_rx,
                    stats,
                )
                .with_bulk_pressure_feed(feed)
                .with_bulk_workload(PinnedBulkWorkloadConfig::new(
                    PAYLOAD,
                    BulkYieldMode::Enabled,
                ));
                let res = run_pinned_host_streamer(cfg).await;
                host_ctrl.close();
                host_media.close();
                res
            })
        };

        let g = grant(
            sid,
            &token,
            ScreenDialDirection::ViewerDialsHost,
            ScreenPermission::ViewOnly,
            host_ctrl_id,
            host_media_id,
            vec![lan(host_ctrl_addr)],
            vec![lan(host_media_addr)],
        );
        let viewer_bulk = Arc::new(PinnedViewerBulkStats::new());
        let cfg = PinnedViewerConfig::from_grant(&g, transport)
            .expect("config from grant")
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_bulk_receiver(PAYLOAD, Arc::clone(&viewer_bulk));
        let sink = PinnedUnitSink::new();
        let handle = spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);

        assert!(
            wait_until(Duration::from_secs(20), || viewer_bulk.completed()).await,
            "viewer bulk receive must finish: host_sent={} viewer_bytes={}",
            stats.bulk_bytes_sent(),
            viewer_bulk.bytes_completed()
        );
        assert!(
            wait_until(Duration::from_secs(5), || {
                stats.bulk_completed() && sink.frames.load(Ordering::SeqCst) >= 1
            })
            .await,
            "host bulk_completed={} frames={}",
            stats.bulk_completed(),
            sink.frames.load(Ordering::SeqCst)
        );

        // Host side: full payload, adaptive yielding on, transfer summary published.
        assert_eq!(stats.bulk_target_bytes(), PAYLOAD as u64);
        assert_eq!(stats.bulk_bytes_sent(), PAYLOAD as u64);
        assert!(stats.bulk_yielding_enabled());
        assert!(stats.bulk_chunks_sent() >= (PAYLOAD / (64 * 1024)) as u64);
        assert!(stats.bulk_duration_us() > 0);
        assert!(stats.bulk_total_yield_us() >= stats.bulk_yield_events().min(1));
        assert!(
            stats.frames_sent() > 0,
            "video must flow alongside the bulk stream"
        );

        // Viewer side: exact length and digest, streamed (never buffered whole).
        assert_eq!(viewer_bulk.target_bytes(), PAYLOAD as u64);
        assert_eq!(viewer_bulk.bytes_completed(), viewer_bulk.target_bytes());
        assert!(viewer_bulk.digest_ok());
        assert!(viewer_bulk.duration_us() > 0);
        assert_eq!(
            viewer_bulk.received_sha256().as_deref(),
            Some(expected_bulk_workload_sha256_hex(PAYLOAD).as_str())
        );

        // The host bridged live paired-media state into the caller-supplied feed.
        let snap = feed.snapshot_now(Duration::from_secs(5));
        assert!(snap.updated_at_us > 0, "feed must receive pressure updates");

        let _ = shutdown_tx.send(true);
        let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
            .await
            .expect("host exit timeout")
            .expect("host join");
        assert!(host_res.is_ok(), "host exited with error: {host_res:?}");
        assert!(
            wait_until(Duration::from_secs(3), || sink
                .disconnected
                .load(Ordering::SeqCst))
            .await,
            "viewer must observe host closing both legs"
        );
        handle.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_bulk_workload_is_cancelled_by_host_shutdown() {
        // Large enough that it cannot finish before shutdown under default yielding.
        const PAYLOAD: usize = 32 * 1024 * 1024;
        let (transport, advert) = PinnedViewerTransport::bind_for_direction(
            LOOPBACK,
            ScreenDialDirection::ViewerDialsHost,
        )
        .expect("bind viewer legs");
        let (host_ctrl, host_media) =
            bind_host_listeners(advert.control_node_id, advert.media_node_id);
        let host_ctrl_addr = host_ctrl.local_addr().expect("ctrl addr");
        let host_media_addr = host_media.local_addr().expect("media addr");
        let (host_ctrl_id, host_media_id) = (host_ctrl.node_id(), host_media.node_id());
        let token = generate_session_binding_token().expect("token");
        let sid = "scr-bulk-cancel";
        let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));

        let stats = Arc::new(PinnedHostStats::new());
        let injector = Arc::new(Mutex::new(InjectorState::default()));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let host_task = {
            let (slot, stats) = (Arc::clone(&slot), Arc::clone(&stats));
            tokio::spawn(async move {
                let (cs, ms) = accept_both(&host_ctrl, &host_media, &slot).await;
                // No caller feed: the host must create a private per-session one.
                let cfg = host_cfg(
                    cs,
                    ms,
                    ScreenPermission::ViewOnly,
                    injector,
                    shutdown_rx,
                    stats,
                )
                .with_bulk_workload(PinnedBulkWorkloadConfig::new(
                    PAYLOAD,
                    BulkYieldMode::Enabled,
                ));
                let res = run_pinned_host_streamer(cfg).await;
                host_ctrl.close();
                host_media.close();
                res
            })
        };

        let g = grant(
            sid,
            &token,
            ScreenDialDirection::ViewerDialsHost,
            ScreenPermission::ViewOnly,
            host_ctrl_id,
            host_media_id,
            vec![lan(host_ctrl_addr)],
            vec![lan(host_media_addr)],
        );
        let viewer_bulk = Arc::new(PinnedViewerBulkStats::new());
        let cfg = PinnedViewerConfig::from_grant(&g, transport)
            .expect("config from grant")
            .with_decoder_factory(Arc::new(NullDecoderFactory))
            .with_bulk_receiver(PAYLOAD, Arc::clone(&viewer_bulk));
        let sink = PinnedUnitSink::new();
        let handle = spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);

        assert!(
            wait_until(Duration::from_secs(8), || viewer_bulk.bytes_completed() > 0).await,
            "bulk stream must start after viewer activity"
        );
        assert_eq!(stats.bulk_target_bytes(), PAYLOAD as u64);
        let stop_started = Instant::now();
        let _ = shutdown_tx.send(true);
        let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
            .await
            .expect("host exit timeout")
            .expect("host join");
        assert!(host_res.is_ok(), "host exited with error: {host_res:?}");
        assert!(
            stop_started.elapsed() < Duration::from_secs(2),
            "shutdown must cancel the bulk transfer promptly: {:?}",
            stop_started.elapsed()
        );
        if !stats.bulk_completed() {
            // Cancelled mid-transfer: the viewer never reports a completed or verified payload.
            assert!(
                wait_until(Duration::from_secs(3), || sink
                    .disconnected
                    .load(Ordering::SeqCst))
                .await
            );
            assert!(!viewer_bulk.completed());
            assert!(!viewer_bulk.digest_ok());
            assert!(viewer_bulk.bytes_completed() < PAYLOAD as u64);
        }
        handle.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_host_dials_viewer_late_armed_dual_channel_and_viewer_shutdown_releases_keys() {
        let (transport, advert) = PinnedViewerTransport::bind_for_direction(
            LOOPBACK,
            ScreenDialDirection::HostDialsViewer,
        )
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
            wait_until(Duration::from_secs(8), || sink
                .connected
                .load(Ordering::SeqCst))
            .await,
            "late-armed viewer must accept both host legs"
        );
        assert!(
            wait_until(Duration::from_secs(8), || sink
                .frames
                .load(Ordering::SeqCst)
                >= 2)
            .await,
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
        assert!(
            injector.lock().expect("state").held.is_empty(),
            "0 stuck keys"
        );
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
            let (slot, stats, injector) =
                (Arc::clone(&slot), Arc::clone(&stats), Arc::clone(&injector));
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
            ctrl.send_raw_datagram(encode_pinned_input(&ev))
                .expect("send PIIN");
        }
        let mut ping = [0u8; 12];
        ping[0..4].copy_from_slice(&MAGIC_CLKP);
        ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
        ctrl.send_raw_datagram(Bytes::copy_from_slice(&ping))
            .expect("send CLKP");

        assert!(
            wait_until(Duration::from_secs(3), || stats.control_packets_rx() >= 1).await,
            "host must still process CLKP on a ViewOnly session"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(stats.injected_events(), 0, "ViewOnly must inject 0 events");
        {
            let st = injector.lock().expect("state");
            assert_eq!(
                st.injected, 0,
                "custom injector must never be used on ViewOnly"
            );
            assert_eq!(
                st.release_all_calls, 0,
                "ViewOnly never instantiates an injector"
            );
        }

        let _ = shutdown_tx.send(true);
        let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
            .await
            .expect("host exit")
            .expect("join");
        assert!(host_res.is_ok());
        assert!(
            wait_until(Duration::from_secs(2), || ctrl.is_closed()
                && media.is_closed())
            .await,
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
                    .connect_pinned_with_role(
                        addr,
                        PathKind::DirectLan,
                        SessionRole::Input,
                        host_id,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let res = send_bind_proof(
                    &s,
                    sid,
                    BindLegRole::Media,
                    &token,
                    Duration::from_millis(600),
                )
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
        assert!(
            !accepted.is_closed() && !dialed.is_closed(),
            "bound session unaffected"
        );

        accepted.close();
        dialed.close();
        host_ctrl.close();
        client.close();
    }

    #[tokio::test]
    async fn grant_conversion_validates_direction_token_and_drops_link_local_on_ipv4_socket() {
        let (transport, advert) = PinnedViewerTransport::bind_for_direction(
            LOOPBACK,
            ScreenDialDirection::ViewerDialsHost,
        )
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
            vec![
                lan(link_local),
                lan("192.168.0.10:41000".parse().expect("addr")),
            ],
            vec![lan("192.168.0.10:41001".parse().expect("addr"))],
        );
        let cfg = PinnedViewerConfig::from_grant(&g, transport).expect("valid grant");
        // An IPv4-only endpoint cannot reach `fe80::/10`, so the candidate is dropped.
        assert_eq!(
            cfg.control_candidates.len(),
            1,
            "fe80:: unreachable on an IPv4 socket"
        );
        assert_eq!(cfg.permissions, ScreenPermission::ViewOnly);

        // Direction mismatch fails closed.
        let (late, _) = PinnedViewerTransport::bind_for_direction(
            LOOPBACK,
            ScreenDialDirection::HostDialsViewer,
        )
        .expect("bind late");
        assert!(PinnedViewerConfig::from_grant(&g, late).is_err());

        // Malformed token fails closed.
        g.session_binding_token = "NOT-A-TOKEN".into();
        let (t2, _) = PinnedViewerTransport::bind_for_direction(
            LOOPBACK,
            ScreenDialDirection::ViewerDialsHost,
        )
        .expect("bind");
        assert!(PinnedViewerConfig::from_grant(&g, t2).is_err());
    }

    #[tokio::test]
    async fn pinned_send_aborts_oversized_frame_and_requests_idr_without_closing() {
        use crate::recovery::{FirstPictureRecoveryConfig, GenerationFencedAbrGate};
        use crate::telemetry_hub::TelemetryHub;
        use host::{
            PinnedSendOutcome, handle_pinned_oversized_datagram, send_encoded_frame_pinned,
        };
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
        assert_eq!(
            media_tx.stats().udp_tx.datagrams,
            0,
            "remaining slices aborted"
        );

        let stats = PinnedHostStats::new();
        let telemetry = TelemetryHub::in_memory();
        let abr = std::sync::Mutex::new(GenerationFencedAbrGate::new(
            1,
            20_000,
            750,
            35_000,
            FirstPictureRecoveryConfig::default(),
        ));
        let _ = abr
            .lock()
            .map(|mut g| g.poll_action(now_monotonic_us(), false));
        handle_pinned_oversized_datagram(
            &stats,
            Some(&telemetry),
            &abr,
            &frame,
            attempted,
            max_allowed,
        );
        assert_eq!(stats.oversized_datagram_drops(), 1);
        assert!(
            abr.lock()
                .map(|mut g| g.poll_action(now_monotonic_us(), false).force_keyframe)
                .unwrap_or(false)
        );
        assert!(
            telemetry
                .flight_recorder()
                .to_trace_events("t")
                .iter()
                .any(|ev| matches!(
                    ev.event,
                    crate::telemetry::TraceEventKind::DropEvent {
                        stage: crate::telemetry::DropStage::HostOversizedDatagram,
                        ..
                    }
                ))
        );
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

    /// `W3-02`: strict input -> media -> display -> sleep-ack teardown, the Wave-2 P2 traced
    /// drain regression, opt-in physical wake, and viewer display-sleep assertion lifecycle.
    mod power_teardown {
        use super::*;
        use plugged_in_platform::{
            MockPowerBackend, MockPowerOp, PhysicalWakePolicy, PowerBackend, PowerCoordinator,
            PowerEventSink,
        };

        /// One chronological teardown observation, captured synchronously at the instant the
        /// injector releases input or the power backend releases the display assertion.
        #[derive(Debug, Clone, PartialEq, Eq)]
        enum TeardownEvent {
            ReleaseAll {
                held: usize,
                legs_open: bool,
                display_held: bool,
                acked: bool,
            },
            DisplayReleased {
                legs_closed: bool,
                acked: bool,
                frames_sent: u64,
            },
        }

        /// Shared observation point for the injector and the power backend.
        struct TeardownProbe {
            mock: Arc<MockPowerBackend>,
            events: Mutex<Vec<TeardownEvent>>,
            /// Host-side `(control, media)` legs.
            legs: Mutex<Option<(PeerSession, PeerSession)>>,
            stats: Mutex<Option<Arc<PinnedHostStats>>>,
            held: Mutex<BTreeSet<u16>>,
            injected: AtomicU64,
            first_release_at: Mutex<Option<Instant>>,
        }

        impl TeardownProbe {
            fn new(mock: Arc<MockPowerBackend>) -> Arc<Self> {
                Arc::new(Self {
                    mock,
                    events: Mutex::new(Vec::new()),
                    legs: Mutex::new(None),
                    stats: Mutex::new(None),
                    held: Mutex::new(BTreeSet::new()),
                    injected: AtomicU64::new(0),
                    first_release_at: Mutex::new(None),
                })
            }

            /// `(control_closed, media_closed)` for the host legs (`(false, false)` if unset).
            fn legs_closed(&self) -> (bool, bool) {
                self.legs
                    .lock()
                    .expect("legs")
                    .as_ref()
                    .map_or((false, false), |(c, m)| (c.is_closed(), m.is_closed()))
            }

            fn events(&self) -> Vec<TeardownEvent> {
                self.events.lock().expect("events").clone()
            }

            fn held(&self) -> BTreeSet<u16> {
                self.held.lock().expect("held").clone()
            }

            fn release_events(&self) -> Vec<TeardownEvent> {
                self.events()
                    .into_iter()
                    .filter(|e| matches!(e, TeardownEvent::ReleaseAll { .. }))
                    .collect()
            }
        }

        struct ProbeInjector(Arc<TeardownProbe>);

        impl InputInjector for ProbeInjector {
            fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
                self.0.injected.fetch_add(1, Ordering::SeqCst);
                let mut held = self.0.held.lock().expect("held");
                match event.kind {
                    InputKind::KeyDown => {
                        held.insert(event.code);
                    }
                    InputKind::KeyUp => {
                        held.remove(&event.code);
                    }
                    _ => {}
                }
                Ok(())
            }

            fn warp_normalized(&mut self, _x: f64, _y: f64) -> Result<(), PlatformError> {
                Ok(())
            }

            fn release_all(
                &mut self,
                key_state: &mut ReceiverKeyState,
            ) -> Result<(), PlatformError> {
                let now = Instant::now();
                key_state.release_all(|_| {});
                let held = {
                    let mut held = self.0.held.lock().expect("held");
                    let n = held.len();
                    held.clear();
                    n
                };
                let (control_closed, media_closed) = self.0.legs_closed();
                let mock = &self.0.mock;
                let ev = TeardownEvent::ReleaseAll {
                    held,
                    legs_open: !control_closed && !media_closed,
                    display_held: mock.display_assertion_creates()
                        > mock.display_assertion_releases(),
                    acked: mock.sleep_acks() > 0,
                };
                self.0
                    .first_release_at
                    .lock()
                    .expect("at")
                    .get_or_insert(now);
                self.0.events.lock().expect("events").push(ev);
                Ok(())
            }
        }

        /// Delegates to [`MockPowerBackend`] and records the host's state at display release.
        struct ProbePowerBackend(Arc<TeardownProbe>);

        impl PowerBackend for ProbePowerBackend {
            fn begin_latency_critical(&self) -> Result<(), PlatformError> {
                self.0.mock.begin_latency_critical()
            }

            fn end_latency_critical(&self) {
                self.0.mock.end_latency_critical();
            }

            fn create_display_sleep_assertion(&self, reason: &str) -> Result<(), PlatformError> {
                self.0.mock.create_display_sleep_assertion(reason)
            }

            fn release_display_sleep_assertion(&self) {
                let (control_closed, media_closed) = self.0.legs_closed();
                let frames_sent = self
                    .0
                    .stats
                    .lock()
                    .expect("stats")
                    .as_ref()
                    .map_or(0, |s| s.frames_sent());
                let ev = TeardownEvent::DisplayReleased {
                    legs_closed: control_closed && media_closed,
                    acked: self.0.mock.sleep_acks() > 0,
                    frames_sent,
                };
                self.0.events.lock().expect("events").push(ev);
                self.0.mock.release_display_sleep_assertion();
            }

            fn declare_user_activity(&self, reason: &str) -> Result<(), PlatformError> {
                self.0.mock.declare_user_activity(reason)
            }

            fn start_monitor(&self, sink: PowerEventSink) -> Result<(), PlatformError> {
                self.0.mock.start_monitor(sink)
            }

            fn stop_monitor(&self) {
                self.0.mock.stop_monitor();
            }
        }

        /// Both legs of a raw-dialed pinned session (test plays the viewer by hand).
        struct RawPinned {
            peers: [QuicPeer; 4],
            host_control: PeerSession,
            host_media: PeerSession,
            viewer_control: PeerSession,
            /// Held so the viewer media connection stays open (dropping it closes the leg).
            _viewer_media: PeerSession,
        }

        impl RawPinned {
            fn close(&self) {
                for p in &self.peers {
                    p.close();
                }
            }
        }

        async fn raw_pinned_session(sid: &str) -> RawPinned {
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
            let ctrl_cands = [(host_ctrl.local_addr().expect("addr"), PathKind::DirectLan)];
            let media_cands = [(host_media.local_addr().expect("addr"), PathKind::DirectLan)];
            let token = generate_session_binding_token().expect("token");
            let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));
            let ((host_control, host_media_s), dialed) =
                tokio::join!(accept_both(&host_ctrl, &host_media, &slot), async {
                    tokio::try_join!(
                        dial_pinned_leg(
                            &viewer_ctrl,
                            &ctrl_cands,
                            SessionRole::Input,
                            host_ctrl.node_id(),
                            sid,
                            BindLegRole::Control,
                            &token,
                            Duration::from_secs(5),
                        ),
                        dial_pinned_leg(
                            &viewer_media,
                            &media_cands,
                            SessionRole::Media,
                            host_media.node_id(),
                            sid,
                            BindLegRole::Media,
                            &token,
                            Duration::from_secs(5),
                        ),
                    )
                });
            let ((viewer_control, _, _), (viewer_media_s, _, _)) =
                dialed.expect("viewer binds both legs");
            RawPinned {
                peers: [viewer_ctrl, viewer_media, host_ctrl, host_media],
                host_control,
                host_media: host_media_s,
                viewer_control,
                _viewer_media: viewer_media_s,
            }
        }

        fn send_clkp(control: &PeerSession) {
            let mut ping = [0u8; 12];
            ping[0..4].copy_from_slice(&MAGIC_CLKP);
            ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
            control
                .send_raw_datagram(Bytes::copy_from_slice(&ping))
                .expect("send CLKP");
        }

        /// Start an interactive synthetic host on `raw`, wait for media, and hold key `0x04`.
        async fn start_streaming_with_held_key(
            raw: &RawPinned,
            probe: &Arc<TeardownProbe>,
            power: Option<Arc<PowerCoordinator>>,
            telemetry: Option<Arc<crate::TelemetryHub>>,
        ) -> (
            tokio::task::JoinHandle<Result<(), String>>,
            tokio::sync::watch::Sender<bool>,
            Arc<PinnedHostStats>,
        ) {
            *probe.legs.lock().expect("legs") =
                Some((raw.host_control.clone(), raw.host_media.clone()));
            let stats = Arc::new(PinnedHostStats::new());
            *probe.stats.lock().expect("stats") = Some(Arc::clone(&stats));
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let mut cfg = host_cfg(
                raw.host_control.clone(),
                raw.host_media.clone(),
                ScreenPermission::Interactive,
                Arc::new(Mutex::new(InjectorState::default())),
                shutdown_rx,
                Arc::clone(&stats),
            );
            cfg.custom_injector = Some(Box::new(ProbeInjector(Arc::clone(probe))));
            cfg.power = power;
            cfg.telemetry = telemetry;
            let host_task = tokio::spawn(run_pinned_host_streamer(cfg));

            send_clkp(&raw.viewer_control);
            assert!(
                wait_until(Duration::from_secs(5), || stats.frames_sent() > 0).await,
                "synthetic media must flow before teardown"
            );
            send_clkp(&raw.viewer_control);
            raw.viewer_control
                .send_raw_datagram(encode_pinned_input(&key(0x04, 1, InputKind::KeyDown)))
                .expect("send PIIN");
            assert!(
                wait_until(Duration::from_secs(3), || probe.held().contains(&0x04)).await,
                "KeyDown(0x04) must be injected and held"
            );
            (host_task, shutdown_tx, stats)
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn host_system_will_sleep_tears_down_in_strict_four_step_order() {
            let mock = MockPowerBackend::new();
            let probe = TeardownProbe::new(Arc::clone(&mock));
            let power =
                PowerCoordinator::with_backend(Arc::new(ProbePowerBackend(Arc::clone(&probe))));
            let raw = raw_pinned_session("scr-sleep-order").await;
            let (host_task, _shutdown_tx, stats) =
                start_streaming_with_held_key(&raw, &probe, Some(Arc::clone(&power)), None).await;

            assert_eq!(
                mock.display_assertion_creates(),
                1,
                "assertion held while active"
            );
            assert!(power.is_display_sleep_prevented());
            assert_eq!(mock.physical_wake_calls(), 0, "default policy never wakes");

            let acked = mock.trigger_will_sleep();
            let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
                .await
                .expect("host must tear down on SystemWillSleep")
                .expect("join");
            assert!(host_res.is_ok(), "{host_res:?}");
            assert!(
                acked.load(Ordering::SeqCst),
                "sleep acknowledged once teardown finished"
            );
            assert_eq!(mock.sleep_acks(), 1);
            assert!(!power.is_display_sleep_prevented());
            assert_eq!(power.subscriber_count(), 0, "sleep listener unregistered");

            let events = probe.events();
            assert_eq!(events.len(), 2, "{events:?}");
            // Step 1: input released first, while media legs, display assertion and the
            // pending sleep are all still untouched.
            assert_eq!(
                events[0],
                TeardownEvent::ReleaseAll {
                    held: 1,
                    legs_open: true,
                    display_held: true,
                    acked: false,
                },
                "0 stuck keys, released before anything else"
            );
            // Steps 2 + 3: both legs closed and capture stopped before the display assertion is
            // released, and the OS was not yet acknowledged.
            let TeardownEvent::DisplayReleased {
                legs_closed,
                acked: acked_at_release,
                frames_sent,
            } = events[1].clone()
            else {
                panic!("expected DisplayReleased, got {events:?}");
            };
            assert!(legs_closed, "media + control closed before display release");
            assert!(
                !acked_at_release,
                "sleep ack strictly after display release"
            );
            assert_eq!(
                stats.frames_sent(),
                frames_sent,
                "media stopped before display release"
            );
            assert!(probe.held().is_empty());
            // Step 4: the OS ack is the very last power operation.
            let ops = mock.ops();
            let release_idx = ops
                .iter()
                .position(|op| *op == MockPowerOp::ReleaseDisplayAssertion)
                .expect("display released");
            let ack_idx = ops
                .iter()
                .position(|op| *op == MockPowerOp::SleepAcknowledged)
                .expect("sleep acked");
            assert!(release_idx < ack_idx, "{ops:?}");
            assert_eq!(ack_idx, ops.len() - 1, "{ops:?}");
            raw.close();
        }

        /// Returns `(shutdown -> release_all latency, shutdown -> host exit)`.
        async fn graceful_shutdown_case(sid: &str, with_writer: bool) -> (Duration, Duration) {
            let probe = TeardownProbe::new(MockPowerBackend::new());
            let trace_path = std::env::temp_dir().join(format!(
                "plugged-in-pinned-p2-{}-{}.jsonl",
                std::process::id(),
                now_monotonic_us()
            ));
            let hub = if with_writer {
                crate::TelemetryHub::with_trace_out(&trace_path).expect("trace writer")
            } else {
                crate::TelemetryHub::in_memory()
            };
            assert_eq!(hub.has_writer(), with_writer);
            let raw = raw_pinned_session(sid).await;
            let (host_task, shutdown_tx, _stats) =
                start_streaming_with_held_key(&raw, &probe, None, Some(Arc::new(hub))).await;
            let injected_before = probe.injected.load(Ordering::SeqCst);

            let t0 = Instant::now();
            let _ = shutdown_tx.send(true);
            assert!(
                wait_until(Duration::from_secs(1), || !probe
                    .release_events()
                    .is_empty())
                .await,
                "release_all must fire on shutdown"
            );
            let release_latency = probe
                .first_release_at
                .lock()
                .expect("at")
                .expect("release time")
                .saturating_duration_since(t0);

            // Input arriving after shutdown (legs may still be draining) is never injected.
            raw.viewer_control
                .send_raw_datagram(encode_pinned_input(&key(0x05, 2, InputKind::KeyDown)))
                .ok();
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(
                probe.injected.load(Ordering::SeqCst),
                injected_before,
                "no PIIN injected after shutdown"
            );
            assert!(probe.held().is_empty(), "0 stuck keys");

            let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
                .await
                .expect("host exit")
                .expect("join");
            let total = t0.elapsed();
            assert!(host_res.is_ok(), "{host_res:?}");
            assert_eq!(
                probe.release_events()[0],
                TeardownEvent::ReleaseAll {
                    held: 1,
                    legs_open: true,
                    display_held: false,
                    acked: false,
                },
                "input released before the media drain/close"
            );
            raw.close();
            let _ = std::fs::remove_file(&trace_path);
            (release_latency, total)
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn traced_shutdown_releases_input_before_bounded_media_drain() {
            let (release_latency, total) = graceful_shutdown_case("scr-p2-traced", true).await;
            assert!(
                release_latency < Duration::from_millis(100),
                "release_all must not wait for the 400 ms drain: {release_latency:?}"
            );
            assert!(
                total >= Duration::from_millis(350),
                "traced graceful shutdown still drains media: {total:?}"
            );
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn untraced_shutdown_never_sleeps_for_media_drain() {
            let (release_latency, total) = graceful_shutdown_case("scr-p2-untraced", false).await;
            assert!(
                release_latency < Duration::from_millis(100),
                "{release_latency:?}"
            );
            // `total` includes the 60 ms post-shutdown PIIN probe above.
            assert!(
                total < Duration::from_millis(300),
                "in-memory telemetry must not trigger the 400 ms drain: {total:?}"
            );
        }

        /// Runs a host up to (but not past) the first-viewer-activity gate, so no capture or
        /// virtual display is ever created, and returns the physical-wake call count.
        async fn physical_wake_calls(
            sid: &str,
            source: HostSourceMode,
            policy: PhysicalWakePolicy,
        ) -> usize {
            let mock = MockPowerBackend::new();
            let power = PowerCoordinator::with_backend(Arc::clone(&mock) as Arc<dyn PowerBackend>);
            let raw = raw_pinned_session(sid).await;
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let mut cfg = host_cfg(
                raw.host_control.clone(),
                raw.host_media.clone(),
                ScreenPermission::ViewOnly,
                Arc::new(Mutex::new(InjectorState::default())),
                shutdown_rx,
                Arc::new(PinnedHostStats::new()),
            );
            cfg.source = source;
            cfg.power = Some(Arc::clone(&power));
            cfg.physical_wake_policy = policy;
            let host_task = tokio::spawn(run_pinned_host_streamer(cfg));
            // Two listeners: `SystemWillSleep` teardown + the debounced `SystemDidWake` rebind.
            assert!(
                wait_until(Duration::from_secs(3), || power.subscriber_count() == 2).await,
                "host must subscribe to power events (sleep teardown + wake rebind)"
            );
            assert_eq!(mock.display_assertion_creates(), 1);
            let calls = mock.physical_wake_calls();

            let _ = shutdown_tx.send(true);
            let res = tokio::time::timeout(Duration::from_secs(3), host_task)
                .await
                .expect("host exit")
                .expect("join");
            assert!(res.is_ok(), "{res:?}");
            assert!(
                !power.is_display_sleep_prevented(),
                "assertion released on revocation"
            );
            assert_eq!(power.subscriber_count(), 0);
            assert_eq!(mock.sleep_acks(), 0);
            raw.close();
            calls
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn host_physical_wake_is_strictly_opt_in_and_never_virtual() {
            let allow = PhysicalWakePolicy {
                allow_physical_wake: true,
            };
            assert_eq!(
                physical_wake_calls("scr-wake-virtual", HostSourceMode::Virtual, allow).await,
                0,
                "virtual display never wakes a physical monitor"
            );
            assert_eq!(
                physical_wake_calls(
                    "scr-wake-default",
                    HostSourceMode::Display,
                    PhysicalWakePolicy::default()
                )
                .await,
                0,
                "default policy is OFF"
            );
            assert_eq!(
                physical_wake_calls("scr-wake-optin", HostSourceMode::Display, allow).await,
                1,
                "explicit opt-in on a physical display wakes exactly once"
            );
        }

        struct ViewerRig {
            handle: PinnedViewerHandle,
            sink: Arc<PinnedUnitSink>,
            host_task: tokio::task::JoinHandle<Result<(), String>>,
            host_shutdown: tokio::sync::watch::Sender<bool>,
            host_probe: Arc<TeardownProbe>,
            host_stats: Arc<PinnedHostStats>,
        }

        /// Synthetic interactive host (no power) + a pinned viewer holding `viewer_power`.
        async fn start_viewer_with_power(
            sid: &str,
            viewer_power: Arc<PowerCoordinator>,
        ) -> ViewerRig {
            let (transport, advert) = PinnedViewerTransport::bind_for_direction(
                LOOPBACK,
                ScreenDialDirection::ViewerDialsHost,
            )
            .expect("bind viewer legs");
            let (host_ctrl, host_media) =
                bind_host_listeners(advert.control_node_id, advert.media_node_id);
            let host_ctrl_addr = host_ctrl.local_addr().expect("addr");
            let host_media_addr = host_media.local_addr().expect("addr");
            let (host_ctrl_id, host_media_id) = (host_ctrl.node_id(), host_media.node_id());
            let token = generate_session_binding_token().expect("token");
            let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));

            let host_probe = TeardownProbe::new(MockPowerBackend::new());
            let host_stats = Arc::new(PinnedHostStats::new());
            let (host_shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
            let host_task = {
                let (slot, stats, probe) = (
                    Arc::clone(&slot),
                    Arc::clone(&host_stats),
                    Arc::clone(&host_probe),
                );
                tokio::spawn(async move {
                    let (cs, ms) = accept_both(&host_ctrl, &host_media, &slot).await;
                    *probe.legs.lock().expect("legs") = Some((cs.clone(), ms.clone()));
                    let mut cfg = host_cfg(
                        cs,
                        ms,
                        ScreenPermission::Interactive,
                        Arc::new(Mutex::new(InjectorState::default())),
                        shutdown_rx,
                        stats,
                    );
                    cfg.custom_injector = Some(Box::new(ProbeInjector(probe)));
                    let res = run_pinned_host_streamer(cfg).await;
                    host_ctrl.close();
                    host_media.close();
                    res
                })
            };
            let g = grant(
                sid,
                &token,
                ScreenDialDirection::ViewerDialsHost,
                ScreenPermission::Interactive,
                host_ctrl_id,
                host_media_id,
                vec![lan(host_ctrl_addr)],
                vec![lan(host_media_addr)],
            );
            let cfg = PinnedViewerConfig::from_grant(&g, transport)
                .expect("config from grant")
                .with_decoder_factory(Arc::new(NullDecoderFactory))
                .with_power(viewer_power);
            let sink = PinnedUnitSink::new();
            let handle = spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
            assert!(
                wait_until(Duration::from_secs(8), || sink
                    .connected
                    .load(Ordering::SeqCst))
                .await,
                "viewer must bind both legs"
            );
            ViewerRig {
                handle,
                sink,
                host_task,
                host_shutdown,
                host_probe,
                host_stats,
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn viewer_system_will_sleep_releases_input_then_display_then_acks() {
            let mock = MockPowerBackend::new();
            let power = PowerCoordinator::with_backend(Arc::clone(&mock) as Arc<dyn PowerBackend>);
            let rig = start_viewer_with_power("scr-viewer-sleep", Arc::clone(&power)).await;
            assert!(
                wait_until(Duration::from_secs(3), || power
                    .is_display_sleep_prevented())
                .await,
                "viewer holds the display-sleep assertion while active"
            );
            assert_eq!(mock.display_assertion_creates(), 1);
            assert!(
                wait_until(Duration::from_secs(5), || rig.host_stats.frames_sent() > 0).await,
                "media must flow before sleep"
            );

            rig.handle.forward_input(key(0x04, 1, InputKind::KeyDown));
            assert!(
                wait_until(Duration::from_secs(5), || rig
                    .host_probe
                    .held()
                    .contains(&0x04))
                .await,
                "host must inject the viewer's KeyDown"
            );

            let acked = mock.trigger_will_sleep();
            assert!(
                wait_until(Duration::from_secs(3), || acked.load(Ordering::SeqCst)).await,
                "viewer must acknowledge sleep after teardown"
            );
            assert!(
                rig.sink.disconnected.load(Ordering::SeqCst) || {
                    wait_until(Duration::from_secs(1), || {
                        rig.sink.disconnected.load(Ordering::SeqCst)
                    })
                    .await
                }
            );
            assert!(!power.is_display_sleep_prevented());
            assert_eq!(power.subscriber_count(), 0);
            let ops = mock.ops();
            let release_idx = ops
                .iter()
                .position(|op| *op == MockPowerOp::ReleaseDisplayAssertion)
                .expect("display released");
            let ack_idx = ops
                .iter()
                .position(|op| *op == MockPowerOp::SleepAcknowledged)
                .expect("sleep acked");
            assert!(
                release_idx < ack_idx,
                "display released before SleepAck: {ops:?}"
            );
            assert_eq!(
                mock.physical_wake_calls(),
                0,
                "viewer never wakes a physical host monitor"
            );

            // Host: the viewer's ungated ReleaseAll arrived while both legs were still open
            // (step 1 before step 2), then the host exited on the viewer's close.
            let host_res = tokio::time::timeout(Duration::from_secs(3), rig.host_task)
                .await
                .expect("host observes viewer teardown")
                .expect("join");
            assert!(host_res.is_ok(), "{host_res:?}");
            let releases = rig.host_probe.release_events();
            assert!(
                matches!(
                    releases.first(),
                    Some(TeardownEvent::ReleaseAll {
                        held: 1,
                        legs_open: true,
                        ..
                    })
                ),
                "viewer ReleaseAll must precede leg close: {releases:?}"
            );
            assert!(rig.host_probe.held().is_empty(), "0 stuck keys");
            drop(rig.handle);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn viewer_display_assertion_released_on_shutdown_and_host_disconnect() {
            // Viewer shutdown.
            let mock = MockPowerBackend::new();
            let power = PowerCoordinator::with_backend(Arc::clone(&mock) as Arc<dyn PowerBackend>);
            let rig = start_viewer_with_power("scr-viewer-shutdown", Arc::clone(&power)).await;
            assert!(
                wait_until(Duration::from_secs(3), || power
                    .is_display_sleep_prevented())
                .await
            );
            rig.handle.shutdown();
            assert!(
                wait_until(Duration::from_secs(3), || !power
                    .is_display_sleep_prevented())
                .await,
                "assertion released on viewer shutdown"
            );
            assert_eq!(mock.display_assertion_releases(), 1);
            assert_eq!(mock.sleep_acks(), 0);
            let _ = tokio::time::timeout(Duration::from_secs(3), rig.host_task).await;
            drop(rig.host_shutdown);

            // Host-side disconnect.
            let mock = MockPowerBackend::new();
            let power = PowerCoordinator::with_backend(Arc::clone(&mock) as Arc<dyn PowerBackend>);
            let rig = start_viewer_with_power("scr-viewer-disconnect", Arc::clone(&power)).await;
            assert!(
                wait_until(Duration::from_secs(3), || power
                    .is_display_sleep_prevented())
                .await
            );
            let _ = rig.host_shutdown.send(true);
            assert!(
                wait_until(Duration::from_secs(3), || rig
                    .sink
                    .disconnected
                    .load(Ordering::SeqCst))
                .await,
                "viewer observes host disconnect"
            );
            assert!(
                !power.is_display_sleep_prevented(),
                "assertion released on disconnect"
            );
            assert_eq!(mock.display_assertion_releases(), 1);
            assert_eq!(power.subscriber_count(), 0);
            let _ = tokio::time::timeout(Duration::from_secs(3), rig.host_task).await;
            drop(rig.handle);
        }
    }

    /// `W3-03`: `fe80::/10` scope expansion, three-wave dial ranking, and the ~75 ms debounced
    /// wake / interface-flap rebind of a live dual-channel pinned session.
    mod rebind_and_scope {
        use super::*;
        use crate::pinned::legs::pinned_dial_waves;
        use plugged_in_platform::{
            InterfaceAddr, MockNetworkBackend, MockPowerBackend, NetworkChangeKind,
            NetworkCoordinator, PowerBackend, PowerCoordinator,
        };
        use plugged_in_transport::{SocketAddressFamily, expand_dial_candidates};
        use std::net::{Ipv6Addr, SocketAddrV6};

        const LAN: PathKind = PathKind::DirectLan;
        const TS: PathKind = PathKind::Tailscale;
        /// A zone index from another host: never trusted, never dialed.
        const FOREIGN_SCOPE: u32 = 99_999;
        /// Recovery budget after a wake + interface-flap burst.
        const RECOVERY_BUDGET: Duration = Duration::from_millis(250);

        fn sa(s: &str) -> SocketAddr {
            s.parse().expect("socket addr")
        }

        fn scoped(ip: Ipv6Addr, port: u16, scope_id: u32) -> SocketAddr {
            SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id))
        }

        fn ts(addr: SocketAddr) -> CandidateAddr {
            CandidateAddr {
                addr,
                kind: CandidateKind::Tailscale,
            }
        }

        fn iface(name: &str, if_index: u32, ip: &str) -> InterfaceAddr {
            InterfaceAddr {
                if_name: name.into(),
                if_index,
                ip: ip.parse().expect("ip"),
                is_up: true,
                is_running: true,
                is_loopback: false,
                is_point_to_point: false,
                is_tunnel_or_virtual: false,
            }
        }

        #[test]
        fn dial_waves_rank_routable_lan_then_scoped_link_local_then_tailscale() {
            let ll: Ipv6Addr = "fe80::1234".parse().expect("ip");
            let raw = vec![
                (sa("100.100.1.2:4000"), TS),
                (scoped(ll, 4000, 0), LAN),
                (scoped(ll, 4000, FOREIGN_SCOPE), LAN),
                (sa("192.168.1.20:4000"), LAN),
                (sa("[fd12:3456::20]:4000"), LAN),
            ];
            let expanded =
                expand_dial_candidates(&raw, Some(SocketAddressFamily::DualStack), &[7, 9]);
            assert_eq!(
                expanded,
                vec![
                    (sa("192.168.1.20:4000"), LAN),
                    (sa("[fd12:3456::20]:4000"), LAN),
                    (scoped(ll, 4000, 7), LAN),
                    (scoped(ll, 4000, 9), LAN),
                    (sa("100.100.1.2:4000"), TS),
                ],
                "routable LAN -> locally scoped fe80 -> Tailscale; unscoped + foreign deduped"
            );
            assert!(
                expanded.iter().all(|(addr, _)| {
                    !matches!(addr, SocketAddr::V6(v6) if v6.scope_id() == FOREIGN_SCOPE)
                }),
                "a foreign scope_id must never be dialed"
            );

            let waves = pinned_dial_waves(&expanded, &[iface("en0", 7, "192.168.1.1")]);
            let offsets: Vec<Duration> = waves.iter().map(|(at, _)| *at).collect();
            assert_eq!(
                offsets,
                vec![
                    Duration::ZERO,
                    Duration::from_millis(15),
                    Duration::from_millis(30)
                ]
            );
            assert_eq!(waves[0].1, expanded[0..2]);
            assert_eq!(waves[1].1, expanded[2..4]);
            assert_eq!(waves[2].1, expanded[4..]);
            assert!(PINNED_LINK_LOCAL_HEADSTART < PINNED_HAPPY_EYEBALLS_HEADSTART);

            // Link-local-only network: scoped fe80 starts at once, Tailscale 30 ms later.
            let offsets: Vec<Duration> = pinned_dial_waves(&expanded[2..], &[])
                .iter()
                .map(|(at, _)| *at)
                .collect();
            assert_eq!(
                offsets,
                vec![Duration::ZERO, PINNED_HAPPY_EYEBALLS_HEADSTART]
            );
            // Tailscale alone starts immediately.
            let offsets: Vec<Duration> = pinned_dial_waves(&expanded[4..], &[])
                .iter()
                .map(|(at, _)| *at)
                .collect();
            assert_eq!(offsets, vec![Duration::ZERO]);
            // No local LAN IPv6 interface: fe80 is dropped, never dialed with a foreign zone.
            assert!(
                expand_dial_candidates(&raw[1..3], Some(SocketAddressFamily::DualStack), &[])
                    .is_empty()
            );
        }

        #[test]
        fn off_subnet_accelerates_fallback_without_reordering_or_dropping_lan() {
            let candidates = [
                (sa("192.168.1.20:4000"), LAN),
                (scoped("fe80::1".parse().unwrap(), 4000, 7), LAN),
                (sa("100.100.1.2:4000"), TS),
            ];
            let mut tunnel = iface("utun0", 8, "192.168.1.5");
            tunnel.is_tunnel_or_virtual = true;
            let mut local = vec![iface("en0", 7, "192.168.2.1"), tunnel];
            let waves = pinned_dial_waves(&candidates, &local);
            assert_eq!(waves, vec![(Duration::ZERO, candidates.to_vec())]);
            // No fallback path: retain normal LAN staggering even off subnet.
            let lan = pinned_dial_waves(&candidates[..2], &local);
            assert_eq!(lan[1].0, PINNED_LINK_LOCAL_HEADSTART);

            // Unknown topology and a match on any active LAN retain the full preference.
            local.push(iface("en1", 9, "192.168.1.254"));
            for interfaces in [&[][..], local.as_slice()] {
                let waves = pinned_dial_waves(&candidates, interfaces);
                assert_eq!(waves[1].0, Duration::from_millis(15));
                assert_eq!(waves[2].0, Duration::from_millis(30));
            }
        }

        #[tokio::test]
        async fn grant_strips_foreign_scope_and_expands_link_local_with_local_ifindex() {
            let backend = MockNetworkBackend::new();
            let mut lo = iface("lo0", 1, "fe80::1");
            lo.is_loopback = true;
            lo.is_tunnel_or_virtual = true;
            let mut tun = iface("utun3", 21, "fe80::bb");
            tun.is_point_to_point = true;
            tun.is_tunnel_or_virtual = true;
            backend.set_interfaces(vec![iface("en0", 7, "fe80::aa"), lo, tun]);
            let network = NetworkCoordinator::with_backend(backend);
            let (transport, advert) = PinnedViewerTransport::bind_for_direction(
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                ScreenDialDirection::ViewerDialsHost,
            )
            .expect("bind dual-stack viewer legs");
            let ll: Ipv6Addr = "fe80::1234".parse().expect("ip");
            let token = generate_session_binding_token().expect("token");
            let g = grant(
                "scr-grant-fe80",
                &token,
                ScreenDialDirection::ViewerDialsHost,
                ScreenPermission::ViewOnly,
                advert.control_node_id,
                advert.media_node_id,
                vec![
                    ts(sa("100.100.0.1:41000")),
                    lan(scoped(ll, 41000, FOREIGN_SCOPE)),
                    lan(scoped(ll, 41000, 0)),
                    lan(sa("192.168.0.10:41000")),
                    lan(sa("192.168.0.10:0")),
                ],
                vec![lan(scoped(ll, 41001, FOREIGN_SCOPE))],
            );
            let cfg = PinnedViewerConfig::from_grant_with_network(
                &g,
                transport,
                Some(Arc::clone(&network)),
            )
            .expect("valid grant");
            assert_eq!(
                cfg.control_candidates,
                vec![
                    (sa("192.168.0.10:41000"), LAN),
                    (scoped(ll, 41000, 7), LAN),
                    (sa("100.100.0.1:41000"), TS),
                ],
                "foreign zone stripped, fe80 re-scoped to the local LAN ifindex only"
            );
            assert_eq!(cfg.media_candidates, vec![(scoped(ll, 41001, 7), LAN)]);
            assert!(cfg.network.is_some());

            // No active local LAN IPv6 interface: a link-local-only grant fails closed.
            let empty = NetworkCoordinator::with_backend(MockNetworkBackend::new());
            let (transport, advert) = PinnedViewerTransport::bind_for_direction(
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                ScreenDialDirection::ViewerDialsHost,
            )
            .expect("bind");
            let g = grant(
                "scr-grant-fe80-only",
                &token,
                ScreenDialDirection::ViewerDialsHost,
                ScreenPermission::ViewOnly,
                advert.control_node_id,
                advert.media_node_id,
                vec![lan(scoped(ll, 41000, FOREIGN_SCOPE))],
                vec![lan(scoped(ll, 41001, 0))],
            );
            assert!(
                PinnedViewerConfig::from_grant_with_network(&g, transport, Some(empty)).is_err()
            );
        }

        /// Real `fe80::/10` addresses on this host, loopback (always self-reachable) first,
        /// then active physical LAN, then anything else that is up.
        fn local_link_local_addrs() -> Vec<(Ipv6Addr, u32)> {
            let Ok(addrs) = NetworkCoordinator::system().snapshot_interfaces() else {
                return Vec::new();
            };
            let mut found: Vec<(bool, bool, Ipv6Addr, u32)> = addrs
                .iter()
                .filter_map(|a| match a.ip {
                    IpAddr::V6(v6)
                        if (v6.segments()[0] & 0xffc0) == 0xfe80 && a.if_index != 0 && a.is_up =>
                    {
                        Some((!a.is_loopback, !a.is_active_lan(), v6, a.if_index))
                    }
                    _ => None,
                })
                .collect();
            found.sort_unstable();
            found.into_iter().map(|(_, _, ip, idx)| (ip, idx)).collect()
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn link_local_candidates_dial_end_to_end_with_real_local_ifindex() {
            let lls = local_link_local_addrs();
            if lls.is_empty() {
                eprintln!("skip: this host has no IPv6 link-local address");
                return;
            }
            let any6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
            let viewer_ctrl = QuicPeer::bind_client_only(
                any6,
                TrafficClass::InteractiveVoice,
                BufferProfile::Input,
            )
            .expect("bind dual-stack viewer control");
            let viewer_media = QuicPeer::bind_client_only(
                any6,
                TrafficClass::InteractiveVideo,
                BufferProfile::Media,
            )
            .expect("bind dual-stack viewer media");
            assert!(viewer_ctrl.supports_ipv6());

            // Host listeners bound on the real scoped link-local address.
            let bound = lls.iter().find_map(|&(ip, ifindex)| {
                let listen = scoped(ip, 0, ifindex);
                let ctrl = QuicPeer::bind_mutual_pinned(
                    listen,
                    PathKind::DirectLan,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                    viewer_ctrl.node_id(),
                )
                .ok()?;
                let media = QuicPeer::bind_mutual_pinned(
                    listen,
                    PathKind::DirectLan,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                    viewer_media.node_id(),
                )
                .ok()?;
                Some((ip, ifindex, ctrl, media))
            });
            let (ll_ip, ifindex, host_ctrl, host_media) =
                bound.expect("bind pinned listeners on a local fe80::/10 address");
            let ctrl_port = host_ctrl.local_addr().expect("addr").port();
            let media_port = host_media.local_addr().expect("addr").port();

            // Wire forms: unscoped, plus a poisoned foreign zone. Only the local zone survives.
            let ctrl_cands = [
                (scoped(ll_ip, ctrl_port, 0), LAN),
                (scoped(ll_ip, ctrl_port, FOREIGN_SCOPE), LAN),
            ];
            let media_cands = [(scoped(ll_ip, media_port, FOREIGN_SCOPE), LAN)];
            assert_eq!(
                expand_dial_candidates(&ctrl_cands, Some(viewer_ctrl.socket_family()), &[ifindex]),
                vec![(scoped(ll_ip, ctrl_port, ifindex), LAN)]
            );

            let scope_ids = [ifindex];
            let sid = "scr-fe80-e2e";
            let token = generate_session_binding_token().expect("token");
            let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));
            let ((host_control, host_media_s), dialed) =
                tokio::join!(accept_both(&host_ctrl, &host_media, &slot), async {
                    tokio::try_join!(
                        dial_pinned_leg_with_scope_ids(
                            &viewer_ctrl,
                            &ctrl_cands,
                            SessionRole::Input,
                            host_ctrl.node_id(),
                            sid,
                            BindLegRole::Control,
                            &token,
                            Duration::from_secs(5),
                            &scope_ids,
                        ),
                        dial_pinned_leg_with_scope_ids(
                            &viewer_media,
                            &media_cands,
                            SessionRole::Media,
                            host_media.node_id(),
                            sid,
                            BindLegRole::Media,
                            &token,
                            Duration::from_secs(5),
                            &scope_ids,
                        ),
                    )
                });
            let ((viewer_control, ctrl_addr, ctrl_path), (viewer_media_s, media_addr, _)) =
                dialed.expect("QUIC handshake + MAGIC_BIND over fe80::/10 must succeed");
            assert_eq!(ctrl_addr, scoped(ll_ip, ctrl_port, ifindex));
            assert_eq!(media_addr, scoped(ll_ip, media_port, ifindex));
            assert_eq!(ctrl_path, PathKind::DirectLan);
            assert!(slot.is_consumed(BindLegRole::Control) && slot.is_consumed(BindLegRole::Media));
            assert!(!host_control.is_closed() && !host_media_s.is_closed());
            eprintln!(
                "[W3-03] fe80 end-to-end: {ll_ip}%{ifindex} ctrl={ctrl_port} media={media_port}"
            );

            for s in [
                &viewer_control,
                &viewer_media_s,
                &host_control,
                &host_media_s,
            ] {
                s.close();
            }
            for p in [&viewer_ctrl, &viewer_media, &host_ctrl, &host_media] {
                p.close();
            }
        }

        /// Poll `cond` every 2 ms (tight enough to time a 250 ms budget).
        async fn wait_fast(deadline: Duration, mut cond: impl FnMut() -> bool) -> bool {
            let end = Instant::now() + deadline;
            while Instant::now() < end {
                if cond() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            cond()
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn pinned_session_recovers_from_wake_and_interface_flap_burst_within_250ms() {
            let power_backend = MockPowerBackend::new();
            let power =
                PowerCoordinator::with_backend(Arc::clone(&power_backend) as Arc<dyn PowerBackend>);
            let net_backend = MockNetworkBackend::new();
            let network = NetworkCoordinator::with_backend(net_backend.clone());

            let (transport, advert) = PinnedViewerTransport::bind_for_direction(
                LOOPBACK,
                ScreenDialDirection::ViewerDialsHost,
            )
            .expect("bind viewer legs");
            let (host_ctrl, host_media) =
                bind_host_listeners(advert.control_node_id, advert.media_node_id);
            let (host_ctrl, host_media) = (Arc::new(host_ctrl), Arc::new(host_media));
            let host_ctrl_addr = host_ctrl.local_addr().expect("addr");
            let host_media_addr = host_media.local_addr().expect("addr");
            let token = generate_session_binding_token().expect("token");
            let sid = "scr-rebind-burst";
            let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));

            let stats = Arc::new(PinnedHostStats::new());
            let injector = Arc::new(Mutex::new(InjectorState::default()));
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let host_task = {
                let (slot, stats, injector) =
                    (Arc::clone(&slot), Arc::clone(&stats), Arc::clone(&injector));
                let (ctrl, media) = (Arc::clone(&host_ctrl), Arc::clone(&host_media));
                let (power, network) = (Arc::clone(&power), Arc::clone(&network));
                tokio::spawn(async move {
                    let (cs, ms) = accept_both(&ctrl, &media, &slot).await;
                    let mut cfg = host_cfg(
                        cs,
                        ms,
                        ScreenPermission::Interactive,
                        injector,
                        shutdown_rx,
                        stats,
                    )
                    .with_network(network)
                    .with_endpoints(Arc::clone(&ctrl), Arc::clone(&media));
                    cfg.power = Some(power);
                    let res = run_pinned_host_streamer(cfg).await;
                    ctrl.close();
                    media.close();
                    res
                })
            };

            let g = grant(
                sid,
                &token,
                ScreenDialDirection::ViewerDialsHost,
                ScreenPermission::Interactive,
                host_ctrl.node_id(),
                host_media.node_id(),
                vec![lan(host_ctrl_addr)],
                vec![lan(host_media_addr)],
            );
            let cfg = PinnedViewerConfig::from_grant(&g, transport)
                .expect("config from grant")
                .with_decoder_factory(Arc::new(NullDecoderFactory))
                .with_power(Arc::clone(&power))
                .with_network(Arc::clone(&network));
            let sink = PinnedUnitSink::new();
            let handle = spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
            assert!(
                wait_until(Duration::from_secs(8), || {
                    sink.connected.load(Ordering::SeqCst)
                        && sink.frames.load(Ordering::SeqCst) >= 3
                        && stats.frames_sent() > 0
                })
                .await,
                "initial frames must flow (frames={})",
                sink.frames.load(Ordering::SeqCst)
            );
            assert_eq!(stats.rebinds(), 0);

            // Burst: SystemDidWake + 3 interface/route flaps, all inside one debounce window.
            let t0 = Instant::now();
            assert!(
                power_backend.trigger_did_wake() >= 2,
                "host + viewer rebind listeners"
            );
            for kind in [
                NetworkChangeKind::InterfaceOrAddressChanged,
                NetworkChangeKind::RouteChanged,
                NetworkChangeKind::InterfaceOrAddressChanged,
            ] {
                assert_eq!(
                    net_backend.emit_change(kind),
                    2,
                    "host + viewer rebind listeners"
                );
            }

            // Both ends run one coalesced port-preserving rebind_and_flush().
            assert!(
                wait_fast(Duration::from_secs(2), || {
                    stats.rebinds() >= 1 && !sink.notices_containing("network rebind").is_empty()
                })
                .await,
                "host and viewer must rebind after the burst"
            );
            let rebind_at = t0.elapsed();
            let frames_at_rebind = sink.frames.load(Ordering::SeqCst);
            let injected_at_rebind = stats.injected_events();
            handle.forward_input(key(0x05, 10, InputKind::KeyDown));
            // The synthetic source idles at a low keepalive cadence, so the first frame after
            // the rebind is the recovery IDR the rebind requested.
            assert!(
                wait_fast(Duration::from_secs(2), || {
                    sink.frames.load(Ordering::SeqCst) > frames_at_rebind
                        && stats.injected_events() > injected_at_rebind
                })
                .await,
                "frames and input must resume after the rebind"
            );
            let recovered_at = t0.elapsed();
            eprintln!(
                "[W3-03] pinned burst: rebind at {rebind_at:?}, frames + input resumed at {recovered_at:?}"
            );
            assert!(
                rebind_at >= Duration::from_millis(70),
                "rebind must be debounced (~75 ms), fired at {rebind_at:?}"
            );
            assert!(
                recovered_at < RECOVERY_BUDGET,
                "frames + input must resume within {RECOVERY_BUDGET:?}, took {recovered_at:?}"
            );

            // One coalesced rebind per end; listener ports preserved; ABR re-anchored.
            tokio::time::sleep(Duration::from_millis(250)).await;
            assert_eq!(
                stats.rebinds(),
                1,
                "burst must coalesce into one host rebind"
            );
            assert_eq!(stats.rebind_failures(), 0);
            assert!(
                stats.path_switches() >= 1,
                "rebind must re-anchor ABR min_rtt"
            );
            let viewer_rebinds = sink.notices_containing("network rebind");
            assert_eq!(viewer_rebinds.len(), 1, "{viewer_rebinds:?}");
            assert!(
                viewer_rebinds[0].contains("4 coalesced"),
                "{viewer_rebinds:?}"
            );
            assert!(!viewer_rebinds[0].contains("failed"), "{viewer_rebinds:?}");
            assert_eq!(host_ctrl.local_addr().expect("addr"), host_ctrl_addr);
            assert_eq!(host_media.local_addr().expect("addr"), host_media_addr);
            assert!(injector.lock().expect("state").held.contains(&0x05));

            // Shutdown: held key released, every rebind listener unregistered.
            let _ = shutdown_tx.send(true);
            let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
                .await
                .expect("host exit timeout")
                .expect("host join");
            assert!(host_res.is_ok(), "{host_res:?}");
            {
                let st = injector.lock().expect("injector");
                assert!(
                    st.release_all_calls >= 1 && st.held.is_empty(),
                    "0 stuck keys"
                );
            }
            assert!(
                wait_until(Duration::from_secs(3), || sink
                    .disconnected
                    .load(Ordering::SeqCst))
                .await
            );
            handle.shutdown();
            drop(handle);
            assert!(
                wait_until(Duration::from_secs(3), || network.subscriber_count() == 0
                    && power.subscriber_count() == 0)
                .await,
                "rebind listeners must unregister on exit"
            );
        }
    }

    /// `W3-04`: dynamic `PICR` cursor metadata and the single cursor owner, end to end over
    /// real loopback QUIC `VO` + `VI` pinned sessions.
    mod cursor_picr {
        use super::*;
        use plugged_in_platform::{HostCursorSampler, MockCursorSampler};
        use plugged_in_protocol::{
            CURSOR_SCALE_1X_Q8, CURSOR_SCALE_2X_Q8, CapturedDisplayGeometry, CursorOwner,
            CursorShape, HostCursorSample, cursor_overlay_top_left_px, map_cursor_to_display,
        };

        /// One `PICR` `u16` normalised-coordinate quantisation step.
        const NORM_EPS: f32 = 1.0 / 65_535.0;

        struct CursorSession {
            sink: Arc<PinnedUnitSink>,
            stats: Arc<PinnedHostStats>,
            shutdown_tx: tokio::sync::watch::Sender<bool>,
            host_task: tokio::task::JoinHandle<Result<(), String>>,
            handle: PinnedViewerHandle,
        }

        impl CursorSession {
            async fn start(
                sid: &str,
                cursor_owner: Option<CursorOwner>,
                sampler: Arc<dyn HostCursorSampler>,
            ) -> Self {
                let (transport, advert) = PinnedViewerTransport::bind_for_direction(
                    LOOPBACK,
                    ScreenDialDirection::ViewerDialsHost,
                )
                .expect("bind viewer legs");
                let (host_ctrl, host_media) =
                    bind_host_listeners(advert.control_node_id, advert.media_node_id);
                let host_ctrl_addr = host_ctrl.local_addr().expect("ctrl addr");
                let host_media_addr = host_media.local_addr().expect("media addr");
                let host_ctrl_id = host_ctrl.node_id();
                let host_media_id = host_media.node_id();
                let token = generate_session_binding_token().expect("token");
                let slot = Arc::new(SingleUseBindSlot::new(sid, &token).expect("slot"));

                let stats = Arc::new(PinnedHostStats::new());
                let injector = Arc::new(Mutex::new(InjectorState::default()));
                let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                let host_task = {
                    let (slot, stats) = (Arc::clone(&slot), Arc::clone(&stats));
                    tokio::spawn(async move {
                        let (cs, ms) = accept_both(&host_ctrl, &host_media, &slot).await;
                        let mut cfg = host_cfg(
                            cs,
                            ms,
                            ScreenPermission::ViewOnly,
                            injector,
                            shutdown_rx,
                            stats,
                        )
                        .with_cursor_sampler(sampler);
                        if let Some(owner) = cursor_owner {
                            cfg = cfg.with_cursor_owner(owner);
                        }
                        let res = run_pinned_host_streamer(cfg).await;
                        host_ctrl.close();
                        host_media.close();
                        res
                    })
                };

                let g = grant(
                    sid,
                    &token,
                    ScreenDialDirection::ViewerDialsHost,
                    ScreenPermission::ViewOnly,
                    host_ctrl_id,
                    host_media_id,
                    vec![lan(host_ctrl_addr)],
                    vec![lan(host_media_addr)],
                );
                let cfg = PinnedViewerConfig::from_grant(&g, transport)
                    .expect("config from grant")
                    .with_decoder_factory(Arc::new(NullDecoderFactory));
                let sink = PinnedUnitSink::new();
                let handle =
                    spawn_pinned_viewer(cfg, Arc::clone(&sink) as Arc<dyn ScreenShareHost>);
                assert!(
                    wait_until(Duration::from_secs(8), || sink
                        .connected
                        .load(Ordering::SeqCst))
                    .await,
                    "viewer must bind both legs"
                );
                Self {
                    sink,
                    stats,
                    shutdown_tx,
                    host_task,
                    handle,
                }
            }

            /// Waits until the viewer received a cursor update matching `expected`.
            async fn wait_for(&self, expected: &CursorUpdate) -> CursorUpdate {
                let mut found = None;
                let ok = wait_until(Duration::from_secs(5), || {
                    found = self
                        .sink
                        .cursors()
                        .into_iter()
                        .rev()
                        .find(|c| same_cursor(c, expected));
                    found.is_some()
                })
                .await;
                assert!(
                    ok,
                    "viewer never received {expected:?}; got {:?}",
                    self.sink.cursors()
                );
                found.expect("matched cursor")
            }

            async fn finish(self) {
                let _ = self.shutdown_tx.send(true);
                let host_res = tokio::time::timeout(Duration::from_secs(3), self.host_task)
                    .await
                    .expect("host exit timeout")
                    .expect("host join");
                assert!(host_res.is_ok(), "host exited with error: {host_res:?}");
                self.handle.shutdown();
            }
        }

        /// Exact metadata match; position within one `u16` quantisation step.
        fn same_cursor(got: &CursorUpdate, want: &CursorUpdate) -> bool {
            got.visible == want.visible
                && got.shape == want.shape
                && got.shape_id == want.shape_id
                && got.hotspot_x == want.hotspot_x
                && got.hotspot_y == want.hotspot_y
                && got.scale == want.scale
                && got.scale_factor_q8 == want.scale_factor_q8
                && got.owner == want.owner
                && (got.norm_x - want.norm_x).abs() <= NORM_EPS
                && (got.norm_y - want.norm_y).abs() <= NORM_EPS
        }

        #[allow(clippy::too_many_arguments)]
        fn picr_sample(
            shape: CursorShape,
            shape_id: u32,
            visible: bool,
            norm: (f32, f32),
            hotspot: (f32, f32),
            backing_scale: f32,
        ) -> HostCursorSample {
            HostCursorSample {
                visible,
                norm_x: norm.0,
                norm_y: norm.1,
                shape,
                shape_id,
                hotspot_x: hotspot.0,
                hotspot_y: hotspot.1,
                backing_scale,
                owner: CursorOwner::PicrOverlay,
            }
        }

        fn expected_update(sample: &HostCursorSample) -> CursorUpdate {
            let mut want = CursorUpdate::new(
                sample.visible,
                sample.norm_x,
                sample.norm_y,
                sample.shape,
                sample.hotspot_x,
                sample.hotspot_y,
                sample.backing_scale,
                0,
            );
            want.shape_id = sample.shape_id;
            want
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn pinned_vo_picr_delivers_dynamic_shape_hotspot_visibility_and_scale_while_stationary()
         {
            let still = (0.50, 0.50);
            let transitions = [
                picr_sample(CursorShape::Arrow, 1, true, still, (0.0, 0.0), 1.0),
                picr_sample(CursorShape::IBeam, 2, true, still, (4.0, 9.0), 1.0),
                picr_sample(CursorShape::PointingHand, 3, true, still, (5.5, 1.25), 2.0),
                // Hidden toggle while the shape changes and the cursor stays put.
                picr_sample(
                    CursorShape::ResizeLeftRight,
                    7,
                    false,
                    still,
                    (8.0, 8.0),
                    2.0,
                ),
                picr_sample(
                    CursorShape::Custom,
                    0x0001_BEEF,
                    true,
                    still,
                    (12.0, 6.5),
                    2.0,
                ),
            ];
            let mock = Arc::new(MockCursorSampler::new(transitions[0]));
            let session = CursorSession::start(
                "scr-picr-dynamic",
                None,
                Arc::clone(&mock) as Arc<dyn HostCursorSampler>,
            )
            .await;

            assert_eq!(session.stats.cursor_owner(), CursorOwner::PicrOverlay);
            assert!(!session.stats.capture_shows_cursor());

            for (i, sample) in transitions.iter().enumerate() {
                mock.set_sample(*sample);
                let want = expected_update(sample);
                let got = session.wait_for(&want).await;
                assert_eq!(got.owner, CursorOwner::PicrOverlay, "transition {i}");
                let want_q8 = if sample.backing_scale == 2.0 {
                    CURSOR_SCALE_2X_Q8
                } else {
                    CURSOR_SCALE_1X_Q8
                };
                assert_eq!(got.scale_factor_q8, want_q8, "transition {i}");
                assert_eq!(
                    got.hotspot_physical_px(),
                    (
                        sample.hotspot_x * sample.backing_scale,
                        sample.hotspot_y * sample.backing_scale
                    ),
                    "transition {i}"
                );
            }

            // Stationary cursor: one update per metadata transition, in order, nothing else.
            let received = session.sink.cursors();
            assert_eq!(
                received.len(),
                transitions.len(),
                "exactly one PICR per transition: {received:?}"
            );
            for (got, sample) in received.iter().zip(transitions.iter()) {
                assert!(
                    same_cursor(got, &expected_update(sample)),
                    "{got:?} vs {sample:?}"
                );
            }
            assert!(
                received.windows(2).all(|w| w[1].seq > w[0].seq),
                "PICR seq must increase: {received:?}"
            );
            // Synthetic source: sampler targets the default display.
            assert_eq!(mock.last_display_id(), Some(None));
            session.finish().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn pinned_vo_picr_rotated_secondary_display_retina_hotspot_accuracy() {
            // Portrait 2x Retina secondary display above-left of the primary, captured as a raw
            // (unrotated) 90-degree scanout buffer.
            let geom = CapturedDisplayGeometry {
                origin_x: -1440.0,
                origin_y: -200.0,
                logical_width: 1080.0,
                logical_height: 1920.0,
                backing_scale: 2.0,
                rotation_deg: 90,
                capture_is_upright: false,
            };
            let hotspot = (4.0f32, 9.0f32);
            let cursor_size = (16.0f32, 24.0f32);
            // u = 0.25, v = 0.75 on the upright display.
            let inside = map_cursor_to_display(
                -1440.0 + 270.0,
                -200.0 + 1440.0,
                true,
                CursorShape::IBeam,
                CursorShape::IBeam.as_shape_id(),
                hotspot,
                cursor_size,
                &geom,
            );
            assert!(inside.visible);
            // 90 degrees clockwise: (u, v) -> (v, 1 - u); hotspot (hx, hy) -> (hy, w - hx).
            assert_eq!((inside.norm_x, inside.norm_y), (0.75, 0.75));
            assert_eq!((inside.hotspot_x, inside.hotspot_y), (9.0, 12.0));

            let mock = Arc::new(MockCursorSampler::new(inside));
            let session = CursorSession::start(
                "scr-picr-rotated",
                None,
                Arc::clone(&mock) as Arc<dyn HostCursorSampler>,
            )
            .await;
            assert_eq!(session.stats.cursor_owner(), CursorOwner::PicrOverlay);
            assert!(!session.stats.capture_shows_cursor());

            let got = session.wait_for(&expected_update(&inside)).await;
            assert!(got.visible);
            assert_eq!(got.shape, CursorShape::IBeam);
            assert!((got.norm_x - 0.75).abs() <= NORM_EPS, "{got:?}");
            assert!((got.norm_y - 0.75).abs() <= NORM_EPS, "{got:?}");
            assert_eq!((got.hotspot_x, got.hotspot_y), (9.0, 12.0));
            assert_eq!(got.scale, 2.0);
            assert_eq!(got.scale_factor_q8, 512);
            assert_eq!(got.owner, CursorOwner::PicrOverlay);
            assert_eq!(got.hotspot_physical_px(), (18.0, 24.0));

            // Raw rotated buffer is 3840x2160 physical, presented on a 1920x1080 canvas: the
            // hotspot must land exactly on the tip.
            let (video_w, video_h, canvas_w, canvas_h) = (3840.0, 2160.0, 1920.0, 1080.0);
            let (left, top) = cursor_overlay_top_left_px(
                got.norm_x,
                got.norm_y,
                got.hotspot_x,
                got.hotspot_y,
                got.scale,
                video_w,
                video_h,
                canvas_w,
                canvas_h,
            );
            let (want_left, want_top) = (0.75 * 1920.0 - 9.0, 0.75 * 1080.0 - 12.0);
            assert!((left - want_left).abs() < 0.1, "left {left} vs {want_left}");
            assert!((top - want_top).abs() < 0.1, "top {top} vs {want_top}");

            // Cursor moves onto the primary display: the secondary stream hides it.
            let outside = map_cursor_to_display(
                100.0,
                100.0,
                true,
                CursorShape::IBeam,
                CursorShape::IBeam.as_shape_id(),
                hotspot,
                cursor_size,
                &geom,
            );
            assert!(!outside.visible);
            mock.set_sample(outside);
            let hidden = session.wait_for(&expected_update(&outside)).await;
            assert!(!hidden.visible);
            assert_eq!(hidden.owner, CursorOwner::PicrOverlay);
            assert_eq!(hidden.scale_factor_q8, CURSOR_SCALE_2X_Q8);
            assert!(hidden.seq > got.seq);
            session.finish().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn pinned_single_cursor_owner_embedded_fallback_enforces_no_double_cursor() {
            let visible_sample =
                picr_sample(CursorShape::Arrow, 1, true, (0.4, 0.6), (0.0, 0.0), 2.0);
            let cases: [(&str, Option<CursorOwner>, Arc<MockCursorSampler>); 2] = [
                // Wayland without cursor metadata: no sampler, default owner request.
                (
                    "scr-picr-embedded-unsupported",
                    None,
                    Arc::new(MockCursorSampler::unsupported()),
                ),
                // Explicit embedded request even though the sampler supports `PICR`.
                (
                    "scr-picr-embedded-explicit",
                    Some(CursorOwner::EmbeddedInVideo),
                    Arc::new(MockCursorSampler::new(visible_sample)),
                ),
            ];
            for (sid, owner, mock) in cases {
                let session = CursorSession::start(
                    sid,
                    owner,
                    Arc::clone(&mock) as Arc<dyn HostCursorSampler>,
                )
                .await;
                let stats = &session.stats;
                assert_eq!(stats.cursor_owner(), CursorOwner::EmbeddedInVideo, "{sid}");
                assert!(stats.capture_shows_cursor(), "{sid}");

                let got = session.wait_for(&CursorUpdate::embedded_in_video(0)).await;
                assert_eq!(got.owner, CursorOwner::EmbeddedInVideo, "{sid}");
                assert!(!got.visible, "{sid}");
                // Let video and any late cursor traffic flow before checking the invariant.
                assert!(
                    wait_until(Duration::from_secs(5), || {
                        session.sink.frames.load(Ordering::SeqCst) >= 3
                    })
                    .await,
                    "{sid}: synthetic video must flow"
                );
                let received = session.sink.cursors();
                assert!(!received.is_empty(), "{sid}");
                for c in &received {
                    assert!(!c.visible, "{sid}: no overlay cursor may ever show: {c:?}");
                    assert_eq!(c.owner, CursorOwner::EmbeddedInVideo, "{sid}: {c:?}");
                    assert!(
                        CursorOwner::EmbeddedInVideo
                            .enforces_single_owner(stats.capture_shows_cursor(), c.visible),
                        "{sid}: {c:?}"
                    );
                }
                // The embedded owner never samples the host cursor.
                assert_eq!(mock.sample_count(), 0, "{sid}");
                session.finish().await;
            }
        }
    }

    #[test]
    fn pinned_input_copies_reinforces_terminal_gestures() {
        assert_eq!(
            pinned_input_copies(&InputEvent::new(1, 0, InputKind::KeyDown, 4, 1, 0)),
            2
        );
        assert_eq!(
            pinned_input_copies(&InputEvent::new(2, 0, InputKind::KeyUp, 4, 0, 0)),
            2
        );
        assert_eq!(
            pinned_input_copies(&InputEvent::new(3, 0, InputKind::MouseButton, 0, 1, 0)),
            2
        );
        assert_eq!(
            pinned_input_copies(&InputEvent::new(1, 0, InputKind::ReleaseAll, 0, 0, 0)),
            3
        );
        assert_eq!(
            pinned_input_copies(&InputEvent::new(4, 0, InputKind::MouseAccum, 0, 1, 1)),
            1
        );
        for phase in [
            ScrollPhase::None,
            ScrollPhase::MayBegin,
            ScrollPhase::Began,
            ScrollPhase::Changed,
        ] {
            assert_eq!(
                pinned_input_copies(&InputEvent::gesture_pinch(5, 0, phase, 100, 0)),
                1
            );
            assert_eq!(
                pinned_input_copies(&InputEvent::gesture_swipe(6, 0, phase, 3, 10, 0)),
                1
            );
        }
        for phase in [ScrollPhase::Ended, ScrollPhase::Cancelled] {
            assert_eq!(
                pinned_input_copies(&InputEvent::gesture_pinch(7, 0, phase, 0, 0)),
                2
            );
            assert_eq!(
                pinned_input_copies(&InputEvent::gesture_swipe(8, 0, phase, 3, 0, 0)),
                2
            );
        }
    }
}
