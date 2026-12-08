//! Decoupled, bounded, cancellable clipboard transfer workers (`engine` feature only).
//!
//! The `+10` `ControlChannel` reader NEVER touches the OS clipboard or the `-10` bulk stream:
//!
//! - **Sender** ([`ClipboardSenderSession`]): the clipboard poller registers each offer as
//!   `(offer_id, generation, mime_type)`. A `ClipboardRequest` is validated against that table
//!   and enqueued with a non-blocking `try_send` into a bounded
//!   ([`CLIPBOARD_WORKER_QUEUE_CAPACITY`]) worker queue (dropped + logged when full). The
//!   dedicated outbound worker re-reads the payload via
//!   [`ClipboardProvider::read_bytes_for_generation`] off-thread (`spawn_blocking`), so a copy
//!   made after the offer (`Copy A -> offer A -> Copy B -> request A`) is rejected as stale and
//!   NO bytes are sent.
//! - **Receiver** ([`ClipboardReceiverSession`]): the inbound worker drains the bulk stream,
//!   applies only authorized `(offer_id, mime_type)` payloads within
//!   [`MAX_CLIPBOARD_PAYLOAD_BYTES`], spools file/image payloads into exclusive
//!   (`create_new`, `0o600`) staged files, and writes to the OS clipboard off-thread.
//! - **Cancellation** ([`ClipboardCancelHandle`]): disconnect, shutdown, revocation, and
//!   credential rotation cancel every queued/in-flight transfer immediately and unlink partial
//!   and staged temp files.

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::Duration;

use plugged_in_platform::traits::{
    ClipboardGeneration, ClipboardMeta, ClipboardProvider, ClipboardReadError, create_staged_file,
    default_staged_name, is_file_mime, is_image_mime, remove_staged_file,
};
use plugged_in_transport::{
    BulkPressureFeed, BulkTransferStats, BulkYieldPolicy, PeerSession, PerPathBulkYielder,
    SimSession, TransportError, TransportSession,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::host::EngineHost;

/// Bounded depth of each clipboard worker job queue.
pub const CLIPBOARD_WORKER_QUEUE_CAPACITY: usize = 4;

/// Hard cap on any single clipboard payload (32 MiB), shared with the platform layer.
pub const MAX_CLIPBOARD_PAYLOAD_BYTES: usize =
    plugged_in_platform::traits::MAX_CLIPBOARD_PAYLOAD_BYTES;

/// Chunk size for spooling inbound payloads (cancellation is checked between chunks).
const SPOOL_CHUNK_BYTES: usize = 1024 * 1024;

/// OS clipboard provider shared between the poller and the transfer worker so both observe the
/// same generation counter (required on Linux, where generations are provider-local).
pub type SharedClipboard = Arc<StdMutex<Box<dyn ClipboardProvider>>>;

/// Wrap a provider for sharing across the poller and worker.
pub fn shared_clipboard(provider: Box<dyn ClipboardProvider>) -> SharedClipboard {
    Arc::new(StdMutex::new(provider))
}

pub(crate) fn lock_provider(cb: &SharedClipboard) -> MutexGuard<'_, Box<dyn ClipboardProvider>> {
    cb.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock<T>(m: &StdMutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Low-priority bulk clipboard carrier (production: [`PeerSession`] `-10` QUIC uni-streams).
pub trait ClipboardBulkTransport: Send + Sync + 'static {
    /// Send one clipboard payload for `offer_id`.
    fn send_clipboard_bulk<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
    ) -> impl Future<Output = Result<(), TransportError>> + Send + 'a;

    /// Send one clipboard payload for `offer_id` in adaptive chunks paced by this session's
    /// own [`PerPathBulkYielder`].
    ///
    /// The default implementation ignores the yielder and sends the payload in one piece via
    /// [`Self::send_clipboard_bulk`], reporting it as a single un-yielded chunk.
    fn send_clipboard_bulk_paced<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
        yielder: &'a mut PerPathBulkYielder,
    ) -> impl Future<Output = Result<BulkTransferStats, TransportError>> + Send + 'a {
        let _ = yielder;
        async move {
            self.send_clipboard_bulk(offer_id, mime_type, data).await?;
            Ok(BulkTransferStats {
                bytes_sent: data.len() as u64,
                chunks_sent: u64::from(!data.is_empty()),
                min_chunk_bytes: data.len(),
                max_chunk_bytes: data.len(),
                ..BulkTransferStats::default()
            })
        }
    }

    /// Receive the next clipboard payload `(offer_id, mime_type, bytes)`.
    fn recv_clipboard_bulk(
        &self,
    ) -> impl Future<Output = Result<(u64, String, Vec<u8>), TransportError>> + Send + '_;
}

impl ClipboardBulkTransport for PeerSession {
    fn send_clipboard_bulk<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
    ) -> impl Future<Output = Result<(), TransportError>> + Send + 'a {
        PeerSession::send_clipboard_bulk(self, offer_id, mime_type, data)
    }

    fn send_clipboard_bulk_paced<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
        yielder: &'a mut PerPathBulkYielder,
    ) -> impl Future<Output = Result<BulkTransferStats, TransportError>> + Send + 'a {
        PeerSession::send_clipboard_bulk_paced(self, offer_id, mime_type, data, yielder)
    }

    fn recv_clipboard_bulk(
        &self,
    ) -> impl Future<Output = Result<(u64, String, Vec<u8>), TransportError>> + Send + '_ {
        PeerSession::recv_clipboard_bulk(self)
    }
}

/// Deterministic in-memory carrier for per-path isolation tests (delegates to
/// [`TransportSession`]).
impl ClipboardBulkTransport for SimSession {
    fn send_clipboard_bulk<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
    ) -> impl Future<Output = Result<(), TransportError>> + Send + 'a {
        <SimSession as TransportSession>::send_clipboard_bulk(self, offer_id, mime_type, data)
    }

    fn send_clipboard_bulk_paced<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
        yielder: &'a mut PerPathBulkYielder,
    ) -> impl Future<Output = Result<BulkTransferStats, TransportError>> + Send + 'a {
        <SimSession as TransportSession>::send_clipboard_bulk_paced(
            self, offer_id, mime_type, data, yielder,
        )
    }

    fn recv_clipboard_bulk(
        &self,
    ) -> impl Future<Output = Result<(u64, String, Vec<u8>), TransportError>> + Send + '_ {
        <SimSession as TransportSession>::recv_clipboard_bulk(self)
    }
}

/// Why clipboard transfers were cancelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardCancelReason {
    /// Peer session disconnected.
    Disconnect,
    /// Engine shutdown requested.
    Shutdown,
    /// Clipboard / seat grant revoked.
    Revocation,
    /// Session credentials rotated (in-flight transfers bound to the old credential abort).
    CredentialRotation,
}

impl fmt::Display for ClipboardCancelReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Disconnect => "disconnect",
            Self::Shutdown => "shutdown",
            Self::Revocation => "revocation",
            Self::CredentialRotation => "credential rotation",
        })
    }
}

/// Sticky, cloneable cancellation signal (`watch::Sender<bool>`) for one session's workers.
#[derive(Clone, Debug)]
pub struct ClipboardCancelHandle {
    tx: Arc<watch::Sender<bool>>,
    reason: Arc<StdMutex<Option<ClipboardCancelReason>>>,
}

impl Default for ClipboardCancelHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardCancelHandle {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            tx: Arc::new(tx),
            reason: Arc::new(StdMutex::new(None)),
        }
    }

    /// New receiver observing this handle (`true` once cancelled).
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }

    /// Cancel every worker bound to this handle. Idempotent; the first reason is kept.
    /// Returns `true` if this call performed the cancellation.
    pub fn cancel(&self, reason: ClipboardCancelReason) -> bool {
        {
            let mut r = lock(&self.reason);
            if r.is_some() {
                return false;
            }
            *r = Some(reason);
        }
        self.tx.send_replace(true);
        true
    }

    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    pub fn reason(&self) -> Option<ClipboardCancelReason> {
        *lock(&self.reason)
    }
}

/// Resolves once `rx` observes cancellation (or its handle is dropped).
pub async fn cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Why a `ClipboardRequest` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardDenyReason {
    /// Clipboard sharing disabled for this session.
    Disabled,
    /// Session clipboard cancelled (disconnect / revocation / credential rotation).
    Cancelled,
    /// No outstanding offer matches `(offer_id, mime_type)`.
    Unmatched,
}

/// Outcome of [`ClipboardSenderSession::handle_request`] (never blocks the control reader).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestDisposition {
    Queued,
    Denied(ClipboardDenyReason),
    /// Bounded worker queue full: request dropped instead of stalling the control reader.
    QueueFull,
}

/// Observable clipboard transfer lifecycle events (logged via [`EngineHost::on_log`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClipboardTransferEvent {
    OfferRegistered {
        offer_id: u64,
        generation: ClipboardGeneration,
        mime_type: String,
        size_bytes: u64,
    },
    RequestQueued {
        offer_id: u64,
    },
    RequestDenied {
        offer_id: u64,
        mime_type: String,
        reason: ClipboardDenyReason,
    },
    QueueFull {
        offer_id: u64,
    },
    Sent {
        offer_id: u64,
        bytes: usize,
    },
    StaleOffer {
        offer_id: u64,
        expected: ClipboardGeneration,
        observed: ClipboardGeneration,
    },
    PayloadTooLarge {
        offer_id: u64,
        size_bytes: usize,
    },
    ReadFailed {
        offer_id: u64,
        error: String,
    },
    SendFailed {
        offer_id: u64,
        error: String,
    },
    Unsolicited {
        offer_id: u64,
        mime_type: String,
    },
    Applied {
        offer_id: u64,
        mime_type: String,
        bytes: usize,
    },
    ApplyFailed {
        offer_id: u64,
        error: String,
    },
    /// Workers cancelled; `offer_id` is the transfer aborted mid-flight, if any.
    Cancelled {
        reason: Option<ClipboardCancelReason>,
        offer_id: Option<u64>,
    },
}

impl fmt::Display for ClipboardTransferEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OfferRegistered {
                offer_id,
                generation,
                mime_type,
                size_bytes,
            } => write!(
                f,
                "  [clipboard] offer #{offer_id}: {mime_type} ({size_bytes}B, gen={})",
                generation.0
            ),
            Self::RequestQueued { offer_id } => {
                write!(f, "  [clipboard] queued request #{offer_id}")
            }
            Self::RequestDenied {
                offer_id,
                mime_type,
                reason,
            } => write!(
                f,
                "  [clipboard] denied request #{offer_id} ({mime_type}): {reason:?}"
            ),
            Self::QueueFull { offer_id } => write!(
                f,
                "  [clipboard] dropped request #{offer_id}: transfer queue full"
            ),
            Self::Sent { offer_id, bytes } => {
                write!(f, "  [clipboard] sent #{offer_id} ({bytes}B)")
            }
            Self::StaleOffer {
                offer_id,
                expected,
                observed,
            } => write!(
                f,
                "  [clipboard] denied stale offer #{offer_id} (offered gen={}, now gen={}); nothing sent",
                expected.0, observed.0
            ),
            Self::PayloadTooLarge {
                offer_id,
                size_bytes,
            } => write!(
                f,
                "  [clipboard] rejected #{offer_id}: {size_bytes}B exceeds {MAX_CLIPBOARD_PAYLOAD_BYTES}B cap"
            ),
            Self::ReadFailed { offer_id, error } => {
                write!(f, "  [clipboard] read failed for #{offer_id}: {error}")
            }
            Self::SendFailed { offer_id, error } => {
                write!(f, "  [clipboard] send failed for #{offer_id}: {error}")
            }
            Self::Unsolicited {
                offer_id,
                mime_type,
            } => write!(
                f,
                "  [clipboard] ignored unsolicited bulk transfer #{offer_id} ({mime_type})"
            ),
            Self::Applied {
                offer_id,
                mime_type,
                bytes,
            } => write!(
                f,
                "  [clipboard] applied #{offer_id} ({mime_type}, {bytes}B)"
            ),
            Self::ApplyFailed { offer_id, error } => {
                write!(f, "  [clipboard] write failed for #{offer_id}: {error}")
            }
            Self::Cancelled { reason, offer_id } => {
                let why = reason.map_or_else(|| "session closed".to_string(), |r| r.to_string());
                match offer_id {
                    Some(id) => write!(f, "  [clipboard] cancelled in-flight #{id} ({why})"),
                    None => write!(f, "  [clipboard] transfers cancelled ({why})"),
                }
            }
        }
    }
}

/// Event sink for transfer lifecycle events.
pub type ClipboardObserver = Arc<dyn Fn(&ClipboardTransferEvent) + Send + Sync>;

/// Observer that logs every event through an [`EngineHost`].
pub fn host_observer(host: Arc<dyn EngineHost>) -> ClipboardObserver {
    Arc::new(move |ev: &ClipboardTransferEvent| host.on_log(&ev.to_string()))
}

/// One outstanding clipboard offer bound to the exact OS generation it was observed at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardOfferRecord {
    pub offer_id: u64,
    pub generation: ClipboardGeneration,
    pub mime_type: String,
}

/// Sender-side offer table.
///
/// Only the latest offer is ever servable: any older offer is stale by construction because a
/// newer OS generation exists. Requests consume the matching offer (single use).
#[derive(Debug, Default)]
pub struct OutboundOfferTable {
    latest: Option<ClipboardOfferRecord>,
}

impl OutboundOfferTable {
    pub fn register(&mut self, meta: &ClipboardMeta) -> ClipboardOfferRecord {
        let rec = ClipboardOfferRecord {
            offer_id: meta.change_id,
            generation: meta.generation,
            mime_type: meta.mime_type.clone(),
        };
        self.latest = Some(rec.clone());
        rec
    }

    /// Take the outstanding offer iff it matches `(offer_id, mime_type)` exactly.
    pub fn take_match(&mut self, offer_id: u64, mime_type: &str) -> Option<ClipboardOfferRecord> {
        if self
            .latest
            .as_ref()
            .is_some_and(|r| r.offer_id == offer_id && r.mime_type == mime_type)
        {
            self.latest.take()
        } else {
            None
        }
    }

    pub fn latest(&self) -> Option<&ClipboardOfferRecord> {
        self.latest.as_ref()
    }

    pub fn clear(&mut self) {
        self.latest = None;
    }
}

/// One validated outbound transfer job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundTransferJob {
    pub offer_id: u64,
    pub generation: ClipboardGeneration,
    pub mime_type: String,
}

/// Per-session cumulative bulk pacing telemetry (owned by one [`ClipboardSenderSession`]).
#[derive(Clone, Copy, Debug, Default)]
struct SessionBulkStats {
    last: Option<BulkTransferStats>,
    total_yield_events: u64,
    total_bytes_sent: u64,
}

impl SessionBulkStats {
    fn record(&mut self, transfer: BulkTransferStats) {
        self.total_yield_events = self
            .total_yield_events
            .saturating_add(transfer.yield_events);
        self.total_bytes_sent = self.total_bytes_sent.saturating_add(transfer.bytes_sent);
        self.last = Some(transfer);
    }
}

/// Sender-side clipboard session: offer table + bounded outbound worker + cancellation.
pub struct ClipboardSenderSession {
    enabled: bool,
    offers: StdMutex<OutboundOfferTable>,
    jobs: mpsc::Sender<OutboundTransferJob>,
    cancel: ClipboardCancelHandle,
    worker: StdMutex<Option<JoinHandle<()>>>,
    observer: ClipboardObserver,
    bulk_policy: BulkYieldPolicy,
    bulk_stats: Arc<StdMutex<SessionBulkStats>>,
}

impl ClipboardSenderSession {
    /// Spawn the outbound worker on the current Tokio runtime with the default (enabled)
    /// [`BulkYieldPolicy`] and no media pressure feed.
    pub fn spawn<T: ClipboardBulkTransport>(
        transport: Arc<T>,
        clipboard: SharedClipboard,
        enabled: bool,
        observer: ClipboardObserver,
    ) -> Arc<Self> {
        Self::spawn_with_policy(
            transport,
            clipboard,
            enabled,
            BulkYieldPolicy::default(),
            None,
            observer,
        )
    }

    /// Spawn the outbound worker with an explicit bulk pacing `policy` and an optional
    /// per-session media `pressure_feed`. The worker owns its own [`PerPathBulkYielder`], so
    /// pacing on this peer never affects any other session.
    pub fn spawn_with_policy<T: ClipboardBulkTransport>(
        transport: Arc<T>,
        clipboard: SharedClipboard,
        enabled: bool,
        policy: BulkYieldPolicy,
        pressure_feed: Option<BulkPressureFeed>,
        observer: ClipboardObserver,
    ) -> Arc<Self> {
        let (jobs, jobs_rx) = mpsc::channel(CLIPBOARD_WORKER_QUEUE_CAPACITY);
        let cancel = ClipboardCancelHandle::new();
        let bulk_stats = Arc::new(StdMutex::new(SessionBulkStats::default()));
        let mut yielder = PerPathBulkYielder::new(policy);
        yielder.set_pressure_feed(pressure_feed);
        let worker = tokio::spawn(run_outbound_worker(OutboundWorker {
            transport,
            clipboard,
            jobs: jobs_rx,
            cancel: cancel.clone(),
            observer: observer.clone(),
            yielder,
            bulk_stats: bulk_stats.clone(),
        }));
        Arc::new(Self {
            enabled,
            offers: StdMutex::new(OutboundOfferTable::default()),
            jobs,
            cancel,
            worker: StdMutex::new(Some(worker)),
            observer,
            bulk_policy: policy,
            bulk_stats,
        })
    }

    /// Bulk pacing policy this session's outbound worker was spawned with.
    pub fn bulk_yield_policy(&self) -> BulkYieldPolicy {
        self.bulk_policy
    }

    /// Pacing summary of the most recent completed outbound transfer.
    pub fn last_bulk_stats(&self) -> Option<BulkTransferStats> {
        lock(&self.bulk_stats).last
    }

    /// Yield events across every completed outbound transfer on this session.
    pub fn total_bulk_yield_events(&self) -> u64 {
        lock(&self.bulk_stats).total_yield_events
    }

    /// Payload bytes across every completed outbound transfer on this session.
    pub fn total_bulk_bytes_sent(&self) -> u64 {
        lock(&self.bulk_stats).total_bytes_sent
    }

    /// Record a freshly polled offer. Returns `None` if sharing is disabled or cancelled.
    pub fn register_offer(&self, meta: &ClipboardMeta) -> Option<ClipboardOfferRecord> {
        if !self.enabled || self.cancel.is_cancelled() {
            return None;
        }
        let rec = lock(&self.offers).register(meta);
        (self.observer)(&ClipboardTransferEvent::OfferRegistered {
            offer_id: rec.offer_id,
            generation: rec.generation,
            mime_type: rec.mime_type.clone(),
            size_bytes: meta.size_bytes,
        });
        Some(rec)
    }

    /// Validate a `ClipboardRequest` and enqueue it with a non-blocking `try_send`.
    ///
    /// Safe to call inline from the `ControlChannel` reader: it never awaits, never reads the
    /// OS clipboard, and never touches the bulk stream.
    pub fn handle_request(&self, offer_id: u64, mime_type: &str) -> RequestDisposition {
        let deny = |reason| {
            (self.observer)(&ClipboardTransferEvent::RequestDenied {
                offer_id,
                mime_type: mime_type.to_string(),
                reason,
            });
            RequestDisposition::Denied(reason)
        };
        if !self.enabled {
            return deny(ClipboardDenyReason::Disabled);
        }
        if self.cancel.is_cancelled() {
            return deny(ClipboardDenyReason::Cancelled);
        }
        let Some(rec) = lock(&self.offers).take_match(offer_id, mime_type) else {
            return deny(ClipboardDenyReason::Unmatched);
        };
        let job = OutboundTransferJob {
            offer_id: rec.offer_id,
            generation: rec.generation,
            mime_type: rec.mime_type,
        };
        match self.jobs.try_send(job) {
            Ok(()) => {
                (self.observer)(&ClipboardTransferEvent::RequestQueued { offer_id });
                RequestDisposition::Queued
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                (self.observer)(&ClipboardTransferEvent::QueueFull { offer_id });
                RequestDisposition::QueueFull
            }
            Err(mpsc::error::TrySendError::Closed(_)) => deny(ClipboardDenyReason::Cancelled),
        }
    }

    /// Cancel every queued/in-flight transfer immediately and forget outstanding offers.
    pub fn cancel(&self, reason: ClipboardCancelReason) {
        lock(&self.offers).clear();
        self.cancel.cancel(reason);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn cancel_handle(&self) -> &ClipboardCancelHandle {
        &self.cancel
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// `true` once the outbound worker task has exited.
    pub fn worker_finished(&self) -> bool {
        lock(&self.worker)
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
    }

    /// Cancel and wait up to `timeout` for the worker to exit (aborting it past the deadline).
    /// Returns `true` if it exited on its own.
    pub async fn shutdown(&self, reason: ClipboardCancelReason, timeout: Duration) -> bool {
        self.cancel(reason);
        let handle = lock(&self.worker).take();
        join_or_abort(handle, timeout).await
    }
}

impl Drop for ClipboardSenderSession {
    fn drop(&mut self) {
        self.cancel.cancel(ClipboardCancelReason::Disconnect);
        if let Some(h) = lock(&self.worker).take() {
            h.abort();
        }
    }
}

async fn join_or_abort(handle: Option<JoinHandle<()>>, timeout: Duration) -> bool {
    let Some(mut handle) = handle else {
        return true;
    };
    match tokio::time::timeout(timeout, &mut handle).await {
        Ok(_) => true,
        Err(_) => {
            handle.abort();
            false
        }
    }
}

struct OutboundWorker<T> {
    transport: Arc<T>,
    clipboard: SharedClipboard,
    jobs: mpsc::Receiver<OutboundTransferJob>,
    cancel: ClipboardCancelHandle,
    observer: ClipboardObserver,
    /// Strictly per-session pacing state (never shared across peers).
    yielder: PerPathBulkYielder,
    bulk_stats: Arc<StdMutex<SessionBulkStats>>,
}

async fn run_outbound_worker<T: ClipboardBulkTransport>(w: OutboundWorker<T>) {
    let OutboundWorker {
        transport,
        clipboard,
        mut jobs,
        cancel,
        observer,
        mut yielder,
        bulk_stats,
    } = w;
    let mut cancel_rx = cancel.subscribe();
    let emit_cancel = |offer_id: Option<u64>| {
        observer(&ClipboardTransferEvent::Cancelled {
            reason: cancel.reason(),
            offer_id,
        });
    };
    loop {
        let job = tokio::select! {
            biased;
            () = cancelled(&mut cancel_rx) => {
                emit_cancel(None);
                return;
            }
            job = jobs.recv() => match job {
                Some(job) => job,
                None => return,
            },
        };
        let offer_id = job.offer_id;
        if cancel.is_cancelled() {
            emit_cancel(Some(offer_id));
            return;
        }

        // Read-time revalidation strictly off the async runtime and off the control reader.
        let cb = clipboard.clone();
        let mime = job.mime_type.clone();
        let generation = job.generation;
        let read = tokio::task::spawn_blocking(move || {
            lock_provider(&cb).read_bytes_for_generation(&mime, generation)
        });
        let read_res = tokio::select! {
            biased;
            () = cancelled(&mut cancel_rx) => {
                emit_cancel(Some(offer_id));
                return;
            }
            res = read => res,
        };
        let bytes = match read_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(ClipboardReadError::StaleGeneration { expected, observed })) => {
                observer(&ClipboardTransferEvent::StaleOffer {
                    offer_id,
                    expected,
                    observed,
                });
                continue;
            }
            Ok(Err(ClipboardReadError::PayloadTooLarge { size_bytes, .. })) => {
                observer(&ClipboardTransferEvent::PayloadTooLarge {
                    offer_id,
                    size_bytes,
                });
                continue;
            }
            Ok(Err(ClipboardReadError::Platform(e))) => {
                observer(&ClipboardTransferEvent::ReadFailed {
                    offer_id,
                    error: e.to_string(),
                });
                continue;
            }
            Err(join_err) => {
                observer(&ClipboardTransferEvent::ReadFailed {
                    offer_id,
                    error: join_err.to_string(),
                });
                continue;
            }
        };
        // Defence in depth: never trust a provider to have enforced the cap.
        if bytes.len() > MAX_CLIPBOARD_PAYLOAD_BYTES {
            observer(&ClipboardTransferEvent::PayloadTooLarge {
                offer_id,
                size_bytes: bytes.len(),
            });
            continue;
        }
        if cancel.is_cancelled() {
            emit_cancel(Some(offer_id));
            return;
        }
        let send_res = tokio::select! {
            biased;
            () = cancelled(&mut cancel_rx) => {
                emit_cancel(Some(offer_id));
                return;
            }
            res = transport.send_clipboard_bulk_paced(
                offer_id,
                &job.mime_type,
                &bytes,
                &mut yielder,
            ) => res,
        };
        match send_res {
            Ok(transfer) => {
                lock(&bulk_stats).record(transfer);
                observer(&ClipboardTransferEvent::Sent {
                    offer_id,
                    bytes: bytes.len(),
                });
            }
            Err(e) => observer(&ClipboardTransferEvent::SendFailed {
                offer_id,
                error: e.to_string(),
            }),
        }
    }
}

/// Unique per-session clipboard staging directory under the per-user temp dir.
pub fn session_staging_dir(role: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir()
        .join("plugged-in-clipboard")
        .join(format!("{role}-{}-{n}", std::process::id()))
}

/// Native OS clipboard provider staging received files under `staging_dir`.
pub fn native_clipboard_with_staging(staging_dir: &Path) -> Box<dyn ClipboardProvider> {
    #[cfg(target_os = "macos")]
    {
        Box::new(plugged_in_platform::macos::MacClipboard::with_staging_dir(
            staging_dir,
        ))
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(plugged_in_platform::linux::LinuxClipboard::with_staging_dir(staging_dir))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = staging_dir;
        plugged_in_platform::native_clipboard()
    }
}

/// Partial/incoming spool files owned by a receiver session.
#[derive(Default)]
struct SpoolTracker {
    paths: StdMutex<Vec<PathBuf>>,
}

impl SpoolTracker {
    fn track(&self, path: &Path) {
        lock(&self.paths).push(path.to_path_buf());
    }

    fn release(&self, path: &Path) {
        lock(&self.paths).retain(|p| p != path);
        remove_staged_file(path);
    }

    fn remove_all(&self) {
        for p in lock(&self.paths).drain(..) {
            remove_staged_file(&p);
        }
    }
}

/// Receiver-side clipboard session: authorized offer + bounded inbound worker + cancellation.
pub struct ClipboardReceiverSession {
    enabled: bool,
    expected: Arc<StdMutex<Option<(u64, String)>>>,
    cancel: ClipboardCancelHandle,
    worker: StdMutex<Option<JoinHandle<()>>>,
    clipboard: SharedClipboard,
    spool: Arc<SpoolTracker>,
    spool_dir: PathBuf,
    observer: ClipboardObserver,
}

impl ClipboardReceiverSession {
    /// Spawn the inbound worker on the current Tokio runtime. Partial/incoming payloads spool
    /// under `staging_dir/incoming`.
    pub fn spawn<T: ClipboardBulkTransport>(
        transport: Arc<T>,
        clipboard: SharedClipboard,
        staging_dir: &Path,
        enabled: bool,
        observer: ClipboardObserver,
    ) -> Arc<Self> {
        let cancel = ClipboardCancelHandle::new();
        let expected = Arc::new(StdMutex::new(None));
        let spool = Arc::new(SpoolTracker::default());
        let spool_dir = staging_dir.join("incoming");
        let worker = tokio::spawn(run_inbound_worker(InboundWorker {
            transport,
            clipboard: clipboard.clone(),
            expected: expected.clone(),
            enabled,
            cancel: cancel.clone(),
            spool: spool.clone(),
            spool_dir: spool_dir.clone(),
            observer: observer.clone(),
        }));
        Arc::new(Self {
            enabled,
            expected,
            cancel,
            worker: StdMutex::new(Some(worker)),
            clipboard,
            spool,
            spool_dir,
            observer,
        })
    }

    /// Authorize exactly one inbound payload `(offer_id, mime_type)` (set when we send the
    /// matching `ClipboardRequest`). Returns `false` if disabled or cancelled.
    pub fn authorize(&self, offer_id: u64, mime_type: &str) -> bool {
        if !self.enabled || self.cancel.is_cancelled() {
            return false;
        }
        *lock(&self.expected) = Some((offer_id, mime_type.to_string()));
        true
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn cancel_handle(&self) -> &ClipboardCancelHandle {
        &self.cancel
    }

    /// Spool directory for partial/incoming payloads.
    pub fn spool_dir(&self) -> &Path {
        &self.spool_dir
    }

    /// Cancel every queued/in-flight inbound transfer immediately, revoke the pending
    /// authorization, unlink partial spool files now, and schedule provider staged-file cleanup.
    pub fn cancel(&self, reason: ClipboardCancelReason) {
        *lock(&self.expected) = None;
        let first = self.cancel.cancel(reason);
        self.spool.remove_all();
        let _ = std::fs::remove_dir(&self.spool_dir);
        if first {
            (self.observer)(&ClipboardTransferEvent::Cancelled {
                reason: Some(reason),
                offer_id: None,
            });
            schedule_provider_cleanup(self.clipboard.clone());
        }
    }

    /// `true` once the inbound worker task has exited.
    pub fn worker_finished(&self) -> bool {
        lock(&self.worker)
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
    }

    /// Cancel and wait up to `timeout` for the worker to exit (aborting it past the deadline).
    pub async fn shutdown(&self, reason: ClipboardCancelReason, timeout: Duration) -> bool {
        self.cancel(reason);
        let handle = lock(&self.worker).take();
        join_or_abort(handle, timeout).await
    }
}

impl Drop for ClipboardReceiverSession {
    fn drop(&mut self) {
        self.cancel(ClipboardCancelReason::Disconnect);
        if let Some(h) = lock(&self.worker).take() {
            h.abort();
        }
    }
}

/// Run provider `cleanup_staged_files()` without blocking the caller: if an in-flight
/// `write_bytes` still holds the provider, cleanup runs as soon as it releases it.
fn schedule_provider_cleanup(clipboard: SharedClipboard) {
    let cleanup = move || lock_provider(&clipboard).cleanup_staged_files();
    match tokio::runtime::Handle::try_current() {
        Ok(rt) => {
            drop(rt.spawn_blocking(cleanup));
        }
        Err(_) => cleanup(),
    }
}

struct InboundWorker<T> {
    transport: Arc<T>,
    clipboard: SharedClipboard,
    expected: Arc<StdMutex<Option<(u64, String)>>>,
    enabled: bool,
    cancel: ClipboardCancelHandle,
    spool: Arc<SpoolTracker>,
    spool_dir: PathBuf,
    observer: ClipboardObserver,
}

/// Outcome of spooling one inbound payload.
enum SpoolOutcome {
    Spooled(PathBuf),
    Cancelled,
}

/// Exclusively create a private spool file and write `data` in chunks, checking cancellation
/// between chunks. The partial file is unlinked on cancellation or any write error.
fn spool_incoming(
    spool_dir: &Path,
    mime_type: &str,
    data: &[u8],
    tracker: &SpoolTracker,
    cancel_rx: &watch::Receiver<bool>,
) -> Result<SpoolOutcome, plugged_in_platform::PlatformError> {
    use std::io::Write;
    let name = format!("{}.partial", default_staged_name(mime_type));
    let (path, mut file) = create_staged_file(spool_dir, &name)?;
    // Track BEFORE checking cancellation so `cancel()` either sees this path or we see the flag.
    tracker.track(&path);
    for chunk in data.chunks(SPOOL_CHUNK_BYTES) {
        if *cancel_rx.borrow() {
            drop(file);
            tracker.release(&path);
            return Ok(SpoolOutcome::Cancelled);
        }
        if let Err(e) = file.write_all(chunk) {
            drop(file);
            tracker.release(&path);
            return Err(e.into());
        }
    }
    if let Err(e) = file.flush() {
        drop(file);
        tracker.release(&path);
        return Err(e.into());
    }
    if *cancel_rx.borrow() {
        drop(file);
        tracker.release(&path);
        return Ok(SpoolOutcome::Cancelled);
    }
    Ok(SpoolOutcome::Spooled(path))
}

async fn run_inbound_worker<T: ClipboardBulkTransport>(w: InboundWorker<T>) {
    let mut cancel_rx = w.cancel.subscribe();
    let emit_cancel = |offer_id: Option<u64>| {
        (w.observer)(&ClipboardTransferEvent::Cancelled {
            reason: w.cancel.reason(),
            offer_id,
        });
    };
    loop {
        let (offer_id, mime_type, data) = tokio::select! {
            biased;
            () = cancelled(&mut cancel_rx) => return,
            res = w.transport.recv_clipboard_bulk() => match res {
                Ok(v) => v,
                Err(_) => return,
            },
        };
        if !w.enabled {
            continue;
        }
        let authorized = {
            let mut guard = lock(&w.expected);
            if guard
                .as_ref()
                .is_some_and(|(id, m)| *id == offer_id && *m == mime_type)
            {
                *guard = None;
                true
            } else {
                false
            }
        };
        if !authorized {
            (w.observer)(&ClipboardTransferEvent::Unsolicited {
                offer_id,
                mime_type,
            });
            continue;
        }
        if data.len() > MAX_CLIPBOARD_PAYLOAD_BYTES {
            (w.observer)(&ClipboardTransferEvent::PayloadTooLarge {
                offer_id,
                size_bytes: data.len(),
            });
            continue;
        }
        if w.cancel.is_cancelled() {
            emit_cancel(Some(offer_id));
            return;
        }
        let len = data.len();
        let data = Arc::new(data);

        // Stage file/image payloads into an exclusive private spool file first.
        let mut spooled: Option<PathBuf> = None;
        if is_file_mime(&mime_type) || is_image_mime(&mime_type) {
            let dir = w.spool_dir.clone();
            let mime = mime_type.clone();
            let bytes = data.clone();
            let tracker = w.spool.clone();
            let rx = cancel_rx.clone();
            let spool_task = tokio::task::spawn_blocking(move || {
                spool_incoming(&dir, &mime, &bytes, &tracker, &rx)
            });
            let res = tokio::select! {
                biased;
                () = cancelled(&mut cancel_rx) => {
                    w.spool.remove_all();
                    emit_cancel(Some(offer_id));
                    return;
                }
                res = spool_task => res,
            };
            match res {
                Ok(Ok(SpoolOutcome::Spooled(p))) => spooled = Some(p),
                Ok(Ok(SpoolOutcome::Cancelled)) => {
                    w.spool.remove_all();
                    emit_cancel(Some(offer_id));
                    return;
                }
                Ok(Err(e)) => {
                    (w.observer)(&ClipboardTransferEvent::ApplyFailed {
                        offer_id,
                        error: e.to_string(),
                    });
                    continue;
                }
                Err(e) => {
                    (w.observer)(&ClipboardTransferEvent::ApplyFailed {
                        offer_id,
                        error: e.to_string(),
                    });
                    continue;
                }
            }
        }

        // Apply to the OS clipboard off the async runtime, racing cancellation.
        let cb = w.clipboard.clone();
        let mime = mime_type.clone();
        let bytes = data.clone();
        let apply =
            tokio::task::spawn_blocking(move || lock_provider(&cb).write_bytes(&mime, &bytes));
        let res = tokio::select! {
            biased;
            () = cancelled(&mut cancel_rx) => {
                w.spool.remove_all();
                emit_cancel(Some(offer_id));
                return;
            }
            res = apply => res,
        };
        if let Some(p) = spooled.take() {
            w.spool.release(&p);
        }
        match res {
            Ok(Ok(())) => (w.observer)(&ClipboardTransferEvent::Applied {
                offer_id,
                mime_type,
                bytes: len,
            }),
            Ok(Err(e)) => (w.observer)(&ClipboardTransferEvent::ApplyFailed {
                offer_id,
                error: e.to_string(),
            }),
            Err(e) => (w.observer)(&ClipboardTransferEvent::ApplyFailed {
                offer_id,
                error: e.to_string(),
            }),
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Injectable clipboard providers and bulk transports for worker/engine tests.

    use super::*;
    use plugged_in_platform::PlatformError;
    use plugged_in_platform::traits::{materialize_staged_file, payload_too_large_error};
    use tokio::sync::Mutex as AsyncMutex;

    /// In-memory clipboard whose generation bumps on every copy (like `NSPasteboard.changeCount`).
    pub(crate) struct FakeClipboard {
        pub(crate) generation: u64,
        pub(crate) mime: String,
        pub(crate) bytes: Vec<u8>,
        pub(crate) staging_dir: Option<PathBuf>,
        pub(crate) staged: Vec<PathBuf>,
        /// When set, `write_bytes` blocks until the paired sender fires (or is dropped).
        pub(crate) write_gate: Option<std::sync::mpsc::Receiver<()>>,
        pub(crate) write_entered: Option<std::sync::mpsc::Sender<()>>,
        pub(crate) cleanups: Arc<AtomicU64>,
    }

    impl FakeClipboard {
        pub(crate) fn new() -> Self {
            Self {
                generation: 1,
                mime: String::new(),
                bytes: Vec::new(),
                staging_dir: None,
                staged: Vec::new(),
                write_gate: None,
                write_entered: None,
                cleanups: Arc::new(AtomicU64::new(0)),
            }
        }

        /// Simulate a local user copy.
        pub(crate) fn copy(&mut self, mime: &str, bytes: &[u8]) -> ClipboardMeta {
            self.generation += 1;
            self.mime = mime.to_string();
            self.bytes = bytes.to_vec();
            ClipboardMeta {
                change_id: self.generation,
                mime_type: mime.to_string(),
                size_bytes: bytes.len() as u64,
                generation: ClipboardGeneration(self.generation),
            }
        }
    }

    impl ClipboardProvider for FakeClipboard {
        fn poll_change(&mut self) -> Option<ClipboardMeta> {
            None
        }
        fn read_bytes(&mut self, mime_type: &str) -> Result<Vec<u8>, PlatformError> {
            if mime_type != self.mime {
                return Err(PlatformError::Unavailable("mime mismatch".into()));
            }
            Ok(self.bytes.clone())
        }
        fn write_bytes(&mut self, mime_type: &str, data: &[u8]) -> Result<(), PlatformError> {
            if data.len() > MAX_CLIPBOARD_PAYLOAD_BYTES {
                return Err(payload_too_large_error(data.len()));
            }
            if let Some(tx) = &self.write_entered {
                let _ = tx.send(());
            }
            if let Some(gate) = &self.write_gate {
                let _ = gate.recv();
            }
            if let Some(dir) = &self.staging_dir
                && (is_file_mime(mime_type) || is_image_mime(mime_type))
            {
                let p = materialize_staged_file(dir, &default_staged_name(mime_type), data)?;
                self.staged.push(p);
            }
            self.generation += 1;
            self.mime = mime_type.to_string();
            self.bytes = data.to_vec();
            Ok(())
        }
        fn current_generation(&mut self) -> ClipboardGeneration {
            ClipboardGeneration(self.generation)
        }
        fn cleanup_staged_files(&mut self) {
            self.cleanups.fetch_add(1, Ordering::SeqCst);
            for p in self.staged.drain(..) {
                remove_staged_file(&p);
            }
        }
    }

    /// `(offer_id, mime_type, bytes)` bulk clipboard payload.
    pub(crate) type BulkPayload = (u64, String, Vec<u8>);

    /// Bulk transport double: records sends, delivers queued inbound payloads, and can stall
    /// every send forever (to prove the control reader never waits on bulk I/O).
    pub(crate) struct TestTransport {
        pub(crate) stall_sends: bool,
        pub(crate) sent: StdMutex<Vec<BulkPayload>>,
        pub(crate) send_started: tokio::sync::Notify,
        inbound_rx: AsyncMutex<mpsc::UnboundedReceiver<BulkPayload>>,
    }

    impl TestTransport {
        pub(crate) fn new(stall_sends: bool) -> (Arc<Self>, mpsc::UnboundedSender<BulkPayload>) {
            let (tx, rx) = mpsc::unbounded_channel();
            (
                Arc::new(Self {
                    stall_sends,
                    sent: StdMutex::new(Vec::new()),
                    send_started: tokio::sync::Notify::new(),
                    inbound_rx: AsyncMutex::new(rx),
                }),
                tx,
            )
        }

        pub(crate) fn sent(&self) -> Vec<BulkPayload> {
            lock(&self.sent).clone()
        }
    }

    impl ClipboardBulkTransport for TestTransport {
        async fn send_clipboard_bulk(
            &self,
            offer_id: u64,
            mime_type: &str,
            data: &[u8],
        ) -> Result<(), TransportError> {
            self.send_started.notify_one();
            if self.stall_sends {
                std::future::pending::<()>().await;
            }
            lock(&self.sent).push((offer_id, mime_type.to_string(), data.to_vec()));
            Ok(())
        }

        async fn recv_clipboard_bulk(&self) -> Result<BulkPayload, TransportError> {
            self.inbound_rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| TransportError::Config("closed".into()))
        }
    }

    /// Copy on the fake clipboard behind a `SharedClipboard`, returning the poller's meta.
    pub(crate) fn copy(
        shared: &SharedClipboard,
        fake_gen: &mut u64,
        mime: &str,
        bytes: &[u8],
    ) -> ClipboardMeta {
        // The provider is type-erased; replicate the copy by writing through the trait and
        // reading back its generation (FakeClipboard bumps generation on write).
        let mut g = lock_provider(shared);
        g.write_bytes(mime, bytes).unwrap();
        *fake_gen = g.current_generation().0;
        ClipboardMeta {
            change_id: *fake_gen,
            mime_type: mime.to_string(),
            size_bytes: bytes.len() as u64,
            generation: ClipboardGeneration(*fake_gen),
        }
    }

    /// Observer that records every event for assertions.
    pub(crate) fn recording_observer() -> (
        ClipboardObserver,
        Arc<StdMutex<Vec<ClipboardTransferEvent>>>,
    ) {
        let events = Arc::new(StdMutex::new(Vec::new()));
        let sink = events.clone();
        (
            Arc::new(move |ev: &ClipboardTransferEvent| lock(&sink).push(ev.clone())),
            events,
        )
    }

    /// Poll `cond` every millisecond until it holds or `timeout` elapses.
    pub(crate) async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Self-cleaning unique temp dir.
    pub(crate) struct TestDir(pub(crate) PathBuf);

    impl TestDir {
        pub(crate) fn new(tag: &str) -> Self {
            Self(session_staging_dir(&format!("test-{tag}")))
        }

        pub(crate) fn file_count(&self) -> usize {
            fn count(dir: &Path) -> usize {
                std::fs::read_dir(dir).map_or(0, |rd| {
                    rd.flatten()
                        .map(|e| {
                            let p = e.path();
                            if p.is_dir() { count(&p) } else { 1 }
                        })
                        .sum()
                })
            }
            count(&self.0)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use plugged_in_platform::traits::{
        CLIPBOARD_MIME_PNG, CLIPBOARD_MIME_TEXT_UTF8, file_mime_with_name,
    };

    const WAIT: Duration = Duration::from_secs(2);

    fn events_contain(
        events: &Arc<StdMutex<Vec<ClipboardTransferEvent>>>,
        pred: impl Fn(&ClipboardTransferEvent) -> bool,
    ) -> bool {
        lock(events).iter().any(pred)
    }

    fn fake_shared() -> (SharedClipboard, ()) {
        (shared_clipboard(Box::new(FakeClipboard::new())), ())
    }

    #[tokio::test]
    async fn clipboard_worker_copy_a_offer_a_copy_b_request_a_never_sends_b() {
        let (transport, _in) = TestTransport::new(false);
        let (shared, _) = fake_shared();
        let (observer, events) = recording_observer();
        let session =
            ClipboardSenderSession::spawn(transport.clone(), shared.clone(), true, observer);

        let mut g = 0;
        let offer_a = copy(&shared, &mut g, CLIPBOARD_MIME_TEXT_UTF8, b"secret-A");
        session.register_offer(&offer_a).unwrap();
        // Copy B lands before the poller re-offers; the peer then requests offer A.
        let _b = copy(&shared, &mut g, CLIPBOARD_MIME_TEXT_UTF8, b"secret-B");
        assert_eq!(
            session.handle_request(offer_a.change_id, &offer_a.mime_type),
            RequestDisposition::Queued
        );
        assert!(
            wait_until(WAIT, || events_contain(&events, |e| matches!(
                e,
                ClipboardTransferEvent::StaleOffer { offer_id, .. } if *offer_id == offer_a.change_id
            )))
            .await
        );
        assert!(
            transport.sent().is_empty(),
            "B must never be transmitted for offer A"
        );

        // A fresh offer for B is served normally.
        let offer_b = ClipboardMeta {
            change_id: offer_a.change_id + 100,
            ..copy(&shared, &mut g, CLIPBOARD_MIME_TEXT_UTF8, b"secret-B")
        };
        session.register_offer(&offer_b).unwrap();
        assert_eq!(
            session.handle_request(offer_b.change_id, &offer_b.mime_type),
            RequestDisposition::Queued
        );
        assert!(wait_until(WAIT, || transport.sent().len() == 1).await);
        let sent = transport.sent();
        assert_eq!(sent[0].0, offer_b.change_id);
        assert_eq!(sent[0].2, b"secret-B");
        assert!(sent.iter().all(|(_, _, b)| b != b"secret-A"));
        assert!(
            session
                .shutdown(ClipboardCancelReason::Shutdown, WAIT)
                .await
        );
    }

    #[tokio::test]
    async fn clipboard_worker_denies_unmatched_disabled_and_reused_requests() {
        let (transport, _in) = TestTransport::new(false);
        let (shared, _) = fake_shared();
        let (observer, _events) = recording_observer();
        let disabled = ClipboardSenderSession::spawn(
            transport.clone(),
            shared.clone(),
            false,
            observer.clone(),
        );
        let mut g = 0;
        let meta = copy(&shared, &mut g, CLIPBOARD_MIME_TEXT_UTF8, b"x");
        assert!(disabled.register_offer(&meta).is_none());
        assert_eq!(
            disabled.handle_request(meta.change_id, &meta.mime_type),
            RequestDisposition::Denied(ClipboardDenyReason::Disabled)
        );

        let session = ClipboardSenderSession::spawn(transport.clone(), shared, true, observer);
        session.register_offer(&meta).unwrap();
        assert_eq!(
            session.handle_request(meta.change_id, "image/png"),
            RequestDisposition::Denied(ClipboardDenyReason::Unmatched)
        );
        assert_eq!(
            session.handle_request(meta.change_id + 1, &meta.mime_type),
            RequestDisposition::Denied(ClipboardDenyReason::Unmatched)
        );
        assert_eq!(
            session.handle_request(meta.change_id, &meta.mime_type),
            RequestDisposition::Queued
        );
        // Offers are single-use.
        assert_eq!(
            session.handle_request(meta.change_id, &meta.mime_type),
            RequestDisposition::Denied(ClipboardDenyReason::Unmatched)
        );
        assert!(wait_until(WAIT, || transport.sent().len() == 1).await);
    }

    #[tokio::test]
    async fn clipboard_worker_queue_is_bounded_and_never_blocks_request_path() {
        let (transport, _in) = TestTransport::new(true);
        let (shared, _) = fake_shared();
        let (observer, events) = recording_observer();
        let session =
            ClipboardSenderSession::spawn(transport.clone(), shared.clone(), true, observer);
        let mut g = 0;
        let mut queued = 0;
        let mut full = 0;
        let start = std::time::Instant::now();
        for i in 0..(CLIPBOARD_WORKER_QUEUE_CAPACITY + 6) {
            let meta = copy(
                &shared,
                &mut g,
                CLIPBOARD_MIME_TEXT_UTF8,
                format!("v{i}").as_bytes(),
            );
            session.register_offer(&meta).unwrap();
            match session.handle_request(meta.change_id, &meta.mime_type) {
                RequestDisposition::Queued => queued += 1,
                RequestDisposition::QueueFull => full += 1,
                other => panic!("unexpected {other:?}"),
            }
            if i == 0 {
                // Let the worker pick up job #0 and stall inside the bulk send.
                tokio::time::timeout(WAIT, transport.send_started.notified())
                    .await
                    .unwrap();
            }
        }
        assert!(start.elapsed() < Duration::from_millis(500));
        assert!(full >= 1, "bounded queue must drop rather than block");
        assert!(queued <= CLIPBOARD_WORKER_QUEUE_CAPACITY + 1);
        assert!(events_contain(&events, |e| matches!(
            e,
            ClipboardTransferEvent::QueueFull { .. }
        )));
        assert!(
            session
                .shutdown(ClipboardCancelReason::Shutdown, WAIT)
                .await
        );
    }

    #[tokio::test]
    async fn clipboard_worker_text_png_and_file_round_trip_end_to_end() {
        let (tx_transport, _unused) = TestTransport::new(false);
        let (rx_transport, inbound) = TestTransport::new(false);
        let (src, _) = fake_shared();
        let staging = TestDir::new("e2e");
        let mut dst_fake = FakeClipboard::new();
        dst_fake.staging_dir = Some(staging.0.join("applied"));
        let dst = shared_clipboard(Box::new(dst_fake));
        let (observer, events) = recording_observer();
        let sender = ClipboardSenderSession::spawn(
            tx_transport.clone(),
            src.clone(),
            true,
            observer.clone(),
        );
        let receiver =
            ClipboardReceiverSession::spawn(rx_transport, dst.clone(), &staging.0, true, observer);

        let png: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3];
        let file_mime = file_mime_with_name("../notes.txt");
        let cases: [(&str, &[u8]); 3] = [
            (CLIPBOARD_MIME_TEXT_UTF8, "héllo wörld".as_bytes()),
            (CLIPBOARD_MIME_PNG, png),
            (file_mime.as_str(), b"file body"),
        ];
        let mut g = 0;
        for (i, (mime, body)) in cases.iter().enumerate() {
            let meta = copy(&src, &mut g, mime, body);
            sender.register_offer(&meta).unwrap();
            assert!(receiver.authorize(meta.change_id, mime));
            assert_eq!(
                sender.handle_request(meta.change_id, mime),
                RequestDisposition::Queued
            );
            assert!(wait_until(WAIT, || tx_transport.sent().len() == i + 1).await);
            let (id, m, bytes) = tx_transport.sent()[i].clone();
            inbound.send((id, m, bytes)).unwrap();
            assert!(
                wait_until(WAIT, || events_contain(&events, |e| matches!(
                    e,
                    ClipboardTransferEvent::Applied { offer_id, .. } if *offer_id == meta.change_id
                )))
                .await,
                "case {mime} not applied"
            );
            let got = lock_provider(&dst).read_bytes(mime).unwrap();
            assert_eq!(&got, body, "round-trip mismatch for {mime}");
        }
        // Spool files are released after apply; only the provider's staged copies remain.
        assert!(
            !receiver.spool_dir().exists()
                || std::fs::read_dir(receiver.spool_dir())
                    .unwrap()
                    .next()
                    .is_none()
        );
        let applied: Vec<_> = std::fs::read_dir(staging.0.join("applied"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(applied.contains(&"image.png".to_string()), "{applied:?}");
        assert!(applied.contains(&"notes.txt".to_string()), "{applied:?}");

        assert!(sender.shutdown(ClipboardCancelReason::Shutdown, WAIT).await);
        assert!(
            receiver
                .shutdown(ClipboardCancelReason::Shutdown, WAIT)
                .await
        );
    }

    #[tokio::test]
    async fn clipboard_receiver_ignores_unsolicited_and_rejects_over_32_mib() {
        let (rx_transport, inbound) = TestTransport::new(false);
        let staging = TestDir::new("oversize-rx");
        let dst = shared_clipboard(Box::new(FakeClipboard::new()));
        let (observer, events) = recording_observer();
        let receiver =
            ClipboardReceiverSession::spawn(rx_transport, dst.clone(), &staging.0, true, observer);

        inbound
            .send((5, CLIPBOARD_MIME_TEXT_UTF8.into(), b"nope".to_vec()))
            .unwrap();
        assert!(
            wait_until(WAIT, || events_contain(&events, |e| matches!(
                e,
                ClipboardTransferEvent::Unsolicited { offer_id: 5, .. }
            )))
            .await
        );

        assert!(receiver.authorize(6, CLIPBOARD_MIME_PNG));
        inbound
            .send((
                6,
                CLIPBOARD_MIME_PNG.into(),
                vec![0u8; MAX_CLIPBOARD_PAYLOAD_BYTES + 1],
            ))
            .unwrap();
        assert!(wait_until(WAIT, || events_contain(&events, |e| matches!(
            e,
            ClipboardTransferEvent::PayloadTooLarge { offer_id: 6, size_bytes } if *size_bytes == MAX_CLIPBOARD_PAYLOAD_BYTES + 1
        )))
        .await);
        assert_eq!(
            lock_provider(&dst).current_generation(),
            ClipboardGeneration(1),
            "nothing applied"
        );
        assert_eq!(
            staging.file_count(),
            0,
            "no spool file for rejected payload"
        );
        receiver
            .shutdown(ClipboardCancelReason::Shutdown, WAIT)
            .await;
    }

    #[tokio::test]
    async fn clipboard_sender_rejects_reads_over_32_mib() {
        let (transport, _in) = TestTransport::new(false);
        let (shared, _) = fake_shared();
        let (observer, events) = recording_observer();
        let session =
            ClipboardSenderSession::spawn(transport.clone(), shared.clone(), true, observer);
        // Bypass FakeClipboard's write cap to place an oversized payload on the "OS" clipboard.
        let meta = {
            let mut fake = FakeClipboard::new();
            let m = fake.copy(
                "application/octet-stream",
                &vec![1u8; MAX_CLIPBOARD_PAYLOAD_BYTES + 1],
            );
            *lock(&shared) = Box::new(fake);
            m
        };
        session.register_offer(&meta).unwrap();
        assert_eq!(
            session.handle_request(meta.change_id, &meta.mime_type),
            RequestDisposition::Queued
        );
        assert!(
            wait_until(WAIT, || events_contain(&events, |e| matches!(
                e,
                ClipboardTransferEvent::PayloadTooLarge { .. }
            )))
            .await
        );
        assert!(transport.sent().is_empty());
        session
            .shutdown(ClipboardCancelReason::Shutdown, WAIT)
            .await;
    }

    #[tokio::test]
    async fn clipboard_sender_cancel_aborts_stalled_in_flight_send_immediately() {
        for reason in [
            ClipboardCancelReason::Disconnect,
            ClipboardCancelReason::Revocation,
            ClipboardCancelReason::CredentialRotation,
            ClipboardCancelReason::Shutdown,
        ] {
            let (transport, _in) = TestTransport::new(true);
            let (shared, _) = fake_shared();
            let (observer, events) = recording_observer();
            let session =
                ClipboardSenderSession::spawn(transport.clone(), shared.clone(), true, observer);
            let mut g = 0;
            let meta = copy(&shared, &mut g, CLIPBOARD_MIME_TEXT_UTF8, b"in-flight");
            session.register_offer(&meta).unwrap();
            assert_eq!(
                session.handle_request(meta.change_id, &meta.mime_type),
                RequestDisposition::Queued
            );
            tokio::time::timeout(WAIT, transport.send_started.notified())
                .await
                .unwrap();

            let t0 = std::time::Instant::now();
            session.cancel(reason);
            assert!(wait_until(WAIT, || session.worker_finished()).await);
            assert!(
                t0.elapsed() < Duration::from_millis(100),
                "{reason}: cancel took {:?}",
                t0.elapsed()
            );
            assert!(events_contain(&events, |e| matches!(
                e,
                ClipboardTransferEvent::Cancelled { reason: Some(r), offer_id: Some(id) } if *r == reason && *id == meta.change_id
            )));
            // Post-cancel requests are refused and nothing was transmitted.
            assert_eq!(
                session.handle_request(meta.change_id, &meta.mime_type),
                RequestDisposition::Denied(ClipboardDenyReason::Cancelled)
            );
            assert!(transport.sent().is_empty());
        }
    }

    #[tokio::test]
    async fn clipboard_receiver_cancel_mid_apply_cleans_partial_and_staged_files() {
        for reason in [
            ClipboardCancelReason::Disconnect,
            ClipboardCancelReason::Revocation,
            ClipboardCancelReason::CredentialRotation,
        ] {
            let (rx_transport, inbound) = TestTransport::new(false);
            let staging = TestDir::new("cancel-rx");
            let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
            let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
            let mut fake = FakeClipboard::new();
            fake.staging_dir = Some(staging.0.join("applied"));
            fake.write_gate = Some(gate_rx);
            fake.write_entered = Some(entered_tx);
            let cleanups = fake.cleanups.clone();
            let dst = shared_clipboard(Box::new(fake));
            let (observer, events) = recording_observer();
            let receiver = ClipboardReceiverSession::spawn(
                rx_transport,
                dst.clone(),
                &staging.0,
                true,
                observer,
            );

            assert!(receiver.authorize(9, CLIPBOARD_MIME_PNG));
            inbound
                .send((
                    9,
                    CLIPBOARD_MIME_PNG.into(),
                    vec![7u8; 3 * SPOOL_CHUNK_BYTES],
                ))
                .unwrap();
            // Wait until the payload is spooled and the OS write is in progress (blocked).
            tokio::task::spawn_blocking(move || entered_rx.recv_timeout(WAIT).unwrap())
                .await
                .unwrap();
            assert_eq!(
                staging.file_count(),
                1,
                "partial spool file present mid-apply"
            );

            let t0 = std::time::Instant::now();
            receiver.cancel(reason);
            assert_eq!(
                staging.file_count(),
                0,
                "{reason}: partial spool file must be unlinked immediately"
            );
            assert!(wait_until(WAIT, || receiver.worker_finished()).await);
            assert!(
                t0.elapsed() < Duration::from_millis(100),
                "{reason}: worker exit took {:?}",
                t0.elapsed()
            );

            // Release the blocked OS write; the scheduled provider cleanup then removes its staged file.
            drop(gate_tx);
            assert!(wait_until(WAIT, || cleanups.load(Ordering::SeqCst) >= 1).await);
            assert!(
                wait_until(WAIT, || staging.file_count() == 0).await,
                "{reason}: staged files leaked"
            );
            assert!(!events_contain(&events, |e| matches!(
                e,
                ClipboardTransferEvent::Applied { .. }
            )));
            assert!(
                !receiver.authorize(10, CLIPBOARD_MIME_PNG),
                "cancelled session refuses new authorizations"
            );
        }
    }
}
