//! Authenticated `iroh 1.6` peer session implementing [`TransportSession`] with:
//! - Mandatory post-handshake 1-RTT [`SessionGrant`] gate (rejects pre-grant & 0-RTT traffic)
//! - Direct-path media gating via `conn.paths()` / `conn.paths_stream()` (`DirectOnlyPause`
//!   default, optional clamped `ExplicitLowRateFallback`). This gate is instantaneous; the
//!   ADR-006 §5 `5 s` direct hold before caps lift is owned by the session
//!   `RelayClampGovernor`, fed from [`IrohSession::carrier_tier`] and the canonical path.
//! - Hard no-relay enforcement for `-10` bulk clipboard (`HardNoRelay` requires a relay-disabled
//!   direct transport; `SoftDirectSticky` pins streams with `StreamAffinity::Sticky` / `Block`)

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::{
    Connection, ConnectionError, Path, PathId, PathList, RecvStream, SendDatagramError,
};
use iroh::{EndpointAddr, TransportAddr};
use noq_proto::StreamAffinity;
use plugged_in_protocol::{
    CarrierTier, ControlMessage, INPUT_EVENT_WIRE_LEN, InputEvent, NetworkPath,
};
use plugged_in_transport::bulk::BULK_POLICY_CANCEL_CODE;
use plugged_in_transport::{
    BulkTransferStats, BulkYieldPolicy, ConnectionFailure, DatagramSendFailure, PathKind,
    PerPathBulkYielder, SessionRole, StreamReadFailure, StreamWriteFailure, TransportError,
    TransportPathStats, TransportSession, TransportStats, TransportUdpStats,
};

use crate::config::{ALPN_VI_DIRECT, ClipboardRelayPolicy, IrohEndpointId, MediaRelayPolicy};
use crate::crypto::negotiated_key_exchange_group;
use crate::endpoint::DirectMediaHub;
use crate::grant::{DirectMediaOffer, SessionGrant, exchange_grant_client, verify_grant_server};

/// Cap on a received bulk clipboard payload (matching `plugged-in-transport`).
const MAX_CLIPBOARD_BYTES: usize = 32 * 1024 * 1024;
/// Cap on a received bulk clipboard MIME type.
const MAX_CLIPBOARD_MIME_BYTES: usize = 256;

/// Typed result for media datagram emission under [`MediaRelayPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaDatagramOutcome {
    /// Emitted immediately over an active direct UDP path.
    SentDirect,
    /// Emitted over a user-approved low-rate custom relay fallback (`1–2 Mbps`, `<= 30 fps`).
    SentRelayLowRate { max_bitrate_bps: u32, max_fps: u8 },
    /// Gated/dropped cleanly because no direct UDP path is active (session stays alive).
    PausedNoDirectPath,
}

/// Live counters for media gating, restricted clipboard policy, and pre-grant/0-RTT rejections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionGateStats {
    pub media_direct_sent: u64,
    pub media_relay_low_rate_sent: u64,
    pub media_paused_no_direct_path: u64,
    pub clipboard_direct_transfers: u64,
    pub clipboard_blocked_no_direct_path: u64,
    pub pre_grant_rejections: u64,
    pub zero_rtt_rejections: u64,
    pub direct_path_transitions: u64,
}

#[derive(Debug, Default)]
struct GateCounters {
    media_direct_sent: AtomicU64,
    media_relay_low_rate_sent: AtomicU64,
    media_paused_no_direct_path: AtomicU64,
    clipboard_direct_transfers: AtomicU64,
    clipboard_blocked_no_direct_path: AtomicU64,
    pre_grant_rejections: AtomicU64,
    zero_rtt_rejections: AtomicU64,
    direct_path_transitions: AtomicU64,
}

impl GateCounters {
    fn snapshot(&self) -> SessionGateStats {
        SessionGateStats {
            media_direct_sent: self.media_direct_sent.load(Ordering::Relaxed),
            media_relay_low_rate_sent: self.media_relay_low_rate_sent.load(Ordering::Relaxed),
            media_paused_no_direct_path: self.media_paused_no_direct_path.load(Ordering::Relaxed),
            clipboard_direct_transfers: self.clipboard_direct_transfers.load(Ordering::Relaxed),
            clipboard_blocked_no_direct_path: self
                .clipboard_blocked_no_direct_path
                .load(Ordering::Relaxed),
            pre_grant_rejections: self.pre_grant_rejections.load(Ordering::Relaxed),
            zero_rtt_rejections: self.zero_rtt_rejections.load(Ordering::Relaxed),
            direct_path_transitions: self.direct_path_transitions.load(Ordering::Relaxed),
        }
    }
}

// Track spent tokens in billionths so frequent polls never discard fractional refills.
// Zero debt means a full bucket, including on the first IDR after an idle period.
#[derive(Debug)]
struct LowRateLimiter {
    last_refill: Instant,
    byte_debt: u128,
    datagram_debt: u128,
}

impl Default for LowRateLimiter {
    fn default() -> Self {
        Self {
            last_refill: Instant::now(),
            byte_debt: 0,
            datagram_debt: 0,
        }
    }
}

impl LowRateLimiter {
    const TOKEN: u128 = 1_000_000_000;

    fn available(&mut self, now: Instant, max_bitrate_bps: u32, max_fps: u8) -> usize {
        let elapsed = now.duration_since(self.last_refill).as_nanos();
        self.last_refill = now;
        let bytes_per_sec = u128::from(max_bitrate_bps) / 8;
        let datagrams_per_sec = u128::from(max_fps) * 8;
        self.byte_debt = self.byte_debt.saturating_sub(elapsed * bytes_per_sec);
        self.datagram_debt = self
            .datagram_debt
            .saturating_sub(elapsed * datagrams_per_sec);

        // A quarter second of credit, with room for one sliced keyframe at low rates.
        let byte_cap = (bytes_per_sec / 4).clamp(48 * 1024, 100 * 1024);
        let datagram_cap = (datagrams_per_sec / 4).max(48);
        if bytes_per_sec == 0
            || datagrams_per_sec == 0
            || self.datagram_debt + Self::TOKEN > datagram_cap * Self::TOKEN
        {
            return 0;
        }
        ((byte_cap * Self::TOKEN).saturating_sub(self.byte_debt) / Self::TOKEN) as usize
    }

    fn admit(
        &mut self,
        now: Instant,
        payload_bytes: usize,
        max_bitrate_bps: u32,
        max_fps: u8,
    ) -> Result<(), TransportError> {
        let available = self.available(now, max_bitrate_bps, max_fps);
        if available == 0 || payload_bytes > available {
            return Err(TransportError::Io(std::io::ErrorKind::WouldBlock.into()));
        }
        self.byte_debt += payload_bytes as u128 * Self::TOKEN;
        self.datagram_debt += Self::TOKEN;
        Ok(())
    }
}

fn path_id_tag(id: Option<PathId>) -> u64 {
    match id {
        None => 0,
        Some(path_id) => {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            path_id.hash(&mut hasher);
            // Reserve 0 exclusively for `None`.
            let h = hasher.finish();
            if h == 0 { u64::MAX } else { h }
        }
    }
}

/// Metrics extracted from the single selected (or first) path in one `PathList` snapshot.
#[derive(Clone, Copy, Debug, Default)]
struct SelectedPathMetrics {
    rtt: Duration,
    cwnd: u64,
    congestion_events: u64,
    current_mtu: u16,
}

#[derive(Debug)]
struct PathGateState {
    has_selected_direct: AtomicBool,
    selected_direct_path_tag: AtomicU64,
    mobile_offline: AtomicBool,
    direct_path_lost_override: AtomicBool,
    refresh_lock: Mutex<()>,
    last_direct_socket_addr: Mutex<Option<SocketAddr>>,
    selected_direct_path_id: Mutex<Option<PathId>>,
}

impl PathGateState {
    fn new(mobile_offline: bool) -> Self {
        Self {
            has_selected_direct: AtomicBool::new(false),
            selected_direct_path_tag: AtomicU64::new(0),
            mobile_offline: AtomicBool::new(mobile_offline),
            direct_path_lost_override: AtomicBool::new(false),
            refresh_lock: Mutex::new(()),
            last_direct_socket_addr: Mutex::new(None),
            selected_direct_path_id: Mutex::new(None),
        }
    }

    fn apply_snapshot_locked(
        &self,
        selected_direct_id: Option<PathId>,
        any_direct_addr: Option<SocketAddr>,
        counters: &GateCounters,
    ) -> bool {
        let is_direct = selected_direct_id.is_some();
        let tag = path_id_tag(selected_direct_id);
        let prev = self.has_selected_direct.swap(is_direct, Ordering::AcqRel);
        self.selected_direct_path_tag.store(tag, Ordering::Release);
        if prev != is_direct {
            counters
                .direct_path_transitions
                .fetch_add(1, Ordering::Relaxed);
        }
        *self
            .selected_direct_path_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = selected_direct_id;
        if let Some(addr) = any_direct_addr {
            *self
                .last_direct_socket_addr
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(addr);
        }
        is_direct
    }

    fn extract_direct_snapshot(paths: &PathList<'_>) -> (Option<PathId>, Option<SocketAddr>) {
        let mut selected_direct_id: Option<PathId> = None;
        let mut any_direct_addr: Option<SocketAddr> = None;

        for path in paths.iter() {
            if path.is_ip() {
                if let TransportAddr::Ip(sock) = path.remote_addr()
                    && (path.is_selected() || any_direct_addr.is_none())
                {
                    any_direct_addr = Some(*sock);
                }
                if path.is_selected() {
                    selected_direct_id = Some(path.id());
                }
            }
        }

        (selected_direct_id, any_direct_addr)
    }

    /// Re-read `conn.paths()` while holding `refresh_lock` so concurrent refreshes cannot
    /// overwrite newer path state with older snapshots.
    fn refresh_from_conn(&self, conn: &Connection, counters: &GateCounters) -> bool {
        let _guard = self
            .refresh_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let paths = conn.paths();
        let (selected_direct_id, any_direct_addr) = Self::extract_direct_snapshot(&paths);
        self.apply_snapshot_locked(selected_direct_id, any_direct_addr, counters)
    }

    fn mark_closed(&self) {
        let _guard = self
            .refresh_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.has_selected_direct.store(false, Ordering::Release);
        self.selected_direct_path_tag.store(0, Ordering::Release);
        *self
            .selected_direct_path_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    fn is_overridden_offline_or_lost(&self) -> bool {
        self.mobile_offline.load(Ordering::Acquire)
            || self.direct_path_lost_override.load(Ordering::Acquire)
    }

    /// Synchronously validate the current `conn.paths()` snapshot against cached atomic state.
    /// Steady-state packets avoid `PathGateState`'s own mutex acquisitions (iroh still reads its
    /// internal path state in `conn.paths()`), while relay-configured connections enforce
    /// `DirectOnlyPause` / recovery with zero watcher lag.
    fn check_direct_fast(
        &self,
        conn: &Connection,
        counters: &GateCounters,
        #[cfg(test)] paths_call_count: &AtomicU64,
    ) -> bool {
        if self.is_overridden_offline_or_lost() {
            return false;
        }
        #[cfg(test)]
        paths_call_count.fetch_add(1, Ordering::Relaxed);
        let paths = conn.paths();
        let selected_direct_id = paths
            .iter()
            .find(|p| p.is_ip() && p.is_selected())
            .map(|p| p.id());
        self.check_direct_snapshot_fast(selected_direct_id, || {
            self.refresh_from_conn(conn, counters)
        })
    }

    fn check_direct_snapshot_fast(
        &self,
        selected_direct_id: Option<PathId>,
        refresh: impl FnOnce() -> bool,
    ) -> bool {
        if self.is_overridden_offline_or_lost() {
            return false;
        }
        let is_direct = selected_direct_id.is_some();
        let tag = path_id_tag(selected_direct_id);
        let cached_direct = self.has_selected_direct.load(Ordering::Acquire);
        let cached_tag = self.selected_direct_path_tag.load(Ordering::Acquire);
        if is_direct == cached_direct && tag == cached_tag {
            return is_direct;
        }
        refresh() && !self.is_overridden_offline_or_lost()
    }

    fn is_direct_allowed(&self) -> bool {
        self.has_selected_direct.load(Ordering::Acquire) && !self.is_overridden_offline_or_lost()
    }

    fn selected_direct_path_id(&self) -> Option<PathId> {
        if !self.is_direct_allowed() {
            return None;
        }
        *self
            .selected_direct_path_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

struct ResetOnDropSend {
    stream: iroh::endpoint::SendStream,
    watch: iroh::endpoint::SendStream,
    armed: bool,
}

impl ResetOnDropSend {
    fn new(stream: iroh::endpoint::SendStream) -> Self {
        let watch = stream.clone();
        Self {
            stream,
            watch,
            armed: true,
        }
    }

    fn complete(&mut self) {
        self.armed = false;
    }
}

impl Drop for ResetOnDropSend {
    fn drop(&mut self) {
        if self.armed {
            // Apply Block and reset before either SendStream field drops so noq's
            // Drop::finish() on the `watch` clone runs on an already-reset stream.
            let _ = self.stream.set_affinity(StreamAffinity::Block);
            let _ = self.stream.reset(BULK_POLICY_CANCEL_CODE.into());
        }
    }
}

struct StopOnDropRecv {
    stream: RecvStream,
    armed: bool,
}

impl Drop for StopOnDropRecv {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.stream.stop(BULK_POLICY_CANCEL_CODE.into());
        }
    }
}

fn bulk_write_error(error: iroh::endpoint::WriteError) -> TransportError {
    match error {
        iroh::endpoint::WriteError::Stopped(code)
            if code.into_inner() == u64::from(BULK_POLICY_CANCEL_CODE) =>
        {
            TransportError::BulkCancelled
        }
        other => TransportError::Write(StreamWriteFailure::new(other.to_string())),
    }
}

fn bulk_read_error(error: iroh::endpoint::ReadError) -> TransportError {
    match error {
        iroh::endpoint::ReadError::Reset(code)
            if code.into_inner() == u64::from(BULK_POLICY_CANCEL_CODE) =>
        {
            TransportError::BulkCancelled
        }
        other => TransportError::Read(StreamReadFailure::new(other.to_string())),
    }
}

async fn read_bulk_exact(
    stream: &mut RecvStream,
    mut buf: &mut [u8],
) -> Result<(), TransportError> {
    while !buf.is_empty() {
        let Some(n) = stream.read(buf).await.map_err(bulk_read_error)? else {
            return Err(TransportError::Config("truncated clipboard stream".into()));
        };
        buf = &mut buf[n..];
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectLaneStatus {
    Pending,
    Active,
    Failed,
}

#[derive(Debug)]
struct DirectLaneState {
    generation: u64,
    status: DirectLaneStatus,
    conn: Option<Connection>,
}

impl DirectLaneState {
    fn new(direct_lane_required: bool) -> Self {
        Self {
            generation: 0,
            status: if direct_lane_required {
                DirectLaneStatus::Pending
            } else {
                DirectLaneStatus::Failed
            },
            conn: None,
        }
    }
}

fn mark_direct_media_lost_if_generation(inner: &SessionInner, expected_gen: u64) {
    let changed = {
        let mut state = inner
            .direct_lane
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation == expected_gen
            && (state.status != DirectLaneStatus::Failed || state.conn.is_some())
        {
            state.status = DirectLaneStatus::Failed;
            state.conn = None;
            true
        } else {
            false
        }
    };
    if changed {
        inner.direct_media_notify.notify_waiters();
    }
}

fn mark_direct_media_failed_if_pending(inner: &SessionInner) {
    let changed = {
        let mut state = inner
            .direct_lane
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.status == DirectLaneStatus::Pending && state.conn.is_none() {
            state.status = DirectLaneStatus::Failed;
            true
        } else {
            false
        }
    };
    if changed {
        inner.direct_media_notify.notify_waiters();
    }
}

#[derive(Debug)]
struct SessionInner {
    #[cfg(test)]
    bulk_pause: Mutex<Option<Arc<tokio::sync::Notify>>>,
    #[cfg(test)]
    bulk_header_received: tokio::sync::Notify,
    #[cfg(test)]
    paths_call_count: AtomicU64,
    conn: Connection,
    local_id: IrohEndpointId,
    role: SessionRole,
    relay_configured: bool,
    media_relay_policy: MediaRelayPolicy,
    clipboard_relay_policy: ClipboardRelayPolicy,
    direct_lane_required: bool,
    direct_media_hub: Option<DirectMediaHub>,
    direct_lane: std::sync::RwLock<DirectLaneState>,
    direct_media_notify: tokio::sync::Notify,
    grant_verified: AtomicBool,
    verified_grant: Mutex<Option<SessionGrant>>,
    path_gate: Arc<PathGateState>,
    counters: Arc<GateCounters>,
    low_rate_limiter: Mutex<LowRateLimiter>,
}

/// Active `iroh 1.6` peer session implementing [`TransportSession`].
///
/// Enforces:
/// 1. Mandatory 1-RTT post-handshake [`SessionGrant`] before any application data flows.
/// 2. Live direct-UDP path tracking (`conn.paths()` / `conn.paths_stream()`) gating video
///    datagrams under [`MediaRelayPolicy`].
/// 3. Hard no-relay enforcement for `-10` bulk clipboard streams under [`ClipboardRelayPolicy`].
#[derive(Clone, Debug)]
pub struct IrohSession {
    inner: Arc<SessionInner>,
}

impl IrohSession {
    pub fn close_with_reason(&self, code: u32, reason: &[u8]) {
        self.close_direct_media_conn(code, reason);
        self.inner.conn.close(code.into(), reason);
    }

    fn direct_lane_snapshot(&self) -> (u64, DirectLaneStatus, Option<Connection>) {
        let state = self
            .inner
            .direct_lane
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.generation, state.status, state.conn.clone())
    }

    fn active_media_conn(&self) -> Option<Connection> {
        let state = self
            .inner
            .direct_lane
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.status == DirectLaneStatus::Active
            && let Some(conn) = state.conn.as_ref()
        {
            return Some(conn.clone());
        }
        drop(state);
        if self.inner.direct_lane_required {
            None
        } else {
            Some(self.inner.conn.clone())
        }
    }

    fn install_direct_media_conn(&self, conn: Connection) -> bool {
        if self.inner.conn.close_reason().is_some() {
            conn.close(
                plugged_in_transport::APP_CLOSE_NORMAL.into(),
                b"primary-closed",
            );
            return false;
        }
        let (lane_gen, prev_conn) = {
            let mut state = self
                .inner
                .direct_lane
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.inner.conn.close_reason().is_some() {
                drop(state);
                conn.close(
                    plugged_in_transport::APP_CLOSE_NORMAL.into(),
                    b"primary-closed",
                );
                return false;
            }
            let prev = state.conn.take();
            state.generation = state.generation.wrapping_add(1);
            let lane_gen = state.generation;
            state.status = DirectLaneStatus::Active;
            state.conn = Some(conn.clone());
            (lane_gen, prev)
        };
        if let Some(old) = prev_conn {
            old.close(
                plugged_in_transport::APP_CLOSE_NORMAL.into(),
                b"direct-lane-replaced",
            );
        }
        self.inner.direct_media_notify.notify_waiters();

        // Watch both primary and direct-only lane closure using a Weak reference so the
        // watcher never retains `SessionInner` (or `DirectMediaHub`) independently of callers,
        // and stale generation events never clobber a replacement lane.
        let weak_inner = Arc::downgrade(&self.inner);
        let primary_conn = self.inner.conn.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = primary_conn.closed() => {
                    conn.close(
                        plugged_in_transport::APP_CLOSE_NORMAL.into(),
                        b"primary-closed",
                    );
                    if let Some(inner) = weak_inner.upgrade() {
                        mark_direct_media_lost_if_generation(&inner, lane_gen);
                    }
                }
                _ = conn.closed() => {
                    if let Some(inner) = weak_inner.upgrade() {
                        mark_direct_media_lost_if_generation(&inner, lane_gen);
                    }
                }
            }
        });
        true
    }

    fn mark_direct_media_lost_if_matches(&self, expected_gen: u64, expected_stable_id: usize) {
        let changed = {
            let mut state = self
                .inner
                .direct_lane
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.generation == expected_gen
                && state
                    .conn
                    .as_ref()
                    .is_some_and(|c| c.stable_id() == expected_stable_id)
            {
                state.status = DirectLaneStatus::Failed;
                state.conn = None;
                true
            } else {
                false
            }
        };
        if changed {
            self.inner.direct_media_notify.notify_waiters();
        }
    }

    fn close_direct_media_conn(&self, code: u32, reason: &[u8]) {
        let conn = {
            let mut state = self
                .inner
                .direct_lane
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.generation = state.generation.wrapping_add(1);
            state.status = DirectLaneStatus::Failed;
            state.conn.take()
        };
        if let Some(c) = conn {
            c.close(code.into(), reason);
        }
        self.inner.direct_media_notify.notify_waiters();
    }

    /// Returns `true` when the dedicated `RelayMode::Disabled` direct-only media lane is active.
    #[must_use]
    pub fn is_direct_media_lane_active(&self) -> bool {
        let state = self
            .inner
            .direct_lane
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.status == DirectLaneStatus::Active && state.conn.is_some()
    }

    /// Wait up to `timeout` for the dedicated `RelayMode::Disabled` direct-only media lane to
    /// finish connecting. Returns `true` once active, `false` on timeout, failure, or close.
    pub async fn wait_direct_media_lane(&self, timeout: Duration) -> bool {
        if !self.inner.direct_lane_required {
            return false;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.inner.direct_media_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let status = self
                .inner
                .direct_lane
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .status;
            match status {
                DirectLaneStatus::Active => return true,
                DirectLaneStatus::Failed => return false,
                DirectLaneStatus::Pending => {
                    if self.inner.conn.close_reason().is_some() {
                        return false;
                    }
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return self.is_direct_media_lane_active();
            }
            if tokio::time::timeout(deadline - now, &mut notified)
                .await
                .is_err()
            {
                return self.is_direct_media_lane_active();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn paths_call_count(&self) -> u64 {
        self.inner.paths_call_count.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn force_close_direct_media_lane(&self) {
        self.close_direct_media_conn(99, b"test-direct-lane-drop");
    }

    #[must_use]
    pub fn close_disposition(&self) -> plugged_in_transport::SessionCloseDisposition {
        use iroh::endpoint::ConnectionError as E;
        use plugged_in_transport::SessionCloseDisposition as D;
        match self.inner.conn.close_reason() {
            None => D::Open,
            Some(E::LocallyClosed) => D::LocalClose,
            Some(E::ApplicationClosed(close)) => {
                D::from_application_code(close.error_code.into_inner())
            }
            Some(E::TimedOut) => D::IdleTimeout,
            Some(E::Reset) => D::Reset,
            Some(err) => D::TransportLost(err.to_string()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_connection(
        conn: Connection,
        local_id: IrohEndpointId,
        role: SessionRole,
        relay_configured: bool,
        media_relay_policy: MediaRelayPolicy,
        clipboard_relay_policy: ClipboardRelayPolicy,
        mobile_offline: bool,
        direct_media_hub: Option<DirectMediaHub>,
    ) -> Self {
        let path_gate = Arc::new(PathGateState::new(mobile_offline));
        let counters = Arc::new(GateCounters::default());
        path_gate.refresh_from_conn(&conn, &counters);

        // Spawn reactive path-watcher task subscribed to `conn.paths_stream()`.
        // Exits automatically when the connection closes.
        let watch_conn = conn.clone();
        let watch_gate = Arc::clone(&path_gate);
        let watch_counters = Arc::clone(&counters);
        tokio::spawn(async move {
            let mut stream = watch_conn.paths_stream();
            loop {
                let is_direct = watch_gate.refresh_from_conn(&watch_conn, &watch_counters);
                if is_direct {
                    if stream
                        .wait_none(|p| p.is_ip() && p.is_selected())
                        .await
                        .is_none()
                    {
                        break;
                    }
                } else if stream
                    .wait_any(|p| p.is_ip() && p.is_selected())
                    .await
                    .is_none()
                {
                    break;
                }
            }
            watch_gate.mark_closed();
        });

        let direct_lane_required = direct_media_hub.is_some();

        Self {
            inner: Arc::new(SessionInner {
                #[cfg(test)]
                bulk_pause: Mutex::default(),
                #[cfg(test)]
                bulk_header_received: tokio::sync::Notify::new(),
                #[cfg(test)]
                paths_call_count: AtomicU64::new(0),
                conn,
                local_id,
                role,
                relay_configured,
                media_relay_policy,
                clipboard_relay_policy,
                direct_lane_required,
                direct_media_hub,
                direct_lane: std::sync::RwLock::new(DirectLaneState::new(direct_lane_required)),
                direct_media_notify: tokio::sync::Notify::new(),
                grant_verified: AtomicBool::new(false),
                verified_grant: Mutex::new(None),
                path_gate,
                counters,
                low_rate_limiter: Mutex::new(LowRateLimiter::default()),
            }),
        }
    }

    /// Role bound to this session (`SessionRole::Input` for `VO` or `SessionRole::Media` for `VI`).
    #[must_use]
    pub fn role(&self) -> SessionRole {
        self.inner.role
    }

    /// Ed25519 [`IrohEndpointId`] of the remote peer authenticated during the TLS 1.3 handshake.
    #[must_use]
    pub fn remote_endpoint_id(&self) -> IrohEndpointId {
        IrohEndpointId::from_iroh(self.inner.conn.remote_id())
    }

    /// Negotiated ALPN protocol bytes (`b"plugged-in-vo/2"` or `b"plugged-in-vi/2"`).
    #[must_use]
    pub fn alpn(&self) -> Vec<u8> {
        self.inner.conn.alpn().to_vec()
    }

    /// Negotiated TLS 1.3 key exchange group (expected: [`rustls::NamedGroup::X25519MLKEM768`]).
    #[must_use]
    pub fn negotiated_key_exchange_group(&self) -> Option<rustls::NamedGroup> {
        negotiated_key_exchange_group(&self.inner.conn)
    }

    /// Returns `true` when the parent endpoint was configured with a custom relay transport.
    #[must_use]
    pub fn has_relay_transport(&self) -> bool {
        self.inner.relay_configured
    }

    /// Returns `true` once the mandatory post-handshake [`SessionGrant`] exchange succeeded.
    #[must_use]
    pub fn is_grant_verified(&self) -> bool {
        self.inner.grant_verified.load(Ordering::Acquire)
    }

    /// Return the verified [`SessionGrant`], if already bound.
    #[must_use]
    pub fn verified_grant(&self) -> Option<SessionGrant> {
        self.inner
            .verified_grant
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Complete the client/initiator side of the mandatory post-handshake [`SessionGrant`] bind.
    pub async fn exchange_post_handshake_grant(
        &self,
        session_binding_token: &str,
        now_unix_secs: u64,
        expires_at_unix_secs: u64,
    ) -> Result<SessionGrant, TransportError> {
        let local_offer = self
            .inner
            .direct_media_hub
            .as_ref()
            .and_then(DirectMediaHub::local_offer);
        let (grant, peer_offer) = Box::pin(exchange_grant_client(
            &self.inner.conn,
            self.inner.local_id,
            self.inner.role,
            session_binding_token,
            now_unix_secs,
            expires_at_unix_secs,
            local_offer,
        ))
        .await?;
        *self
            .inner
            .verified_grant
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(grant.clone());
        self.inner.grant_verified.store(true, Ordering::Release);

        if let (Some(hub), Some(offer)) = (self.inner.direct_media_hub.clone(), peer_offer) {
            self.spawn_direct_media_dial(hub, offer);
        } else if self.inner.direct_lane_required {
            mark_direct_media_failed_if_pending(&self.inner);
        }
        Ok(grant)
    }

    /// Complete the server/acceptor side of the mandatory post-handshake [`SessionGrant`] bind.
    pub async fn verify_post_handshake_grant(
        &self,
        expected_token: &str,
        expected_peer: Option<IrohEndpointId>,
        now_unix_secs: u64,
    ) -> Result<SessionGrant, TransportError> {
        let local_offer = self
            .inner
            .direct_media_hub
            .as_ref()
            .and_then(DirectMediaHub::local_offer);
        let hub_for_reg = self.inner.direct_media_hub.clone();
        let mut accept_rx: Option<(IrohEndpointId, tokio::sync::oneshot::Receiver<Connection>)> =
            None;
        let (grant, _) = Box::pin(verify_grant_server(
            &self.inner.conn,
            self.inner.local_id,
            self.inner.role,
            expected_token,
            expected_peer,
            now_unix_secs,
            local_offer,
            |client_offer: &DirectMediaOffer| {
                if let Some(ref hub) = hub_for_reg {
                    let rx = hub.register_expected_peer(client_offer.endpoint_id);
                    accept_rx = Some((client_offer.endpoint_id, rx));
                }
            },
        ))
        .await?;
        *self
            .inner
            .verified_grant
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(grant.clone());
        self.inner.grant_verified.store(true, Ordering::Release);

        if let (Some(hub), Some((peer_id, rx))) = (self.inner.direct_media_hub.clone(), accept_rx) {
            self.spawn_direct_media_accept(hub, peer_id, rx);
        } else if self.inner.direct_lane_required {
            mark_direct_media_failed_if_pending(&self.inner);
        }
        Ok(grant)
    }

    fn spawn_direct_media_dial(&self, hub: DirectMediaHub, peer_offer: DirectMediaOffer) {
        let weak_inner = Arc::downgrade(&self.inner);
        let primary_conn = self.inner.conn.clone();
        tokio::spawn(async move {
            let Ok(peer_iroh_id) = peer_offer.endpoint_id.to_iroh() else {
                if let Some(inner) = weak_inner.upgrade() {
                    mark_direct_media_failed_if_pending(&inner);
                }
                return;
            };
            // Strictly IP-only non-wildcard candidates on a `RelayMode::Disabled` endpoint.
            let addrs: Vec<TransportAddr> = peer_offer
                .direct_addrs
                .into_iter()
                .filter(|a| a.port() != 0 && !a.ip().is_unspecified())
                .map(TransportAddr::Ip)
                .collect();
            if addrs.is_empty() {
                if let Some(inner) = weak_inner.upgrade() {
                    mark_direct_media_failed_if_pending(&inner);
                }
                return;
            }
            let endpoint_addr = EndpointAddr::from_parts(peer_iroh_id, addrs);
            let connect_res = tokio::select! {
                res = tokio::time::timeout(
                    Duration::from_secs(5),
                    hub.endpoint().connect(endpoint_addr, ALPN_VI_DIRECT),
                ) => res,
                _ = primary_conn.closed() => return,
            };
            match connect_res {
                Ok(Ok(conn)) if conn.remote_id() == peer_iroh_id => {
                    if let Some(inner) = weak_inner.upgrade() {
                        let session = IrohSession { inner };
                        session.install_direct_media_conn(conn);
                    } else {
                        conn.close(
                            plugged_in_transport::APP_CLOSE_NORMAL.into(),
                            b"session-dropped",
                        );
                    }
                }
                Ok(Ok(conn)) => {
                    conn.close(7u32.into(), b"direct-media-peer-mismatch");
                    if let Some(inner) = weak_inner.upgrade() {
                        mark_direct_media_failed_if_pending(&inner);
                    }
                }
                _ => {
                    if let Some(inner) = weak_inner.upgrade() {
                        mark_direct_media_failed_if_pending(&inner);
                    }
                }
            }
        });
    }

    fn spawn_direct_media_accept(
        &self,
        hub: DirectMediaHub,
        peer_id: IrohEndpointId,
        rx: tokio::sync::oneshot::Receiver<Connection>,
    ) {
        let weak_inner = Arc::downgrade(&self.inner);
        let primary_conn = self.inner.conn.clone();
        tokio::spawn(async move {
            let accept_res = tokio::select! {
                res = tokio::time::timeout(Duration::from_secs(5), rx) => res,
                _ = primary_conn.closed() => {
                    hub.cancel_expected_peer(peer_id);
                    return;
                }
            };
            match accept_res {
                Ok(Ok(conn)) if IrohEndpointId::from_iroh(conn.remote_id()) == peer_id => {
                    if let Some(inner) = weak_inner.upgrade() {
                        let session = IrohSession { inner };
                        session.install_direct_media_conn(conn);
                    } else {
                        conn.close(
                            plugged_in_transport::APP_CLOSE_NORMAL.into(),
                            b"session-dropped",
                        );
                    }
                }
                Ok(Ok(conn)) => {
                    conn.close(7u32.into(), b"direct-media-peer-mismatch");
                    if let Some(inner) = weak_inner.upgrade() {
                        mark_direct_media_failed_if_pending(&inner);
                    }
                }
                _ => {
                    hub.cancel_expected_peer(peer_id);
                    if let Some(inner) = weak_inner.upgrade() {
                        mark_direct_media_failed_if_pending(&inner);
                    }
                }
            }
        });
    }

    /// Dialer side of a reliable 4-byte commit handshake on a fresh bidirectional QUIC stream
    /// (after the [`SessionGrant`]): write `request`, finish, then wait for exactly `ack`.
    ///
    /// QUIC stream retransmission makes this immune to single-datagram loss on lossy relays.
    /// Fails when the acceptor closes the connection or answers with anything else.
    pub async fn request_commit(
        &self,
        request: [u8; 4],
        ack: [u8; 4],
    ) -> Result<(), TransportError> {
        self.require_grant_verified()?;
        let (mut send, mut recv) = self
            .inner
            .conn
            .open_bi()
            .await
            .map_err(connection_error_to_transport)?;
        let _ = send.set_priority(20);
        send.write_all(&request)
            .await
            .map_err(|e| TransportError::Write(StreamWriteFailure::new(e.to_string())))?;
        send.finish()
            .map_err(|e| TransportError::Config(e.to_string()))?;
        let mut buf = [0u8; 4];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| TransportError::Read(StreamReadFailure::new(e.to_string())))?;
        if buf != ack {
            return Err(TransportError::Identity(
                "iroh commit handshake refused by acceptor".into(),
            ));
        }
        Ok(())
    }

    /// Acceptor side of [`Self::request_commit`]: accept the dialer's commit stream and check
    /// its `request`. The returned [`IrohCommitResponder`] sends the acknowledgement once the
    /// caller has committed (dropping it without acknowledging refuses the commit).
    pub async fn accept_commit_request(
        &self,
        request: [u8; 4],
    ) -> Result<IrohCommitResponder, TransportError> {
        self.require_grant_verified()?;
        let (send, mut recv) = self
            .inner
            .conn
            .accept_bi()
            .await
            .map_err(connection_error_to_transport)?;
        if recv.is_0rtt() {
            return Err(TransportError::Identity(
                "0-RTT early data rejected on iroh commit stream".into(),
            ));
        }
        let mut buf = [0u8; 4];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| TransportError::Read(StreamReadFailure::new(e.to_string())))?;
        if buf != request {
            return Err(TransportError::InvalidDatagram);
        }
        Ok(IrohCommitResponder { send })
    }

    /// Returns `true` when an active direct UDP IP path is currently selected (and neither
    /// mobile offline nor simulated direct-path loss is active).
    #[must_use]
    pub fn has_active_direct_path(&self) -> bool {
        if self.inner.path_gate.is_overridden_offline_or_lost() {
            return false;
        }
        if self.inner.direct_lane_required {
            let (lane_gen, status, conn_opt) = self.direct_lane_snapshot();
            if status != DirectLaneStatus::Active {
                return false;
            }
            if let Some(dconn) = conn_opt {
                if dconn.close_reason().is_none() {
                    return true;
                }
                self.mark_direct_media_lost_if_matches(lane_gen, dconn.stable_id());
            }
            return false;
        }
        self.inner
            .path_gate
            .refresh_from_conn(&self.inner.conn, &self.inner.counters);
        self.inner.path_gate.is_direct_allowed()
    }

    /// Static route truth forced by offline or simulated direct-path-loss overrides, if active.
    fn route_override(&self, capped: bool) -> Option<(NetworkPath, CarrierTier)> {
        if self.inner.path_gate.mobile_offline.load(Ordering::Acquire) {
            return Some((NetworkPath::Unavailable, CarrierTier::Unavailable));
        }
        if self
            .inner
            .path_gate
            .direct_path_lost_override
            .load(Ordering::Acquire)
        {
            return Some(self.relay_or_unavailable_route(capped));
        }
        None
    }

    /// Resolve the active media connection for route inspection, or the static route truth when
    /// offline, simulated direct-path loss, or the direct-only lane is not active.
    fn active_route_conn(&self, capped: bool) -> Result<Connection, (NetworkPath, CarrierTier)> {
        if let Some(route) = self.route_override(capped) {
            return Err(route);
        }
        match self.active_media_conn() {
            Some(conn) => Ok(conn),
            None => Err(self.relay_or_unavailable_route(capped)),
        }
    }

    fn relay_or_unavailable_route(&self, capped: bool) -> (NetworkPath, CarrierTier) {
        if self.inner.relay_configured {
            (
                NetworkPath::TailscaleDerp {
                    region: "iroh-custom-relay".into(),
                },
                CarrierTier::IrohRelay {
                    capped_recovery: capped,
                },
            )
        } else {
            (NetworkPath::Unavailable, CarrierTier::Unavailable)
        }
    }

    /// Classify canonical route truth and extract selected-path metrics from ONE `conn.paths()`
    /// snapshot. `stats()`, `network_path()`, and `carrier_tier()` all share this so a hot-path
    /// poll acquires the iroh path snapshot at most once and only allocates a relay region
    /// string when the selected path is actually relayed.
    fn classify_path_snapshot(
        &self,
        paths: &PathList<'_>,
        capped: bool,
    ) -> (NetworkPath, CarrierTier, Option<SelectedPathMetrics>) {
        let selected_path = paths.iter().find(Path::is_selected);
        let (network_path, carrier_tier) = match selected_path.as_ref().map(Path::remote_addr) {
            Some(TransportAddr::Ip(sock)) => {
                let network_path = if PathKind::classify_ip(sock.ip()) == PathKind::Tailscale {
                    NetworkPath::TailscaleDirect
                } else {
                    NetworkPath::DirectLan
                };
                (network_path, CarrierTier::IrohDirect)
            }
            Some(TransportAddr::Relay(url)) => (
                NetworkPath::TailscaleDerp {
                    region: format!("iroh-relay:{url}"),
                },
                CarrierTier::IrohRelay {
                    capped_recovery: capped,
                },
            ),
            Some(_) => (NetworkPath::Idle, CarrierTier::Idle),
            None if paths.is_empty() => (NetworkPath::Unavailable, CarrierTier::Unavailable),
            None => (NetworkPath::Idle, CarrierTier::Idle),
        };
        let metrics_path = selected_path.or_else(|| paths.iter().next());
        let metrics = metrics_path.map(|path| {
            let stats = path.stats();
            SelectedPathMetrics {
                rtt: stats.rtt,
                cwnd: stats.cwnd,
                congestion_events: stats.congestion_events,
                current_mtu: stats.current_mtu,
            }
        });
        (network_path, carrier_tier, metrics)
    }

    /// Companion [`CarrierTier`] for this sovereign `iroh` leg:
    /// - [`CarrierTier::IrohDirect`] while a direct (hole-punched) UDP IP path is selected;
    /// - [`CarrierTier::IrohRelay`] while traffic flows through the sovereign `iroh-relay`
    ///   (`capped_recovery = true` when relayed media is admitted under the clamped
    ///   `CappedRecovery` / `ExplicitLowRateFallback` budget);
    /// - [`CarrierTier::Unavailable`] when offline or no path exists.
    #[must_use]
    pub fn carrier_tier(&self) -> CarrierTier {
        let capped = self.inner.media_relay_policy.is_capped_recovery();
        match self.active_route_conn(capped) {
            Ok(conn) => {
                let paths = conn.paths();
                self.classify_path_snapshot(&paths, capped).1
            }
            Err((_, carrier_tier)) => carrier_tier,
        }
    }

    /// `true` while this leg is on the sovereign `iroh-relay` (HTTPS/TCP) under a clamped
    /// relay budget. Instantaneous leg state only: the session `RelayClampGovernor` is the
    /// ADR-006 authority for the `Relayed · Low-Bandwidth` pill (any relay, `5 s` lift hold).
    #[must_use]
    pub fn is_relayed_low_bandwidth(&self) -> bool {
        matches!(
            self.carrier_tier(),
            CarrierTier::IrohRelay {
                capped_recovery: true
            }
        )
    }

    /// Live snapshot of media/clipboard/grant gate counters.
    #[must_use]
    pub fn gate_stats(&self) -> SessionGateStats {
        self.inner.counters.snapshot()
    }

    /// Force or clear a simulated direct-path loss (e.g. relay-only state during failover
    /// or deterministic exit-gate testing) without closing the session.
    pub fn set_direct_path_lost(&self, lost: bool) {
        self.inner
            .path_gate
            .direct_path_lost_override
            .store(lost, Ordering::Release);
    }

    pub(crate) fn set_mobile_offline(&self, offline: bool) {
        self.inner
            .path_gate
            .mobile_offline
            .store(offline, Ordering::Release);
    }

    fn require_grant_verified(&self) -> Result<(), TransportError> {
        if !self.is_grant_verified() {
            self.inner
                .counters
                .pre_grant_rejections
                .fetch_add(1, Ordering::Relaxed);
            return Err(TransportError::Identity(
                "session grant not verified: pre-grant / 0-RTT traffic rejected".into(),
            ));
        }
        Ok(())
    }

    /// Send a media datagram with explicit direct-path gating per [`MediaRelayPolicy`].
    ///
    /// When `direct_lane_required` is true (relay-capable `VI` endpoints with
    /// [`MediaRelayPolicy::DirectOnlyPause`]), datagrams are sent **exclusively** on the sibling
    /// `RelayMode::Disabled` direct-only media connection with zero `conn.paths()` lookups and
    /// zero `Connection::clone()` per datagram (acquires a read guard on `direct_lane`).
    /// While the direct-only lane is still connecting (`Pending`) or after failure/closure
    /// (`Failed`), sends immediately return [`MediaDatagramOutcome::PausedNoDirectPath`] and
    /// never fall back onto the relay-capable primary connection.
    ///
    /// When no relay transport is configured, the primary connection itself is
    /// `RelayMode::Disabled`, so sending directly on primary is transport-enforced direct-only
    /// with zero `conn.paths()` calls.
    /// Exhausted relay credit returns `TransportError::Io` with `ErrorKind::WouldBlock`.
    pub fn send_media_datagram(
        &self,
        payload: Bytes,
    ) -> Result<MediaDatagramOutcome, TransportError> {
        self.require_grant_verified()?;

        // Strict direct-only lane mode: NEVER send on the relay-capable primary connection.
        // Zero `conn.paths()` lookups and zero `Connection::clone()` per datagram (acquires a
        // read guard on `direct_lane`).
        if self.inner.direct_lane_required {
            if self.inner.path_gate.is_overridden_offline_or_lost() {
                self.inner
                    .counters
                    .media_paused_no_direct_path
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(MediaDatagramOutcome::PausedNoDirectPath);
            }
            let (lane_gen, stable_id, send_res) = {
                let guard = self
                    .inner
                    .direct_lane
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.status != DirectLaneStatus::Active {
                    drop(guard);
                    self.inner
                        .counters
                        .media_paused_no_direct_path
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(MediaDatagramOutcome::PausedNoDirectPath);
                }
                if let Some(dconn) = guard.conn.as_ref() {
                    (
                        guard.generation,
                        dconn.stable_id(),
                        send_datagram_checked(dconn, payload),
                    )
                } else {
                    drop(guard);
                    self.inner
                        .counters
                        .media_paused_no_direct_path
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(MediaDatagramOutcome::PausedNoDirectPath);
                }
            };
            return match send_res {
                Ok(()) => {
                    self.inner
                        .counters
                        .media_direct_sent
                        .fetch_add(1, Ordering::Relaxed);
                    Ok(MediaDatagramOutcome::SentDirect)
                }
                Err(err) if matches!(err, TransportError::OversizedDatagram { .. }) => Err(err),
                Err(_) => {
                    self.mark_direct_media_lost_if_matches(lane_gen, stable_id);
                    self.inner
                        .counters
                        .media_paused_no_direct_path
                        .fetch_add(1, Ordering::Relaxed);
                    Ok(MediaDatagramOutcome::PausedNoDirectPath)
                }
            };
        }

        let direct = if self.inner.relay_configured {
            self.inner.path_gate.check_direct_fast(
                &self.inner.conn,
                &self.inner.counters,
                #[cfg(test)]
                &self.inner.paths_call_count,
            )
        } else {
            self.inner.path_gate.is_direct_allowed()
        };
        if direct {
            if let Err(err) = send_datagram_checked(&self.inner.conn, payload) {
                if !matches!(err, TransportError::OversizedDatagram { .. }) {
                    self.inner
                        .path_gate
                        .refresh_from_conn(&self.inner.conn, &self.inner.counters);
                }
                return Err(err);
            }
            self.inner
                .counters
                .media_direct_sent
                .fetch_add(1, Ordering::Relaxed);
            return Ok(MediaDatagramOutcome::SentDirect);
        }

        if self.inner.path_gate.mobile_offline.load(Ordering::Acquire) {
            self.inner
                .counters
                .media_paused_no_direct_path
                .fetch_add(1, Ordering::Relaxed);
            return Ok(MediaDatagramOutcome::PausedNoDirectPath);
        }

        match self.inner.media_relay_policy {
            MediaRelayPolicy::DirectOnlyPause => {
                self.inner
                    .counters
                    .media_paused_no_direct_path
                    .fetch_add(1, Ordering::Relaxed);
                Ok(MediaDatagramOutcome::PausedNoDirectPath)
            }
            MediaRelayPolicy::ExplicitLowRateFallback {
                max_bitrate_bps,
                max_fps,
            } => {
                if !self.inner.relay_configured {
                    self.inner
                        .counters
                        .media_paused_no_direct_path
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(MediaDatagramOutcome::PausedNoDirectPath);
                }
                self.inner
                    .low_rate_limiter
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .admit(Instant::now(), payload.len(), max_bitrate_bps, max_fps)?;
                send_datagram_checked(&self.inner.conn, payload)?;
                self.inner
                    .counters
                    .media_relay_low_rate_sent
                    .fetch_add(1, Ordering::Relaxed);
                Ok(MediaDatagramOutcome::SentRelayLowRate {
                    max_bitrate_bps,
                    max_fps,
                })
            }
        }
    }

    fn verify_clipboard_admission(&self) -> Result<PathId, TransportError> {
        self.require_grant_verified()?;
        self.inner
            .path_gate
            .refresh_from_conn(&self.inner.conn, &self.inner.counters);

        match self.inner.clipboard_relay_policy {
            ClipboardRelayPolicy::HardNoRelay => {
                if self.inner.relay_configured {
                    self.inner
                        .counters
                        .clipboard_blocked_no_direct_path
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(TransportError::Config(
                        "restricted clipboard refused under HardNoRelay policy: endpoint has relay transport attached; use a relay-disabled (IrohRelayConfig::Disabled) endpoint"
                            .into(),
                    ));
                }
                let Some(path_id) = self.inner.path_gate.selected_direct_path_id() else {
                    self.inner
                        .counters
                        .clipboard_blocked_no_direct_path
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(TransportError::Config(
                        "restricted clipboard refused under HardNoRelay policy: no active direct IP path"
                            .into(),
                    ));
                };
                Ok(path_id)
            }
            ClipboardRelayPolicy::SoftDirectSticky => {
                let Some(path_id) = self.inner.path_gate.selected_direct_path_id() else {
                    self.inner
                        .counters
                        .clipboard_blocked_no_direct_path
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(TransportError::Config(
                        "clipboard paused under SoftDirectSticky policy: no active direct IP path"
                            .into(),
                    ));
                };
                Ok(path_id)
            }
        }
    }

    /// Send a low-priority (`-10`) bulk clipboard transfer paced by `yielder`, enforcing
    /// [`ClipboardRelayPolicy`] before opening any stream or writing any bytes.
    pub async fn send_clipboard_bulk_paced(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
        yielder: &mut PerPathBulkYielder,
    ) -> Result<BulkTransferStats, TransportError> {
        let initial_direct_path = self.verify_clipboard_admission()?;
        let header = encode_bulk_header(offer_id, mime_type, data.len())?;
        let started = Instant::now();

        let stream = self
            .inner
            .conn
            .open_uni()
            .await
            .map_err(connection_error_to_transport)?;
        let mut guard = ResetOnDropSend::new(stream);
        let stream = &mut guard.stream;
        let watch_stream = &guard.watch;
        let _ = stream.set_priority(-10);

        stream
            .set_affinity(StreamAffinity::Sticky(initial_direct_path))
            .map_err(|e| TransportError::Write(StreamWriteFailure::new(e.to_string())))?;

        // Poll the path watcher alongside writes and the final acknowledgement.
        // Because `watch` lives inside `ResetOnDropSend`, Drop blocks and resets
        // the stream before any SendStream clone can run its implicit `finish()`.
        let path_lost = async {
            let mut current = initial_direct_path;
            let mut watcher = self.inner.conn.paths_stream();
            while let Some(paths) = watcher.wait_closed(current).await {
                let Some(next) = paths.iter().find(|p| p.is_ip()) else {
                    break;
                };
                if !self.has_active_direct_path() {
                    break;
                }
                current = next.id();
                if watch_stream
                    .set_affinity(StreamAffinity::Sticky(current))
                    .is_err()
                {
                    // Let the writer translate a concurrent peer stop.
                    std::future::pending::<()>().await;
                }
            }
        };
        let send = async {
            stream.write_all(&header).await.map_err(bulk_write_error)?;

            let mut transfer = BulkTransferStats::default();
            let mut offset = 0usize;
            while offset < data.len() {
                if !self.has_active_direct_path() {
                    self.inner
                        .counters
                        .clipboard_blocked_no_direct_path
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(TransportError::BulkCancelled);
                }

                let decision = yielder.decide_next_chunk(
                    yielder.now_us(),
                    &self.stats(),
                    self.datagram_send_buffer_space(),
                    None,
                );
                if !decision.yield_delay.is_zero() {
                    tokio::time::sleep(decision.yield_delay).await;
                }
                let end = offset
                    .saturating_add(decision.chunk_bytes.max(1))
                    .min(data.len());
                let chunk = &data[offset..end];
                stream.write_all(chunk).await.map_err(bulk_write_error)?;
                yielder.record_chunk_sent(chunk.len(), &decision);
                transfer.record_chunk(chunk.len(), &decision);
                #[cfg(test)]
                if offset == 0 {
                    let pause = self.inner.bulk_pause.lock().unwrap().take();
                    if let Some(pause) = pause {
                        pause.notified().await;
                    }
                }
                offset = end;
            }

            stream
                .finish()
                .map_err(|e| TransportError::Config(e.to_string()))?;
            match stream.stopped().await {
                Ok(None) => {}
                Ok(Some(code)) if code.into_inner() == u64::from(BULK_POLICY_CANCEL_CODE) => {
                    return Err(TransportError::BulkCancelled);
                }
                Ok(Some(code)) => {
                    return Err(TransportError::Write(StreamWriteFailure::new(format!(
                        "bulk stream stopped by peer (code {code})"
                    ))));
                }
                Err(iroh::endpoint::StoppedError::ConnectionLost(e)) => {
                    return Err(connection_error_to_transport(e));
                }
                Err(e) => {
                    return Err(TransportError::Write(StreamWriteFailure::new(
                        e.to_string(),
                    )));
                }
            }
            Ok(transfer)
        };
        let mut transfer = tokio::select! {
            result = send => result?,
            () = path_lost => {
                if let Some(error) = self.inner.conn.close_reason() {
                    return Err(connection_error_to_transport(error));
                }
                self.inner.counters.clipboard_blocked_no_direct_path.fetch_add(1, Ordering::Relaxed);
                return Err(TransportError::BulkCancelled);
            }
        };
        guard.complete();
        transfer.duration_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.inner
            .counters
            .clipboard_direct_transfers
            .fetch_add(1, Ordering::Relaxed);
        Ok(transfer)
    }
}

/// Pending acknowledgement half of an accepted [`IrohSession::accept_commit_request`].
pub struct IrohCommitResponder {
    send: iroh::endpoint::SendStream,
}

impl std::fmt::Debug for IrohCommitResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohCommitResponder")
            .finish_non_exhaustive()
    }
}

impl IrohCommitResponder {
    /// Reliably deliver `ack` to the dialer and finish the commit stream.
    pub async fn acknowledge(mut self, ack: [u8; 4]) -> Result<(), TransportError> {
        let _ = self.send.set_priority(20);
        self.send
            .write_all(&ack)
            .await
            .map_err(|e| TransportError::Write(StreamWriteFailure::new(e.to_string())))?;
        self.send
            .finish()
            .map_err(|e| TransportError::Config(e.to_string()))
    }
}

impl TransportSession for IrohSession {
    fn remote_addr(&self) -> SocketAddr {
        let active_conn = self
            .active_media_conn()
            .unwrap_or_else(|| self.inner.conn.clone());
        let paths = active_conn.paths();
        for path in paths.iter() {
            if path.is_selected()
                && let TransportAddr::Ip(addr) = path.remote_addr()
            {
                return *addr;
            }
        }
        for path in paths.iter() {
            if let TransportAddr::Ip(addr) = path.remote_addr() {
                return *addr;
            }
        }
        self.inner
            .path_gate
            .last_direct_socket_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    fn rtt(&self) -> Duration {
        let Some(conn) = self.active_media_conn() else {
            return Duration::ZERO;
        };
        let paths = conn.paths();
        paths
            .iter()
            .find(|p| p.is_selected())
            .or_else(|| paths.iter().next())
            .map_or(Duration::ZERO, |p| p.rtt())
    }

    fn max_datagram_size(&self) -> Option<usize> {
        self.active_media_conn()?.max_datagram_size()
    }

    fn datagram_send_buffer_space(&self) -> usize {
        let Some(conn) = self.active_media_conn() else {
            return 0;
        };
        let space = conn.datagram_send_buffer_space();
        // Let the frame sender wait for relay credit before it hands us a slice.
        if let MediaRelayPolicy::ExplicitLowRateFallback {
            max_bitrate_bps,
            max_fps,
        } = self.inner.media_relay_policy
            && self.inner.role == SessionRole::Media
            && self.inner.relay_configured
            && !self.inner.path_gate.mobile_offline.load(Ordering::Acquire)
            && !self.has_active_direct_path()
        {
            let mut limiter = self
                .inner
                .low_rate_limiter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return space.min(limiter.available(Instant::now(), max_bitrate_bps, max_fps));
        }
        space
    }

    fn stats(&self) -> TransportStats {
        let capped = self.inner.media_relay_policy.is_capped_recovery();
        let Some(conn) = self.active_media_conn() else {
            let (network_path, carrier_tier) = self
                .route_override(capped)
                .unwrap_or_else(|| self.relay_or_unavailable_route(capped));
            return TransportStats {
                path: TransportPathStats::default(),
                udp_tx: TransportUdpStats::default(),
                udp_rx: TransportUdpStats::default(),
                network_path,
                carrier_tier,
            };
        };
        let raw = conn.stats();
        // Single `conn.paths()` snapshot drives path metrics AND both route classifiers.
        let paths = conn.paths();
        let (mut network_path, mut carrier_tier, metrics) =
            self.classify_path_snapshot(&paths, capped);
        if let Some((override_path, override_tier)) = self.route_override(capped) {
            network_path = override_path;
            carrier_tier = override_tier;
        }

        let path_stats = match metrics {
            Some(ps) => TransportPathStats {
                rtt: ps.rtt,
                cwnd: ps.cwnd,
                congestion_events: ps.congestion_events,
                lost_packets: raw.lost_packets,
                lost_bytes: raw.lost_bytes,
                sent_packets: raw.sent_packets,
                current_mtu: ps.current_mtu,
            },
            None => TransportPathStats {
                lost_packets: raw.lost_packets,
                lost_bytes: raw.lost_bytes,
                sent_packets: raw.sent_packets,
                ..TransportPathStats::default()
            },
        };

        TransportStats {
            path: path_stats,
            udp_tx: TransportUdpStats {
                datagrams: raw.udp_tx.datagrams,
                bytes: raw.udp_tx.bytes,
            },
            udp_rx: TransportUdpStats {
                datagrams: raw.udp_rx.datagrams,
                bytes: raw.udp_rx.bytes,
            },
            network_path,
            carrier_tier,
        }
    }

    fn network_path(&self) -> NetworkPath {
        let capped = self.inner.media_relay_policy.is_capped_recovery();
        match self.active_route_conn(capped) {
            Ok(conn) => {
                let paths = conn.paths();
                self.classify_path_snapshot(&paths, capped).0
            }
            Err((network_path, _)) => network_path,
        }
    }

    fn is_relayed(&self) -> bool {
        if self.inner.path_gate.mobile_offline.load(Ordering::Acquire) {
            return false;
        }
        if self
            .inner
            .path_gate
            .direct_path_lost_override
            .load(Ordering::Acquire)
        {
            return self.inner.relay_configured;
        }
        if self.inner.direct_lane_required {
            let state = self
                .inner
                .direct_lane
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.status == DirectLaneStatus::Active
                && let Some(conn) = state.conn.as_ref()
            {
                return conn
                    .paths()
                    .iter()
                    .find(|p| p.is_selected())
                    .is_some_and(|selected| {
                        matches!(selected.remote_addr(), TransportAddr::Relay(_))
                    });
            }
            return self.inner.relay_configured;
        }
        self.inner
            .conn
            .paths()
            .iter()
            .find(|p| p.is_selected())
            .is_some_and(|selected| matches!(selected.remote_addr(), TransportAddr::Relay(_)))
    }

    fn send_raw_datagram(&self, payload: Bytes) -> Result<(), TransportError> {
        match self.inner.role {
            SessionRole::Media => self.send_media_datagram(payload).map(|_| ()),
            SessionRole::Input => {
                self.require_grant_verified()?;
                send_datagram_checked(&self.inner.conn, payload)
            }
        }
    }

    fn recv_raw_datagram(&self) -> impl Future<Output = Result<Bytes, TransportError>> + Send {
        let this = self.clone();
        async move {
            this.require_grant_verified()?;
            if !this.inner.direct_lane_required {
                return this
                    .inner
                    .conn
                    .read_datagram()
                    .await
                    .map_err(connection_error_to_transport);
            }
            loop {
                // Enable notify BEFORE reading the slot so lane-change wakeups are never missed.
                let notified = this.inner.direct_media_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let (lane_gen, status, dconn_opt) = this.direct_lane_snapshot();
                if status == DirectLaneStatus::Active
                    && let Some(dconn) = dconn_opt
                {
                    let stable_id = dconn.stable_id();
                    tokio::select! {
                        () = &mut notified => continue,
                        res = dconn.read_datagram() => match res {
                            Ok(bytes) => return Ok(bytes),
                            Err(_) => {
                                // Only mark lost if this exact generation/connection is still current.
                                this.mark_direct_media_lost_if_matches(lane_gen, stable_id);
                                continue;
                            }
                        },
                        _ = this.inner.conn.closed() => {
                            let err = this
                                .inner
                                .conn
                                .close_reason()
                                .unwrap_or(ConnectionError::LocallyClosed);
                            return Err(connection_error_to_transport(err));
                        }
                    }
                } else {
                    tokio::select! {
                        () = &mut notified => continue,
                        _ = this.inner.conn.closed() => {
                            let err = this
                                .inner
                                .conn
                                .close_reason()
                                .unwrap_or(ConnectionError::LocallyClosed);
                            return Err(connection_error_to_transport(err));
                        }
                    }
                }
            }
        }
    }

    fn send_input_datagram(&self, event: &InputEvent) -> Result<(), TransportError> {
        self.require_grant_verified()?;
        let mut buf = [0u8; INPUT_EVENT_WIRE_LEN];
        event.encode(&mut buf);
        send_datagram_checked(&self.inner.conn, Bytes::copy_from_slice(&buf))
    }

    fn recv_input_datagram(
        &self,
    ) -> impl Future<Output = Result<InputEvent, TransportError>> + Send {
        let this = self.clone();
        async move {
            this.require_grant_verified()?;
            let bytes = this
                .inner
                .conn
                .read_datagram()
                .await
                .map_err(connection_error_to_transport)?;
            InputEvent::decode(&bytes).ok_or(TransportError::InvalidDatagram)
        }
    }

    async fn send_control(&self, msg: &ControlMessage) -> Result<(), TransportError> {
        self.require_grant_verified()?;
        let mut stream = self
            .inner
            .conn
            .open_uni()
            .await
            .map_err(connection_error_to_transport)?;
        let _ = stream.set_priority(10);
        let payload = msg.to_bytes()?;
        stream
            .write_all(&payload)
            .await
            .map_err(|e| TransportError::Write(StreamWriteFailure::new(e.to_string())))?;
        stream
            .finish()
            .map_err(|e| TransportError::Config(e.to_string()))?;
        Ok(())
    }

    fn recv_control(&self) -> impl Future<Output = Result<ControlMessage, TransportError>> + Send {
        let this = self.clone();
        async move {
            this.require_grant_verified()?;
            let mut stream = this
                .inner
                .conn
                .accept_uni()
                .await
                .map_err(connection_error_to_transport)?;
            if stream.is_0rtt() {
                this.inner
                    .counters
                    .zero_rtt_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err(TransportError::Identity(
                    "0-RTT early data rejected on control stream".into(),
                ));
            }
            let payload = stream
                .read_to_end(256 * 1024)
                .await
                .map_err(|e| TransportError::Read(StreamReadFailure::new(e.to_string())))?;
            Ok(ControlMessage::from_bytes(&payload)?)
        }
    }

    async fn send_clipboard_bulk(
        &self,
        offer_id: u64,
        mime_type: &str,
        data: &[u8],
    ) -> Result<(), TransportError> {
        let mut yielder = PerPathBulkYielder::new(BulkYieldPolicy::default());
        self.send_clipboard_bulk_paced(offer_id, mime_type, data, &mut yielder)
            .await
            .map(|_| ())
    }

    fn send_clipboard_bulk_paced<'a>(
        &'a self,
        offer_id: u64,
        mime_type: &'a str,
        data: &'a [u8],
        yielder: &'a mut PerPathBulkYielder,
    ) -> impl Future<Output = Result<BulkTransferStats, TransportError>> + Send + 'a {
        IrohSession::send_clipboard_bulk_paced(self, offer_id, mime_type, data, yielder)
    }

    fn recv_clipboard_bulk(
        &self,
    ) -> impl Future<Output = Result<(u64, String, Vec<u8>), TransportError>> + Send {
        let this = self.clone();
        async move {
            this.require_grant_verified()?;
            let stream = this
                .inner
                .conn
                .accept_uni()
                .await
                .map_err(connection_error_to_transport)?;
            let mut guard = StopOnDropRecv {
                stream,
                armed: true,
            };
            let stream = &mut guard.stream;
            if stream.is_0rtt() {
                this.inner
                    .counters
                    .zero_rtt_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err(TransportError::Identity(
                    "0-RTT early data rejected on clipboard bulk stream".into(),
                ));
            }
            let (offer_id, mime, data_len) = read_bulk_header(stream).await?;
            #[cfg(test)]
            this.inner.bulk_header_received.notify_one();
            let mut data = vec![0u8; data_len];
            read_bulk_exact(stream, &mut data).await?;
            if stream
                .read(&mut [0])
                .await
                .map_err(bulk_read_error)?
                .is_some()
            {
                return Err(TransportError::Config("trailing clipboard bytes".into()));
            }
            guard.armed = false;
            Ok((offer_id, mime, data))
        }
    }

    fn close(&self) {
        self.close_with_reason(plugged_in_transport::APP_CLOSE_NORMAL, b"bye");
    }

    fn closed(&self) -> impl Future<Output = ()> + Send {
        let conn = self.inner.conn.clone();
        async move {
            let _ = conn.closed().await;
        }
    }

    fn is_closed(&self) -> bool {
        self.inner.conn.close_reason().is_some()
    }
}

pub(crate) fn connection_error_to_transport(err: ConnectionError) -> TransportError {
    let rebind_candidate = matches!(
        err,
        ConnectionError::TimedOut | ConnectionError::Reset | ConnectionError::LocallyClosed
    );
    TransportError::Connection(ConnectionFailure::new(err.to_string(), rebind_candidate))
}

fn send_datagram_checked(conn: &Connection, payload: Bytes) -> Result<(), TransportError> {
    let attempted = payload.len();
    conn.send_datagram(payload).map_err(|err| match err {
        SendDatagramError::TooLarge => TransportError::OversizedDatagram {
            attempted,
            max_allowed: conn.max_datagram_size(),
        },
        SendDatagramError::ConnectionLost(conn_err) => connection_error_to_transport(conn_err),
        other => TransportError::Datagram(DatagramSendFailure::new(other.to_string())),
    })
}

/// `[offer_id: u64 LE][mime_len: u32 LE][mime][data_len: u32 LE]`.
fn encode_bulk_header(
    offer_id: u64,
    mime_type: &str,
    data_len: usize,
) -> Result<Vec<u8>, TransportError> {
    let mime_bytes = mime_type.as_bytes();
    let mime_len = u32::try_from(mime_bytes.len())
        .map_err(|_| TransportError::Config("clipboard mime_type exceeds u32".into()))?;
    let data_len = u32::try_from(data_len)
        .map_err(|_| TransportError::Config("clipboard payload exceeds u32 length".into()))?;
    let mut header = Vec::with_capacity(16 + mime_bytes.len());
    header.extend_from_slice(&offer_id.to_le_bytes());
    header.extend_from_slice(&mime_len.to_le_bytes());
    header.extend_from_slice(mime_bytes);
    header.extend_from_slice(&data_len.to_le_bytes());
    Ok(header)
}

async fn read_bulk_header(stream: &mut RecvStream) -> Result<(u64, String, usize), TransportError> {
    let mut head = [0u8; 12];
    read_bulk_exact(stream, &mut head).await?;
    let mut offer_bytes = [0u8; 8];
    offer_bytes.copy_from_slice(&head[0..8]);
    let mut mime_len_bytes = [0u8; 4];
    mime_len_bytes.copy_from_slice(&head[8..12]);
    let offer_id = u64::from_le_bytes(offer_bytes);
    let mime_len = u32::from_le_bytes(mime_len_bytes) as usize;
    if mime_len > MAX_CLIPBOARD_MIME_BYTES {
        return Err(TransportError::Config("clipboard mime_type > 256B".into()));
    }
    let mut mime_buf = vec![0u8; mime_len];
    read_bulk_exact(stream, &mut mime_buf).await?;
    let mime = String::from_utf8(mime_buf)
        .map_err(|e| TransportError::Config(format!("invalid clipboard mime utf8: {e}")))?;
    let mut len_buf = [0u8; 4];
    read_bulk_exact(stream, &mut len_buf).await?;
    let data_len = u32::from_le_bytes(len_buf) as usize;
    if data_len > MAX_CLIPBOARD_BYTES {
        return Err(TransportError::Config(
            "clipboard payload exceeds 32 MiB cap".into(),
        ));
    }
    Ok((offer_id, mime, data_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn connected_loopback_pair() -> (
        crate::IrohEndpoint,
        crate::IrohEndpoint,
        IrohSession,
        IrohSession,
    ) {
        use crate::{IrohEndpoint, IrohEndpointConfig};
        use plugged_in_transport::TransportEndpoint;

        let config = || {
            IrohEndpointConfig::new(SessionRole::Input)
                .with_bind_addrs(vec![SocketAddr::from(([127, 0, 0, 1], 0))])
        };
        let client = IrohEndpoint::bind(config()).await.unwrap();
        let server = IrohEndpoint::bind(config()).await.unwrap();
        let addrs = server.bound_sockets();
        let (tx, rx) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                client.connect_peer(server.endpoint_id(), &addrs, None),
                server.accept(),
            )
        })
        .await
        .expect("loopback connect timed out")
        .unwrap();
        let rx = rx.unwrap();
        let token = "0123456789abcdef0123456789abcdef";
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                tx.exchange_post_handshake_grant(token, 100, 160),
                rx.verify_post_handshake_grant(token, Some(client.endpoint_id()), 100),
            )
        })
        .await
        .expect("loopback grant timed out")
        .unwrap();
        (client, server, tx, rx)
    }

    #[tokio::test]
    async fn bulk_drop_resets_or_stops_only_the_current_stream() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (_client, _server, tx, rx) = connected_loopback_pair().await;

            let payload = vec![7; 1024 * 1024];
            for action in ["sender", "receiver", "path"] {
                let resume = Arc::new(tokio::sync::Notify::new());
                *tx.inner.bulk_pause.lock().unwrap() = Some(resume.clone());
                let mut send = Box::pin(tx.send_clipboard_bulk(1, "text/plain", &payload));
                let mut recv = Box::pin(rx.recv_clipboard_bulk());
                tokio::select! {
                    result = &mut send => panic!("premature send: {result:?}"),
                    result = &mut recv => panic!("premature receive: {result:?}"),
                    () = rx.inner.bulk_header_received.notified() => {}
                }
                match action {
                    "sender" => {
                        drop(send);
                        assert!(matches!(recv.await, Err(TransportError::BulkCancelled)));
                    }
                    "receiver" => {
                        drop(recv);
                        resume.notify_one();
                        assert!(matches!(send.await, Err(TransportError::BulkCancelled)));
                    }
                    _ => {
                        tx.set_direct_path_lost(true);
                        resume.notify_one();
                        assert!(matches!(send.await, Err(TransportError::BulkCancelled)));
                        assert!(matches!(recv.await, Err(TransportError::BulkCancelled)));
                        tx.set_direct_path_lost(false);
                    }
                }
            }
            let (_, received) = tokio::try_join!(
                tx.send_clipboard_bulk(2, "text/plain", b"next"),
                rx.recv_clipboard_bulk(),
            )
            .unwrap();
            assert_eq!(received, (2, "text/plain".to_owned(), b"next".to_vec()));
        })
        .await
        .expect("bulk cancellation stalled");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bulk_sender_drop_under_multithread_always_resets_with_bulk_cancelled() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (_client, _server, tx, rx) = connected_loopback_pair().await;
            let payload = vec![0xA5u8; 512 * 1024];
            for iter in 0..64u64 {
                let pause = Arc::new(tokio::sync::Notify::new());
                *tx.inner.bulk_pause.lock().unwrap() = Some(Arc::clone(&pause));
                let recv = tokio::spawn({
                    let rx = rx.clone();
                    async move { rx.recv_clipboard_bulk().await }
                });
                let send = tokio::spawn({
                    let tx = tx.clone();
                    let payload = payload.clone();
                    async move { tx.send_clipboard_bulk(iter, "text/plain", &payload).await }
                });
                rx.inner.bulk_header_received.notified().await;
                send.abort();
                let _ = send.await;
                let res = recv.await.expect("receiver task panicked");
                assert!(
                    matches!(res, Err(TransportError::BulkCancelled)),
                    "iter {iter}: expected BulkCancelled, got {res:?}"
                );
            }
            let (_, received) = tokio::try_join!(
                tx.send_clipboard_bulk(999, "text/plain", b"after-stress"),
                rx.recv_clipboard_bulk(),
            )
            .unwrap();
            assert_eq!(
                received,
                (999, "text/plain".to_owned(), b"after-stress".to_vec())
            );
        })
        .await
        .expect("multithread bulk cancellation stress stalled");
    }

    const BITRATE: u32 = 1_500_000;
    const FPS: u8 = 30;

    fn assert_would_block(result: Result<(), TransportError>) {
        assert!(
            matches!(result, Err(TransportError::Io(err)) if err.kind() == std::io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn relay_idr_recovers_in_milliseconds_without_a_second_boundary_reset() {
        let mut limiter = LowRateLimiter::default();
        let start = limiter.last_refill;
        let idr = start + Duration::from_millis(990);
        for _ in 0..48 {
            limiter.admit(idr, 1024, BITRATE, FPS).unwrap();
        }
        assert_would_block(limiter.admit(idr, 1024, BITRATE, FPS));
        assert_would_block(limiter.admit(idr + Duration::from_millis(5), 1024, BITRATE, FPS));
        limiter
            .admit(idr + Duration::from_millis(6), 1024, BITRATE, FPS)
            .unwrap();
        // Just 1875 bytes have refilled across the old window boundary.
        let boundary = start + Duration::from_secs(1);
        assert_eq!(limiter.available(boundary, BITRATE, FPS), 851);
        assert_would_block(limiter.admit(boundary, 852, BITRATE, FPS));
        limiter.admit(boundary, 851, BITRATE, FPS).unwrap();
        assert_eq!(
            limiter.available(start + Duration::from_secs(60), BITRATE, FPS),
            48 * 1024
        );
    }

    #[test]
    fn saturated_relay_stays_within_burst_plus_sustained_rate() {
        // Large slices exhaust bytes first. Tiny slices exhaust datagrams first.
        for (size, burst, rate) in [(1024usize, 48 * 1024, 187_500), (1, 60, 240)] {
            let mut limiter = LowRateLimiter::default();
            let start = limiter.last_refill;
            let mut sent = 0;
            for ms in 0..=4000 {
                let now = start + Duration::from_millis(ms);
                loop {
                    match limiter.admit(now, size, BITRATE, FPS) {
                        Ok(()) => sent += size,
                        denial => {
                            assert_would_block(denial);
                            break;
                        }
                    }
                }
                let budget = burst + rate * ms as usize / 1000;
                assert!(sent <= budget && budget - sent < size);
            }
        }
    }

    #[test]
    fn denied_slices_do_not_consume_datagram_credit() {
        let mut limiter = LowRateLimiter::default();
        let now = limiter.last_refill;
        for _ in 0..60 {
            assert_would_block(limiter.admit(now, 49 * 1024, BITRATE, FPS));
            limiter.admit(now, 1, BITRATE, FPS).unwrap();
        }
        assert_eq!(limiter.available(now, BITRATE, FPS), 0);
        assert_would_block(limiter.admit(now + Duration::from_millis(4), 1, BITRATE, FPS));
        limiter
            .admit(now + Duration::from_millis(5), 1, BITRATE, FPS)
            .unwrap();
    }

    #[tokio::test]
    async fn send_media_datagram_uses_atomic_path_gate_and_respects_overrides() {
        let (_client, _server, tx, rx) = connected_loopback_pair().await;

        // Initial path state is synced in `from_connection`, so the atomic fast path sends direct.
        assert!(tx.inner.path_gate.is_direct_allowed());
        let sent = tx
            .send_media_datagram(Bytes::from_static(b"slice-1"))
            .unwrap();
        assert_eq!(sent, MediaDatagramOutcome::SentDirect);
        let received = rx.recv_raw_datagram().await.unwrap();
        assert_eq!(received.as_ref(), b"slice-1");

        // `set_direct_path_lost(true)` immediately gates the atomic fast path.
        tx.set_direct_path_lost(true);
        assert!(!tx.inner.path_gate.is_direct_allowed());
        assert_eq!(
            tx.send_media_datagram(Bytes::from_static(b"slice-lost"))
                .unwrap(),
            MediaDatagramOutcome::PausedNoDirectPath
        );
        tx.set_direct_path_lost(false);
        assert!(tx.inner.path_gate.is_direct_allowed());

        // `set_mobile_offline(true)` immediately gates the atomic fast path.
        tx.set_mobile_offline(true);
        assert!(!tx.inner.path_gate.is_direct_allowed());
        assert_eq!(
            tx.send_media_datagram(Bytes::from_static(b"slice-offline"))
                .unwrap(),
            MediaDatagramOutcome::PausedNoDirectPath
        );
        tx.set_mobile_offline(false);
        assert!(tx.inner.path_gate.is_direct_allowed());

        let resumed = tx
            .send_media_datagram(Bytes::from_static(b"slice-2"))
            .unwrap();
        assert_eq!(resumed, MediaDatagramOutcome::SentDirect);
        let received = rx.recv_raw_datagram().await.unwrap();
        assert_eq!(received.as_ref(), b"slice-2");

        let stats = tx.gate_stats();
        assert_eq!(stats.media_direct_sent, 2);
        assert_eq!(stats.media_paused_no_direct_path, 2);
    }

    #[test]
    fn path_gate_fast_check_skips_refresh_in_steady_state_and_enforces_transitions() {
        let gate = PathGateState::new(false);
        let counters = GateCounters::default();
        let addr_a: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:40002".parse().unwrap();

        // Initial transition None -> Some(1) invokes refresh and flips direct allowed to true.
        let mut refreshes = 0u32;
        let allowed = gate.check_direct_snapshot_fast(Some(PathId::from(1u32)), || {
            refreshes += 1;
            gate.apply_snapshot_locked(Some(PathId::from(1u32)), Some(addr_a), &counters)
        });
        assert!(allowed);
        assert_eq!(refreshes, 1);
        assert_eq!(counters.snapshot().direct_path_transitions, 1);
        assert_eq!(gate.selected_direct_path_id(), Some(PathId::from(1u32)));

        // Steady-state packets on the same selected direct path take the lock-free fast path.
        for _ in 0..8 {
            let steady = gate.check_direct_snapshot_fast(Some(PathId::from(1u32)), || {
                panic!("steady-state direct path must not trigger refresh/locks")
            });
            assert!(steady);
        }
        assert_eq!(refreshes, 1);

        // Direct-to-relay failover (snapshot reports None while atomic state is still stale true)
        // must immediately return false and update cached state.
        let failover = gate.check_direct_snapshot_fast(None, || {
            refreshes += 1;
            gate.apply_snapshot_locked(None, None, &counters)
        });
        assert!(!failover);
        assert!(!gate.is_direct_allowed());
        assert_eq!(refreshes, 2);
        assert_eq!(counters.snapshot().direct_path_transitions, 2);

        // Steady-state relay path skips refresh too.
        assert!(!gate.check_direct_snapshot_fast(None, || {
            panic!("steady-state relay path must not trigger refresh/locks")
        }));

        // Recovery (snapshot reports Some(2) while atomic state is still stale false)
        // immediately returns true and records the new path ID.
        let recovered = gate.check_direct_snapshot_fast(Some(PathId::from(2u32)), || {
            refreshes += 1;
            gate.apply_snapshot_locked(Some(PathId::from(2u32)), Some(addr_b), &counters)
        });
        assert!(recovered);
        assert_eq!(refreshes, 3);
        assert_eq!(counters.snapshot().direct_path_transitions, 3);
        assert_eq!(gate.selected_direct_path_id(), Some(PathId::from(2u32)));

        // Direct-to-direct path migration (PathId 2 -> 3) triggers refresh to update cached ID
        // without incrementing `direct_path_transitions`.
        let migrated = gate.check_direct_snapshot_fast(Some(PathId::from(3u32)), || {
            refreshes += 1;
            gate.apply_snapshot_locked(Some(PathId::from(3u32)), Some(addr_b), &counters)
        });
        assert!(migrated);
        assert_eq!(refreshes, 4);
        assert_eq!(counters.snapshot().direct_path_transitions, 3);
        assert_eq!(gate.selected_direct_path_id(), Some(PathId::from(3u32)));

        // Offline/lost overrides immediately reject without invoking refresh.
        gate.direct_path_lost_override
            .store(true, Ordering::Release);
        assert!(
            !gate.check_direct_snapshot_fast(Some(PathId::from(3u32)), || {
                panic!("lost override must short-circuit before refresh")
            })
        );
        gate.direct_path_lost_override
            .store(false, Ordering::Release);
        gate.mobile_offline.store(true, Ordering::Release);
        assert!(
            !gate.check_direct_snapshot_fast(Some(PathId::from(3u32)), || {
                panic!("mobile offline must short-circuit before refresh")
            })
        );
    }

    #[tokio::test]
    async fn relay_configured_session_recovers_synchronously_from_stale_false_gate() {
        let (_client, _server, tx, rx) = connected_loopback_pair().await;
        // Build a view of the same connection with `relay_configured = true` (non-direct-lane
        // mode) and simulate a lagging path watcher whose cached state is stale `false`.
        let relay_inner = Arc::new(SessionInner {
            #[cfg(test)]
            bulk_pause: Mutex::default(),
            #[cfg(test)]
            bulk_header_received: tokio::sync::Notify::new(),
            #[cfg(test)]
            paths_call_count: AtomicU64::new(0),
            conn: tx.inner.conn.clone(),
            local_id: tx.inner.local_id,
            role: SessionRole::Media,
            relay_configured: true,
            media_relay_policy: MediaRelayPolicy::DirectOnlyPause,
            clipboard_relay_policy: tx.inner.clipboard_relay_policy,
            direct_lane_required: false,
            direct_media_hub: None,
            direct_lane: std::sync::RwLock::new(DirectLaneState::new(false)),
            direct_media_notify: tokio::sync::Notify::new(),
            grant_verified: AtomicBool::new(true),
            verified_grant: Mutex::new(None),
            path_gate: Arc::new(PathGateState::new(false)),
            counters: Arc::new(GateCounters::default()),
            low_rate_limiter: Mutex::new(LowRateLimiter::default()),
        });
        let relay_session = IrohSession { inner: relay_inner };
        assert!(!relay_session.inner.path_gate.is_direct_allowed());

        // Sending on a non-direct-lane relay-configured session must synchronously inspect
        // `conn.paths()`, recover from stale `false`, and deliver directly.
        let outcome = relay_session
            .send_media_datagram(Bytes::from_static(b"sync-recover"))
            .unwrap();
        assert_eq!(outcome, MediaDatagramOutcome::SentDirect);
        assert!(relay_session.inner.path_gate.is_direct_allowed());
        let received = rx.recv_raw_datagram().await.unwrap();
        assert_eq!(received.as_ref(), b"sync-recover");
    }

    async fn connected_relay_media_pair() -> (
        crate::IrohEndpoint,
        crate::IrohEndpoint,
        IrohSession,
        IrohSession,
    ) {
        use crate::{IrohEndpoint, IrohEndpointConfig, IrohRelayConfig};
        use plugged_in_transport::TransportEndpoint;

        // Sovereign loopback relay URL (never contacted in direct loopback tests; enables
        // relay-capable `DirectOnlyPause` direct-media-lane binding).
        let relay = IrohRelayConfig::Custom(vec!["http://127.0.0.1:49999".into()]);
        let config = || {
            IrohEndpointConfig::new(SessionRole::Media)
                .with_bind_addrs(vec![SocketAddr::from(([127, 0, 0, 1], 0))])
                .with_relay_config(relay.clone())
                .with_media_relay_policy(MediaRelayPolicy::DirectOnlyPause)
        };
        let client = IrohEndpoint::bind(config()).await.unwrap();
        let server = IrohEndpoint::bind(config()).await.unwrap();
        let addrs = server.bound_sockets();
        let (tx, rx) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                client.connect_peer(server.endpoint_id(), &addrs, None),
                server.accept(),
            )
        })
        .await
        .expect("relay media connect timed out")
        .unwrap();
        let rx = rx.unwrap();
        let token = "0123456789abcdef0123456789abcdef";
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                tx.exchange_post_handshake_grant(token, 100, 160),
                rx.verify_post_handshake_grant(token, Some(client.endpoint_id()), 100),
            )
        })
        .await
        .expect("relay media grant timed out")
        .unwrap();
        assert!(
            tx.wait_direct_media_lane(Duration::from_secs(3)).await,
            "client direct-only media lane must establish"
        );
        assert!(
            rx.wait_direct_media_lane(Duration::from_secs(3)).await,
            "server direct-only media lane must establish"
        );
        (client, server, tx, rx)
    }

    #[tokio::test]
    async fn direct_only_pause_startup_pauses_before_lane_ready_and_never_uses_primary() {
        use crate::{IrohEndpoint, IrohEndpointConfig, IrohRelayConfig};
        use plugged_in_transport::TransportEndpoint;

        let relay = IrohRelayConfig::Custom(vec!["http://127.0.0.1:49999".into()]);
        let config = || {
            IrohEndpointConfig::new(SessionRole::Media)
                .with_bind_addrs(vec![SocketAddr::from(([127, 0, 0, 1], 0))])
                .with_relay_config(relay.clone())
                .with_media_relay_policy(MediaRelayPolicy::DirectOnlyPause)
        };
        let client = IrohEndpoint::bind(config()).await.unwrap();
        let server = IrohEndpoint::bind(config()).await.unwrap();
        let addrs = server.bound_sockets();
        let (tx, rx) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                client.connect_peer(server.endpoint_id(), &addrs, None),
                server.accept(),
            )
        })
        .await
        .expect("connect timeout")
        .unwrap();
        let rx = rx.unwrap();

        // Mark grant verified directly WITHOUT exchanging a direct-media offer so the lane
        // stays strictly `Pending` while the primary connection is already live on loopback IP.
        tx.inner.grant_verified.store(true, Ordering::Release);
        rx.inner.grant_verified.store(true, Ordering::Release);
        assert!(tx.inner.direct_lane_required);
        assert!(!tx.is_direct_media_lane_active());
        assert!(!tx.has_active_direct_path());

        // MTU / send-buffer credit / RTT must not report primary while paused in direct-lane mode.
        assert_eq!(tx.max_datagram_size(), None);
        assert_eq!(tx.datagram_send_buffer_space(), 0);
        assert_eq!(tx.rtt(), Duration::ZERO);

        // Sending while `Pending` must immediately return `PausedNoDirectPath` and send 0 bytes.
        for _ in 0..16 {
            assert_eq!(
                tx.send_media_datagram(Bytes::from_static(b"startup-must-not-leak"))
                    .unwrap(),
                MediaDatagramOutcome::PausedNoDirectPath
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(80), rx.recv_raw_datagram())
                .await
                .is_err(),
            "zero media datagrams may traverse primary during startup Pending state"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(80), rx.inner.conn.read_datagram())
                .await
                .is_err(),
            "primary connection must carry zero media datagrams"
        );

        tx.close();
        rx.close();
        client.close_gracefully().await;
        server.close_gracefully().await;
    }

    #[tokio::test]
    async fn direct_only_pause_failed_establishment_stays_paused_forever() {
        use crate::{IrohEndpoint, IrohEndpointConfig, IrohRelayConfig};
        use plugged_in_transport::TransportEndpoint;

        // Client is a relay-capable DirectOnlyPause VI endpoint; server is a relay-disabled
        // peer that emits NO DirectMediaOffer (equivalent to a v2 peer or failed direct lane).
        let relay = IrohRelayConfig::Custom(vec!["http://127.0.0.1:49999".into()]);
        let client = IrohEndpoint::bind(
            IrohEndpointConfig::new(SessionRole::Media)
                .with_bind_addrs(vec![SocketAddr::from(([127, 0, 0, 1], 0))])
                .with_relay_config(relay)
                .with_media_relay_policy(MediaRelayPolicy::DirectOnlyPause),
        )
        .await
        .unwrap();
        let server = IrohEndpoint::bind(
            IrohEndpointConfig::new(SessionRole::Media)
                .with_bind_addrs(vec![SocketAddr::from(([127, 0, 0, 1], 0))]),
        )
        .await
        .unwrap();
        let addrs = server.bound_sockets();
        let (tx, rx) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                client.connect_peer(server.endpoint_id(), &addrs, None),
                server.accept(),
            )
        })
        .await
        .expect("connect timeout")
        .unwrap();
        let rx = rx.unwrap();
        let token = "0123456789abcdef0123456789abcdef";
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                tx.exchange_post_handshake_grant(token, 100, 160),
                rx.verify_post_handshake_grant(token, Some(client.endpoint_id()), 100),
            )
        })
        .await
        .expect("grant timeout")
        .unwrap();

        // Since server had no DirectMediaOffer, client's direct lane transitions immediately
        // to `Failed` and `wait_direct_media_lane` returns `false` without timing out.
        assert!(!tx.wait_direct_media_lane(Duration::from_secs(2)).await);
        assert!(!tx.has_active_direct_path());
        for _ in 0..16 {
            assert_eq!(
                tx.send_media_datagram(Bytes::from_static(b"failed-lane-must-pause"))
                    .unwrap(),
                MediaDatagramOutcome::PausedNoDirectPath
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(80), rx.recv_raw_datagram())
                .await
                .is_err(),
            "failed direct-lane establishment must never leak media over primary"
        );

        tx.close();
        rx.close();
        client.close_gracefully().await;
        server.close_gracefully().await;
    }

    #[tokio::test]
    async fn primary_closure_tears_down_direct_lane_and_watcher_uses_weak_ref() {
        let (client, server, tx, rx) = connected_relay_media_pair().await;
        let (_gen, status, dconn) = tx.direct_lane_snapshot();
        assert_eq!(status, DirectLaneStatus::Active);
        let dconn = dconn.expect("active direct conn");
        let weak_inner = Arc::downgrade(&tx.inner);

        // Close ONLY the primary connection directly (simulating peer primary drop).
        tx.inner.conn.close(42u32.into(), b"primary-drop-test");
        tokio::time::timeout(Duration::from_secs(2), async {
            let _ = dconn.closed().await;
            while tx.is_direct_media_lane_active() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("primary closure must immediately close direct lane and clear state");
        assert!(dconn.close_reason().is_some());

        // Drop `tx` and `client` (which tracks live sessions for mobile offline broadcasts).
        // The lane watcher holds only a `Weak<SessionInner>`, so nothing retains it.
        drop(tx);
        client.close_gracefully().await;
        drop(client);
        assert!(
            weak_inner.upgrade().is_none(),
            "lane watcher must not retain SessionInner after handles drop"
        );

        // Also confirm a live, unclosed session's watcher holds only `Weak<SessionInner>`:
        // dropping all caller + endpoint handles frees `SessionInner` even while `rx` is open.
        let rx_weak = Arc::downgrade(&rx.inner);
        let rx_primary = rx.inner.conn.clone();
        drop(rx);
        server.close_gracefully().await;
        drop(server);
        assert!(
            rx_weak.upgrade().is_none(),
            "active lane watcher must not retain SessionInner after handles drop"
        );
        rx_primary.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn direct_lane_replacement_preserves_new_lane_and_wakes_receiver() {
        let (client, server, tx, rx) = connected_relay_media_pair().await;
        let (gen1, _, old_tx_conn) = tx.direct_lane_snapshot();
        let old_tx_conn = old_tx_conn.expect("tx lane 1");
        let old_tx_id = old_tx_conn.stable_id();

        // Start a receive BEFORE replacing the lane so we verify `recv_raw_datagram()` wakes
        // on `direct_media_notify` when a new direct lane is installed.
        let recv_task = tokio::spawn({
            let rx = rx.clone();
            async move { rx.recv_raw_datagram().await }
        });
        tokio::task::yield_now().await;

        // Dial a fresh direct-only connection between the two sibling hubs.
        let tx_hub = tx.inner.direct_media_hub.clone().expect("tx hub");
        let rx_hub = rx.inner.direct_media_hub.clone().expect("rx hub");
        let rx_offer = rx_hub.local_offer().expect("rx offer");
        let rx_accept = rx_hub.register_expected_peer(tx_hub.endpoint_id());
        let rx_addr = EndpointAddr::from_parts(
            rx_offer.endpoint_id.to_iroh().unwrap(),
            rx_offer.direct_addrs.into_iter().map(TransportAddr::Ip),
        );
        let (new_tx_conn, new_rx_conn) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(
                async {
                    tx_hub
                        .endpoint()
                        .connect(rx_addr, ALPN_VI_DIRECT)
                        .await
                        .map_err(|e| e.to_string())
                },
                async { rx_accept.await.map_err(|e| e.to_string()) },
            )
        })
        .await
        .expect("replacement dial timed out")
        .expect("replacement dial ok");

        assert!(rx.install_direct_media_conn(new_rx_conn));
        assert!(tx.install_direct_media_conn(new_tx_conn));
        let (gen2, status2, cur_tx_conn) = tx.direct_lane_snapshot();
        assert_eq!(status2, DirectLaneStatus::Active);
        assert!(gen2 > gen1);
        let cur_tx_id = cur_tx_conn.expect("tx lane 2").stable_id();
        assert_ne!(cur_tx_id, old_tx_id);

        // Wait for the old lane to close and verify stale watcher / stale error checks never
        // clobber the replacement lane.
        tokio::time::timeout(Duration::from_secs(2), old_tx_conn.closed())
            .await
            .expect("old direct lane must close when replaced");
        tokio::time::sleep(Duration::from_millis(30)).await;
        tx.mark_direct_media_lost_if_matches(gen1, old_tx_id);
        assert!(tx.is_direct_media_lane_active());
        assert_eq!(tx.direct_lane_snapshot().0, gen2);

        // Sending on the replacement lane must wake the waiting `recv_raw_datagram()` task.
        assert_eq!(
            tx.send_media_datagram(Bytes::from_static(b"after-reconnect"))
                .unwrap(),
            MediaDatagramOutcome::SentDirect
        );
        let got = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .expect("recv timeout after lane replacement")
            .expect("recv join")
            .expect("recv ok");
        assert_eq!(got.as_ref(), b"after-reconnect");

        // Active media connection getters report live values from the direct lane.
        assert!(tx.max_datagram_size().is_some());
        assert!(tx.datagram_send_buffer_space() > 0);
        assert_eq!(
            tx.max_datagram_size(),
            tx.active_media_conn().unwrap().max_datagram_size()
        );
        assert_eq!(tx.stats().network_path, tx.network_path());

        tx.close();
        rx.close();
        client.close_gracefully().await;
        server.close_gracefully().await;
    }

    #[tokio::test]
    async fn relay_direct_only_pause_uses_zero_paths_calls_and_never_leaks_on_drop() {
        let (client, server, tx, rx) = connected_relay_media_pair().await;
        assert!(tx.has_relay_transport());
        assert!(rx.has_relay_transport());
        assert!(tx.is_direct_media_lane_active());
        assert!(rx.is_direct_media_lane_active());

        // Reset counter after handshake and verify steady-state sends invoke conn.paths() 0 times.
        let before = tx.paths_call_count();
        for i in 0..64u32 {
            let payload = Bytes::copy_from_slice(&i.to_le_bytes());
            let outcome = tx
                .send_media_datagram(payload)
                .expect("send over direct-only lane");
            assert_eq!(outcome, MediaDatagramOutcome::SentDirect);
        }
        assert_eq!(
            tx.paths_call_count() - before,
            0,
            "direct-only media lane must not call conn.paths() per datagram"
        );
        // Confirm at least the first datagram arrived on the receiver over the direct lane.
        let got = tokio::time::timeout(Duration::from_secs(2), rx.recv_raw_datagram())
            .await
            .expect("recv timeout")
            .expect("recv ok");
        assert_eq!(got.len(), 4);

        // Drain any already-in-flight direct-lane datagrams, then verify zero leakage of
        // `must-not-leak` sent after the direct-only lane dropped.
        tx.force_close_direct_media_lane();
        assert!(!tx.is_direct_media_lane_active());
        assert!(!tx.has_active_direct_path());
        for _ in 0..32 {
            let outcome = tx
                .send_media_datagram(Bytes::from_static(b"must-not-leak"))
                .expect("paused send must not error");
            assert_eq!(outcome, MediaDatagramOutcome::PausedNoDirectPath);
        }
        while let Ok(Ok(bytes)) =
            tokio::time::timeout(Duration::from_millis(80), rx.recv_raw_datagram()).await
        {
            assert_ne!(
                bytes.as_ref(),
                b"must-not-leak",
                "no video datagrams may leak over primary relay-capable connection after direct drop"
            );
        }

        tx.close();
        rx.close();
        client.close_gracefully().await;
        server.close_gracefully().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn benchmark_10k_datagrams_paths_gate_vs_direct_media_lane() {
        const N: usize = 10_000;
        const ROUNDS: usize = 5;
        let payload = Bytes::from(vec![0x5Au8; 1100]);

        let (client, server, tx_direct, rx_direct) = connected_relay_media_pair().await;

        // Build a view over the same primary connection WITHOUT a direct-only lane to measure
        // the exact legacy `check_direct_fast()` (`conn.paths()` lock + clone per packet) cost.
        let tx_legacy = IrohSession {
            inner: Arc::new(SessionInner {
                #[cfg(test)]
                bulk_pause: Mutex::default(),
                #[cfg(test)]
                bulk_header_received: tokio::sync::Notify::new(),
                #[cfg(test)]
                paths_call_count: AtomicU64::new(0),
                conn: tx_direct.inner.conn.clone(),
                local_id: tx_direct.inner.local_id,
                role: SessionRole::Media,
                relay_configured: true,
                media_relay_policy: MediaRelayPolicy::DirectOnlyPause,
                clipboard_relay_policy: tx_direct.inner.clipboard_relay_policy,
                direct_lane_required: false,
                direct_media_hub: None,
                direct_lane: std::sync::RwLock::new(DirectLaneState::new(false)),
                direct_media_notify: tokio::sync::Notify::new(),
                grant_verified: AtomicBool::new(true),
                verified_grant: Mutex::new(None),
                path_gate: Arc::new(PathGateState::new(false)),
                counters: Arc::new(GateCounters::default()),
                low_rate_limiter: Mutex::new(LowRateLimiter::default()),
            }),
        };

        // Drain both direct-lane and primary connections on the receiver and count delivered
        // packets separately from sender enqueue time.
        let drain_stop = Arc::new(AtomicBool::new(false));
        let received_direct = Arc::new(AtomicU64::new(0));
        let received_primary = Arc::new(AtomicU64::new(0));
        let direct_drainer = tokio::spawn({
            let flag = Arc::clone(&drain_stop);
            let rx = rx_direct.clone();
            let count = Arc::clone(&received_direct);
            async move {
                while !flag.load(Ordering::Relaxed) {
                    if let Ok(Ok(_)) =
                        tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                            .await
                    {
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        let primary_drainer = tokio::spawn({
            let flag = Arc::clone(&drain_stop);
            let conn = rx_direct.inner.conn.clone();
            let count = Arc::clone(&received_primary);
            async move {
                while !flag.load(Ordering::Relaxed) {
                    if let Ok(Ok(_)) =
                        tokio::time::timeout(Duration::from_millis(20), conn.read_datagram()).await
                    {
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });

        // Warm both paths once, then run ROUNDS of N datagrams and report medians.
        assert_eq!(
            tx_legacy.send_media_datagram(payload.clone()).unwrap(),
            MediaDatagramOutcome::SentDirect
        );
        assert_eq!(
            tx_direct.send_media_datagram(payload.clone()).unwrap(),
            MediaDatagramOutcome::SentDirect
        );
        let legacy_before = tx_legacy.paths_call_count();
        let direct_before = tx_direct.paths_call_count();

        let mut legacy_samples = Vec::with_capacity(ROUNDS);
        let mut direct_samples = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            let t_legacy = Instant::now();
            for _ in 0..N {
                assert_eq!(
                    tx_legacy.send_media_datagram(payload.clone()).unwrap(),
                    MediaDatagramOutcome::SentDirect
                );
            }
            legacy_samples.push(t_legacy.elapsed());

            let t_direct = Instant::now();
            for _ in 0..N {
                assert_eq!(
                    tx_direct.send_media_datagram(payload.clone()).unwrap(),
                    MediaDatagramOutcome::SentDirect
                );
            }
            direct_samples.push(t_direct.elapsed());
        }
        let drain_start = Instant::now();
        tokio::time::sleep(Duration::from_millis(100)).await;
        drain_stop.store(true, Ordering::Relaxed);
        let _ = direct_drainer.await;
        let _ = primary_drainer.await;
        let drain_elapsed = drain_start.elapsed();

        legacy_samples.sort_unstable();
        direct_samples.sort_unstable();
        let legacy_elapsed = legacy_samples[legacy_samples.len() / 2];
        let direct_elapsed = direct_samples[direct_samples.len() / 2];
        let legacy_paths = tx_legacy.paths_call_count() - legacy_before;
        let direct_paths = tx_direct.paths_call_count() - direct_before;
        let rx_direct_count = received_direct.load(Ordering::Relaxed);
        let rx_primary_count = received_primary.load(Ordering::Relaxed);

        assert_eq!(legacy_paths, (N * ROUNDS) as u64);
        assert_eq!(direct_paths, 0);
        assert!(
            rx_direct_count > 0,
            "expected peer to actually receive direct-lane datagrams"
        );
        assert!(
            rx_primary_count > 0,
            "expected peer to actually receive legacy primary datagrams"
        );

        let legacy_ns = legacy_elapsed.as_nanos() as f64 / N as f64;
        let direct_ns = direct_elapsed.as_nanos() as f64 / N as f64;
        eprintln!(
            "iroh 10k datagrams (multi_thread, median of {ROUNDS}, enqueue only): legacy conn.paths() = {:?} ({legacy_ns:.1} ns/dgram, paths_calls={legacy_paths}) vs direct-only lane = {:?} ({direct_ns:.1} ns/dgram, paths_calls={direct_paths}) => {:.2}x faster | delivery (after {:?} drain): direct_rx={rx_direct_count}/{}, primary_rx={rx_primary_count}/{}",
            legacy_elapsed,
            direct_elapsed,
            legacy_ns / direct_ns.max(1.0),
            drain_elapsed,
            N * ROUNDS + 1,
            N * ROUNDS + 1,
        );

        tx_direct.close();
        rx_direct.close();
        client.close_gracefully().await;
        server.close_gracefully().await;
    }
}
