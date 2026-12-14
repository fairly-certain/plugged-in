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
use iroh::TransportAddr;
use iroh::endpoint::{
    Connection, ConnectionError, PathId, PathList, RecvStream, SendDatagramError,
};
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

use crate::config::{ClipboardRelayPolicy, IrohEndpointId, MediaRelayPolicy};
use crate::crypto::negotiated_key_exchange_group;
use crate::grant::{SessionGrant, exchange_grant_client, verify_grant_server};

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

#[derive(Debug)]
struct PathGateState {
    has_selected_direct: AtomicBool,
    mobile_offline: AtomicBool,
    direct_path_lost_override: AtomicBool,
    last_direct_socket_addr: Mutex<Option<SocketAddr>>,
    selected_direct_path_id: Mutex<Option<PathId>>,
}

impl PathGateState {
    fn new(mobile_offline: bool) -> Self {
        Self {
            has_selected_direct: AtomicBool::new(false),
            mobile_offline: AtomicBool::new(mobile_offline),
            direct_path_lost_override: AtomicBool::new(false),
            last_direct_socket_addr: Mutex::new(None),
            selected_direct_path_id: Mutex::new(None),
        }
    }

    fn refresh_from_paths(&self, paths: &PathList<'_>, counters: &GateCounters) -> bool {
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

        let is_direct = selected_direct_id.is_some();
        let prev = self.has_selected_direct.swap(is_direct, Ordering::AcqRel);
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

    fn is_direct_allowed(&self) -> bool {
        self.has_selected_direct.load(Ordering::Acquire)
            && !self.mobile_offline.load(Ordering::Acquire)
            && !self.direct_path_lost_override.load(Ordering::Acquire)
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

#[derive(Debug)]
struct SessionInner {
    #[cfg(test)]
    bulk_pause: Mutex<Option<Arc<tokio::sync::Notify>>>,
    #[cfg(test)]
    bulk_header_received: tokio::sync::Notify,
    conn: Connection,
    local_id: IrohEndpointId,
    role: SessionRole,
    relay_configured: bool,
    media_relay_policy: MediaRelayPolicy,
    clipboard_relay_policy: ClipboardRelayPolicy,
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
        self.inner.conn.close(code.into(), reason);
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

    pub(crate) fn from_connection(
        conn: Connection,
        local_id: IrohEndpointId,
        role: SessionRole,
        relay_configured: bool,
        media_relay_policy: MediaRelayPolicy,
        clipboard_relay_policy: ClipboardRelayPolicy,
        mobile_offline: bool,
    ) -> Self {
        let path_gate = Arc::new(PathGateState::new(mobile_offline));
        let counters = Arc::new(GateCounters::default());
        path_gate.refresh_from_paths(&conn.paths(), &counters);

        // Spawn reactive path-watcher task subscribed to `conn.paths_stream()`.
        // Exits automatically when the connection closes.
        let watch_conn = conn.clone();
        let watch_gate = Arc::clone(&path_gate);
        let watch_counters = Arc::clone(&counters);
        tokio::spawn(async move {
            let mut stream = watch_conn.paths_stream();
            loop {
                let is_direct = watch_gate.refresh_from_paths(&watch_conn.paths(), &watch_counters);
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
            watch_gate
                .has_selected_direct
                .store(false, Ordering::Release);
        });

        Self {
            inner: Arc::new(SessionInner {
                #[cfg(test)]
                bulk_pause: Mutex::default(),
                #[cfg(test)]
                bulk_header_received: tokio::sync::Notify::new(),
                conn,
                local_id,
                role,
                relay_configured,
                media_relay_policy,
                clipboard_relay_policy,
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
        let grant = exchange_grant_client(
            &self.inner.conn,
            self.inner.local_id,
            self.inner.role,
            session_binding_token,
            now_unix_secs,
            expires_at_unix_secs,
        )
        .await?;
        *self
            .inner
            .verified_grant
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(grant.clone());
        self.inner.grant_verified.store(true, Ordering::Release);
        Ok(grant)
    }

    /// Complete the server/acceptor side of the mandatory post-handshake [`SessionGrant`] bind.
    pub async fn verify_post_handshake_grant(
        &self,
        expected_token: &str,
        expected_peer: Option<IrohEndpointId>,
        now_unix_secs: u64,
    ) -> Result<SessionGrant, TransportError> {
        let grant = verify_grant_server(
            &self.inner.conn,
            self.inner.local_id,
            self.inner.role,
            expected_token,
            expected_peer,
            now_unix_secs,
        )
        .await?;
        *self
            .inner
            .verified_grant
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(grant.clone());
        self.inner.grant_verified.store(true, Ordering::Release);
        Ok(grant)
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
        self.inner
            .path_gate
            .refresh_from_paths(&self.inner.conn.paths(), &self.inner.counters);
        self.inner.path_gate.is_direct_allowed()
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
        if self.inner.path_gate.mobile_offline.load(Ordering::Acquire) {
            return CarrierTier::Unavailable;
        }
        if self
            .inner
            .path_gate
            .direct_path_lost_override
            .load(Ordering::Acquire)
        {
            return if self.inner.relay_configured {
                CarrierTier::IrohRelay {
                    capped_recovery: capped,
                }
            } else {
                CarrierTier::Unavailable
            };
        }
        let paths = self.inner.conn.paths();
        match paths
            .iter()
            .find(|p| p.is_selected())
            .map(|p| p.remote_addr().clone())
        {
            Some(TransportAddr::Ip(_)) => CarrierTier::IrohDirect,
            Some(TransportAddr::Relay(_)) => CarrierTier::IrohRelay {
                capped_recovery: capped,
            },
            Some(_) => CarrierTier::Idle,
            None if paths.is_empty() => CarrierTier::Unavailable,
            None => CarrierTier::Idle,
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
    /// Under the default [`MediaRelayPolicy::DirectOnlyPause`], returns
    /// `Ok(MediaDatagramOutcome::PausedNoDirectPath)` whenever no direct UDP path is active,
    /// without terminating the session or disrupting `VO` input/control.
    /// Exhausted relay credit returns `TransportError::Io` with `ErrorKind::WouldBlock`.
    pub fn send_media_datagram(
        &self,
        payload: Bytes,
    ) -> Result<MediaDatagramOutcome, TransportError> {
        self.require_grant_verified()?;
        if self.has_active_direct_path() {
            send_datagram_checked(&self.inner.conn, payload)?;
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
            .refresh_from_paths(&self.inner.conn.paths(), &self.inner.counters);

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
        let paths = self.inner.conn.paths();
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
        let paths = self.inner.conn.paths();
        paths
            .iter()
            .find(|p| p.is_selected())
            .or_else(|| paths.iter().next())
            .map_or(Duration::ZERO, |p| p.rtt())
    }

    fn max_datagram_size(&self) -> Option<usize> {
        self.inner.conn.max_datagram_size()
    }

    fn datagram_send_buffer_space(&self) -> usize {
        let space = self.inner.conn.datagram_send_buffer_space();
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
        let raw = self.inner.conn.stats();
        let paths = self.inner.conn.paths();
        let selected_path = paths
            .iter()
            .find(|p| p.is_selected())
            .or_else(|| paths.iter().next())
            .map(|p| p.stats());

        let path_stats = match selected_path {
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
            network_path: self.network_path(),
            carrier_tier: self.carrier_tier(),
        }
    }

    fn network_path(&self) -> NetworkPath {
        if self.inner.path_gate.mobile_offline.load(Ordering::Acquire) {
            return NetworkPath::Unavailable;
        }
        if self
            .inner
            .path_gate
            .direct_path_lost_override
            .load(Ordering::Acquire)
        {
            return if self.inner.relay_configured {
                NetworkPath::TailscaleDerp {
                    region: "iroh-custom-relay".into(),
                }
            } else {
                NetworkPath::Unavailable
            };
        }

        let paths = self.inner.conn.paths();
        if let Some(selected) = paths.iter().find(|p| p.is_selected()) {
            match selected.remote_addr() {
                TransportAddr::Ip(sock) => {
                    if PathKind::classify_ip(sock.ip()) == PathKind::Tailscale {
                        NetworkPath::TailscaleDirect
                    } else {
                        NetworkPath::DirectLan
                    }
                }
                TransportAddr::Relay(url) => NetworkPath::TailscaleDerp {
                    region: format!("iroh-relay:{url}"),
                },
                _ => NetworkPath::Idle,
            }
        } else if paths.is_empty() {
            NetworkPath::Unavailable
        } else {
            NetworkPath::Idle
        }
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
            this.inner
                .conn
                .read_datagram()
                .await
                .map_err(connection_error_to_transport)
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
        let (tx, rx) = tokio::try_join!(
            client.connect_peer(server.endpoint_id(), &addrs, None),
            server.accept(),
        )
        .unwrap();
        let rx = rx.unwrap();
        let token = "0123456789abcdef0123456789abcdef";
        tokio::try_join!(
            tx.exchange_post_handshake_grant(token, 100, 160),
            rx.verify_post_handshake_grant(token, Some(client.endpoint_id()), 100),
        )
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
}
