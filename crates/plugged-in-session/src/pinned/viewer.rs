//! Dual-channel (`VO` control + `VI` media) mutually-pinned zero-copy viewer.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use plugged_in_media::{
    CursorDatagram, CursorDatagramFilter, DecoderFactory, EncodedFrame, FrameReassembler,
    NativeDecoderFactory, PixelFormat, ReassemblerDropReason, VideoDecoder, now_monotonic_us,
};
use plugged_in_platform::{
    BufferProfile, DisplaySleepAssertionGuard, InterfaceAddr, InterfaceMediaKind,
    LatencyCriticalGuard, NetworkCoordinator, PowerCoordinator, PowerEvent, PowerListenerGuard,
    SleepAck, TrafficClass,
};
use plugged_in_protocol::{
    CandidateAddr, CandidateKind, ControlMessage, InputEvent, InputKind,
    KEY_STATE_SNAPSHOT_DATAGRAM_LEN, KeyStateSnapshot, PinScheme, PressedKeys, ScreenDialDirection,
    ScreenPermission, ViewerSessionGrant, is_valid_session_binding_token,
};
use plugged_in_transport::{
    LateArmedPinHandle, NodeId, PathKind, QuicPeer, RebindCoordinator, RebindEvent, SessionRole,
    TransportError, TransportSession, expand_dial_candidates, normalize_wire_candidate_addr,
};

use super::legs::local_scope_ids_for;
use super::{
    AbandonedWorker, BoundedJoin, PINNED_BULK_WORKLOAD_OFFER_ID, PINNED_VIEWER_DIAL_DEADLINE,
    VIEWER_DECODER_JOIN_BUDGET, VIEWER_THREAD_JOIN_BUDGET, accept_pinned_leg,
    dial_pinned_leg_with_scope_ids, expected_bulk_workload_sha256_hex, hex_lower,
    join_bounded_async, join_bounded_blocking, send_pinned_input_datagram,
};
use crate::binding::{
    BindLegRole, EarlyViewerData, SingleUseBindSlot, absorb_post_bind_datagram, with_viewer_ready,
};
use crate::config::{
    CursorUpdate, ScreenShareHost, SessionLinkStatus, SessionStats, SessionTransportKind,
};
use crate::leg_pair::LegSession;
use crate::runtime::{emit_rebind_trace, network_path_code, rebind_endpoints, rebind_notice};
use crate::session_recovery::{cancelled, close_pair, replace_pair};
use crate::telemetry_hub::{TelemetryHub, input_kind_code};
use crate::viewer::{BatchDecodeGuard, maybe_send_vack, probe_rx_timestamp_us};
use crate::viewer_decode::{PendingViewerFrameMeta, drain_decoder_outputs_core};
use crate::{
    LegFailureKind, MBB_INPUT_OVERLAP_WINDOW, ProactiveUpgradeScheduler,
    RECOVERY_PER_ATTEMPT_TIMEOUT, RecoveryError, RecoveryPhase, RecoveryStatus, ReplacementLegPair,
    ReplacementPairRequest, SessionRecoverySupervisor, should_mirror_input_dual_leg,
};
use crate::{
    MAGIC_CLKP, MAGIC_CLKR, MAGIC_SYNC, MAGIC_VCFG, PROMPT_VACK_MIN_INTERVAL_US, telemetry,
};
use plugged_in_transport::{
    APP_CLOSE_NORMAL, APP_CLOSE_REVOKED, APP_CLOSE_SUPERSEDED, APP_CLOSE_SYSTEM_SLEEP,
    APP_CLOSE_USER_STOP,
};

/// Viewer-side `VO` + `VI` endpoint identities and bound addresses advertised to the
/// signaling coordinator (`PrepareScreenViewer` / `POST /v1/devices/screen/start`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerEndpointAdvertisement {
    pub control_node_id: NodeId,
    pub media_node_id: NodeId,
    pub control_addr: SocketAddr,
    pub media_addr: SocketAddr,
}

/// Caller-owned viewer QUIC endpoints for one dual-channel pinned screen session.
pub enum PinnedViewerTransport {
    /// `ViewerDialsHost`: two client-only endpoints dialing the host's `VO` + `VI` candidates.
    Dial {
        control_peer: QuicPeer,
        media_peer: QuicPeer,
    },
    /// `HostDialsViewer`: two late-armed mutually-pinned listeners that refuse every handshake
    /// until armed with the host pins from [`ViewerSessionGrant`].
    ListenLateArmed {
        control_peer: QuicPeer,
        control_pin: LateArmedPinHandle,
        media_peer: QuicPeer,
        media_pin: LateArmedPinHandle,
    },
}

impl fmt::Debug for PinnedViewerTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dial {
                control_peer,
                media_peer,
            } => f
                .debug_struct("Dial")
                .field("control_node_id", &control_peer.node_id())
                .field("media_node_id", &media_peer.node_id())
                .finish(),
            Self::ListenLateArmed {
                control_peer,
                control_pin,
                media_peer,
                media_pin,
            } => f
                .debug_struct("ListenLateArmed")
                .field("control_node_id", &control_peer.node_id())
                .field("control_armed", &control_pin.is_armed())
                .field("media_node_id", &media_peer.node_id())
                .field("media_armed", &media_pin.is_armed())
                .finish(),
        }
    }
}

/// Lock-free results of the viewer's concurrent synthetic bulk workload receiver (`W3-05`).
#[derive(Debug, Default)]
pub struct PinnedViewerBulkStats {
    /// Expected workload size in bytes.
    pub target_bytes: AtomicU64,
    /// Payload bytes received so far (live progress, final on completion).
    pub bytes_completed: AtomicU64,
    /// First payload byte to last payload byte, in microseconds (set on completion).
    pub duration_us: AtomicU64,
    /// `true` once a whole stream of exactly `target_bytes` was received.
    pub completed: AtomicBool,
    /// `true` when offer id, length, and SHA-256 all match the expected workload.
    pub digest_ok: AtomicBool,
    received_sha256: std::sync::Mutex<Option<String>>,
}

impl PinnedViewerBulkStats {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn target_bytes(&self) -> u64 {
        self.target_bytes.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bytes_completed(&self) -> u64 {
        self.bytes_completed.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn duration_us(&self) -> u64 {
        self.duration_us.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn completed(&self) -> bool {
        self.completed.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn digest_ok(&self) -> bool {
        self.digest_ok.load(Ordering::Acquire)
    }

    /// Lowercase 64-hex SHA-256 of the received payload (`None` until a stream completes).
    #[must_use]
    pub fn received_sha256(&self) -> Option<String> {
        self.received_sha256
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set_received_sha256(&self, hex: String) {
        *self
            .received_sha256
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hex);
    }
}

/// Receive the synthetic bulk workload from `control`'s `-10` uni-stream in 64 KiB chunks,
/// hashing as it streams (never buffers the payload), then verify it. Viewer shutdown, sleep,
/// or disconnect (`shutdown_rx`) cancels it at once.
async fn wait_bulk_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn receive_bulk_workload(
    control: LegSession,
    relay_clamp: Arc<crate::relay_clamp::RelayClampGovernor>,
    expected_bytes: usize,
    stats: Arc<PinnedViewerBulkStats>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    use sha2::{Digest, Sha256};

    stats
        .target_bytes
        .store(expected_bytes as u64, Ordering::Release);
    let mut abort = relay_clamp.clipboard_abort_signal();
    loop {
        if !abort.rearm() {
            tokio::select! {
                biased;
                () = wait_bulk_shutdown(&mut shutdown_rx) => return,
                () = abort.resumed() => {}
            }
            continue;
        }
        let mut hasher = Sha256::new();
        let mut first_chunk_at: Option<Instant> = None;
        stats.bytes_completed.store(0, Ordering::Release);
        // Dropping `recv` (clamp abort, shutdown) or an `on_chunk` error sends
        // `STOP_SENDING(BULK_POLICY_CANCEL_CODE)`, which the host treats as retryable.
        let recv = control.recv_clipboard_bulk_chunks(|chunk| {
            if !relay_clamp.clipboard_allowed() {
                return Err(plugged_in_transport::TransportError::BulkCancelled);
            }
            first_chunk_at.get_or_insert_with(Instant::now);
            hasher.update(chunk);
            stats
                .bytes_completed
                .fetch_add(chunk.len() as u64, Ordering::AcqRel);
            Ok(())
        });
        let res = tokio::select! {
            biased;
            () = wait_bulk_shutdown(&mut shutdown_rx) => return,
            () = abort.aborted() => {
                stats.bytes_completed.store(0, Ordering::Release);
                continue;
            }
            res = recv => res,
        };
        let (offer_id, _mime, bytes_received) = match res {
            Ok(done) => done,
            Err(e) => {
                // A host-side policy reset (`RESET_STREAM(BULK_POLICY_CANCEL_CODE)`: the host
                // observed the relay first) or our own clamp is a retryable cancellation:
                // accept the host's next clean direct retry after the 5 s hold.
                if e.is_bulk_policy_cancelled() || !relay_clamp.clipboard_allowed() {
                    stats.bytes_completed.store(0, Ordering::Release);
                    continue;
                }
                if !control.is_closed() {
                    eprintln!(
                        "[plugged-in-session] pinned viewer bulk workload receive failed: {e}"
                    );
                }
                return;
            }
        };
        if !relay_clamp.clipboard_allowed() {
            stats.bytes_completed.store(0, Ordering::Release);
            continue;
        }
        let duration_us = first_chunk_at.map_or(0, |t| {
            u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX)
        });
        let received_hex = hex_lower(&hasher.finalize());
        let digest_ok = offer_id == PINNED_BULK_WORKLOAD_OFFER_ID
            && bytes_received == expected_bytes
            && tokio::task::spawn_blocking(move || {
                expected_bulk_workload_sha256_hex(expected_bytes)
            })
            .await
            .is_ok_and(|expected_hex| expected_hex == received_hex);
        stats
            .bytes_completed
            .store(bytes_received as u64, Ordering::Release);
        stats.duration_us.store(duration_us, Ordering::Release);
        stats.set_received_sha256(received_hex);
        stats.digest_ok.store(digest_ok, Ordering::Release);
        // Published last so a reader that sees `true` also sees the digest verdict.
        stats
            .completed
            .store(bytes_received == expected_bytes, Ordering::Release);
        return;
    }
}

/// Lazily-started 1-worker Tokio reactor used ONLY when [`PinnedViewerTransport::bind_for_direction`]
/// is called from a synchronous OS thread without an active Tokio runtime (e.g. `Plugged-In.app`
/// or `Somewhere.app` on macOS, which do not link `tokio` directly).
static SYNC_VIEWER_QUIC_RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> =
    OnceLock::new();

fn ensure_quic_bind_runtime_guard()
-> Result<Option<tokio::runtime::EnterGuard<'static>>, TransportError> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Ok(None);
    }
    let rt_res = SYNC_VIEWER_QUIC_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("plugged-in-viewer-quic")
            .enable_all()
            .build()
            .map_err(|e| format!("failed to start viewer QUIC runtime: {e}"))
    });
    match rt_res {
        Ok(rt) => Ok(Some(rt.enter())),
        Err(msg) => Err(TransportError::Config(msg.clone())),
    }
}

impl PinnedViewerTransport {
    /// Bind both viewer legs for `direction` on `bind_ip` (OS-assigned ephemeral ports).
    ///
    /// Safe to call from both async Tokio contexts and synchronous GUI threads: when no Tokio
    /// runtime is entered on the calling thread, `plugged-in-session` lazily starts and enters
    /// its own internal 1-worker reactor so `quinn` endpoint drivers run without requiring the
    /// caller crate (e.g. `plugged-in-desktop` on macOS) to link `tokio`.
    ///
    /// - `ViewerDialsHost`: two `bind_client_only` endpoints (`VO`: `InteractiveVoice` /
    ///   `BufferProfile::Input`; `VI`: `InteractiveVideo` / `BufferProfile::Media`).
    /// - `HostDialsViewer`: two `bind_late_armed_mutual_pinned` listeners with the same
    ///   traffic classes and buffer profiles.
    pub fn bind_for_direction(
        bind_ip: IpAddr,
        direction: ScreenDialDirection,
    ) -> Result<(Self, ViewerEndpointAdvertisement), TransportError> {
        let _rt_guard = ensure_quic_bind_runtime_guard()?;
        let bind = SocketAddr::new(bind_ip, 0);
        let transport = match direction {
            ScreenDialDirection::ViewerDialsHost => Self::Dial {
                control_peer: QuicPeer::bind_client_only(
                    bind,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                )?,
                media_peer: QuicPeer::bind_client_only(
                    bind,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                )?,
            },
            ScreenDialDirection::HostDialsViewer => {
                let (control_peer, control_pin) = QuicPeer::bind_late_armed_mutual_pinned(
                    bind,
                    PathKind::DirectLan,
                    TrafficClass::InteractiveVoice,
                    BufferProfile::Input,
                )?;
                let (media_peer, media_pin) = QuicPeer::bind_late_armed_mutual_pinned(
                    bind,
                    PathKind::DirectLan,
                    TrafficClass::InteractiveVideo,
                    BufferProfile::Media,
                )?;
                Self::ListenLateArmed {
                    control_peer,
                    control_pin,
                    media_peer,
                    media_pin,
                }
            }
        };
        let (control_peer, media_peer) = transport.peers();
        let advert = ViewerEndpointAdvertisement {
            control_node_id: control_peer.node_id(),
            media_node_id: media_peer.node_id(),
            control_addr: control_peer.local_addr()?,
            media_addr: media_peer.local_addr()?,
        };
        Ok((transport, advert))
    }

    /// `(control_peer, media_peer)` endpoints.
    #[must_use]
    pub fn peers(&self) -> (&QuicPeer, &QuicPeer) {
        match self {
            Self::Dial {
                control_peer,
                media_peer,
            }
            | Self::ListenLateArmed {
                control_peer,
                media_peer,
                ..
            } => (control_peer, media_peer),
        }
    }

    /// Dial direction served by this transport.
    #[must_use]
    pub const fn direction(&self) -> ScreenDialDirection {
        match self {
            Self::Dial { .. } => ScreenDialDirection::ViewerDialsHost,
            Self::ListenLateArmed { .. } => ScreenDialDirection::HostDialsViewer,
        }
    }

    fn close(&self) {
        let (c, m) = self.peers();
        c.close();
        m.close();
    }
}

/// Configuration for [`spawn_pinned_viewer`]: one dual-channel (`VO` + `VI`) pinned screen
/// session described by a validated [`ViewerSessionGrant`].
pub struct PinnedViewerConfig {
    pub recovery: Option<crate::SessionRecoveryConfig>,
    pub session_id: String,
    /// Single-use 32-lowercase-hex token proven on BOTH legs right after the TLS handshake.
    pub session_binding_token: String,
    pub pin_scheme: PinScheme,
    pub direction: ScreenDialDirection,
    pub transport: PinnedViewerTransport,
    pub expected_host_control: NodeId,
    pub expected_host_media: NodeId,
    /// Host `VO` candidates (LAN first, Tailscale fallback) for `ViewerDialsHost`.
    pub control_candidates: Vec<(SocketAddr, PathKind)>,
    /// Host `VI` candidates (LAN first, Tailscale fallback) for `ViewerDialsHost`.
    pub media_candidates: Vec<(SocketAddr, PathKind)>,
    /// Host-authoritative interaction scope; input is forwarded only for `Interactive`.
    pub permissions: ScreenPermission,
    /// Optional decoder factory (defaults to [`NativeDecoderFactory`]).
    pub decoder_factory: Option<Arc<dyn DecoderFactory>>,
    /// Optional shared telemetry hub (e.g. one with a JSONL trace writer). Defaults to a
    /// private in-memory flight recorder.
    pub telemetry: Option<Arc<TelemetryHub>>,
    /// Optional process power coordinator. When set, the viewer holds a local display-sleep
    /// assertion while the session is active and tears down (`ReleaseAll` -> media ->
    /// display -> sleep ack) on [`PowerEvent::SystemWillSleep`]. The viewer never wakes a
    /// physical host monitor.
    pub power: Option<Arc<PowerCoordinator>>,
    /// Optional network-change source. Together with `power` (`SystemDidWake`), it drives a
    /// ~75 ms debounced port-preserving `rebind_and_flush()` of both viewer endpoints, and it
    /// supplies the local interface indices that scope `fe80::/10` candidates (defaults to
    /// [`NetworkCoordinator::system`] for scoping only).
    pub network: Option<Arc<NetworkCoordinator>>,
    /// Expected size of the host's synthetic bulk workload on `VO` (`0` = receiver disabled
    /// unless `bulk_stats` is set).
    pub bulk_expected_bytes: usize,
    /// Results of the concurrent bulk workload receiver.
    pub bulk_stats: Option<Arc<PinnedViewerBulkStats>>,
    /// ADR-006 §5 relay clamp governor (`None` = fresh default `CappedRecovery` governor).
    pub relay_clamp: Option<Arc<crate::relay_clamp::RelayClampGovernor>>,
    /// Seat v2 `iroh` grant block: when present (and built with `iroh-wan`), `ViewerDialsHost`
    /// races Tier 1/2 `quinn` against Tier 3 sovereign `iroh` (`+250 ms`, or at once when no
    /// `quinn` candidates exist).
    pub iroh: Option<plugged_in_protocol::IrohSessionEndpoints>,
    /// Grant expiry (bounds the Tier 3 ticket).
    pub expires_at_unix_s: u64,
    /// Optional negotiated video pixel format (`None` defaults to `PixelFormat::Nv12`).
    pub pixel_format: Option<PixelFormat>,
    /// Optional zero-reencode [`crate::portal::PortalFrameTap`] receiving reassembled 1st-gen
    /// [`EncodedFrame`]s before decode submission.
    pub portal_tap: Option<Arc<crate::portal::PortalFrameTap>>,
    /// Optional [`crate::portal::PortalReceiverSink`] opting into `MAGIC_PRTL`, decoding
    /// `MAGIC_PRCT` layout updates, and reassembling `MAGIC_PVID` 1st-generation portal frames.
    pub portal_receiver: Option<Arc<dyn crate::portal::PortalReceiverSink>>,
    /// Optional [`crate::tile_lane::StaticTileReceiverSink`] opting into `MAGIC_RTIL` and
    /// receiving decoded lossless RGBA dirty-tile patches over the `VI` bulk lane.
    pub static_tile_receiver: Option<Arc<dyn crate::tile_lane::StaticTileReceiverSink>>,
    /// Opt-in flag for bilateral `MAGIC_GDR1` Gradual Decoder Refresh loss recovery negotiation.
    /// Defaults to `false` (fail closed to IDR).
    pub gdr_loss_recovery: bool,
}

impl fmt::Debug for PinnedViewerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedViewerConfig")
            .field("session_id", &self.session_id)
            .field("pin_scheme", &self.pin_scheme)
            .field("direction", &self.direction)
            .field("transport", &self.transport)
            .field("expected_host_control", &self.expected_host_control)
            .field("expected_host_media", &self.expected_host_media)
            .field("control_candidates", &self.control_candidates)
            .field("media_candidates", &self.media_candidates)
            .field("permissions", &self.permissions)
            .field("has_decoder_factory", &self.decoder_factory.is_some())
            .field("has_telemetry", &self.telemetry.is_some())
            .field("has_power", &self.power.is_some())
            .field("has_network", &self.network.is_some())
            .field("bulk_expected_bytes", &self.bulk_expected_bytes)
            .field("has_bulk_stats", &self.bulk_stats.is_some())
            .field("has_portal_tap", &self.portal_tap.is_some())
            .field("has_portal_receiver", &self.portal_receiver.is_some())
            .field(
                "has_static_tile_receiver",
                &self.static_tile_receiver.is_some(),
            )
            .field("gdr_loss_recovery", &self.gdr_loss_recovery)
            .finish_non_exhaustive()
    }
}

/// Wire candidates -> `(addr, path)`, dropping `port == 0` and stripping every (untrusted,
/// foreign) IPv6 `scope_id`. Unscoped `fe80::/10` candidates are kept for local expansion.
fn grant_candidates(list: &[CandidateAddr]) -> Vec<(SocketAddr, PathKind)> {
    list.iter()
        .filter(|c| c.addr.port() != 0)
        .map(|c| {
            let path = match c.kind {
                CandidateKind::Tailscale => PathKind::Tailscale,
                CandidateKind::DirectLan => PathKind::DirectLan,
            };
            (normalize_wire_candidate_addr(c.addr), path)
        })
        .collect()
}

/// Rank grant candidates for `peer`: foreign scopes stripped, `fe80::/10` expanded across the
/// local LAN IPv6 interfaces from `network` (or the system coordinator).
fn expand_grant_candidates(
    list: &[CandidateAddr],
    peer: &QuicPeer,
    network: Option<&Arc<NetworkCoordinator>>,
) -> Vec<(SocketAddr, PathKind)> {
    let raw = grant_candidates(list);
    let scope_ids = local_scope_ids_for(&raw, network);
    expand_dial_candidates(&raw, Some(peer.socket_family()), &scope_ids)
}

impl PinnedViewerConfig {
    /// Build a viewer config from a validated [`ViewerSessionGrant`] and the caller's bound
    /// [`PinnedViewerTransport`] (which must match `grant.direction`).
    ///
    /// Candidate `scope_id`s from the wire are never trusted: each `fe80::/10` candidate is
    /// expanded once per active local LAN IPv6 interface of [`NetworkCoordinator::system`]
    /// (dropped when there is none). See [`Self::from_grant_with_network`].
    pub fn from_grant(
        grant: &ViewerSessionGrant,
        transport: PinnedViewerTransport,
    ) -> Result<Self, String> {
        Self::from_grant_with_network(grant, transport, None)
    }

    /// [`Self::from_grant`] scoping `fe80::/10` candidates with `network`'s interfaces (the
    /// system coordinator when `None`). A `Some(network)` is also kept as the rebind source.
    pub fn from_grant_with_network(
        grant: &ViewerSessionGrant,
        transport: PinnedViewerTransport,
        network: Option<Arc<NetworkCoordinator>>,
    ) -> Result<Self, String> {
        if grant.session_id.is_empty() {
            return Err("viewer grant has an empty session_id".into());
        }
        if !is_valid_session_binding_token(&grant.session_binding_token) {
            return Err("viewer grant session_binding_token must be 32 lowercase hex chars".into());
        }
        if transport.direction() != grant.direction {
            return Err(format!(
                "viewer transport direction {:?} does not match grant direction {:?}",
                transport.direction(),
                grant.direction
            ));
        }
        if grant.expires_at_unix_s > 0 {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if now > grant.expires_at_unix_s {
                return Err("viewer grant has expired".into());
            }
        }
        let expected_host_control = NodeId::from_hex(&grant.host_node_id)
            .map_err(|e| format!("invalid host_node_id: {e}"))?;
        let expected_host_media = match grant.host_media_node_id.as_deref() {
            Some(hex) => {
                NodeId::from_hex(hex).map_err(|e| format!("invalid host_media_node_id: {e}"))?
            }
            None => expected_host_control,
        };
        let (control_peer, media_peer) = transport.peers();
        let control_candidates =
            expand_grant_candidates(&grant.control_candidates, control_peer, network.as_ref());
        let media_candidates =
            expand_grant_candidates(&grant.media_candidates, media_peer, network.as_ref());
        // Fail closed: a present-but-invalid `iroh` block (forbidden `*.iroh.network` relay,
        // merged `VO == VI`, malformed ids, no route) rejects the whole grant, even when
        // `quinn` candidates exist. It is never silently dropped.
        let iroh = match grant.iroh.as_ref() {
            Some(block) if grant.direction == ScreenDialDirection::ViewerDialsHost => {
                if let Some(relay) = grant.relay.as_ref() {
                    relay
                        .validate()
                        .map_err(|e| format!("viewer grant relay descriptor rejected: {e}"))?;
                }
                let block = block.clone().with_relay_fallback(grant.relay.as_ref());
                block
                    .validate_dialable()
                    .map_err(|e| format!("viewer grant iroh block rejected: {e}"))?;
                cfg!(feature = "iroh-wan").then_some(block)
            }
            _ => None,
        };
        if grant.direction == ScreenDialDirection::ViewerDialsHost
            && (control_candidates.is_empty() || media_candidates.is_empty())
            && iroh.is_none()
        {
            return Err("ViewerDialsHost grant needs dialable control AND media candidates".into());
        }
        Ok(Self {
            recovery: None,
            session_id: grant.session_id.clone(),
            session_binding_token: grant.session_binding_token.clone(),
            pin_scheme: grant.pin_scheme,
            direction: grant.direction,
            transport,
            expected_host_control,
            expected_host_media,
            control_candidates,
            media_candidates,
            permissions: grant.permissions,
            decoder_factory: None,
            telemetry: None,
            power: None,
            network,
            bulk_expected_bytes: 0,
            bulk_stats: None,
            relay_clamp: None,
            iroh,
            expires_at_unix_s: grant.expires_at_unix_s,
            pixel_format: grant.negotiated_chroma.map(PixelFormat::from),
            portal_tap: None,
            portal_receiver: None,
            static_tile_receiver: None,
            gdr_loss_recovery: false,
        })
    }

    /// Override the negotiated video pixel format (`Nv12` when `None`).
    #[must_use]
    pub fn with_pixel_format(mut self, pixel_format: PixelFormat) -> Self {
        self.pixel_format = Some(pixel_format);
        self
    }

    /// Opt-in runtime composition hook attaching a zero-reencode
    /// [`crate::portal::PortalFrameTap`] receiving reassembled 1st-gen frames before decode
    /// submission and wiring upstream keyframe requests into `VACK`.
    ///
    /// Wired by the multi-hop coordinator / FFI layer (`PluggedInViewerSession` / Apple FFI);
    /// defaults to `None` (fail-closed off) for ordinary single-hop sessions.
    #[must_use]
    pub fn with_portal_tap(mut self, tap: Arc<crate::portal::PortalFrameTap>) -> Self {
        self.portal_tap = Some(tap);
        self
    }

    /// Opt-in runtime composition hook attaching a [`crate::portal::PortalReceiverSink`] to
    /// negotiate `MAGIC_PRTL`, receive `MAGIC_PRCT` portal layout updates (echoing `MAGIC_PRCA`),
    /// and reassemble `MAGIC_PVID` 1st-generation portal frames.
    ///
    /// Wired by the multi-hop coordinator / FFI layer (`PluggedInViewerSession` / Apple FFI);
    /// defaults to `None` (fail-closed off) for ordinary single-hop sessions.
    #[must_use]
    pub fn with_portal_receiver(
        mut self,
        receiver: Arc<dyn crate::portal::PortalReceiverSink>,
    ) -> Self {
        self.portal_receiver = Some(receiver);
        self
    }

    /// Opt-in runtime composition hook attaching a [`crate::tile_lane::StaticTileReceiverSink`]
    /// to negotiate `MAGIC_RTIL` and receive decoded lossless RGBA dirty-tile patches over the
    /// `VI` bulk lane.
    ///
    /// Wired by the multi-hop coordinator / FFI layer (`PluggedInViewerSession` / Apple FFI);
    /// defaults to `None` (fail-closed off) for ordinary single-hop sessions.
    #[must_use]
    pub fn with_static_tile_receiver(
        mut self,
        receiver: Arc<dyn crate::tile_lane::StaticTileReceiverSink>,
    ) -> Self {
        self.static_tile_receiver = Some(receiver);
        self
    }

    /// Opt-in hook enabling bilateral `MAGIC_GDR1` Gradual Decoder Refresh loss recovery
    /// negotiation (fail-closed `false` by default for ordinary single-hop sessions).
    ///
    /// The viewer only advertises `MAGIC_GDR1` when `enabled` is `true`, and activates
    /// `FrameReassembler::set_gdr_enabled(true)` only after the host echoes `MAGIC_GDR1`.
    #[must_use]
    pub fn with_gdr_loss_recovery(mut self, enabled: bool) -> Self {
        self.gdr_loss_recovery = enabled;
        self
    }

    /// Use a custom [`DecoderFactory`] (e.g. `NullDecoderFactory` in headless harnesses).
    #[must_use]
    pub fn with_decoder_factory(mut self, factory: Arc<dyn DecoderFactory>) -> Self {
        self.decoder_factory = Some(factory);
        self
    }

    /// Record viewer telemetry into `telemetry` (shared with a host or trace writer).
    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<TelemetryHub>) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    /// Hold a display-sleep assertion while active and tear down on system sleep.
    #[must_use]
    pub fn with_power(mut self, power: Arc<PowerCoordinator>) -> Self {
        self.power = Some(power);
        self
    }

    /// Rebind both endpoints (debounced ~75 ms) on network changes from `network`, and scope
    /// later `fe80::/10` expansion with its interfaces.
    #[must_use]
    pub fn with_network(mut self, network: Arc<NetworkCoordinator>) -> Self {
        self.network = Some(network);
        self
    }

    /// Receive and verify the host's synthetic bulk workload (`expected_bytes`) concurrently
    /// with video, publishing results into `stats`.
    #[must_use]
    pub fn with_bulk_receiver(
        mut self,
        expected_bytes: usize,
        stats: Arc<PinnedViewerBulkStats>,
    ) -> Self {
        self.bulk_expected_bytes = expected_bytes;
        self.bulk_stats = Some(stats);
        self
    }

    /// Attach a shared ADR-006 [`crate::relay_clamp::RelayClampGovernor`] to the viewer.
    #[must_use]
    pub fn with_relay_clamp(
        mut self,
        relay_clamp: Arc<crate::relay_clamp::RelayClampGovernor>,
    ) -> Self {
        self.relay_clamp = Some(relay_clamp);
        self
    }

    fn allow_input(&self) -> bool {
        self.permissions == ScreenPermission::Interactive
    }
}

#[derive(Debug)]
enum PinnedViewerCommand {
    Mute(bool),
    CancelSound,
    ForwardInput(InputEvent),
    /// Atomic `PIFN` fenced disruptive HID input (`fence_seq`, `ev`) queued before `VO` publishes.
    ForwardFencedInput(u64, InputEvent),
    /// Mobile `NWPathMonitor` / `ConnectivityManager` transition: rebind `quinn` endpoints
    /// and the active Tier 3 `iroh` rig at once.
    NetworkChange(plugged_in_protocol::MobileNetworkKind, Option<String>),
    ReleaseAllNow,
    /// Send a `PTXF` text-commit fence datagram before queued disruptive HID input.
    SendTextFence(u64),
    ForceKeyframe,
    /// Mark a portal stream needing a keyframe and transmit `MAGIC_PKFR` on `VO`.
    RequestPortalKeyframe {
        stream_id: u8,
        stream_gen: u32,
    },
    /// Signal that the attached [`crate::portal::PortalReceiverSink`] became ready so the viewer
    /// loop advertises `MAGIC_PRTL` immediately.
    PortalReady,
    /// Update the host's live quality preset (`Auto` / `CrispText` / `LowLatencyMotion`).
    SetQualityPreset(plugged_in_protocol::QualityPreset),
    /// Compositor/vsync confirmation `(frame_id, present_ts_us)`.
    FramePresented(u32, u64),
    /// Renderer coalesced an unrendered frame in its latest-frame-wins slot.
    FrameOverwritten,
    /// Initiate a low-priority `PIFS` v1 file offer on the live `VO` control leg.
    SendFileDrop(crate::pifs_service::ViewerFileDropRequest),
    /// Install or clear the viewer-side incoming host-to-viewer `PIFS` v1 acceptor config.
    SetIncomingPifs {
        slot: Option<IncomingPifsSlot>,
        detached_manager: Option<std::sync::Weak<crate::pifs_service::PifsReceiverManager>>,
    },
    Shutdown,
}

#[derive(Clone)]
struct IncomingPifsSlot {
    config: crate::pifs_service::HostPifsConfig,
    stats: Arc<crate::pinned::PinnedHostStats>,
}

impl std::fmt::Debug for IncomingPifsSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingPifsSlot")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

type ViewerPifsAcceptor = (
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
);

async fn shutdown_viewer_pifs_acceptor(acceptor: &mut Option<ViewerPifsAcceptor>) {
    if let Some((tx, mut task)) = acceptor.take() {
        tx.send_replace(true);
        if tokio::time::timeout(Duration::from_millis(200), &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = tokio::time::timeout(Duration::from_millis(100), &mut task).await;
        }
    }
}

async fn replace_viewer_pifs_acceptor(
    acceptor: &mut Option<ViewerPifsAcceptor>,
    control: &LegSession,
    incoming_slot: &Arc<std::sync::Mutex<Option<IncomingPifsSlot>>>,
    allow_input: bool,
    relay_clamp: &Arc<crate::relay_clamp::RelayClampGovernor>,
    pifs_capabilities: &Arc<std::sync::Mutex<Option<plugged_in_protocol::PifsCapabilities>>>,
) {
    shutdown_viewer_pifs_acceptor(acceptor).await;
    let slot = incoming_slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    *acceptor = slot
        .zip(control.as_quinn().cloned())
        .map(|(slot, quinn_ctrl)| {
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let handle = tokio::spawn(crate::pifs_service::run_viewer_pifs_acceptor(
                quinn_ctrl,
                allow_input,
                Arc::clone(relay_clamp),
                Arc::clone(pifs_capabilities),
                slot.config,
                slot.stats,
                shutdown_rx,
            ));
            (shutdown_tx, handle)
        });
}

struct PinnedViewerShutdownGuard {
    tx: tokio::sync::mpsc::UnboundedSender<PinnedViewerCommand>,
    allow_input: bool,
    direct_input: Arc<DirectInputState>,
    text_state: Arc<Mutex<TextCommitChannelState>>,
    mic_revoke: Option<crate::audio::uplink::MicDrainer>,
    camera_revoke: Option<crate::camera::uplink::CameraDrainer>,
    active_presentation: Arc<AtomicBool>,
    /// Weak so a host that stores its own viewer handle never forms a cycle with the guard.
    host: std::sync::Weak<dyn ScreenShareHost>,
    spawned_at: Instant,
    join: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// Brief retry budget for acquiring `DirectInputState::key_tracker` inside `Drop` / `shutdown`
/// so a contended lock can never stall teardown past `VIEWER_THREAD_JOIN_BUDGET` (F-13 Bug 11).
const VIEWER_GUARD_KEY_LOCK_BUDGET: Duration = Duration::from_millis(50);

impl Drop for PinnedViewerShutdownGuard {
    fn drop(&mut self) {
        // Close text-commit admission synchronously before revoking media uplinks or issuing
        // final `ReleaseAll` so a racing `PTXA`-driven `PITX` can never transmit after release
        // when the last viewer handle is dropped without calling `shutdown()`.
        self.text_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mark_shutdown();
        // Synchronously revoke any uplink mic grant before waiting on input release or
        // the viewer event loop so `mic_tx_task` stops transmitting immediately.
        if let Some(m) = &self.mic_revoke {
            m.revoke();
        }
        if let Some(c) = &self.camera_revoke {
            c.revoke();
        }
        let drop_deadline = Instant::now() + VIEWER_THREAD_JOIN_BUDGET;
        if self.allow_input {
            // F-13 (Bugs 10 & 11): deactivate `active = false` immediately and try to issue
            // the final `ReleaseAll` + empty `PIKS` within a bounded lock budget, falling back
            // to the viewer thread's `ReleaseAllNow` + `Shutdown` if `key_tracker` is contended.
            let lock_budget = VIEWER_GUARD_KEY_LOCK_BUDGET
                .min(drop_deadline.saturating_duration_since(Instant::now()));
            let _ = self
                .direct_input
                .try_deactivate_and_release_all_bounded(lock_budget);
            let _ = self.tx.send(PinnedViewerCommand::ReleaseAllNow);
        } else {
            self.direct_input.mark_inactive_nonblocking();
        }
        let _ = self.tx.send(PinnedViewerCommand::Shutdown);
        let handle = self
            .join
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let Some(handle) = handle else {
            self.active_presentation.store(false, Ordering::Release);
            return;
        };
        let remaining = drop_deadline.saturating_duration_since(Instant::now());
        match join_bounded_blocking(
            handle,
            "plugged-in-pinned-viewer",
            self.spawned_at,
            remaining,
        ) {
            BoundedJoin::Joined(()) | BoundedJoin::SelfDetached => {
                self.active_presentation.store(false, Ordering::Release);
            }
            BoundedJoin::Abandoned(worker) | BoundedJoin::Panicked { worker, .. } => {
                // F-13 Bug 12: fence presentation callbacks before abandoning the viewer thread.
                self.active_presentation.store(false, Ordering::Release);
                // F-13 Bug 11: never block `Drop` on a potentially re-entrant/slow `on_notice`.
                report_abandoned_worker_nonblocking(self.host.upgrade(), &worker);
            }
        }
    }
}

/// Surface a detached or panicked native worker as a fault (operator notice plus stderr), never
/// as a clean stop.
fn report_abandoned_worker(host: Option<&dyn ScreenShareHost>, worker: &AbandonedWorker) {
    let notice = worker.notice();
    eprintln!("[plugged-in-session] {notice}");
    if let Some(host) = host {
        host.on_notice(notice);
    }
}

/// Non-blocking twin of [`report_abandoned_worker`] used from `Drop` so a slow or lock-reentrant
/// `host.on_notice` implementation can never stall `PinnedViewerShutdownGuard::drop` past its
/// teardown deadline (F-13 Bug 11).
fn report_abandoned_worker_nonblocking(
    host: Option<Arc<dyn ScreenShareHost>>,
    worker: &AbandonedWorker,
) {
    let notice = worker.notice();
    eprintln!("[plugged-in-session] {notice}");
    if let Some(host) = host {
        let _ = std::thread::Builder::new()
            .name("f13-notice".into())
            .spawn(move || host.on_notice(notice));
    }
}

/// Join the decoder thread within [`VIEWER_DECODER_JOIN_BUDGET`]. A wedged or panicked decoder
/// is fenced via `active_presentation = false`, detached and reported, and teardown continues
/// without its pending presentation metadata. Returns `(pending_meta, faulted)`.
async fn join_decoder_bounded(
    handle: std::thread::JoinHandle<HashMap<u32, PendingViewerFrameMeta>>,
    spawned_at: Instant,
    host: &dyn ScreenShareHost,
    active_presentation: &AtomicBool,
) -> (HashMap<u32, PendingViewerFrameMeta>, bool) {
    // Use the async bounded join so the single-threaded viewer Tokio runtime stays unblocked and
    // Quinn flushes the just-enqueued `ReleaseAll` / `PIKS` datagrams immediately before the 1 s
    // decoder teardown wait elapses.
    match join_bounded_async(
        handle,
        "plugged-in-pinned-decoder",
        spawned_at,
        VIEWER_DECODER_JOIN_BUDGET,
    )
    .await
    {
        BoundedJoin::Joined(meta) => (meta, false),
        BoundedJoin::Abandoned(worker) | BoundedJoin::Panicked { worker, .. } => {
            active_presentation.store(false, Ordering::Release);
            report_abandoned_worker(Some(host), &worker);
            (HashMap::new(), true)
        }
        BoundedJoin::SelfDetached => {
            active_presentation.store(false, Ordering::Release);
            (HashMap::new(), false)
        }
    }
}

/// Cadence for periodic viewer -> host `PIKS` key-state snapshots while any key/button is held
/// (keeps legitimate long holds alive past the host's 750 ms input-only deadman timeout).
const PINNED_KEY_SNAPSHOT_INTERVAL: Duration = Duration::from_millis(200);
/// Number of 200 ms heartbeat ticks (1.2 s total) to keep emitting empty `PIKS` snapshots after
/// transitioning to zero held keys/buttons so losing the initial 2x release burst + 2x empty
/// `PIKS` burst heals on the next heartbeat.
const PINNED_EMPTY_SNAPSHOT_TAIL_TICKS: u8 = 6;

#[inline]
const fn viewer_seq_is_strictly_newer(candidate: u64, baseline: u64) -> bool {
    candidate != 0 && (baseline == 0 || (candidate.wrapping_sub(baseline) as i64) > 0)
}

#[inline]
const fn is_discrete_input_kind(kind: InputKind) -> bool {
    crate::is_discrete_input_kind(kind)
}

fn encode_pinned_key_state_snapshot_with_epoch(
    snapshot: &KeyStateSnapshot,
    order_epoch: u32,
) -> Bytes {
    if order_epoch != 0 {
        let mut wire = [0u8; plugged_in_protocol::KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN];
        snapshot.encode_datagram_with_epoch(order_epoch, &mut wire);
        Bytes::copy_from_slice(&wire)
    } else {
        let mut wire = [0u8; KEY_STATE_SNAPSHOT_DATAGRAM_LEN];
        snapshot.encode_datagram(&mut wire);
        Bytes::copy_from_slice(&wire)
    }
}

fn send_pinned_key_state_snapshot_with_epoch<S: TransportSession>(
    session: &S,
    snapshot: &KeyStateSnapshot,
    order_epoch: u32,
    copies: usize,
) {
    let pkt = encode_pinned_key_state_snapshot_with_epoch(snapshot, order_epoch);
    for _ in 0..copies {
        let _ = session.send_raw_datagram(pkt.clone());
    }
}

/// Outcome of folding one viewer-originated discrete input event into [`ViewerKeyTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscreteRecordOutcome {
    /// Event sequence is stale (`seq <= last_seq` in wrapping serial order) and must be dropped
    /// without mutating tracker state or transmitting on the wire.
    RejectedStale,
    /// Event was accepted; carries an immediate `PIKS` snapshot to transmit on releases.
    Accepted(Option<KeyStateSnapshot>),
}

/// Viewer-side authoritative pressed-key/button tracker driving `PIKS` snapshots across both the
/// direct fast-path and the viewer event loop.
///
/// Tracks per-key and per-button sequence numbers independently so concurrent events for different
/// keys (e.g. `A-down(1)`, `B-down(3)`, `A-up(2)`) never drop `A-up(2)`, while still rejecting
/// out-of-order events for the same key or button (`A-down(1)` after `A-up(2)`).
#[derive(Debug)]
struct ViewerKeyTracker {
    held_keys: PressedKeys,
    held_buttons: u16,
    last_seq: u64,
    last_key_seq: Box<[u64]>,
    last_button_seq: [u64; 16],
    last_release_all_seq: u64,
    /// Bounded empty-state heartbeat tail (6 x 200 ms = 1.2 s) emitted after releasing to 0 held
    /// inputs so losing the initial release + 2x empty `PIKS` burst heals on the next heartbeat.
    empty_tail_ticks_remaining: u8,
    /// Monotonic non-zero discrete transition order epoch stamped onto viewer-emitted discrete
    /// `InputEvent`s so delayed unsequenced (`seq == 0`) releases cannot overwrite newer presses.
    order_epoch: u32,
}

impl Default for ViewerKeyTracker {
    fn default() -> Self {
        Self {
            held_keys: PressedKeys::default(),
            held_buttons: 0,
            last_seq: 0,
            last_key_seq: vec![0; 256].into_boxed_slice(),
            last_button_seq: [0; 16],
            last_release_all_seq: 0,
            empty_tail_ticks_remaining: 0,
            order_epoch: 0,
        }
    }
}

impl ViewerKeyTracker {
    #[inline]
    fn current_order_epoch(&self) -> u32 {
        self.order_epoch
    }

    #[inline]
    fn next_order_epoch(&mut self) -> u32 {
        let next = self.order_epoch.wrapping_add(1);
        self.order_epoch = if next == 0 { 1 } else { next };
        self.order_epoch
    }

    /// Stamp a viewer-monotonic discrete order epoch onto a discrete `InputEvent` (including
    /// events carrying a caller focus `epoch`, which pinned screen-share input does not use).
    /// If the caller explicitly set `INPUT_FLAG_DISCRETE_ORDER_EPOCH` with a strictly newer
    /// non-zero epoch, the tracker synchronises up to it so subsequent events stay strictly
    /// monotonic; otherwise a fresh monotonic epoch is allocated.
    fn stamp_discrete_wire_event(&mut self, ev: &InputEvent) -> InputEvent {
        let mut wire_ev = *ev;
        if matches!(
            wire_ev.kind,
            InputKind::KeyDown | InputKind::KeyUp | InputKind::MouseButton | InputKind::ReleaseAll
        ) {
            let already_stamped =
                (wire_ev.flags & plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH) != 0
                    && wire_ev.epoch != 0;
            if already_stamped
                && (self.order_epoch == 0
                    || (wire_ev.epoch.wrapping_sub(self.order_epoch) as i32) > 0)
            {
                self.order_epoch = wire_ev.epoch;
            } else {
                let epoch = self.next_order_epoch();
                wire_ev.flags |= plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH;
                wire_ev.epoch = epoch;
            }
        }
        wire_ev
    }
    fn current_snapshot(&self) -> Option<KeyStateSnapshot> {
        self.current_snapshot_with_epoch(false)
    }

    fn current_snapshot_with_epoch(
        &self,
        allow_unsequenced_epoch: bool,
    ) -> Option<KeyStateSnapshot> {
        if self.last_seq != 0 {
            Some(KeyStateSnapshot::new(
                self.last_seq,
                self.held_keys,
                self.held_buttons,
            ))
        } else if allow_unsequenced_epoch && self.order_epoch != 0 {
            Some(KeyStateSnapshot::new(0, self.held_keys, self.held_buttons))
        } else {
            None
        }
    }

    fn note_global_seq(&mut self, seq: u64) {
        if seq != 0 && (self.last_seq == 0 || viewer_seq_is_strictly_newer(seq, self.last_seq)) {
            self.last_seq = seq;
        }
    }

    /// Fold one viewer-originated `InputEvent`, rejecting stale per-key/per-button sequences
    /// and returning an immediate authoritative snapshot whenever a release occurs.
    fn record_event(&mut self, ev: &InputEvent) -> DiscreteRecordOutcome {
        match ev.kind {
            InputKind::KeyDown => {
                if let Ok(hid) = u8::try_from(ev.code) {
                    let idx = usize::from(hid);
                    if ev.seq != 0 {
                        let prev = self.last_key_seq[idx];
                        if prev != 0 && !viewer_seq_is_strictly_newer(ev.seq, prev) {
                            return DiscreteRecordOutcome::RejectedStale;
                        }
                        if self.last_release_all_seq != 0
                            && !viewer_seq_is_strictly_newer(ev.seq, self.last_release_all_seq)
                        {
                            return DiscreteRecordOutcome::RejectedStale;
                        }
                        self.last_key_seq[idx] = ev.seq;
                        self.note_global_seq(ev.seq);
                    }
                    self.held_keys.insert(hid);
                } else {
                    self.note_global_seq(ev.seq);
                }
                self.empty_tail_ticks_remaining = 0;
                DiscreteRecordOutcome::Accepted(None)
            }
            InputKind::KeyUp => {
                if let Ok(hid) = u8::try_from(ev.code) {
                    let idx = usize::from(hid);
                    if ev.seq != 0 {
                        let prev = self.last_key_seq[idx];
                        if prev != 0 && !viewer_seq_is_strictly_newer(ev.seq, prev) {
                            return DiscreteRecordOutcome::RejectedStale;
                        }
                        if self.last_release_all_seq != 0
                            && !viewer_seq_is_strictly_newer(ev.seq, self.last_release_all_seq)
                        {
                            return DiscreteRecordOutcome::RejectedStale;
                        }
                        self.last_key_seq[idx] = ev.seq;
                        self.note_global_seq(ev.seq);
                    }
                    self.held_keys.remove(hid);
                } else {
                    self.note_global_seq(ev.seq);
                }
                if self.held_keys.is_empty() && self.held_buttons == 0 {
                    self.empty_tail_ticks_remaining = PINNED_EMPTY_SNAPSHOT_TAIL_TICKS;
                }
                DiscreteRecordOutcome::Accepted(self.current_snapshot())
            }
            InputKind::MouseButton => {
                if ev.code < 16 {
                    let idx = usize::from(ev.code);
                    if ev.seq != 0 {
                        let prev = self.last_button_seq[idx];
                        if prev != 0 && !viewer_seq_is_strictly_newer(ev.seq, prev) {
                            return DiscreteRecordOutcome::RejectedStale;
                        }
                        if self.last_release_all_seq != 0
                            && !viewer_seq_is_strictly_newer(ev.seq, self.last_release_all_seq)
                        {
                            return DiscreteRecordOutcome::RejectedStale;
                        }
                        self.last_button_seq[idx] = ev.seq;
                        self.note_global_seq(ev.seq);
                    }
                    let mask = 1u16 << ev.code;
                    if ev.val_a != 0 {
                        self.held_buttons |= mask;
                        self.empty_tail_ticks_remaining = 0;
                        return DiscreteRecordOutcome::Accepted(None);
                    }
                    self.held_buttons &= !mask;
                    if self.held_keys.is_empty() && self.held_buttons == 0 {
                        self.empty_tail_ticks_remaining = PINNED_EMPTY_SNAPSHOT_TAIL_TICKS;
                    }
                    return DiscreteRecordOutcome::Accepted(self.current_snapshot());
                }
                self.note_global_seq(ev.seq);
                DiscreteRecordOutcome::Accepted(None)
            }
            InputKind::ReleaseAll => {
                if ev.seq != 0 {
                    if self.last_release_all_seq != 0
                        && !viewer_seq_is_strictly_newer(ev.seq, self.last_release_all_seq)
                    {
                        return DiscreteRecordOutcome::RejectedStale;
                    }
                    self.last_release_all_seq = ev.seq;
                    self.note_global_seq(ev.seq);
                }
                self.held_keys.clear();
                self.held_buttons = 0;
                self.empty_tail_ticks_remaining = PINNED_EMPTY_SNAPSHOT_TAIL_TICKS;
                DiscreteRecordOutcome::Accepted(self.current_snapshot())
            }
            _ => DiscreteRecordOutcome::Accepted(None),
        }
    }

    /// Record an unsequenced `ReleaseAll` without consuming the caller's next sequence number,
    /// emitting an immediate empty `PIKS` snapshot at `last_seq` and arming the bounded empty tail.
    fn record_release_all(&mut self) -> Option<KeyStateSnapshot> {
        self.held_keys.clear();
        self.held_buttons = 0;
        self.empty_tail_ticks_remaining = PINNED_EMPTY_SNAPSHOT_TAIL_TICKS;
        self.current_snapshot()
    }

    /// Return a periodic heartbeat snapshot while at least one key/button is held, OR for the
    /// bounded empty-state tail window immediately after transitioning to zero held inputs.
    #[cfg(test)]
    fn periodic_snapshot(&mut self) -> Option<KeyStateSnapshot> {
        self.periodic_snapshot_with_epoch(false)
    }

    fn periodic_snapshot_with_epoch(
        &mut self,
        allow_unsequenced_epoch: bool,
    ) -> Option<KeyStateSnapshot> {
        if !self.held_keys.is_empty() || self.held_buttons != 0 {
            return self.current_snapshot_with_epoch(allow_unsequenced_epoch);
        }
        if self.empty_tail_ticks_remaining > 0 {
            let snap = self.current_snapshot_with_epoch(allow_unsequenced_epoch)?;
            self.empty_tail_ticks_remaining -= 1;
            return Some(snap);
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrySendOutcome {
    /// Event was sent (or rejected as stale sequence) on the direct path.
    Handled,
    /// Session is already deactivated / shutting down; caller must drop the event.
    Deactivated,
    /// Legs have not been published yet; caller may queue on the viewer command channel.
    NotPublished,
}

type PublishedPair = (LegSession, LegSession);

/// Secondary `VO` control leg held only during make-before-break `G -> G+1` cutover overlap
/// windows or disjoint-NIC redundancy, strictly gated by [`should_mirror_input_dual_leg`].
struct DualLegMirror {
    control: LegSession,
    overlap_until_us: Option<u64>,
    primary_if: Option<String>,
    secondary_if: Option<String>,
}

impl DualLegMirror {
    fn should_mirror(&self, now_us: u64) -> bool {
        if self.control.is_closed() {
            return false;
        }
        let in_cutover_overlap = self.overlap_until_us.is_some_and(|until| now_us < until);
        should_mirror_input_dual_leg(
            in_cutover_overlap,
            self.primary_if.as_deref(),
            self.secondary_if.as_deref(),
        )
    }
}

struct DirectInputState {
    // Preserve the single-publication fast path unless recovery is opted in.
    fixed: OnceLock<PublishedPair>,
    replaceable: Option<std::sync::RwLock<Option<PublishedPair>>>,
    /// Optional dual-leg `VO` mirror slot (allocated only when `recovery.enabled == true`).
    mirror_control: Option<std::sync::RwLock<Option<DualLegMirror>>>,
    active: AtomicBool,
    /// Permanently `true` once shutdown/final-release starts, so `publish_legs` or queued
    /// fallback sends can never re-open input emission after final release (F-13 Bug 10).
    deactivated: AtomicBool,
    telemetry: std::sync::Weak<TelemetryHub>,
    /// Immutable copy of `TelemetryHub::has_writer()` so high-rate `MouseAbs` moves avoid
    /// `Weak::upgrade()`, `now_monotonic_us()`, and the `FlightRecorder` mutex when no JSONL
    /// trace writer is attached.
    telemetry_has_writer: bool,
    key_tracker: Mutex<ViewerKeyTracker>,
    portal_enabled: bool,
    portal_relay_clamp: Option<Arc<crate::relay_clamp::RelayClampGovernor>>,
    /// Packed `(seq << 1) | (suspended as u64)` desired viewer-side portal relay state (`0` = no
    /// transition sent yet / direct).
    portal_prsp_desired: AtomicU64,
    /// Packed `(seq << 1) | (suspended as u64)` last transition acknowledged by host `MAGIC_PRSA`.
    portal_prsp_acked: AtomicU64,
    /// `true` once the current host connection has sent `MAGIC_PRTL` or a valid `MAGIC_PRCT`,
    /// proving it understands `MAGIC_PRSP`/`MAGIC_PRSA`. Reset on disconnect / replacement so
    /// legacy non-portal hosts never stall input during relay.
    portal_host_negotiated: AtomicBool,
    /// `true` once the current host connection has sent `MAGIC_PIKE`, proving it understands
    /// 50-byte epoch-tagged `MAGIC_PIKS` snapshots (including `seq == 0`). When `false`, the
    /// viewer emits legacy 46-byte `PIKS` frames for full backward compatibility.
    piks_epoch_negotiated: Arc<AtomicBool>,
    /// Lock-free mirror of `ViewerKeyTracker::order_epoch` stamped onto `MouseAbs` moves so
    /// host focus transitions fence in-flight delayed unsequenced keypresses without acquiring
    /// `key_tracker` or allocating on the pointer hot path.
    current_order_epoch: AtomicU32,
}

impl DirectInputState {
    fn new(telemetry: &Arc<TelemetryHub>) -> Self {
        Self {
            fixed: OnceLock::new(),
            replaceable: None,
            mirror_control: None,
            active: AtomicBool::new(false),
            deactivated: AtomicBool::new(false),
            telemetry: Arc::downgrade(telemetry),
            telemetry_has_writer: telemetry.has_writer(),
            key_tracker: Mutex::new(ViewerKeyTracker::default()),
            portal_enabled: false,
            portal_relay_clamp: None,
            portal_prsp_desired: AtomicU64::new(0),
            portal_prsp_acked: AtomicU64::new(0),
            portal_host_negotiated: AtomicBool::new(false),
            piks_epoch_negotiated: Arc::new(AtomicBool::new(false)),
            current_order_epoch: AtomicU32::new(0),
        }
    }

    #[inline]
    fn set_piks_epoch_negotiated(&self, negotiated: bool) {
        self.piks_epoch_negotiated
            .store(negotiated, Ordering::Release);
    }

    #[inline]
    fn piks_epoch_negotiated(&self) -> bool {
        self.piks_epoch_negotiated.load(Ordering::Acquire)
    }

    /// Transition `piks_epoch_negotiated` to `true` upon receiving `MAGIC_PIKE` and immediately
    /// emit a reconciliation 50-byte `PIKS` burst if discrete unsequenced/sequenced input
    /// already occurred before negotiation finished (H3).
    fn on_piks_epoch_negotiated<S: TransportSession>(&self, control: &S) {
        let was = self.piks_epoch_negotiated.swap(true, Ordering::AcqRel);
        if was {
            return;
        }
        let mut tracker = self
            .key_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let snap_epoch = tracker.current_order_epoch();
        if snap_epoch == 0 {
            return;
        }
        if tracker.held_keys.is_empty() && tracker.held_buttons == 0 {
            tracker.empty_tail_ticks_remaining = PINNED_EMPTY_SNAPSHOT_TAIL_TICKS;
        }
        if let Some(snapshot) = tracker.current_snapshot_with_epoch(true) {
            send_pinned_key_state_snapshot_with_epoch(control, &snapshot, snap_epoch, 2);
        }
    }

    #[inline]
    fn set_portal_host_negotiated(&self, negotiated: bool) {
        if !self.portal_enabled {
            return;
        }
        self.portal_host_negotiated
            .store(negotiated, Ordering::Release);
    }

    #[inline]
    fn is_portal_host_negotiated(&self) -> bool {
        self.portal_enabled && self.portal_host_negotiated.load(Ordering::Acquire)
    }

    #[inline]
    fn transition_portal_relay(&self, suspended: bool) -> (bool, u64) {
        if !self.portal_enabled {
            return (false, 0);
        }
        let target_bit = u64::from(suspended);
        let mut cur = self.portal_prsp_desired.load(Ordering::Acquire);
        loop {
            let cur_seq = cur >> 1;
            let cur_suspended = (cur & 1) != 0;
            if cur_seq > 0 && cur_suspended == suspended {
                return (false, cur_seq);
            }
            let new_seq = cur_seq.min(crate::portal::PRSP_MAX_SEQ - 1) + 1;
            let next = (new_seq << 1) | target_bit;
            match self.portal_prsp_desired.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return (true, new_seq),
                Err(observed) => cur = observed,
            }
        }
    }

    #[inline]
    fn portal_prsp_state(&self) -> (bool, u64) {
        let desired = self.portal_prsp_desired.load(Ordering::Acquire);
        ((desired & 1) != 0, desired >> 1)
    }

    #[inline]
    fn is_portal_prsp_acked(&self) -> bool {
        let desired = self.portal_prsp_desired.load(Ordering::Acquire);
        desired == 0 || self.portal_prsp_acked.load(Ordering::Acquire) == desired
    }

    #[inline]
    fn is_portal_relay_awaiting_ack(&self) -> bool {
        self.portal_enabled
            && self.portal_host_negotiated.load(Ordering::Acquire)
            && !self.is_portal_prsp_acked()
    }

    #[inline]
    fn ack_portal_prsp(&self, suspended: bool, seq: u64) -> bool {
        if !self.portal_enabled || seq == 0 || seq > crate::portal::PRSP_MAX_SEQ {
            return false;
        }
        let ack_packed = (seq << 1) | u64::from(suspended);
        let desired = self.portal_prsp_desired.load(Ordering::Acquire);
        if desired != 0 && ack_packed == desired {
            self.portal_prsp_acked.store(ack_packed, Ordering::Release);
            true
        } else {
            false
        }
    }

    #[inline]
    fn reset_portal_prsp_on_reconnect(&self, initially_relayed: bool) {
        if !self.portal_enabled {
            return;
        }
        self.portal_host_negotiated.store(false, Ordering::Release);
        self.portal_prsp_acked.store(0, Ordering::Release);
        let desired = if initially_relayed {
            (1u64 << 1) | 1
        } else {
            0
        };
        self.portal_prsp_desired.store(desired, Ordering::Release);
    }

    /// Zero-allocation relay guard executed immediately before transmitting viewer input or text
    /// on `VO` when a portal receiver is attached. Ensures sequenced `MAGIC_PRSP` precedes input
    /// and gates unsafe input/text on portal-negotiated hosts until host `MAGIC_PRSA` confirms
    /// the current suspend or resume transition.
    #[inline]
    fn portal_relay_permits_input<S: TransportSession>(&self, control: &S) -> bool {
        // R48 M10: Legacy peers that have not negotiated `MAGIC_PRTL` / `MAGIC_PRCT` never
        // process `MAGIC_PRSP` or reply with `MAGIC_PRSA`. Skip relay suspension transmissions
        // entirely for unnegotiated peers so pointer hot paths over DERP incur zero extra
        // allocations and zero wasted `PRSP` datagrams.
        if !self.portal_enabled || !self.portal_host_negotiated.load(Ordering::Acquire) {
            return true;
        }
        let relayed = self
            .portal_relay_clamp
            .as_ref()
            .is_some_and(|c| c.is_relayed())
            || control.is_relayed()
            || self.leg(true).is_some_and(|m| m.is_relayed());
        if !relayed {
            if !self.is_portal_prsp_acked() {
                let (cur_suspended, cur_seq) = self.portal_prsp_state();
                if cur_seq > 0 {
                    let wire = crate::portal::encode_portal_relay_suspend(cur_suspended, cur_seq);
                    let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
                }
                return false;
            }
            return true;
        }
        let (changed, seq) = self.transition_portal_relay(true);
        if changed || !self.is_portal_prsp_acked() {
            let wire = crate::portal::encode_portal_relay_suspend(true, seq);
            let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
            return false;
        }
        true
    }

    fn set_mirror_control(
        &self,
        control: LegSession,
        overlap_until_us: Option<u64>,
        primary_if: Option<String>,
        secondary_if: Option<String>,
    ) {
        if let Some(slot) = &self.mirror_control {
            *slot
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(DualLegMirror {
                control,
                overlap_until_us,
                primary_if,
                secondary_if,
            });
        }
    }

    fn clear_mirror_control(&self) -> Option<LegSession> {
        self.mirror_control.as_ref().and_then(|slot| {
            slot.write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .map(|m| m.control)
        })
    }

    #[inline]
    fn mirror_input_if_enabled(
        &self,
        ev: &InputEvent,
        fence_seq: Option<u64>,
        snapshot: Option<&KeyStateSnapshot>,
        snapshot_order_epoch: u32,
    ) {
        let Some(slot) = &self.mirror_control else {
            return;
        };
        let guard = slot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(mirror) = guard.as_ref() else {
            return;
        };
        if !mirror.should_mirror(now_monotonic_us()) {
            return;
        }
        if let Some(seq) = fence_seq {
            let pkt = crate::pinned::encode_pifn_datagram(seq, ev);
            let _ = mirror
                .control
                .send_raw_datagram(Bytes::copy_from_slice(&pkt));
        } else {
            send_pinned_input_datagram(&mirror.control, ev);
        }
        if let Some(snapshot) = snapshot {
            send_pinned_key_state_snapshot_with_epoch(
                &mirror.control,
                snapshot,
                snapshot_order_epoch,
                2,
            );
        }
    }

    fn mirror_release_all_if_present(&self, release_ev: &InputEvent) {
        let Some(slot) = &self.mirror_control else {
            return;
        };
        let guard = slot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mirror) = guard.as_ref()
            && !mirror.control.is_closed()
        {
            send_pinned_input_datagram(&mirror.control, release_ev);
        }
    }

    #[inline]
    fn mirror_raw_control_if_enabled(&self, pkt: &[u8]) {
        let Some(slot) = &self.mirror_control else {
            return;
        };
        let guard = slot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(mirror) = guard.as_ref() else {
            return;
        };
        if !mirror.should_mirror(now_monotonic_us()) {
            return;
        }
        let _ = mirror
            .control
            .send_raw_datagram(Bytes::copy_from_slice(pkt));
    }

    /// Transmit a raw `VO` control datagram on the published primary leg (and active mirror leg
    /// during overlap) without touching `key_tracker`.
    fn try_send_raw_control(&self, pkt: &[u8]) -> bool {
        if self.deactivated.load(Ordering::Acquire) || !self.active.load(Ordering::Acquire) {
            return false;
        }
        let Some(control) = self.leg(false) else {
            return false;
        };
        if control.is_closed() {
            return false;
        }
        let _ = control.send_raw_datagram(Bytes::copy_from_slice(pkt));
        self.mirror_raw_control_if_enabled(pkt);
        true
    }

    fn leg(&self, media: bool) -> Option<std::borrow::Cow<'_, LegSession>> {
        use std::borrow::Cow;
        if let Some(slot) = &self.replaceable {
            let pair = slot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (c, m) = pair.as_ref()?;
            Some(Cow::Owned(if media { m } else { c }.clone()))
        } else {
            let (c, m) = self.fixed.get()?;
            Some(Cow::Borrowed(if media { m } else { c }))
        }
    }

    fn pause(&self, control: &LegSession, allow_input: bool) {
        self.active.store(false, Ordering::Release);
        let mirror = self.clear_mirror_control();
        let mut tracker = self
            .key_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if allow_input {
            let _ = tracker.record_release_all();
            let use_epoch = self.piks_epoch_negotiated();
            let mut release_ev = tracker.stamp_discrete_wire_event(&InputEvent::new(
                0,
                now_monotonic_us(),
                InputKind::ReleaseAll,
                0,
                0,
                0,
            ));
            if use_epoch {
                release_ev.flags |= plugged_in_protocol::INPUT_FLAG_PIKS_EPOCH_ACTIVE;
            }
            self.current_order_epoch
                .store(tracker.current_order_epoch(), Ordering::Release);
            let snap_epoch = if use_epoch {
                tracker.current_order_epoch()
            } else {
                0
            };
            let snapshot = tracker.current_snapshot_with_epoch(use_epoch);
            send_pinned_input_datagram(control, &release_ev);
            if let Some(ref m) = mirror
                && !m.is_closed()
            {
                send_pinned_input_datagram(m, &release_ev);
            }
            if let Some(snapshot) = snapshot {
                send_pinned_key_state_snapshot_with_epoch(control, &snapshot, snap_epoch, 2);
                if let Some(ref m) = mirror
                    && !m.is_closed()
                {
                    send_pinned_key_state_snapshot_with_epoch(m, &snapshot, snap_epoch, 2);
                }
            }
        }
        let saved_epoch = tracker.order_epoch;
        *tracker = ViewerKeyTracker::default();
        tracker.order_epoch = saved_epoch;
    }

    /// Transmit one input event on `control` (either `PIIN` or atomic `PIFN` when `fence_seq` is
    /// `Some`), holding `key_tracker` across the `active` recheck, sequence validation, state
    /// update, and wire transmission so concurrent callers can never interleave `Down(1)` after
    /// `Up(2)` or emit a racing `KeyDown` after final release (`active = false`) (F-13 Bug 10).
    fn send_input_on_maybe_fenced<S: TransportSession>(
        &self,
        control: &S,
        ev: &InputEvent,
        fence_seq: Option<u64>,
    ) -> bool {
        if !is_discrete_input_kind(ev.kind) {
            if !self.active.load(Ordering::Acquire) {
                return false;
            }
            if !self.portal_relay_permits_input(control) {
                return false;
            }
            let mut wire_ev = *ev;
            if wire_ev.kind == InputKind::MouseAbs {
                let cur_epoch = self.current_order_epoch.load(Ordering::Acquire);
                if cur_epoch != 0 {
                    let has_ep =
                        (wire_ev.flags & plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH) != 0
                            && wire_ev.epoch != 0;
                    if !has_ep || (cur_epoch.wrapping_sub(wire_ev.epoch) as i32) > 0 {
                        wire_ev.flags |= plugged_in_protocol::INPUT_FLAG_DISCRETE_ORDER_EPOCH;
                        wire_ev.epoch = cur_epoch;
                    }
                }
                if self.piks_epoch_negotiated() {
                    wire_ev.flags |= plugged_in_protocol::INPUT_FLAG_PIKS_EPOCH_ACTIVE;
                }
            }
            if let Some(seq) = fence_seq {
                let pkt = crate::pinned::encode_pifn_datagram(seq, &wire_ev);
                let _ = control.send_raw_datagram(Bytes::copy_from_slice(&pkt));
            } else {
                send_pinned_input_datagram(control, &wire_ev);
            }
            self.mirror_input_if_enabled(&wire_ev, fence_seq, None, 0);
            return true;
        }
        let mut tracker = self
            .key_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // F-13 Bug 10: recheck `active` AFTER acquiring `key_tracker` so a thread that passed
        // the pre-lock check before final release can NEVER emit after `active = false`.
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        // An old sender may have been descheduled across pause + republish.
        if self.replaceable.is_some() && control.is_closed() {
            return false;
        }
        let is_release = ev.kind == InputKind::ReleaseAll
            || ev.kind == InputKind::KeyUp
            || (ev.kind == InputKind::MouseButton && ev.val_a == 0);
        let should_emit_snapshot = ev.kind == InputKind::ReleaseAll
            || ev.kind == InputKind::KeyUp
            || (ev.kind == InputKind::MouseButton && ev.code < 16 && ev.val_a == 0);
        if is_release {
            // Release events (`ReleaseAll`, `KeyUp`, `MouseButton(up)`) are strictly monotonic
            // toward the safe idle state and bypass the `PRSA` routing barrier (poking any
            // unacknowledged `PRSP` first) so releases never leave keys stuck and never require
            // deferred post-`PRSA` reconciliation bursts that could race or reorder behind fresh
            // presses.
            if ev.kind != InputKind::ReleaseAll {
                let _ = self.portal_relay_permits_input(control);
            }
            if matches!(
                tracker.record_event(ev),
                DiscreteRecordOutcome::RejectedStale
            ) {
                return false;
            }
        } else {
            if !self.portal_relay_permits_input(control) {
                return false;
            }
            if matches!(
                tracker.record_event(ev),
                DiscreteRecordOutcome::RejectedStale
            ) {
                return false;
            }
        }
        let mut wire_ev = tracker.stamp_discrete_wire_event(ev);
        let use_epoch = self.piks_epoch_negotiated();
        if use_epoch {
            wire_ev.flags |= plugged_in_protocol::INPUT_FLAG_PIKS_EPOCH_ACTIVE;
        }
        self.current_order_epoch
            .store(tracker.current_order_epoch(), Ordering::Release);
        let snap_epoch = if use_epoch {
            tracker.current_order_epoch()
        } else {
            0
        };
        let snapshot = if should_emit_snapshot {
            tracker.current_snapshot_with_epoch(use_epoch)
        } else {
            None
        };
        if let Some(seq) = fence_seq {
            let pkt = crate::pinned::encode_pifn_datagram(seq, &wire_ev);
            let _ = control.send_raw_datagram(Bytes::copy_from_slice(&pkt));
        } else {
            send_pinned_input_datagram(control, &wire_ev);
        }
        if let Some(ref snapshot) = snapshot {
            send_pinned_key_state_snapshot_with_epoch(control, snapshot, snap_epoch, 2);
        }
        self.mirror_input_if_enabled(&wire_ev, fence_seq, snapshot.as_ref(), snap_epoch);
        true
    }

    fn send_input_on<S: TransportSession>(&self, control: &S, ev: &InputEvent) -> bool {
        self.send_input_on_maybe_fenced(control, ev, None)
    }

    fn send_fenced_input_on<S: TransportSession>(
        &self,
        control: &S,
        ev: &InputEvent,
        fence_seq: u64,
    ) -> bool {
        self.send_input_on_maybe_fenced(control, ev, Some(fence_seq))
    }

    /// Atomically advance tracker state and transmit 3x `ReleaseAll` + 2x empty `PIKS` under the
    /// tracker lock so no concurrent discrete event or heartbeat can overtake it.
    fn send_release_all_on<S: TransportSession>(&self, control: &S) {
        let mut tracker = self
            .key_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = tracker.record_release_all();
        let mut release_ev = tracker.stamp_discrete_wire_event(&InputEvent::new(
            0,
            now_monotonic_us(),
            InputKind::ReleaseAll,
            0,
            0,
            0,
        ));
        let use_epoch = self.piks_epoch_negotiated();
        if use_epoch {
            release_ev.flags |= plugged_in_protocol::INPUT_FLAG_PIKS_EPOCH_ACTIVE;
        }
        self.current_order_epoch
            .store(tracker.current_order_epoch(), Ordering::Release);
        let snap_epoch = if use_epoch {
            tracker.current_order_epoch()
        } else {
            0
        };
        let snapshot = tracker.current_snapshot_with_epoch(use_epoch);
        send_pinned_input_datagram(control, &release_ev);
        self.mirror_release_all_if_present(&release_ev);
        if let Some(snapshot) = snapshot {
            send_pinned_key_state_snapshot_with_epoch(control, &snapshot, snap_epoch, 2);
        }
    }

    /// Linearise final deactivation (`active = false`) together with the final `ReleaseAll` +
    /// empty `PIKS` burst under `key_tracker` (F-13 Bug 10).
    fn deactivate_and_release_all_on<S: TransportSession>(&self, control: &S) {
        self.deactivated.store(true, Ordering::Release);
        let mirror = self.clear_mirror_control();
        let mut tracker = self
            .key_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.active.store(false, Ordering::Release);
        let _ = tracker.record_release_all();
        let mut release_ev = tracker.stamp_discrete_wire_event(&InputEvent::new(
            0,
            now_monotonic_us(),
            InputKind::ReleaseAll,
            0,
            0,
            0,
        ));
        let use_epoch = self.piks_epoch_negotiated();
        if use_epoch {
            release_ev.flags |= plugged_in_protocol::INPUT_FLAG_PIKS_EPOCH_ACTIVE;
        }
        self.current_order_epoch
            .store(tracker.current_order_epoch(), Ordering::Release);
        let snap_epoch = if use_epoch {
            tracker.current_order_epoch()
        } else {
            0
        };
        let snapshot = tracker.current_snapshot_with_epoch(use_epoch);
        send_pinned_input_datagram(control, &release_ev);
        if let Some(ref m) = mirror
            && !m.is_closed()
        {
            send_pinned_input_datagram(m, &release_ev);
        }
        if let Some(snapshot) = snapshot {
            send_pinned_key_state_snapshot_with_epoch(control, &snapshot, snap_epoch, 2);
            if let Some(ref m) = mirror
                && !m.is_closed()
            {
                send_pinned_key_state_snapshot_with_epoch(m, &snapshot, snap_epoch, 2);
            }
        }
    }

    /// Atomically sample and transmit a periodic `PIKS` heartbeat (held state or empty tail) under
    /// the tracker lock so an older heartbeat can never race after a newer release or shutdown.
    fn send_periodic_snapshot_on<S: TransportSession>(
        &self,
        control: &S,
    ) -> Option<KeyStateSnapshot> {
        let mut tracker = self
            .key_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.active.load(Ordering::Acquire) {
            return None;
        }
        if !self.portal_relay_permits_input(control) {
            return None;
        }
        let use_epoch = self.piks_epoch_negotiated();
        let snapshot = tracker.periodic_snapshot_with_epoch(use_epoch)?;
        let snap_epoch = if use_epoch {
            tracker.current_order_epoch()
        } else {
            0
        };
        send_pinned_key_state_snapshot_with_epoch(control, &snapshot, snap_epoch, 1);
        Some(snapshot)
    }

    fn publish_legs(&self, control: LegSession, media: LegSession) {
        let _tracker = self
            .key_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = &self.replaceable {
            *slot
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((control, media));
        } else {
            let _ = self.fixed.set((control, media));
        }
        if !self.deactivated.load(Ordering::Acquire) {
            self.active.store(true, Ordering::Release);
        }
    }

    fn live_media(&self) -> Option<std::borrow::Cow<'_, LegSession>> {
        if !self.active.load(Ordering::Acquire) {
            return None;
        }
        self.leg(true).filter(|m| !m.is_closed())
    }

    /// Live `VI` media leg first (actual video transport), else the `VO` control leg.
    fn live_telemetry_leg(&self) -> Option<std::borrow::Cow<'_, LegSession>> {
        self.live_media().or_else(|| self.live_control())
    }

    fn deactivate(&self) {
        self.deactivated.store(true, Ordering::Release);
        let _ = self.clear_mirror_control();
        let _tracker = self
            .key_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.active.store(false, Ordering::Release);
    }

    fn mark_inactive_nonblocking(&self) {
        self.deactivated.store(true, Ordering::Release);
        self.active.store(false, Ordering::Release);
    }

    fn live_control(&self) -> Option<std::borrow::Cow<'_, LegSession>> {
        if !self.active.load(Ordering::Acquire) {
            return None;
        }
        self.leg(false).filter(|c| !c.is_closed())
    }

    fn try_send_input(&self, ev: &InputEvent) -> TrySendOutcome {
        self.try_send_input_maybe_fenced(ev, None)
    }

    fn try_send_fenced_input(&self, fence_seq: u64, ev: &InputEvent) -> TrySendOutcome {
        self.try_send_input_maybe_fenced(ev, Some(fence_seq))
    }

    fn try_send_input_maybe_fenced(
        &self,
        ev: &InputEvent,
        fence_seq: Option<u64>,
    ) -> TrySendOutcome {
        if self.deactivated.load(Ordering::Acquire) {
            return TrySendOutcome::Deactivated;
        }
        if !self.active.load(Ordering::Acquire) {
            return if self.leg(false).is_none() {
                TrySendOutcome::NotPublished
            } else {
                TrySendOutcome::Deactivated
            };
        }
        let Some(control) = self.leg(false) else {
            return TrySendOutcome::NotPublished;
        };
        if control.is_closed() {
            return TrySendOutcome::Deactivated;
        }
        let should_trace = self.telemetry_has_writer || ev.kind != InputKind::MouseAbs;
        let tx_us = (should_trace && self.telemetry.strong_count() > 0).then(now_monotonic_us);
        if !self.send_input_on_maybe_fenced(control.as_ref(), ev, fence_seq) {
            return TrySendOutcome::Handled;
        }
        if let Some(tx_us) = tx_us
            && let Some(tele) = self.telemetry.upgrade()
        {
            let rec = telemetry::FlightRecord::input_trace(
                tx_us,
                telemetry::TraceRole::Viewer,
                ev.seq,
                input_kind_code(ev.kind),
                ev.code,
                ev.ts_us,
                tx_us,
                tx_us,
                0,
                0,
            );
            tele.record_flight(rec);
            if self.telemetry_has_writer {
                tele.emit_record_if_tracing(rec);
            }
        }
        TrySendOutcome::Handled
    }

    fn try_release_all(&self) -> bool {
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        let Some(control) = self.leg(false) else {
            return false;
        };
        if control.is_closed() {
            return false;
        }
        let tx_us = now_monotonic_us();
        self.send_release_all_on(control.as_ref());
        if let Some(tele) = self.telemetry.upgrade() {
            let ev = InputEvent::new(0, tx_us, InputKind::ReleaseAll, 0, 0, 0);
            let rec = telemetry::FlightRecord::input_trace(
                tx_us,
                telemetry::TraceRole::Viewer,
                ev.seq,
                input_kind_code(ev.kind),
                0,
                ev.ts_us,
                tx_us,
                tx_us,
                0,
                0,
            );
            tele.record_flight(rec);
            tele.emit_record_if_tracing(rec);
        }
        true
    }

    /// Bounded shutdown/drop helper (F-13 Bugs 10 & 11): marks `active = false` immediately so no
    /// racing `KeyDown` can emit, then tries to acquire `key_tracker` for up to `max_wait` to
    /// transmit the final `ReleaseAll` + empty `PIKS` burst. Returns `false` (without blocking)
    /// when `key_tracker` remains contended or legs are unpublished/closed, letting the viewer
    /// thread's `ReleaseAllNow` + `Shutdown` path finish cleanly.
    fn try_deactivate_and_release_all_bounded(&self, max_wait: Duration) -> bool {
        self.deactivated.store(true, Ordering::Release);
        self.active.store(false, Ordering::Release);
        let Some(control) = self.leg(false) else {
            return false;
        };
        if control.is_closed() {
            return false;
        }
        let deadline = Instant::now() + max_wait;
        let mut tracker = loop {
            match self.key_tracker.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(e)) => break e.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(2).min(rem));
                }
            }
        };
        let tx_us = now_monotonic_us();
        let _ = tracker.record_release_all();
        let mut release_ev = tracker.stamp_discrete_wire_event(&InputEvent::new(
            0,
            tx_us,
            InputKind::ReleaseAll,
            0,
            0,
            0,
        ));
        let use_epoch = self.piks_epoch_negotiated();
        if use_epoch {
            release_ev.flags |= plugged_in_protocol::INPUT_FLAG_PIKS_EPOCH_ACTIVE;
        }
        self.current_order_epoch
            .store(tracker.current_order_epoch(), Ordering::Release);
        let snap_epoch = if use_epoch {
            tracker.current_order_epoch()
        } else {
            0
        };
        let snapshot = tracker.current_snapshot_with_epoch(use_epoch);
        send_pinned_input_datagram(control.as_ref(), &release_ev);
        if let Some(snapshot) = snapshot {
            send_pinned_key_state_snapshot_with_epoch(control.as_ref(), &snapshot, snap_epoch, 2);
        }
        drop(tracker);
        if let Some(tele) = self.telemetry.upgrade() {
            let ev = InputEvent::new(0, tx_us, InputKind::ReleaseAll, 0, 0, 0);
            let rec = telemetry::FlightRecord::input_trace(
                tx_us,
                telemetry::TraceRole::Viewer,
                ev.seq,
                input_kind_code(ev.kind),
                0,
                ev.ts_us,
                tx_us,
                tx_us,
                0,
                0,
            );
            tele.record_flight(rec);
            tele.emit_record_if_tracing(rec);
        }
        true
    }
}

struct TextCommitChannelState {
    supports_utf8_text: bool,
    ready: bool,
    shutdown: bool,
    text_epoch: u64,
    last_fenced_seq: u64,
    next_seq: u64,
    queue: plugged_in_protocol::TextCommitReliabilityQueue,
}

impl TextCommitChannelState {
    fn new() -> Self {
        Self {
            supports_utf8_text: false,
            ready: false,
            shutdown: false,
            text_epoch: 0,
            last_fenced_seq: 0,
            next_seq: 1,
            queue: plugged_in_protocol::TextCommitReliabilityQueue::new(),
        }
    }

    fn can_admit(&self) -> bool {
        !self.shutdown && self.supports_utf8_text && self.ready
    }

    fn set_ready(&mut self, conn_epoch: u64, ready: bool) {
        if ready {
            if !self.shutdown && conn_epoch == self.text_epoch {
                self.ready = true;
            }
        } else {
            self.ready = false;
            self.queue.cancel_all();
        }
    }

    fn mark_shutdown(&mut self) {
        self.shutdown = true;
        self.ready = false;
        self.queue.cancel_all();
    }

    fn enqueue(&mut self, text: &str) -> bool {
        if !self.can_admit() {
            return false;
        }
        let before = self.queue.len_including_in_flight();
        if self.queue.enqueue(text) {
            let added = self.queue.len_including_in_flight().saturating_sub(before);
            self.next_seq = self.next_seq.saturating_add(added as u64);
            true
        } else {
            false
        }
    }

    fn begin_recovery(&mut self) -> u64 {
        self.text_epoch = self.text_epoch.wrapping_add(1);
        self.ready = false;
        self.supports_utf8_text = false;
        self.queue.cancel_all();
        self.last_fenced_seq = 0;
        self.text_epoch
    }

    fn on_ptxc(&mut self, conn_epoch: u64, supported: bool) {
        if conn_epoch != self.text_epoch {
            return;
        }
        self.supports_utf8_text = supported;
        if !supported {
            self.queue.cancel_all();
        }
    }

    fn cancel_and_fence(&mut self) -> Option<u64> {
        self.queue.cancel_all();
        let fence_seq = self.next_seq.saturating_sub(1);
        if fence_seq > self.last_fenced_seq {
            self.last_fenced_seq = fence_seq;
            Some(fence_seq)
        } else {
            None
        }
    }
}

/// Cloneable handle to a running dual-channel mutually-pinned zero-copy screen viewer.
///
/// Dropping the last clone automatically sends `ReleaseAllNow` (when interactive) followed by
/// `Shutdown`.
#[derive(Clone)]
pub struct PinnedViewerHandle {
    tx: tokio::sync::mpsc::UnboundedSender<PinnedViewerCommand>,
    allow_input: bool,
    direct_input: Arc<DirectInputState>,
    mic_revoke: Option<crate::audio::uplink::MicDrainer>,
    camera_revoke: Option<crate::camera::uplink::CameraDrainer>,
    sound: Option<crate::audio::SoundIndicator>,
    audio_telemetry: Option<crate::audio::AudioTelemetryHandle>,
    quality_preset: Arc<AtomicU8>,
    active_stream_gen: Arc<AtomicU32>,
    decoded_frame_stream_gen: Arc<AtomicU64>,
    bulk_cancelled_count: Arc<AtomicU64>,
    text_state: Arc<Mutex<TextCommitChannelState>>,
    text_wake: Arc<tokio::sync::Notify>,
    relay_clamp: Arc<crate::relay_clamp::RelayClampGovernor>,
    pifs_capabilities: Arc<std::sync::Mutex<Option<plugged_in_protocol::PifsCapabilities>>>,
    incoming_pifs_config: Arc<std::sync::Mutex<Option<IncomingPifsSlot>>>,
    incoming_pifs_manager:
        Arc<std::sync::Mutex<Option<std::sync::Weak<crate::pifs_service::PifsReceiverManager>>>>,
    active_lazy_mounts: Arc<std::sync::Mutex<Vec<crate::pifs_service::ActiveLazyMountEntry>>>,
    inflight_transfers:
        Arc<std::sync::Mutex<std::collections::HashMap<u64, tokio::sync::watch::Sender<bool>>>>,
    _shutdown_guard: Arc<PinnedViewerShutdownGuard>,
}

impl fmt::Debug for PinnedViewerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedViewerHandle")
            .field("allow_input", &self.allow_input)
            .finish_non_exhaustive()
    }
}

impl PinnedViewerHandle {
    /// Convenience alias for [`spawn_pinned_viewer`].
    #[must_use]
    pub fn spawn(cfg: PinnedViewerConfig, host: Arc<dyn ScreenShareHost>) -> Self {
        spawn_pinned_viewer(cfg, host)
    }

    /// `true` iff the session is `ScreenPermission::Interactive`.
    #[must_use]
    pub const fn allow_input(&self) -> bool {
        self.allow_input
    }

    /// Forward a single 32-byte wire [`InputEvent`] to the host (no-op when view-only).
    ///
    /// Once the `VO` control leg is established, transmits synchronously via `quinn`'s lock-free
    /// `send_datagram` path to avoid channel + Tokio scheduler wakeup latency.
    pub fn forward_input(&self, ev: InputEvent) {
        if !self.allow_input {
            return;
        }
        let disruptive = matches!(ev.kind, InputKind::KeyDown)
            || (matches!(ev.kind, InputKind::MouseButton) && ev.val_a != 0);
        if disruptive {
            let mut state = self
                .text_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.queue.cancel_all();
            state.last_fenced_seq = state.last_fenced_seq.max(state.next_seq.saturating_sub(1));
            let (supports_utf8, fence_seq) = (state.supports_utf8_text, state.last_fenced_seq);
            // Keep `text_state` locked across transmission so the text transmitter cannot dequeue
            // or send a stale `PITX` between cancellation and disruptive HID.
            if supports_utf8 && fence_seq > 0 {
                if self.direct_input.try_send_fenced_input(fence_seq, &ev)
                    == TrySendOutcome::NotPublished
                {
                    let _ = self
                        .tx
                        .send(PinnedViewerCommand::ForwardFencedInput(fence_seq, ev));
                }
            } else if self.direct_input.try_send_input(&ev) == TrySendOutcome::NotPublished {
                let _ = self.tx.send(PinnedViewerCommand::ForwardInput(ev));
            }
            return;
        }
        if self.direct_input.try_send_input(&ev) == TrySendOutcome::NotPublished {
            let _ = self.tx.send(PinnedViewerCommand::ForwardInput(ev));
        }
    }

    /// Send an ungated 3x redundant `ReleaseAll` burst (no-op when view-only).
    pub fn release_all_now(&self) {
        if !self.allow_input {
            return;
        }
        if !self.direct_input.try_release_all() {
            let _ = self.tx.send(PinnedViewerCommand::ReleaseAllNow);
        }
    }

    /// Request an immediate recovery IDR keyframe from the host.
    pub fn force_keyframe(&self) {
        let _ = self.tx.send(PinnedViewerCommand::ForceKeyframe);
    }

    /// Request an immediate recovery IDR keyframe for a portal stream (`MAGIC_PKFR` on `VO`).
    ///
    /// Returns `false` if `stream_id` is outside `1..=15` or the viewer loop has stopped.
    #[must_use]
    pub fn request_portal_keyframe(&self, stream_id: u8, stream_gen: u32) -> bool {
        if !(plugged_in_protocol::PORTAL_STREAM_ID_MIN..=plugged_in_protocol::PORTAL_STREAM_ID_MAX)
            .contains(&stream_id)
        {
            return false;
        }
        self.tx
            .send(PinnedViewerCommand::RequestPortalKeyframe {
                stream_id,
                stream_gen,
            })
            .is_ok()
    }

    /// Notify the viewer loop that the attached [`crate::portal::PortalReceiverSink`] is now
    /// ready to advertise `MAGIC_PRTL` and accept `MAGIC_PRCT` updates.
    pub fn notify_portal_ready(&self) {
        let _ = self.tx.send(PinnedViewerCommand::PortalReady);
    }

    /// Live `MAGIC_PIKE` negotiation flag for this viewer connection (shareable with
    /// [`crate::portal::PooledSessionPortalSink::with_piks_epoch_flag`] when chaining a portal
    /// onto an upstream host).
    #[must_use]
    pub fn piks_epoch_supported_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.direct_input.piks_epoch_negotiated)
    }

    /// Current active primary `stream_gen` advertised by the host (`0` while recovering).
    #[must_use]
    pub fn active_stream_gen(&self) -> u32 {
        self.active_stream_gen.load(Ordering::Acquire)
    }

    /// Shared atomic mirroring the viewer's active primary `stream_gen`.
    #[must_use]
    pub fn active_stream_gen_handle(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.active_stream_gen)
    }

    /// Shared atomic packing `(frame_id << 32) | stream_gen` for the decoded primary frame
    /// currently being delivered to [`ScreenShareHost::on_video_frame`] (immutable `stream_gen`
    /// captured at frame reception, M2).
    #[must_use]
    pub fn decoded_frame_stream_gen_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.decoded_frame_stream_gen)
    }

    /// Count of bulk transfers observed failing with `BulkCancelled` on the `VI` static-tile
    /// lane.
    #[must_use]
    pub fn bulk_cancelled_count(&self) -> u64 {
        self.bulk_cancelled_count.load(Ordering::Acquire)
    }

    /// Ask the host to switch uplink camera facing (`CAMF`). Returns `false` when no
    /// camera grant is attached or it has already been revoked.
    #[must_use]
    pub fn flip_camera(&self, facing: plugged_in_media::camera::CameraFacing) -> bool {
        self.camera_revoke
            .as_ref()
            .is_some_and(|c| c.request_facing(facing))
    }

    /// Update the host's live quality preset (`Auto` / `CrispText` / `LowLatencyMotion`) over
    /// the control plane without requesting an IDR or bypassing ABR congestion cuts.
    pub fn set_quality_preset(&self, preset: plugged_in_protocol::QualityPreset) {
        self.quality_preset.store(preset as u8, Ordering::Release);
        let _ = self.tx.send(PinnedViewerCommand::SetQualityPreset(preset));
    }

    /// Return the viewer's current quality preset (`Auto` until updated via
    /// [`Self::set_quality_preset`]).
    #[must_use]
    pub fn quality_preset(&self) -> plugged_in_protocol::QualityPreset {
        plugged_in_protocol::QualityPreset::from_u8(self.quality_preset.load(Ordering::Acquire))
    }

    /// Whether the host currently advertises reliable UTF-8 text-commit support (`PTXC`) and
    /// the session is ready for input admission.
    #[must_use]
    pub fn supports_text_commit(&self) -> bool {
        self.allow_input
            && self
                .text_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .can_admit()
    }

    /// Enqueue UTF-8 text for reliable sequenced delivery over `VO` (`PITX` / `PTXA`).
    /// Returns `false` immediately when the host does not support text commits or nothing was queued.
    #[must_use]
    pub fn send_text_commit(&self, text: &str) -> bool {
        if !self.allow_input {
            return false;
        }
        let enqueued = self
            .text_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .enqueue(text);
        if enqueued {
            self.text_wake.notify_one();
            true
        } else {
            false
        }
    }

    /// Cancel all queued and in-flight UTF-8 text commits while keeping sequence numbers monotonic.
    pub fn cancel_pending_text_commits(&self) {
        let mut state = self
            .text_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(fence_seq) = state.cancel_and_fence()
            && state.supports_utf8_text
        {
            let pkt = crate::pinned::encode_ptxf_datagram(fence_seq);
            if !self.direct_input.try_send_raw_control(&pkt)
                && !self.direct_input.deactivated.load(Ordering::Acquire)
            {
                let _ = self.tx.send(PinnedViewerCommand::SendTextFence(fence_seq));
            }
        }
    }

    /// Send an authorized `STRS` stress directive to the host on `VO` (applied host-side only
    /// with the `diagnostics_stress` / owner permission). Returns `false` before `VO` is up.
    pub fn send_stress_directive(&self, directive: &plugged_in_protocol::StressDirective) -> bool {
        let Some(control) = self.direct_input.live_control() else {
            return false;
        };
        let Some(pkt) = crate::encode_stress_directive(directive) else {
            return false;
        };
        // Small control datagram: send twice for loss tolerance (host apply is idempotent).
        let a = control.send_raw_datagram(pkt.clone()).is_ok();
        let b = control.send_raw_datagram(pkt).is_ok();
        a || b
    }

    /// Authoritative companion carrier tier of the session (`Unavailable` before connect),
    /// already honoring the ADR-006 5 s direct hold before clearing `Relayed`. A pure
    /// read of the session's `RelayClampGovernor`: the viewer session loop's 10 Hz
    /// path tick is the sole writer, so HUD polling can never race the hysteresis.
    #[must_use]
    pub fn carrier_tier(&self) -> plugged_in_protocol::CarrierTier {
        if self.direct_input.live_telemetry_leg().is_some() {
            self.relay_clamp.carrier_tier()
        } else {
            plugged_in_protocol::CarrierTier::Unavailable
        }
    }

    /// Snapshot single-clock audio receiver and device-clock telemetry while the viewer
    /// session is active (`None` when audio playback is not attached or unsupported).
    #[must_use]
    pub fn audio_telemetry(&self) -> Option<plugged_in_media::audio::AudioPlaybackTelemetry> {
        self.audio_telemetry
            .as_ref()
            .and_then(crate::audio::AudioTelemetryHandle::snapshot)
    }

    /// `true` while ADR-006 `HardNoRelay` permits clipboard transfer on the viewer side
    /// (neither `VI` nor `VO` relayed, and past the 5 s direct hold). Lock-free read; the
    /// session loop is the sole writer.
    #[must_use]
    pub fn clipboard_allowed(&self) -> bool {
        self.relay_clamp.clipboard_allowed()
    }

    /// Canonical 6-state network path of the established `VI` media leg (falling back to `VO`).
    #[must_use]
    pub fn network_path(&self) -> plugged_in_protocol::NetworkPath {
        self.direct_input
            .live_telemetry_leg()
            .map_or(plugged_in_protocol::NetworkPath::Unavailable, |c| {
                c.network_path()
            })
    }

    /// Mobile network transition (`NWPathMonitor` / `ConnectivityManager`): rebind both
    /// `quinn` endpoints and, when Tier 3 is active, the `iroh` rig (debounced Wi-Fi <->
    /// cellular rebind + hole-punch). Non-blocking.
    pub fn notify_network_change(
        &self,
        kind: plugged_in_protocol::MobileNetworkKind,
        network_id: Option<String>,
    ) {
        let _ = self
            .tx
            .send(PinnedViewerCommand::NetworkChange(kind, network_id));
    }

    /// Report that `frame_id` reached the display at `present_ts_us` (compositor/vsync
    /// confirmation) so the viewer records its `FramePresent` telemetry.
    pub fn frame_presented(&self, frame_id: u32, present_ts_us: u64) {
        let _ = self
            .tx
            .send(PinnedViewerCommand::FramePresented(frame_id, present_ts_us));
    }

    /// Report that an unrendered decoded frame was coalesced by a newer frame in the
    /// platform renderer's latest-frame-wins slot.
    pub fn frame_overwritten(&self) {
        let _ = self.tx.send(PinnedViewerCommand::FrameOverwritten);
    }

    pub fn sound_state(&self) -> Option<crate::audio::SoundState> {
        self.sound.as_ref().map(crate::audio::SoundIndicator::get)
    }

    /// Cancel a pending request even if the first packet races the click.
    pub fn cancel_sound_request(&self) {
        let _ = self.tx.send(PinnedViewerCommand::CancelSound);
    }

    /// Mute locally without changing the independent screen or input grant.
    pub fn set_audio_muted(&self, muted: bool) {
        let _ = self.tx.send(PinnedViewerCommand::Mute(muted));
    }

    /// Record the negotiated `PIFS` v1 capabilities returned by signaling
    /// (`negotiate_pifs_capabilities(offer.pifs_capabilities, answer.pifs_capabilities)`).
    pub fn set_pifs_capabilities(&self, caps: plugged_in_protocol::PifsCapabilities) {
        *self
            .pifs_capabilities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(caps);
    }

    /// Current negotiated `PIFS` v1 capabilities (`None` if signaling did not set them).
    #[must_use]
    pub fn pifs_capabilities(&self) -> Option<plugged_in_protocol::PifsCapabilities> {
        *self
            .pifs_capabilities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Attach a viewer-side [`PifsReceiverManager`](crate::pifs_service::PifsReceiverManager) so
    /// this viewer accepts incoming host-to-viewer `PIFS` transfers on its live Quinn `VO` leg.
    ///
    /// Stores only a `Weak` reference to `manager` (zero `Arc` ownership cycles) and enforces
    /// this session's `allow_input`, `HardNoRelay`, `ViewOnly`, and `PifsCapabilities` gates.
    pub fn set_incoming_pifs_manager(
        &self,
        manager: &Arc<crate::pifs_service::PifsReceiverManager>,
        relay_in_use: bool,
    ) {
        let cfg = manager.host_pifs_config(self.allow_input, relay_in_use);
        let slot = IncomingPifsSlot {
            config: cfg,
            stats: manager.stats(),
        };
        let new_weak = Arc::downgrade(manager);
        let prev = self
            .incoming_pifs_manager
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(new_weak.clone());
        let detached_manager = prev.filter(|old| !std::sync::Weak::ptr_eq(old, &new_weak));
        *self
            .incoming_pifs_config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(slot.clone());
        let _ = self.tx.send(PinnedViewerCommand::SetIncomingPifs {
            slot: Some(slot),
            detached_manager,
        });
    }

    /// Detach any viewer-side incoming `PIFS` receiver manager and stop accepting incoming streams.
    pub fn clear_incoming_pifs_manager(&self) {
        let detached_manager = self
            .incoming_pifs_manager
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        *self
            .incoming_pifs_config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let _ = self.tx.send(PinnedViewerCommand::SetIncomingPifs {
            slot: None,
            detached_manager,
        });
    }

    /// Offer local files/directories over an isolated low-priority `PIFS` v1 bi-stream on
    /// the live `VO` leg (ADR-006 `HardNoRelay` and `ViewOnly` enforced immediately on both
    /// viewer and host; bounded concurrency on the session loop).
    #[must_use]
    pub fn send_file_drop(
        &self,
        paths: Vec<std::path::PathBuf>,
        origin: plugged_in_protocol::DropOrigin,
        target: Option<plugged_in_protocol::DropTargetHint>,
        max_quota_bytes: u64,
        lazy_supported: bool,
    ) -> tokio::sync::oneshot::Receiver<crate::pifs_service::ViewerFileDropOutcome> {
        self.send_file_drop_with_progress(paths, origin, target, max_quota_bytes, lazy_supported)
            .0
    }

    /// Same as [`Self::send_file_drop`], returning both the final outcome receiver and a
    /// throttled live [`PifsTransferProgress`](crate::pifs_service::PifsTransferProgress) watch.
    #[must_use]
    pub fn send_file_drop_with_progress(
        &self,
        paths: Vec<std::path::PathBuf>,
        origin: plugged_in_protocol::DropOrigin,
        target: Option<plugged_in_protocol::DropTargetHint>,
        max_quota_bytes: u64,
        lazy_supported: bool,
    ) -> (
        tokio::sync::oneshot::Receiver<crate::pifs_service::ViewerFileDropOutcome>,
        tokio::sync::watch::Receiver<crate::pifs_service::PifsTransferProgress>,
    ) {
        let transfer_id = crate::pifs_service::next_pifs_transfer_id();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        let (progress_tx, progress_rx) =
            tokio::sync::watch::channel(crate::pifs_service::PifsTransferProgress::initial(
                transfer_id,
                crate::pifs_service::PifsDirection::ViewerToHost,
            ));
        if let Err(reason) = plugged_in_protocol::evaluate_file_transfer_policy(
            self.allow_input,
            !self.relay_clamp.clipboard_allowed(),
            0,
            max_quota_bytes,
        ) {
            let _ = result_tx.send(crate::pifs_service::ViewerFileDropOutcome::Rejected(reason));
            return (result_rx, progress_rx);
        }
        // M6: fail fast immediately when negotiated capabilities exclude PIFS or the mode.
        let mut effective_lazy = lazy_supported;
        if let Some(caps) = self.pifs_capabilities() {
            if caps.is_empty() {
                let _ = result_tx.send(crate::pifs_service::ViewerFileDropOutcome::Unsupported(
                    "peer does not support PIFS file transfers".into(),
                ));
                return (result_rx, progress_rx);
            }
            if !lazy_supported && !caps.eager {
                let _ = result_tx.send(crate::pifs_service::ViewerFileDropOutcome::Unsupported(
                    "peer does not support eager PIFS transfers".into(),
                ));
                return (result_rx, progress_rx);
            }
            if lazy_supported && !caps.lazy_mount && !caps.eager {
                let _ = result_tx.send(crate::pifs_service::ViewerFileDropOutcome::Unsupported(
                    "peer does not support lazy PIFS mounts".into(),
                ));
                return (result_rx, progress_rx);
            }
            effective_lazy = lazy_supported && caps.lazy_mount;
        }
        let (cancel_tx, _initial_cancel_rx) = tokio::sync::watch::channel(false);
        self.inflight_transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(transfer_id, cancel_tx.clone());
        let req = crate::pifs_service::ViewerFileDropRequest {
            transfer_id,
            paths,
            origin,
            target,
            max_quota_bytes,
            lazy_supported: effective_lazy,
            cancel_tx,
            progress_tx,
            result_tx,
        };
        if let Err(err) = self.tx.send(PinnedViewerCommand::SendFileDrop(req)) {
            self.inflight_transfers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&transfer_id);
            let PinnedViewerCommand::SendFileDrop(req) = err.0 else {
                unreachable!();
            };
            let _ = req
                .result_tx
                .send(crate::pifs_service::ViewerFileDropOutcome::Failed(
                    crate::pifs_service::PifsError::Cancelled("viewer session closed".into()),
                ));
        }
        (result_rx, progress_rx)
    }

    /// Immediately cancel an in-flight eager transfer or active lazy mount for `transfer_id`.
    /// Returns `true` if `transfer_id` matched an active transfer or mount.
    #[must_use]
    pub fn cancel_file_drop(&self, transfer_id: u64) -> bool {
        let mut cancelled = false;
        if let Some(tx) = self
            .inflight_transfers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&transfer_id)
        {
            tx.send_replace(true);
            cancelled = true;
        }
        if let Some(entry) = self
            .active_lazy_mounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|e| e.summary.transfer_id == transfer_id)
            .cloned()
        {
            entry.revoke_tx.send_replace(true);
            cancelled = true;
        }
        cancelled
    }

    /// Revoke and prune a single viewer-originated lazy mount without affecting sibling mounts.
    /// Returns `true` if `transfer_id` matched an active lazy mount.
    #[must_use]
    pub fn unmount_lazy_drop(&self, transfer_id: u64) -> bool {
        let removed = {
            let mut guard = self
                .active_lazy_mounts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(crate::pifs_service::ActiveLazyMountEntry::is_live);
            guard
                .iter()
                .position(|e| e.summary.transfer_id == transfer_id)
                .map(|idx| guard.swap_remove(idx))
        };
        if let Some(entry) = removed {
            entry.revoke_tx.send_replace(true);
            true
        } else {
            false
        }
    }

    /// Live snapshot of currently active viewer-originated lazy mounts.
    #[must_use]
    pub fn active_lazy_mounts(&self) -> Vec<crate::pifs_service::ActiveLazyMountSummary> {
        let mut guard = self
            .active_lazy_mounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(crate::pifs_service::ActiveLazyMountEntry::is_live);
        guard
            .iter()
            .map(crate::pifs_service::ActiveLazyMountEntry::live_summary)
            .collect()
    }

    /// Gracefully release held keys (when interactive) and shut down the viewer.
    pub fn shutdown(&self) {
        // Close text-commit admission synchronously before async teardown starts so no caller
        // can observe a false success while the viewer loop is shutting down or joining decoders.
        self.text_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mark_shutdown();
        if let Some(m) = &self.mic_revoke {
            m.revoke();
        }
        if let Some(c) = &self.camera_revoke {
            c.revoke();
        }
        if self.allow_input {
            // F-13 (Bugs 10 & 11): deactivate `active = false` and attempt bounded direct release
            // first so a wedged viewer loop cannot delay release and no racing KeyDown can follow.
            let _ = self
                .direct_input
                .try_deactivate_and_release_all_bounded(VIEWER_GUARD_KEY_LOCK_BUDGET);
            let _ = self.tx.send(PinnedViewerCommand::ReleaseAllNow);
        } else {
            self.direct_input.mark_inactive_nonblocking();
        }
        let _ = self.tx.send(PinnedViewerCommand::Shutdown);
    }
}

/// Spawn a dual-channel mutually-pinned screen-sharing viewer on its caller-owned endpoints.
///
/// Runs the viewer loop and decoder on a dedicated OS thread (`plugged-in-pinned-viewer`) so
/// neither caller Tokio workers nor GUI main threads are ever blocked by decode or presentation.
#[must_use]
pub fn spawn_pinned_viewer(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
) -> PinnedViewerHandle {
    spawn_viewer(cfg, host, None, None, None)
}

/// Request a specific track on the bound media leg. Older hosts stay silent.
#[must_use]
pub fn spawn_pinned_viewer_with_audio(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
    audio: crate::audio::AudioPlayback,
) -> PinnedViewerHandle {
    spawn_viewer(cfg, host, Some(audio), None, None)
}

/// Spawn a pinned viewer with optional downlink audio playback and optional
/// uplink microphone grant.
#[must_use]
pub fn spawn_pinned_viewer_with_media(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
    audio: Option<crate::audio::AudioPlayback>,
    mic: Option<crate::audio::MicGrant>,
) -> PinnedViewerHandle {
    spawn_viewer(cfg, host, audio, mic, None)
}

/// Spawn a pinned viewer with optional downlink audio playback, optional uplink
/// microphone grant, and optional uplink camera grant.
#[must_use]
pub fn spawn_pinned_viewer_with_camera(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
    audio: Option<crate::audio::AudioPlayback>,
    mic: Option<crate::audio::MicGrant>,
    camera: Option<crate::camera::CameraGrant>,
) -> PinnedViewerHandle {
    spawn_viewer(cfg, host, audio, mic, camera)
}

/// Fall back to video-only with an explicit local decoder/device error.
#[must_use]
pub fn spawn_pinned_viewer_audio_unavailable(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
) -> PinnedViewerHandle {
    let mut handle = spawn_viewer(cfg, host, None, None, None);
    handle.sound = Some(crate::audio::SoundIndicator::new(
        crate::audio::SoundState::OutputFailed,
    ));
    handle
}

fn spawn_viewer(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
    audio: Option<crate::audio::AudioPlayback>,
    mic: Option<crate::audio::MicGrant>,
    camera: Option<crate::camera::CameraGrant>,
) -> PinnedViewerHandle {
    let sound = audio.as_ref().map(|a| a.status.clone());
    let audio_telemetry = audio
        .as_ref()
        .map(crate::audio::AudioPlayback::telemetry_handle);
    let quality_preset = Arc::new(AtomicU8::new(
        plugged_in_protocol::QualityPreset::Auto as u8,
    ));
    let active_stream_gen_shared = Arc::new(AtomicU32::new(1));
    let active_stream_gen_bg = Arc::clone(&active_stream_gen_shared);
    let decoded_frame_stream_gen_shared = Arc::new(AtomicU64::new(0));
    let decoded_frame_stream_gen_bg = Arc::clone(&decoded_frame_stream_gen_shared);
    let bulk_cancelled_count_shared = Arc::new(AtomicU64::new(0));
    let bulk_cancelled_count_bg = Arc::clone(&bulk_cancelled_count_shared);
    let text_state = Arc::new(Mutex::new(TextCommitChannelState::new()));
    let text_wake = Arc::new(tokio::sync::Notify::new());
    let text_state_bg = Arc::clone(&text_state);
    let text_wake_bg = Arc::clone(&text_wake);
    let mic_revoke = mic.as_ref().map(crate::audio::MicGrant::drainer);
    let guard_mic_revoke = mic_revoke.clone();
    let camera_revoke = camera.as_ref().map(crate::camera::CameraGrant::drainer);
    let guard_camera_revoke = camera_revoke.clone();
    let allow_input = cfg.allow_input();
    let shared_telemetry = cfg
        .telemetry
        .clone()
        .unwrap_or_else(|| Arc::new(TelemetryHub::in_memory()));
    let relay_clamp = cfg
        .relay_clamp
        .clone()
        .unwrap_or_else(|| Arc::new(crate::relay_clamp::RelayClampGovernor::default()));
    let relay_clamp_bg = Arc::clone(&relay_clamp);
    let mut direct_input = DirectInputState::new(&shared_telemetry);
    if cfg.portal_receiver.is_some() {
        direct_input.portal_enabled = true;
        direct_input.portal_relay_clamp = Some(Arc::clone(&relay_clamp));
    }
    if cfg.recovery.as_ref().is_some_and(|c| c.enabled) {
        direct_input.replaceable = Some(std::sync::RwLock::new(None));
        direct_input.mirror_control = Some(std::sync::RwLock::new(None));
    }
    let direct_input = Arc::new(direct_input);
    let direct_input_bg = Arc::clone(&direct_input);
    let active_presentation = Arc::new(AtomicBool::new(true));
    let guard_active_presentation = Arc::clone(&active_presentation);
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel::<PinnedViewerCommand>();
    let guard_tx = cmd_tx.clone();
    let host_err = Arc::clone(&host);
    let guard_host = Arc::downgrade(&host);
    let guard_direct_input = Arc::clone(&direct_input);
    let spawned_at = Instant::now();

    let pifs_capabilities: Arc<std::sync::Mutex<Option<plugged_in_protocol::PifsCapabilities>>> =
        Arc::new(std::sync::Mutex::new(None));
    let incoming_pifs_config: Arc<std::sync::Mutex<Option<IncomingPifsSlot>>> =
        Arc::new(std::sync::Mutex::new(None));
    let incoming_pifs_manager: Arc<
        std::sync::Mutex<Option<std::sync::Weak<crate::pifs_service::PifsReceiverManager>>>,
    > = Arc::new(std::sync::Mutex::new(None));
    let active_lazy_mounts: Arc<std::sync::Mutex<Vec<crate::pifs_service::ActiveLazyMountEntry>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let inflight_transfers: Arc<
        std::sync::Mutex<std::collections::HashMap<u64, tokio::sync::watch::Sender<bool>>>,
    > = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));

    let pifs_capabilities_bg = Arc::clone(&pifs_capabilities);
    let incoming_pifs_config_bg = Arc::clone(&incoming_pifs_config);
    let incoming_pifs_manager_bg = Arc::clone(&incoming_pifs_manager);
    let active_lazy_mounts_bg = Arc::clone(&active_lazy_mounts);
    let inflight_transfers_bg = Arc::clone(&inflight_transfers);

    let join_handle = match std::thread::Builder::new()
        .name("plugged-in-pinned-viewer".into())
        // Unoptimised Tier 3 handshake futures exceed 4 MiB on Linux.
        .stack_size(if cfg!(debug_assertions) { 16 } else { 4 } * 1024 * 1024)
        .spawn(move || {
            let _latency_guard = LatencyCriticalGuard::acquire();
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            plugged_in_media::apple::elevate_media_thread_qos();
            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            else {
                host.on_notice("error: failed to start Tokio runtime for pinned viewer".into());
                return;
            };
            rt.block_on(Box::pin(run_pinned_viewer(
                cfg,
                host,
                cmd_rx,
                shared_telemetry,
                direct_input_bg,
                audio,
                mic,
                camera,
                relay_clamp_bg,
                active_presentation,
                pifs_capabilities_bg,
                incoming_pifs_config_bg,
                incoming_pifs_manager_bg,
                active_lazy_mounts_bg,
                inflight_transfers_bg,
                text_state_bg,
                text_wake_bg,
                active_stream_gen_bg,
                decoded_frame_stream_gen_bg,
                bulk_cancelled_count_bg,
            )));
        }) {
        Ok(handle) => Some(handle),
        Err(e) => {
            host_err.on_notice(format!("error: failed to spawn pinned viewer thread: {e}"));
            None
        }
    };

    let guard_text_state = Arc::clone(&text_state);
    PinnedViewerHandle {
        tx: cmd_tx,
        allow_input,
        direct_input,
        mic_revoke,
        camera_revoke,
        sound,
        audio_telemetry,
        quality_preset,
        active_stream_gen: active_stream_gen_shared,
        decoded_frame_stream_gen: decoded_frame_stream_gen_shared,
        bulk_cancelled_count: bulk_cancelled_count_shared,
        text_state,
        text_wake,
        relay_clamp,
        pifs_capabilities,
        incoming_pifs_config,
        incoming_pifs_manager,
        active_lazy_mounts,
        inflight_transfers,
        _shutdown_guard: Arc::new(PinnedViewerShutdownGuard {
            tx: guard_tx,
            allow_input,
            direct_input: guard_direct_input,
            text_state: guard_text_state,
            mic_revoke: guard_mic_revoke,
            camera_revoke: guard_camera_revoke,
            active_presentation: guard_active_presentation,
            host: guard_host,
            spawned_at,
            join: std::sync::Mutex::new(join_handle),
        }),
    }
}

struct EstablishedLegs {
    early: EarlyViewerData,
    control: LegSession,
    media: LegSession,
    label_addr: SocketAddr,
    path: PathKind,
    carrier: plugged_in_protocol::CarrierTier,
    /// Tier 3 viewer rig kept alive for the session (closed on teardown).
    #[cfg(feature = "iroh-wan")]
    iroh_rig: Option<plugged_in_transport_iroh::IrohDualRig>,
}

/// Tier 3 (`iroh`) + Tier 1/2 (`quinn`) 3-tier viewer dial for `ViewerDialsHost`.
#[cfg(feature = "iroh-wan")]
async fn establish_three_tier(
    cfg: &PinnedViewerConfig,
    block: &plugged_in_protocol::IrohSessionEndpoints,
    control_peer: &QuicPeer,
    media_peer: &QuicPeer,
    scope_ids: &[u32],
) -> Result<EstablishedLegs, String> {
    use plugged_in_transport_iroh::{
        IrohDualRig, IrohDualRigConfig, IrohPeerTicket, IrohRelayAuthToken, IrohRelayConfig,
        MediaRelayPolicy,
    };
    let expires = if cfg.expires_at_unix_s > 0 {
        cfg.expires_at_unix_s
    } else {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            .saturating_add(60)
    };
    let ticket = IrohPeerTicket::from_session_endpoints(block, &cfg.session_binding_token, expires)
        .map_err(|e| format!("tier3 iroh grant: {e}"))?;
    let relay = if block.relay_urls.is_empty() {
        IrohRelayConfig::Disabled
    } else {
        IrohRelayConfig::Custom(block.relay_urls.clone())
    };
    let prepare = IrohDualRig::bind(IrohDualRigConfig {
        vo_relay_config: relay.clone(),
        vi_relay_config: relay,
        media_relay_policy: MediaRelayPolicy::from_relay_fallback(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ),
        // Sovereign relay admission (`Authorization: Bearer`), redacted in `Debug`.
        relay_auth_token: IrohRelayAuthToken::from_option(block.admission_token.as_deref()),
        ..IrohDualRigConfig::default()
    });
    let quinn =
        (!cfg.control_candidates.is_empty() && !cfg.media_candidates.is_empty()).then(|| {
            crate::three_tier::QuinnTierDial {
                control_peer,
                media_peer,
                control_candidates: &cfg.control_candidates,
                media_candidates: &cfg.media_candidates,
                expected_control: cfg.expected_host_control,
                expected_media: cfg.expected_host_media,
                local_scope_ids: scope_ids,
            }
        });
    let (result, early) = with_viewer_ready(crate::three_tier::dial_with_iroh_prep(
        quinn,
        prepare,
        ticket,
        &cfg.session_id,
        &cfg.session_binding_token,
        PINNED_VIEWER_DIAL_DEADLINE,
    ))
    .await;
    let (pair, iroh_rig) = result?;
    // Never replay bytes from a losing QUIC attempt into an iroh session.
    let early = if pair.is_iroh() {
        EarlyViewerData::default()
    } else {
        early
    };
    let carrier = pair.carrier_tier();
    let (control, media) = pair.into_legs(crate::stress::StressController::global());
    let label_addr = control.remote_addr();
    Ok(EstablishedLegs {
        early,
        control,
        media,
        label_addr,
        path: PathKind::classify_ip(label_addr.ip()),
        carrier,
        iroh_rig,
    })
}

/// Establish + bind BOTH legs for the configured direction.
async fn establish_legs(cfg: &PinnedViewerConfig) -> Result<EstablishedLegs, String> {
    if cfg.pin_scheme != PinScheme::SpkiDerSha256V2 {
        return Err(format!(
            "pin scheme {} is not supported by the ML-DSA-65 RPK QUIC transport (requires {})",
            cfg.pin_scheme.prefix(),
            PinScheme::SpkiDerSha256V2.prefix()
        ));
    }
    if cfg.transport.direction() != cfg.direction {
        return Err("viewer transport does not match configured dial direction".into());
    }
    let sid = cfg.session_id.as_str();
    let token = cfg.session_binding_token.as_str();
    match &cfg.transport {
        PinnedViewerTransport::Dial {
            control_peer,
            media_peer,
        } => {
            let scope_ids = {
                let mut all = cfg.control_candidates.clone();
                all.extend_from_slice(&cfg.media_candidates);
                local_scope_ids_for(&all, cfg.network.as_ref())
            };
            #[cfg(feature = "iroh-wan")]
            if let Some(block) = cfg.iroh.as_ref() {
                return Box::pin(establish_three_tier(
                    cfg,
                    block,
                    control_peer,
                    media_peer,
                    &scope_ids,
                ))
                .await;
            }
            // Both QUIC connections race independently. Do not serialise media
            // behind control or let one leg consume the other's early data.
            let (bound, early) = with_viewer_ready(async {
                tokio::try_join!(
                    dial_pinned_leg_with_scope_ids(
                        control_peer,
                        &cfg.control_candidates,
                        SessionRole::Input,
                        cfg.expected_host_control,
                        sid,
                        BindLegRole::Control,
                        token,
                        PINNED_VIEWER_DIAL_DEADLINE,
                        &scope_ids,
                    ),
                    dial_pinned_leg_with_scope_ids(
                        media_peer,
                        &cfg.media_candidates,
                        SessionRole::Media,
                        cfg.expected_host_media,
                        sid,
                        BindLegRole::Media,
                        token,
                        PINNED_VIEWER_DIAL_DEADLINE,
                        &scope_ids,
                    ),
                )
            })
            .await;
            let ((control, ctrl_addr, ctrl_path), (media, _, _)) = bound?;
            let carrier =
                plugged_in_protocol::CarrierTier::from_network_path(&control.network_path());
            Ok(EstablishedLegs {
                early,
                control: control.into(),
                media: media.into(),
                label_addr: ctrl_addr,
                path: ctrl_path,
                carrier,
                #[cfg(feature = "iroh-wan")]
                iroh_rig: None,
            })
        }
        PinnedViewerTransport::ListenLateArmed {
            control_peer,
            control_pin,
            media_peer,
            media_pin,
        } => {
            control_pin
                .arm(cfg.pin_scheme, cfg.expected_host_control)
                .map_err(|e| format!("arm control listener: {e}"))?;
            media_pin
                .arm(cfg.pin_scheme, cfg.expected_host_media)
                .map_err(|e| format!("arm media listener: {e}"))?;
            let slot = Arc::new(
                SingleUseBindSlot::new(sid, token).map_err(|e| format!("bind slot: {e}"))?,
            );
            let (control, media) = tokio::try_join!(
                accept_pinned_leg(
                    control_peer,
                    BindLegRole::Control,
                    Arc::clone(&slot),
                    PINNED_VIEWER_DIAL_DEADLINE,
                ),
                accept_pinned_leg(
                    media_peer,
                    BindLegRole::Media,
                    Arc::clone(&slot),
                    PINNED_VIEWER_DIAL_DEADLINE,
                ),
            )?;
            let label_addr = control.remote_addr();
            let carrier =
                plugged_in_protocol::CarrierTier::from_network_path(&control.network_path());
            Ok(EstablishedLegs {
                early: EarlyViewerData::default(),
                control: control.into(),
                media: media.into(),
                label_addr,
                path: PathKind::classify_ip(label_addr.ip()),
                carrier,
                #[cfg(feature = "iroh-wan")]
                iroh_rig: None,
            })
        }
    }
}

/// Record a viewer-side `InputTrace` for one event sent on `VO`.
fn record_viewer_input_trace(
    telemetry: &TelemetryHub,
    prod: &mut telemetry::FlightRecorderProducer,
    ev: &InputEvent,
    key_code: u16,
    tx_us: u64,
) {
    let rec = telemetry::FlightRecord::input_trace(
        tx_us,
        telemetry::TraceRole::Viewer,
        ev.seq,
        input_kind_code(ev.kind),
        key_code,
        ev.ts_us,
        tx_us,
        tx_us,
        0,
        0,
    );
    if !prod.record(rec) {
        telemetry.record_flight(rec);
    }
    telemetry.emit_record_if_tracing(rec);
}

/// Send the redundant `ReleaseAll` burst (plus 2x authoritative `PIKS` snapshot) on `VO` and
/// record its `InputTrace`.
fn release_all_traced(
    control: &LegSession,
    direct_input: &DirectInputState,
    telemetry: &TelemetryHub,
    prod: &mut telemetry::FlightRecorderProducer,
) {
    let tx_us = now_monotonic_us();
    direct_input.send_release_all_on(control);
    let ev = InputEvent::new(0, tx_us, InputKind::ReleaseAll, 0, 0, 0);
    record_viewer_input_trace(telemetry, prod, &ev, 0, tx_us);
}

/// Linearise final deactivation (`active = false`) and final `ReleaseAll` + empty `PIKS` burst
/// under `DirectInputState::key_tracker` so no racing `KeyDown` can emit after final release
/// (F-13 Bug 10).
fn deactivate_and_release_all_traced(
    control: &LegSession,
    direct_input: &DirectInputState,
    telemetry: &TelemetryHub,
    prod: &mut telemetry::FlightRecorderProducer,
) {
    let tx_us = now_monotonic_us();
    direct_input.deactivate_and_release_all_on(control);
    let ev = InputEvent::new(0, tx_us, InputKind::ReleaseAll, 0, 0, 0);
    record_viewer_input_trace(telemetry, prod, &ev, 0, tx_us);
}

/// Viewer-side `SystemWillSleep` subscription (inert without a coordinator).
struct ViewerSleepListener {
    listener: Option<PowerListenerGuard>,
    tx: tokio::sync::mpsc::UnboundedSender<SleepAck>,
    rx: tokio::sync::mpsc::UnboundedReceiver<SleepAck>,
}

impl ViewerSleepListener {
    fn register(power: Option<&Arc<PowerCoordinator>>) -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<SleepAck>();
        let listener = power.map(|p| {
            let tx = tx.clone();
            p.register_listener(move |ev| {
                if let PowerEvent::SystemWillSleep { ack } = ev {
                    // A closed channel drops `ack`, releasing this share of the barrier.
                    let _ = tx.send(ack);
                }
            })
        });
        Self { listener, tx, rx }
    }

    /// Next `SystemWillSleep` barrier share (pends forever without a coordinator).
    async fn next_will_sleep(&mut self) -> SleepAck {
        loop {
            // `tx` is owned by `self`, so `recv` never yields `None`.
            if let Some(ack) = self.rx.recv().await {
                return ack;
            }
        }
    }

    /// Teardown steps 3 + 4: release the display-sleep assertion, then acknowledge the
    /// triggering sleep (and any that raced in during teardown) strictly last.
    fn finish(self, display_assertion: Option<DisplaySleepAssertionGuard>, ack: Option<SleepAck>) {
        drop(display_assertion);
        let Self {
            listener,
            tx,
            mut rx,
        } = self;
        drop(listener);
        drop(tx);
        if let Some(ack) = ack {
            ack.acknowledge();
        }
        while let Ok(ack) = rx.try_recv() {
            ack.acknowledge();
        }
    }
}

/// Send one `CLKP` RTT probe on `VO`.
fn send_clkp_probe(control: &LegSession) {
    let mut ping = [0u8; 12];
    ping[0..4].copy_from_slice(&MAGIC_CLKP);
    ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
    let _ = control.send_raw_datagram(Bytes::copy_from_slice(&ping));
}

/// Sample the media leg at each window and rebind. Its route can change while the
/// socket address stays fixed. Iroh uses a shared DERP representation in NetworkPath.
fn media_path_code(media: &LegSession) -> telemetry::PathKindCode {
    use plugged_in_protocol::CarrierTier;
    use telemetry::PathKindCode;

    if media.is_iroh() {
        match media.carrier_tier() {
            CarrierTier::IrohDirect => return PathKindCode::IrohDirect,
            CarrierTier::IrohRelay { .. } => return PathKindCode::IrohRelay,
            CarrierTier::Idle => return PathKindCode::Idle,
            CarrierTier::Unavailable => return PathKindCode::Unavailable,
            _ => {}
        }
    }
    network_path_code(&media.network_path())
}

type ReplacementPeers = Option<(Option<Arc<QuicPeer>>, Option<Arc<QuicPeer>>)>;

fn viewer_peers<'a>(
    initial: &'a PinnedViewerTransport,
    replacement: &'a ReplacementPeers,
) -> Option<(&'a QuicPeer, &'a QuicPeer)> {
    match replacement {
        None => Some(initial.peers()),
        Some((control, media)) => control.as_deref().zip(media.as_deref()),
    }
}

/// Debounced wake / network change: port-preserving `rebind_and_flush()` of both viewer
/// endpoints, then an immediate `CLKP` so the host sees the (possibly migrated) path at once.
async fn rebind_viewer_endpoints(
    peers: Option<(&QuicPeer, &QuicPeer)>,
    control: &LegSession,
    ev: &RebindEvent,
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    media: &LegSession,
) {
    let started = Instant::now();
    let failures = if let Some((control_peer, media_peer)) = peers {
        rebind_endpoints(&[control_peer, media_peer]).await
    } else {
        Vec::new()
    };
    send_clkp_probe(control);
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    emit_rebind_trace(
        telemetry,
        telemetry::TraceRole::Viewer,
        media_path_code(media),
        ev,
        elapsed_us,
        failures.len(),
    );
    host.on_notice(rebind_notice(ev, elapsed_us, &failures));
}

/// Bound on frames queued for the decode thread (D-009).
///
/// Must stay `>= REASSEMBLER_MAX_IN_FLIGHT_FRAMES` (`10` frames = ~83 ms at 120 fps) so a
/// recovered IDR followed by up to `REASSEMBLER_MAX_IN_FLIGHT_FRAMES - 1` buffered dependent
/// P-frames never overflows an empty decode queue and forces another IDR, while an IDR still
/// flushes every stale queued frame at once.
const MAX_DECODE_QUEUE_FRAMES: usize = crate::viewer::REASSEMBLER_MAX_IN_FLIGHT_FRAMES;
const _: () = assert!(MAX_DECODE_QUEUE_FRAMES >= crate::viewer::REASSEMBLER_MAX_IN_FLIGHT_FRAMES);

struct DecodeAdmission {
    dropped: Vec<(u64, u32)>,
    overflow: bool,
}

// A media loss may suppress the entire frame, leaving no decoder notification.
// Only the rising edge bypasses pacing. Subsequent packets alone never retry.
fn vack_interval_us(was_waiting: bool, waiting: bool, scheduled: Option<u64>) -> Option<u64> {
    if waiting && !was_waiting {
        Some(0)
    } else {
        scheduled
    }
}

struct DecodeFrameJob {
    encoded: EncodedFrame,
    reasm_us: u64,
    /// Immutable primary `stream_gen` captured at frame reception (M2).
    stream_gen: u32,
}

enum DecodeControlMsg {
    FramePresented { frame_id: u32, present_ts_us: u64 },
    DropPendingMeta(u32),
    Replace(u64, Box<LegSession>),
}

struct DecodeQueueState {
    frames: VecDeque<DecodeFrameJob>,
    control: VecDeque<DecodeControlMsg>,
    decoder_ready: bool,
    closed: bool,
}

struct DecodeQueue {
    state: Mutex<DecodeQueueState>,
    cv: Condvar,
}

impl DecodeQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(DecodeQueueState {
                frames: VecDeque::with_capacity(MAX_DECODE_QUEUE_FRAMES),
                control: VecDeque::with_capacity(16),
                decoder_ready: false,
                closed: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn push_frame(&self, job: DecodeFrameJob) -> DecodeAdmission {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idr = job.encoded.is_keyframe;
        let mut result = DecodeAdmission {
            overflow: !guard.closed && !idr && guard.frames.len() >= MAX_DECODE_QUEUE_FRAMES,
            dropped: Vec::new(),
        };
        if !guard.closed && (idr || result.overflow) {
            // Frame zero drives RDY0. On overflow an independent IDR is still
            // decodable, but no part of its dependent chain may survive.
            guard.frames.retain(|queued| {
                let frame = &queued.encoded;
                if frame.frame_id == 0 || (!idr && frame.is_keyframe) {
                    return true;
                }
                result.dropped.push((frame.capture_seq, frame.frame_id));
                false
            });
        }
        if guard.closed || result.overflow {
            result
                .dropped
                .push((job.encoded.capture_seq, job.encoded.frame_id));
        } else {
            guard.frames.push_back(job);
        }
        // Metadata is inserted only after pop. Order defensive cleanup before
        // the next submission under the same lock as the queue replacement.
        for &(_, fid) in &result.dropped {
            guard
                .control
                .push_back(DecodeControlMsg::DropPendingMeta(fid));
        }
        self.cv.notify_one();
        result
    }

    fn replace(&self, generation: u64, control: LegSession) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.frames.clear();
        state.control.clear();
        state.decoder_ready = false;
        state
            .control
            .push_back(DecodeControlMsg::Replace(generation, Box::new(control)));
        self.cv.notify_one();
    }

    fn push_control(&self, msg: DecodeControlMsg) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.closed {
            guard.control.push_back(msg);
            self.cv.notify_one();
        }
    }

    fn notify_decoder_ready(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.decoder_ready = true;
        self.cv.notify_one();
    }

    fn close(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.closed = true;
        self.cv.notify_all();
    }
}

#[inline]
const fn pack_tile_fence(stream_gen: u32, frame_id: u32) -> u64 {
    ((stream_gen as u64) << 32) | (frame_id as u64)
}

/// Monotonically advance `active_tile_fence` (`(stream_gen << 32) | frame_id`), rejecting any
/// regressive generation or earlier frame within the same generation (M2). Full session teardown
/// and pair resets still clear the fence to `0` directly.
#[inline]
fn advance_tile_fence_monotonic(fence: &AtomicU64, stream_gen: u32, frame_id: u32) -> bool {
    if stream_gen == 0 {
        return false;
    }
    let candidate = pack_tile_fence(stream_gen, frame_id);
    let mut cur = fence.load(Ordering::Acquire);
    loop {
        let cur_gen = (cur >> 32) as u32;
        let cur_frame = cur as u32;
        if stream_gen < cur_gen || (stream_gen == cur_gen && frame_id <= cur_frame) {
            return false;
        }
        match fence.compare_exchange_weak(cur, candidate, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

#[inline]
fn tile_passes_fence(wire: &[u8], fence_packed: u64) -> bool {
    if wire.len() < plugged_in_protocol::STATIC_TILE_HEADER_LEN
        || wire[0..4] != plugged_in_protocol::MAGIC_RTIL
    {
        return false;
    }
    let fence_gen = (fence_packed >> 32) as u32;
    let fence_frame = fence_packed as u32;
    if fence_gen == 0 {
        return false;
    }
    let tile_frame_id = u32::from_le_bytes([wire[4], wire[5], wire[6], wire[7]]);
    let tile_stream_gen = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
    tile_stream_gen == fence_gen && tile_frame_id >= fence_frame
}

struct PortalStreamState {
    reasm: FrameReassembler,
    stream_gen: u32,
    last_pkfr_at: Option<Instant>,
    incomplete_since: Option<Instant>,
    max_seen_frame_id: Option<u32>,
    visible: bool,
}

impl PortalStreamState {
    fn new(visible: bool) -> Self {
        let mut reasm = crate::viewer::new_viewer_reassembler();
        // Always require an initial IDR before dispatching frames for a fresh portal stream.
        reasm.mark_decode_error();
        Self {
            reasm,
            stream_gen: 0,
            last_pkfr_at: None,
            incomplete_since: None,
            max_seen_frame_id: None,
            visible,
        }
    }

    fn note_seen_frame_id(&mut self, frame_id: u32) {
        if self
            .max_seen_frame_id
            .is_none_or(|prev| seq_lt_u32(prev, frame_id))
        {
            self.max_seen_frame_id = Some(frame_id);
        }
    }
}

fn advance_portal_watermarks_from_streams(
    portal_streams: &HashMap<u8, PortalStreamState>,
    portal_last_delivered_frame: &mut HashMap<u8, u32>,
) {
    for (&sid, state) in portal_streams {
        if let Some(max_fid) = state.max_seen_frame_id {
            update_portal_last_delivered_frame(portal_last_delivered_frame, sid, max_fid);
        }
    }
}

fn send_portal_prsp_if_due(
    control: &LegSession,
    direct_input: &DirectInputState,
    last_sent_at: &mut Option<Instant>,
    now: Instant,
) {
    let (changed, seq) = direct_input.transition_portal_relay(true);
    if changed
        || (!direct_input.is_portal_prsp_acked()
            && last_sent_at.is_none_or(|t| now.duration_since(t) >= Duration::from_millis(50)))
    {
        *last_sent_at = Some(now);
        let wire = crate::portal::encode_portal_relay_suspend(true, seq);
        let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
    }
}

/// Atomically serialise text-commit admission, relayed portal `PRSP`/`PRSA` gating, dequeue, and
/// `VO` datagram transmission under `text_state` so `shutdown()` can never emit `ReleaseAll`
/// before a racing `PITX` hits the wire.
fn try_transmit_queued_text<S: TransportSession>(
    text_state: &Mutex<TextCommitChannelState>,
    text_conn_epoch: u64,
    direct_input: &DirectInputState,
    control: &S,
    ack: Option<plugged_in_protocol::TextCommitAckData>,
) -> bool {
    let mut state = text_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(ack) = ack
        && (state.text_epoch != text_conn_epoch || !state.queue.on_ack(ack))
    {
        return false;
    }
    if state.shutdown
        || !state.supports_utf8_text
        || !state.ready
        || state.text_epoch != text_conn_epoch
        || direct_input.deactivated.load(Ordering::Acquire)
        || !direct_input.active.load(Ordering::Acquire)
    {
        return false;
    }
    let now_us = now_monotonic_us();
    let Some(deadline_us) = state.queue.next_deadline_us() else {
        return false;
    };
    if deadline_us != 0 && now_us < deadline_us {
        return false;
    }
    if !direct_input.portal_relay_permits_input(control) {
        return false;
    }
    if state.shutdown
        || direct_input.deactivated.load(Ordering::Acquire)
        || !direct_input.active.load(Ordering::Acquire)
    {
        return false;
    }
    let Some(pkt) = state
        .queue
        .poll_transmit(now_us)
        .and_then(|chunk| crate::encode_pitx_datagram(&chunk))
    else {
        return false;
    };
    let _ = control.send_raw_datagram(pkt);
    true
}

fn send_portal_pkfr(
    stream_id: u8,
    state: &mut PortalStreamState,
    control: &LegSession,
    now: Instant,
) {
    state.last_pkfr_at = Some(now);
    let pkfr = plugged_in_protocol::encode_portal_keyframe_request(stream_id, state.stream_gen);
    let _ = control.send_raw_datagram(Bytes::copy_from_slice(&pkfr));
}

#[inline]
const fn seq_le_u32(candidate: u32, baseline: u32) -> bool {
    candidate == baseline || (baseline.wrapping_sub(candidate) as i32) > 0
}

#[inline]
const fn seq_lt_u32(candidate: u32, baseline: u32) -> bool {
    (baseline.wrapping_sub(candidate) as i32) > 0
}

fn update_portal_last_delivered_frame(
    watermarks: &mut HashMap<u8, u32>,
    stream_id: u8,
    frame_id: u32,
) {
    match watermarks.get_mut(&stream_id) {
        Some(prev) => {
            if seq_lt_u32(*prev, frame_id) {
                *prev = frame_id;
            }
        }
        None => {
            watermarks.insert(stream_id, frame_id);
        }
    }
}

fn drain_portal_stream_ready(
    stream_id: u8,
    state: &mut PortalStreamState,
    was_portal_waiting: bool,
    sink: &dyn crate::portal::PortalReceiverSink,
    control: &LegSession,
    portal_last_delivered_frame: &mut HashMap<u8, u32>,
) {
    let mut drained_any = false;
    while let Ok(Some(next_ef)) = state.reasm.poll_ready() {
        drained_any = true;
        update_portal_last_delivered_frame(
            portal_last_delivered_frame,
            stream_id,
            next_ef.frame_id,
        );
        sink.on_portal_encoded_frame(stream_id, next_ef);
    }
    if drained_any {
        state.incomplete_since = state.reasm.has_incomplete_frames().then(Instant::now);
    }
    // Always drain drop events so the portal reassembler never leaks drop records.
    let _ = state.reasm.drain_drops();
    if state.visible && state.reasm.needs_keyframe() {
        let now = Instant::now();
        let rising_edge = !was_portal_waiting;
        if rising_edge
            || state
                .last_pkfr_at
                .is_none_or(|t| now.duration_since(t) >= Duration::from_millis(150))
        {
            send_portal_pkfr(stream_id, state, control, now);
        }
    }
}

#[inline]
const fn pixel_format_to_negotiated_chroma(
    fmt: PixelFormat,
) -> plugged_in_protocol::NegotiatedChroma {
    match fmt {
        PixelFormat::P444_8 => plugged_in_protocol::NegotiatedChroma::P444_8,
        PixelFormat::P010 => plugged_in_protocol::NegotiatedChroma::P010,
        _ => plugged_in_protocol::NegotiatedChroma::Nv12,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PortalRevokeReason {
    /// Global sink readiness regressed (`!sink.is_ready()`): recoverable once `is_ready()` returns.
    NotReady,
    /// Per-stream `portal_input_ready(sid, gen)` regressed while `is_ready()` remained `true`:
    /// recoverable once `portal_input_ready(sid, prev_gen)` returns or a newer generation arrives.
    InputNotReady,
    /// Sink rejected `on_portal_rect` while `is_ready()` remained `true`: recoverable if a newer
    /// generation arrives and is accepted.
    RectRejected,
    /// Terminal hardware decode failure (`sink.portal_stream_failed(sid)`): stays revoked while
    /// `portal_stream_failed(sid)` remains `true`.
    StreamFailed,
}

#[allow(clippy::too_many_arguments)]
fn revoke_portal_stream(
    stream_id: u8,
    reason: PortalRevokeReason,
    portal_receiver: Option<&Arc<dyn crate::portal::PortalReceiverSink>>,
    portal_streams: &mut HashMap<u8, PortalStreamState>,
    portal_visible_mask: &mut u16,
    portal_hidden_mask: &mut u16,
    portal_acked_mask: &mut u16,
    portal_pending_prca: &mut HashMap<u8, u32>,
    portal_prca_retries: &mut HashMap<u8, (u32, u8, Instant)>,
    portal_revoked_mask: &mut u16,
    portal_revoked_input_ready_mask: &mut u16,
    portal_revoked_input_ready_gen: &mut [u32; 16],
    portal_revoked_rect_reject_mask: &mut u16,
    portal_terminal_failed_mask: &mut u16,
    portal_max_seen_gen: &HashMap<u8, (u32, plugged_in_protocol::PortalRect)>,
    portal_last_delivered_frame: &mut HashMap<u8, u32>,
    control: &LegSession,
    direct_input: &DirectInputState,
    last_prsp_sent_at: &mut Option<Instant>,
) {
    let bit = 1u16 << stream_id;
    let prev_gen = portal_max_seen_gen.get(&stream_id).map_or(0, |(g, _)| *g);
    *portal_revoked_mask |= bit;
    match reason {
        PortalRevokeReason::InputNotReady => {
            *portal_revoked_input_ready_mask |= bit;
            *portal_revoked_rect_reject_mask &= !bit;
            if let Some(slot) = portal_revoked_input_ready_gen.get_mut(usize::from(stream_id)) {
                *slot = prev_gen;
            }
        }
        PortalRevokeReason::RectRejected => {
            *portal_revoked_rect_reject_mask |= bit;
            *portal_revoked_input_ready_mask &= !bit;
            if let Some(slot) = portal_revoked_input_ready_gen.get_mut(usize::from(stream_id)) {
                *slot = 0;
            }
        }
        PortalRevokeReason::StreamFailed => {
            *portal_terminal_failed_mask |= bit;
            *portal_revoked_input_ready_mask &= !bit;
            *portal_revoked_rect_reject_mask &= !bit;
            if let Some(slot) = portal_revoked_input_ready_gen.get_mut(usize::from(stream_id)) {
                *slot = 0;
            }
        }
        PortalRevokeReason::NotReady => {
            *portal_revoked_input_ready_mask &= !bit;
            *portal_revoked_rect_reject_mask &= !bit;
            if let Some(slot) = portal_revoked_input_ready_gen.get_mut(usize::from(stream_id)) {
                *slot = 0;
            }
        }
    }
    send_portal_prsp_if_due(control, direct_input, last_prsp_sent_at, Instant::now());
    // R45 H3: Dispatch local hide immediately BEFORE clearing `portal_visible_mask` so stale
    // portal imagery never lingers over active primary input even if the host's hidden `PRCT` is
    // withheld or dropped in transit.
    if (*portal_visible_mask & bit) != 0
        && let Some(sink) = portal_receiver
    {
        let hidden = plugged_in_protocol::PortalRect {
            stream_id,
            norm_x: 0.0,
            norm_y: 0.0,
            norm_w: 0.0,
            norm_h: 0.0,
            z_order: 0,
            visible: false,
            generation: prev_gen,
        };
        let _ = sink.on_portal_rect(hidden, prev_gen);
    }
    if let Some(removed) = portal_streams.remove(&stream_id)
        && let Some(max_fid) = removed.max_seen_frame_id
    {
        update_portal_last_delivered_frame(portal_last_delivered_frame, stream_id, max_fid);
    }
    *portal_visible_mask &= !bit;
    *portal_hidden_mask |= bit;
    *portal_acked_mask &= !bit;
    portal_pending_prca.remove(&stream_id);
    portal_prca_retries.remove(&stream_id);
}

/// R45 M5 / R46 M6-M8: Clear transient portal revocations once sink readiness recovers (never
/// un-revoking terminally failed streams latched in `portal_terminal_failed_mask` or streams whose
/// `portal_input_ready` is still `false` for both the revoked visible generation and the latest
/// seen generation), optionally probing `RectRejected` revocations on explicit readiness wakeups,
/// and immediately transmit `MAGIC_PRSP(false)` once all revocations clear on direct transport.
#[allow(clippy::too_many_arguments)]
fn reconcile_recovered_portal_revocations(
    sink: &dyn crate::portal::PortalReceiverSink,
    any_relayed: bool,
    allow_rect_reject_probe: bool,
    portal_revoked_mask: &mut u16,
    portal_revoked_input_ready_mask: &mut u16,
    portal_revoked_input_ready_gen: &mut [u32; 16],
    portal_revoked_rect_reject_mask: &mut u16,
    portal_terminal_failed_mask: &mut u16,
    portal_hidden_mask: &mut u16,
    portal_max_seen_gen: &HashMap<u8, (u32, plugged_in_protocol::PortalRect)>,
    portal_suspended_for_relay: &mut bool,
    viewer_portal_relay_abort: &mut crate::relay_clamp::ClipboardAbortSignal,
    portal_streams: &mut HashMap<u8, PortalStreamState>,
    control: &LegSession,
    direct_input: &DirectInputState,
    prsp_resume_retries: &mut u8,
    last_prsp_sent_at: &mut Option<Instant>,
) {
    if *portal_revoked_mask != 0 && sink.is_ready() {
        for sid in
            plugged_in_protocol::PORTAL_STREAM_ID_MIN..=plugged_in_protocol::PORTAL_STREAM_ID_MAX
        {
            let bit = 1u16 << sid;
            if (*portal_revoked_mask & bit) == 0 {
                continue;
            }
            if sink.portal_stream_failed(sid) {
                *portal_terminal_failed_mask |= bit;
                *portal_revoked_input_ready_mask &= !bit;
                *portal_revoked_rect_reject_mask &= !bit;
                portal_revoked_input_ready_gen[usize::from(sid)] = 0;
                continue;
            }
            if (*portal_terminal_failed_mask & bit) != 0 {
                continue;
            }
            if (*portal_revoked_rect_reject_mask & bit) != 0 && !allow_rect_reject_probe {
                continue;
            }
            if (*portal_revoked_input_ready_mask & bit) != 0 {
                let revoked_gen = portal_revoked_input_ready_gen[usize::from(sid)];
                let latest_gen = portal_max_seen_gen.get(&sid).map_or(0, |(g, _)| *g);
                if !sink.portal_input_ready(sid, revoked_gen)
                    && !(latest_gen != revoked_gen && sink.portal_input_ready(sid, latest_gen))
                {
                    continue;
                }
            }
            *portal_revoked_mask &= !bit;
            *portal_revoked_input_ready_mask &= !bit;
            *portal_revoked_rect_reject_mask &= !bit;
            portal_revoked_input_ready_gen[usize::from(sid)] = 0;
            *portal_hidden_mask &= !bit;
        }
    }
    if *portal_revoked_mask == 0 && !any_relayed {
        let (cur_suspended, cur_seq) = direct_input.portal_prsp_state();
        if *portal_suspended_for_relay || (cur_suspended && cur_seq > 0) {
            *portal_suspended_for_relay = false;
            let _ = viewer_portal_relay_abort.rearm();
            for state in portal_streams.values_mut() {
                state.reasm = crate::viewer::new_viewer_reassembler();
                state.reasm.mark_decode_error();
                state.last_pkfr_at = None;
                state.incomplete_since = None;
            }
            let (_changed, seq) = direct_input.transition_portal_relay(false);
            *prsp_resume_retries = 0;
            *last_prsp_sent_at = Some(Instant::now());
            let wire = crate::portal::encode_portal_relay_suspend(false, seq);
            let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
        }
    }
}

fn clear_portal_streams_with_hidden_rects(
    portal_receiver: Option<&Arc<dyn crate::portal::PortalReceiverSink>>,
    portal_streams: &mut HashMap<u8, PortalStreamState>,
    portal_visible_mask: &mut u16,
    portal_hidden_mask: &mut u16,
    portal_max_seen_gen: &HashMap<u8, (u32, plugged_in_protocol::PortalRect)>,
) {
    if let Some(sink) = portal_receiver {
        for sid in
            plugged_in_protocol::PORTAL_STREAM_ID_MIN..=plugged_in_protocol::PORTAL_STREAM_ID_MAX
        {
            if (*portal_visible_mask & (1u16 << sid)) != 0 {
                let prev_gen = portal_max_seen_gen.get(&sid).map_or(0, |(g, _)| *g);
                let hidden = plugged_in_protocol::PortalRect {
                    stream_id: sid,
                    norm_x: 0.0,
                    norm_y: 0.0,
                    norm_w: 0.0,
                    norm_h: 0.0,
                    z_order: 0,
                    visible: false,
                    generation: prev_gen,
                };
                let _ = sink.on_portal_rect(hidden, prev_gen);
            }
        }
    }
    portal_streams.clear();
    *portal_visible_mask = 0;
    *portal_hidden_mask = 0;
}

fn drain_reassembler_drops(
    reassembler: &mut FrameReassembler,
    decode_queue: &DecodeQueue,
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    flight_prod: &mut telemetry::FlightRecorderProducer,
) {
    for drop_rec in reassembler.drain_drops() {
        let (stage, detail) = match drop_rec.reason {
            ReassemblerDropReason::IncompleteEvicted => (
                "wire_reasm_incomplete",
                "incomplete frame evicted by reassembler",
            ),
            ReassemblerDropReason::WholeFrameLost => (
                "wire_whole_frame_lost",
                "all slices of intervening frame lost on wire",
            ),
            ReassemblerDropReason::SuppressedAwaitingKeyframe => (
                "viewer_keyframe_wait_suppressed",
                "dependent P-frame suppressed while awaiting recovery IDR",
            ),
        };
        host.on_drop_event(stage, 0, Some(drop_rec.frame_id), detail);
        telemetry.record_drop(
            Some(&mut *flight_prod),
            telemetry::TraceRole::Viewer,
            stage,
            0,
            Some(drop_rec.frame_id),
            detail,
        );
        decode_queue.push_control(DecodeControlMsg::DropPendingMeta(drop_rec.frame_id));
    }
}

#[allow(clippy::too_many_arguments)]
fn submit_ready_frames_to_decode_queue(
    ready_frames: Vec<EncodedFrame>,
    decode_queue: &DecodeQueue,
    reassembler: &mut FrameReassembler,
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    flight_prod: &mut telemetry::FlightRecorderProducer,
    last_probe_ts_us: &mut u64,
    last_probe_rx_us: &mut u64,
    portal_tap: Option<&crate::portal::PortalFrameTap>,
    stream_gen: u32,
) {
    let mut batch_decode_failed = BatchDecodeGuard::default();
    let mut unresolved_overflow = false;
    for encoded in ready_frames {
        if !batch_decode_failed.admit(encoded.is_keyframe) {
            let detail =
                "dependent P-frame suppressed after decode queue overflow awaiting recovery IDR";
            host.on_drop_event(
                "viewer_keyframe_wait_suppressed",
                encoded.capture_seq,
                Some(encoded.frame_id),
                detail,
            );
            telemetry.record_drop(
                Some(&mut *flight_prod),
                telemetry::TraceRole::Viewer,
                "viewer_keyframe_wait_suppressed",
                encoded.capture_seq,
                Some(encoded.frame_id),
                detail,
            );
            decode_queue.push_control(DecodeControlMsg::DropPendingMeta(encoded.frame_id));
            continue;
        }
        let reasm_us = now_monotonic_us();
        if let Some(tap) = portal_tap {
            tap.tap_frame(&encoded);
        }
        *last_probe_ts_us = if encoded.send_ts_us > 0 {
            encoded.send_ts_us
        } else {
            encoded.capture_ts_us
        };
        *last_probe_rx_us = probe_rx_timestamp_us(encoded.first_slice_rx_us, reasm_us);
        host.on_frame_meta(
            encoded.frame_id,
            encoded.capture_seq,
            encoded.source_pts_us,
            encoded.last_injected_input_seq,
        );
        let is_keyframe = encoded.is_keyframe;
        let admission = decode_queue.push_frame(DecodeFrameJob {
            encoded,
            reasm_us,
            stream_gen,
        });
        // D-009: a queue overflow is bounded recovery (chain discarded, IDR
        // requested), not a decoder failure. Use the existing recovery stage:
        // `viewer_decode_err` makes desktop hosts raise a "Video decode error"
        // banner, and a new stage name would be mis-mapped by
        // `TelemetryHub::record_drop` and the bench `DropStage` schema.
        let (stage, detail) = if admission.overflow {
            batch_decode_failed.mark_failed();
            unresolved_overflow = true;
            (
                "viewer_keyframe_wait_suppressed",
                "decode queue overflow, dependent chain discarded pending recovery IDR",
            )
        } else {
            if is_keyframe {
                unresolved_overflow = false;
            }
            (
                "viewer_keyframe_wait_suppressed",
                "queued frame superseded by IDR",
            )
        };
        for (capture_seq, frame_id) in admission.dropped {
            host.on_drop_event(stage, capture_seq, Some(frame_id), detail);
            telemetry.record_drop(
                Some(&mut *flight_prod),
                telemetry::TraceRole::Viewer,
                stage,
                capture_seq,
                Some(frame_id),
                detail,
            );
        }
    }
    if unresolved_overflow {
        reassembler.mark_decode_error();
    }
}

const RTEL_MAX_WINDOW_SAMPLES: usize = 256;

#[derive(Default)]
struct ViewerRtelWindow {
    decode_us: Vec<u32>,
    present_to_vsync_us: Vec<u32>,
    gpu_us: Vec<u32>,
}

fn nearest_rank_percentile(sorted: &[u32], pct: usize) -> u32 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = sorted
        .len()
        .saturating_mul(pct)
        .div_ceil(100)
        .saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

#[derive(Default)]
struct SharedDecodeStats {
    decoder_generation: AtomicU64,
    visible_generation: AtomicU64,
    last_decoded_frame: AtomicU32,
    last_presented_frame: AtomicU32,
    active_stream_gen: AtomicU32,
    active_tile_fence: AtomicU64,
    frames_rendered: AtomicU64,
    overwritten_frames: AtomicU64,
    win_frames: AtomicU64,
    last_dec_ms_bits: AtomicU64,
    last_gpu_ms_bits: AtomicU64,
    last_zero_copy: AtomicBool,
    last_nv12_renderer: AtomicBool,
    last_width: AtomicU32,
    last_height: AtomicU32,
    decode_error_flag: AtomicBool,
    decoder_terminal: AtomicBool,
    decoder_error: Mutex<Option<String>>,
    rtel_window: Mutex<ViewerRtelWindow>,
}

impl SharedDecodeStats {
    fn set_error(&self, err: Option<String>) {
        *self
            .decoder_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = err;
    }

    fn error(&self) -> Option<String> {
        self.decoder_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn record_decode_gpu(&self, decode_us: u32, gpu_us: u32) {
        let mut w = self
            .rtel_window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.decode_us.len() < RTEL_MAX_WINDOW_SAMPLES {
            w.decode_us.push(decode_us);
        }
        if w.gpu_us.len() < RTEL_MAX_WINDOW_SAMPLES {
            w.gpu_us.push(gpu_us);
        }
    }

    fn record_present_to_vsync(&self, delta_us: u32) {
        let mut w = self
            .rtel_window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.present_to_vsync_us.len() < RTEL_MAX_WINDOW_SAMPLES {
            w.present_to_vsync_us.push(delta_us);
        }
    }

    fn take_rtel_snapshot(
        &self,
        stream_gen: u32,
        dims: (u32, u32),
        fps_x10: u16,
    ) -> plugged_in_protocol::ViewerRuntimeTelemetry {
        let (
            decode_p50_us,
            decode_p95_us,
            present_to_vsync_p50_us,
            present_to_vsync_p95_us,
            gpu_p50_us,
        ) = {
            let mut w = self
                .rtel_window
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            w.decode_us.sort_unstable();
            w.present_to_vsync_us.sort_unstable();
            w.gpu_us.sort_unstable();
            let res = (
                nearest_rank_percentile(&w.decode_us, 50),
                nearest_rank_percentile(&w.decode_us, 95),
                nearest_rank_percentile(&w.present_to_vsync_us, 50),
                nearest_rank_percentile(&w.present_to_vsync_us, 95),
                nearest_rank_percentile(&w.gpu_us, 50),
            );
            w.decode_us.clear();
            w.present_to_vsync_us.clear();
            w.gpu_us.clear();
            res
        };
        plugged_in_protocol::ViewerRuntimeTelemetry {
            stream_gen,
            decode_p50_us,
            decode_p95_us,
            present_to_vsync_p50_us,
            present_to_vsync_p95_us,
            gpu_p50_us,
            overwritten_frames: self
                .overwritten_frames
                .load(Ordering::Relaxed)
                .min(u64::from(u32::MAX)) as u32,
            width: dims.0.min(u32::from(u16::MAX)) as u16,
            height: dims.1.min(u32::from(u16::MAX)) as u16,
            fps_x10,
            zero_copy: self.last_zero_copy.load(Ordering::Acquire),
            nv12_renderer: self.last_nv12_renderer.load(Ordering::Acquire),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_frame_presented_local(
    frame_id: u32,
    present_ts_us: u64,
    pending_meta: &mut HashMap<u32, PendingViewerFrameMeta>,
    last_presented_frame: &mut u32,
    host: &dyn ScreenShareHost,
    telemetry: &TelemetryHub,
    flight_prod: &mut telemetry::FlightRecorderProducer,
    rtel_stats: Option<&SharedDecodeStats>,
) {
    if frame_id > *last_presented_frame {
        *last_presented_frame = frame_id;
    }
    let matched_call_us = pending_meta
        .remove(&frame_id)
        .map(|m| m.present_call_us)
        .filter(|&c| c > 0);
    let call_us = matched_call_us.unwrap_or(present_ts_us);
    let delta_us = present_ts_us.saturating_sub(call_us);
    if let (Some(stats), Some(c)) = (rtel_stats, matched_call_us)
        && present_ts_us >= c
        && delta_us <= 2_000_000
    {
        stats.record_present_to_vsync(delta_us as u32);
    }
    let rec = telemetry::FlightRecord::frame_present(
        present_ts_us,
        frame_id,
        call_us,
        present_ts_us,
        delta_us,
        false,
    );
    if !flight_prod.record(rec) {
        telemetry.record_flight(rec);
    }
    telemetry.emit_record_if_tracing(rec);
    host.on_frame_presented(frame_id, present_ts_us);
}

/// Wrapper around [`ScreenShareHost`] passed into the dedicated decoder thread so that once
/// `active_presentation` flips `false` (disconnect or abandonment), a detached wedged decoder
/// that later unblocks emits ZERO stale presentation, drop, or anomaly callbacks (F-13 Bug 12).
struct FencedScreenShareHost {
    inner: Arc<dyn ScreenShareHost>,
    active: Arc<AtomicBool>,
    frame_stream_gens: Arc<Mutex<HashMap<u32, u32>>>,
    decoded_frame_stream_gen: Arc<AtomicU64>,
}

impl ScreenShareHost for FencedScreenShareHost {
    fn on_video_frame(
        &self,
        frame: &crate::VideoFrame,
        is_warmup: bool,
    ) -> crate::FramePresentation {
        if !self.active.load(Ordering::Acquire) {
            return crate::FramePresentation::default();
        }
        if !is_warmup {
            let stream_gen = self
                .frame_stream_gens
                .lock()
                .ok()
                .and_then(|map| map.get(&frame.frame_id).copied())
                .unwrap_or(0);
            let packed = (u64::from(frame.frame_id) << 32) | u64::from(stream_gen);
            self.decoded_frame_stream_gen
                .store(packed, Ordering::Release);
        }
        self.inner.on_video_frame(frame, is_warmup)
    }

    fn presented_frame_count(&self) -> Option<u64> {
        self.inner.presented_frame_count()
    }

    fn on_frame_presented(&self, frame_id: u32, present_ts_us: u64) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        self.inner.on_frame_presented(frame_id, present_ts_us);
    }

    fn on_surface_rendered(&self, frame_id: u32, width: u32, height: u32, decode_done_us: u64) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        self.inner
            .on_surface_rendered(frame_id, width, height, decode_done_us);
    }

    fn on_drop_event(
        &self,
        stage: &'static str,
        capture_seq: u64,
        frame_id: Option<u32>,
        detail: &str,
    ) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        self.inner
            .on_drop_event(stage, capture_seq, frame_id, detail);
    }

    fn on_input_ignored(&self) {
        if self.active.load(Ordering::Acquire) {
            self.inner.on_input_ignored();
        }
    }

    fn on_notice(&self, message: String) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        self.inner.on_notice(message);
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn spawn_pinned_decoder_thread(
    queue: Arc<DecodeQueue>,
    shared: Arc<SharedDecodeStats>,
    vack_notify: Arc<tokio::sync::Notify>,
    decoder_factory: Arc<dyn DecoderFactory>,
    pixel_format: PixelFormat,
    host: Arc<dyn ScreenShareHost>,
    telemetry: Arc<TelemetryHub>,
    bound_control: std::sync::mpsc::Receiver<LegSession>,
    active_presentation: Arc<AtomicBool>,
    decoded_frame_stream_gen: Arc<AtomicU64>,
) -> std::thread::JoinHandle<HashMap<u32, PendingViewerFrameMeta>> {
    let frame_stream_gens = Arc::new(Mutex::new(HashMap::<u32, u32>::new()));
    let frame_stream_gens_for_host = Arc::clone(&frame_stream_gens);
    let frame_stream_gens_for_sync = Arc::clone(&frame_stream_gens);
    let decoded_frame_gen_for_sync = Arc::clone(&decoded_frame_stream_gen);
    let fenced_host: Arc<dyn ScreenShareHost> = Arc::new(FencedScreenShareHost {
        inner: host,
        active: Arc::clone(&active_presentation),
        frame_stream_gens: frame_stream_gens_for_host,
        decoded_frame_stream_gen,
    });
    std::thread::Builder::new()
        .name("plugged-in-pinned-decoder".into())
        .spawn(move || {
            let host = fenced_host;
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            plugged_in_media::apple::elevate_media_thread_qos();

            let mut flight_prod = telemetry.create_producer();
            let mut anomaly_detector = telemetry::AnomalyDetector::new();
            let mut pending_meta: HashMap<u32, PendingViewerFrameMeta> = HashMap::with_capacity(64);
            #[cfg(target_os = "linux")]
            let mut decoder: Option<Box<dyn VideoDecoder>> = {
                let q_cb = Arc::clone(&queue);
                decoder_factory
                    .create(
                        1920,
                        1080,
                        pixel_format,
                        crate::HEVC_DECODE_FALLBACK,
                        Some(Arc::new(move || q_cb.notify_decoder_ready())),
                    )
                    .ok()
            };
            #[cfg(target_os = "linux")]
            let mut decoder_dims: Option<(u32, u32)> = decoder.as_ref().map(|_| (1920, 1080));
            #[cfg(not(target_os = "linux"))]
            let mut decoder: Option<Box<dyn VideoDecoder>> = None;
            #[cfg(not(target_os = "linux"))]
            let mut decoder_dims: Option<(u32, u32)> = None;

            // Initialise in parallel with TLS. No presentation or feedback
            // until the viewer commits both legs. Setup cancellation drops tx.
            let Ok(mut control) = bound_control.recv() else {
                return pending_meta;
            };
            let mut last_decoded_frame: u32 = 0;
            let mut last_presented_frame: u32 = 0;
            let mut frames_rendered: u64 = 0;
            let mut generation = 1;
            let mut generation_baseline = 0;
            shared
                .decoder_generation
                .store(generation, Ordering::Release);
            let mut win_frames: u64 = 0;
            let mut last_dec_ms = 0.0f64;
            let mut last_gpu_ms = 0.0f64;
            let mut last_zero_copy = false;
            let mut last_nv12_renderer = false;
            let mut last_dims = (0u32, 0u32);
            let mut prev_viewer_present_us: u64 = 0;
            let mut prev_host_capture_us: u64 = 0;

            let sync_stats = |shared: &SharedDecodeStats,
                              last_decoded_frame: u32,
                              last_presented_frame: u32,
                              frames_rendered: u64,
                              win_frames: &mut u64,
                              last_dec_ms: f64,
                              last_gpu_ms: f64,
                              last_zero_copy: bool,
                              last_nv12_renderer: bool,
                              last_dims: (u32, u32)| {
                shared
                    .last_decoded_frame
                    .store(last_decoded_frame, Ordering::Release);
                let fence_gen = frame_stream_gens_for_sync
                    .lock()
                    .ok()
                    .and_then(|map| map.get(&last_decoded_frame).copied())
                    .unwrap_or(0);
                if fence_gen != 0 && last_decoded_frame != 0 {
                    advance_tile_fence_monotonic(
                        &shared.active_tile_fence,
                        fence_gen,
                        last_decoded_frame,
                    );
                }
                shared
                    .last_presented_frame
                    .store(last_presented_frame, Ordering::Release);
                shared
                    .frames_rendered
                    .store(frames_rendered, Ordering::Release);
                if *win_frames > 0 {
                    shared.win_frames.fetch_add(*win_frames, Ordering::AcqRel);
                    let dec_us = (last_dec_ms * 1000.0)
                        .round()
                        .clamp(0.0, f64::from(u32::MAX)) as u32;
                    let gpu_us = (last_gpu_ms * 1000.0)
                        .round()
                        .clamp(0.0, f64::from(u32::MAX)) as u32;
                    shared.record_decode_gpu(dec_us, gpu_us);
                    *win_frames = 0;
                }
                shared
                    .last_dec_ms_bits
                    .store(last_dec_ms.to_bits(), Ordering::Release);
                shared
                    .last_gpu_ms_bits
                    .store(last_gpu_ms.to_bits(), Ordering::Release);
                shared
                    .last_zero_copy
                    .store(last_zero_copy, Ordering::Release);
                shared
                    .last_nv12_renderer
                    .store(last_nv12_renderer, Ordering::Release);
                if last_dims.0 > 0 && last_dims.1 > 0 {
                    shared.last_width.store(last_dims.0, Ordering::Release);
                    shared.last_height.store(last_dims.1, Ordering::Release);
                }
            };

            let mut local_ctrl_buf: Vec<DecodeControlMsg> = Vec::with_capacity(16);
            loop {
                if !active_presentation.load(Ordering::Acquire) {
                    drop(decoder.take());
                    break;
                }
                let (job, dec_ready, closed) = {
                    let mut guard = queue
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    while guard.frames.is_empty()
                        && guard.control.is_empty()
                        && !guard.decoder_ready
                        && !guard.closed
                    {
                        guard = queue
                            .cv
                            .wait(guard)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    while let Some(m) = guard.control.pop_front() {
                        local_ctrl_buf.push(m);
                    }
                    let job = guard.frames.pop_front();
                    let dec_ready = std::mem::take(&mut guard.decoder_ready);
                    let closed = guard.closed && guard.frames.is_empty();
                    (job, dec_ready, closed)
                };

                if !active_presentation.load(Ordering::Acquire) {
                    drop(decoder.take());
                    break;
                }

                for msg in local_ctrl_buf.drain(..) {
                    match msg {
                        DecodeControlMsg::FramePresented {
                            frame_id,
                            present_ts_us,
                        } => {
                            if active_presentation.load(Ordering::Acquire) {
                                handle_frame_presented_local(
                                    frame_id,
                                    present_ts_us,
                                    &mut pending_meta,
                                    &mut last_presented_frame,
                                    host.as_ref(),
                                    &telemetry,
                                    &mut flight_prod,
                                    Some(&shared),
                                );
                                shared
                                    .last_presented_frame
                                    .store(last_presented_frame, Ordering::Release);
                            }
                        }
                        DecodeControlMsg::Replace(next, leg) => {
                            // This runs on the decoder thread after any in-flight
                            // presentation. Old output can never satisfy the new barrier.
                            drop(decoder.take());
                            decoder_dims = None;
                            pending_meta.clear();
                            if let Ok(mut gens) = frame_stream_gens.lock() {
                                gens.clear();
                            }
                            decoded_frame_gen_for_sync.store(0, Ordering::Release);
                            control = *leg;
                            last_decoded_frame = 0;
                            last_presented_frame = 0;
                            prev_viewer_present_us = 0;
                            prev_host_capture_us = 0;
                            generation = next;
                            generation_baseline = frames_rendered;
                            shared.last_decoded_frame.store(0, Ordering::Release);
                            shared.last_presented_frame.store(0, Ordering::Release);
                            shared.active_tile_fence.store(0, Ordering::Release);
                            shared.decoder_generation.store(next, Ordering::Release);
                        }
                        DecodeControlMsg::DropPendingMeta(fid) => {
                            pending_meta.remove(&fid);
                        }
                    }
                }

                let mut notify_vack = false;
                if dec_ready
                    && active_presentation.load(Ordering::Acquire)
                    && let Some(ref mut dec) = decoder
                {
                    let (decoded_any, had_err) = drain_decoder_outputs_core(
                        dec.as_mut(),
                        host.as_ref(),
                        &telemetry,
                        &mut flight_prod,
                        &mut anomaly_detector,
                        &mut pending_meta,
                        &control,
                        &mut last_decoded_frame,
                        &mut last_presented_frame,
                        &mut frames_rendered,
                        &mut win_frames,
                        &mut last_dec_ms,
                        &mut last_gpu_ms,
                        &mut last_zero_copy,
                        &mut last_nv12_renderer,
                        &mut last_dims,
                        &mut prev_viewer_present_us,
                        &mut prev_host_capture_us,
                    );
                    if had_err {
                        shared.decode_error_flag.store(true, Ordering::Release);
                        notify_vack = true;
                        // M3 N1: a terminal error found on a drain with no new submit exits
                        // at once instead of waiting for the next host frame. The drain
                        // already cleared metadata; `reset_decode_chain` emits the single
                        // "Video decoding stopped" notice.
                        if let Some(reason) = dec.terminal_error() {
                            let reason = reason.to_owned();
                            crate::viewer_decode::reset_decode_chain(
                                dec.as_mut(),
                                &mut pending_meta,
                                &mut prev_viewer_present_us,
                                &mut prev_host_capture_us,
                                host.as_ref(),
                            );
                            shared.set_error(Some(reason));
                            shared.decoder_terminal.store(true, Ordering::Release);
                            vack_notify.notify_one();
                            drop(decoder.take());
                            break;
                        }
                    }
                    if decoded_any {
                        notify_vack = true;
                    }
                }

                if let Some(DecodeFrameJob {
                    encoded,
                    reasm_us,
                    stream_gen: job_stream_gen,
                }) = job
                {
                    if !active_presentation.load(Ordering::Acquire) {
                        drop(decoder.take());
                        break;
                    }
                    if let Ok(mut gens) = frame_stream_gens.lock() {
                        if gens.len() >= 128 {
                            let min_keep = encoded.frame_id.saturating_sub(64);
                            gens.retain(|&fid, _| fid >= min_keep);
                        }
                        gens.insert(encoded.frame_id, job_stream_gen);
                    }
                    let dims = (encoded.width.max(16), encoded.height.max(16));
                    let need_recreate = match decoder.as_ref() {
                        None => true,
                        Some(d) => decoder_dims != Some(dims) && d.backend_name() != "vaapi-dmabuf",
                    };
                    if need_recreate {
                        let q_cb = Arc::clone(&queue);
                        match decoder_factory.create(
                            dims.0,
                            dims.1,
                            pixel_format,
                            crate::HEVC_DECODE_FALLBACK,
                            Some(Arc::new(move || q_cb.notify_decoder_ready())),
                        ) {
                            Ok(d) => {
                                decoder = Some(d);
                                decoder_dims = Some(dims);
                                shared.set_error(None);
                            }
                            Err(e) => {
                                let msg = format!(
                                    "Video decoder init failed ({}x{}): {e}",
                                    dims.0, dims.1
                                );
                                decoder = None;
                                decoder_dims = None;
                                shared.set_error(Some(msg.clone()));
                                shared.decode_error_flag.store(true, Ordering::Release);
                                notify_vack = true;
                                host.on_drop_event(
                                    "viewer_decode_err",
                                    encoded.capture_seq,
                                    Some(encoded.frame_id),
                                    &msg,
                                );
                                telemetry.record_drop(
                                    Some(&mut flight_prod),
                                    telemetry::TraceRole::Viewer,
                                    "viewer_decode_err",
                                    encoded.capture_seq,
                                    Some(encoded.frame_id),
                                    &msg,
                                );
                            }
                        }
                    } else {
                        decoder_dims = Some(dims);
                    }
                    if !active_presentation.load(Ordering::Acquire) {
                        drop(decoder.take());
                        break;
                    }
                    if let Some(ref mut dec) = decoder {
                        if pending_meta.len() >= 128 {
                            let min_keep = encoded.frame_id.saturating_sub(64);
                            pending_meta.retain(|&fid, _| fid >= min_keep);
                        }
                        pending_meta.insert(
                            encoded.frame_id,
                            PendingViewerFrameMeta {
                                last_injected_input_seq: encoded.last_injected_input_seq,
                                host_capture_ts_us: if encoded.source_pts_us > 0 {
                                    encoded.source_pts_us
                                } else {
                                    encoded.capture_ts_us
                                },
                                first_slice_rx_us: encoded.first_slice_rx_us,
                                dec_submit_us: now_monotonic_us(),
                                fec_recovered: encoded.fec_recovered,
                                present_call_us: 0,
                            },
                        );
                        match dec.submit(&encoded, reasm_us) {
                            Ok(()) => {
                                // F-13 Bug 12: if this decoder was detached while wedged inside
                                // `submit()`, abort immediately with ZERO presentation callbacks.
                                if !active_presentation.load(Ordering::Acquire) {
                                    drop(decoder.take());
                                    break;
                                }
                                let (decoded_any, had_err) = drain_decoder_outputs_core(
                                    dec.as_mut(),
                                    host.as_ref(),
                                    &telemetry,
                                    &mut flight_prod,
                                    &mut anomaly_detector,
                                    &mut pending_meta,
                                    &control,
                                    &mut last_decoded_frame,
                                    &mut last_presented_frame,
                                    &mut frames_rendered,
                                    &mut win_frames,
                                    &mut last_dec_ms,
                                    &mut last_gpu_ms,
                                    &mut last_zero_copy,
                                    &mut last_nv12_renderer,
                                    &mut last_dims,
                                    &mut prev_viewer_present_us,
                                    &mut prev_host_capture_us,
                                );
                                if had_err {
                                    shared.decode_error_flag.store(true, Ordering::Release);
                                    notify_vack = true;
                                    if let Some(reason) = dec.terminal_error() {
                                        let reason = reason.to_owned();
                                        crate::viewer_decode::reset_decode_chain(
                                            dec.as_mut(),
                                            &mut pending_meta,
                                            &mut prev_viewer_present_us,
                                            &mut prev_host_capture_us,
                                            host.as_ref(),
                                        );
                                        shared.set_error(Some(reason));
                                        shared.decoder_terminal.store(true, Ordering::Release);
                                        vack_notify.notify_one();
                                        drop(decoder.take());
                                        break;
                                    }
                                }
                                if decoded_any {
                                    notify_vack = true;
                                }
                            }
                            Err(e) => {
                                if !active_presentation.load(Ordering::Acquire) {
                                    drop(decoder.take());
                                    break;
                                }
                                let msg = e.to_string();
                                shared.decode_error_flag.store(true, Ordering::Release);
                                notify_vack = true;
                                crate::viewer_decode::reset_decode_chain(
                                    dec.as_mut(),
                                    &mut pending_meta,
                                    &mut prev_viewer_present_us,
                                    &mut prev_host_capture_us,
                                    host.as_ref(),
                                );
                                host.on_drop_event(
                                    "viewer_decode_err",
                                    encoded.capture_seq,
                                    Some(encoded.frame_id),
                                    &msg,
                                );
                                telemetry.record_drop(
                                    Some(&mut flight_prod),
                                    telemetry::TraceRole::Viewer,
                                    "viewer_decode_err",
                                    encoded.capture_seq,
                                    Some(encoded.frame_id),
                                    &msg,
                                );
                                if let Some(reason) = dec.terminal_error() {
                                    shared.set_error(Some(reason.to_owned()));
                                    shared.decoder_terminal.store(true, Ordering::Release);
                                    vack_notify.notify_one();
                                    drop(decoder.take());
                                    break;
                                }
                            }
                        }
                    }
                }

                if notify_vack && active_presentation.load(Ordering::Acquire) {
                    sync_stats(
                        &shared,
                        last_decoded_frame,
                        last_presented_frame,
                        frames_rendered,
                        &mut win_frames,
                        last_dec_ms,
                        last_gpu_ms,
                        last_zero_copy,
                        last_nv12_renderer,
                        last_dims,
                    );
                    if frames_rendered > generation_baseline {
                        shared
                            .visible_generation
                            .store(generation, Ordering::Release);
                    }
                    vack_notify.notify_one();
                }

                if closed {
                    if active_presentation.load(Ordering::Acquire)
                        && let Some(ref mut dec) = decoder
                    {
                        let _ = drain_decoder_outputs_core(
                            dec.as_mut(),
                            host.as_ref(),
                            &telemetry,
                            &mut flight_prod,
                            &mut anomaly_detector,
                            &mut pending_meta,
                            &control,
                            &mut last_decoded_frame,
                            &mut last_presented_frame,
                            &mut frames_rendered,
                            &mut win_frames,
                            &mut last_dec_ms,
                            &mut last_gpu_ms,
                            &mut last_zero_copy,
                            &mut last_nv12_renderer,
                            &mut last_dims,
                            &mut prev_viewer_present_us,
                            &mut prev_host_capture_us,
                        );
                    }
                    sync_stats(
                        &shared,
                        last_decoded_frame,
                        last_presented_frame,
                        frames_rendered,
                        &mut win_frames,
                        last_dec_ms,
                        last_gpu_ms,
                        last_zero_copy,
                        last_nv12_renderer,
                        last_dims,
                    );
                    drop(decoder.take());
                    break;
                }
            }
            pending_meta
        })
        .expect("spawn plugged-in-pinned-decoder thread")
}

/// Summarise active LAN interface media for [`ProactiveUpgradeScheduler`].
///
/// When `local_ip` is unspecified or does not match an active LAN interface (e.g. wildcard
/// `0.0.0.0` / `::` sockets), `active_media` defaults to `best_available_media` (or `Other`) so
/// wildcard sockets never trigger spurious Direct-LAN medium upgrades.
fn lan_media_summary(
    interfaces: &[InterfaceAddr],
    local_ip: IpAddr,
) -> (
    Option<String>,
    InterfaceMediaKind,
    Option<InterfaceMediaKind>,
) {
    let mut active_if = None;
    let mut active_matched = None;
    let mut best: Option<InterfaceMediaKind> = None;
    for iface in interfaces {
        if !iface.is_active_lan() {
            continue;
        }
        let kind = iface.media_kind();
        best = Some(match best {
            Some(prev) if prev.priority_rank() <= kind.priority_rank() => prev,
            _ => kind,
        });
        if !local_ip.is_unspecified() && iface.ip == local_ip {
            active_if = Some(iface.if_name.clone());
            active_matched = Some(kind);
        }
    }
    let active_media = active_matched.unwrap_or_else(|| best.unwrap_or(InterfaceMediaKind::Other));
    (active_if, active_media, best)
}

type ShadowUpgradeFuture =
    Pin<Box<dyn Future<Output = Result<ReplacementLegPair, RecoveryError>> + Send>>;

struct RetiredOverlap {
    control: LegSession,
    media: LegSession,
    close_at: tokio::time::Instant,
    close_orig_transport: bool,
}

/// Non-blocking viewer-side coordinator driving [`ProactiveUpgradeScheduler`] for shadow `G+1`
/// make-before-break upgrades without disturbing active generation `G`.
struct ShadowUpgradeState {
    scheduler: ProactiveUpgradeScheduler,
    in_flight: Option<ShadowUpgradeFuture>,
    retired_overlap: Option<RetiredOverlap>,
    active_if_name: Option<String>,
    active_media: InterfaceMediaKind,
    best_available_media: Option<InterfaceMediaKind>,
}

impl ShadowUpgradeState {
    fn new(network: Option<&NetworkCoordinator>, local_ip: IpAddr, active_path: PathKind) -> Self {
        let mut scheduler = ProactiveUpgradeScheduler::default();
        if active_path == PathKind::Tailscale {
            // `establish_legs` just fell back to Tailscale; pace the first upgrade retry via the
            // normal periodic interval (or immediately after a debounced network change).
            let now_us = now_monotonic_us();
            scheduler.set_in_flight(true, now_us);
            scheduler.set_in_flight(false, now_us);
        }
        let (active_if_name, active_media, best_available_media) = network
            .and_then(|n| n.snapshot_interfaces().ok())
            .map_or((None, InterfaceMediaKind::Other, None), |ifaces| {
                lan_media_summary(&ifaces, local_ip)
            });
        Self {
            scheduler,
            in_flight: None,
            retired_overlap: None,
            active_if_name,
            active_media,
            best_available_media,
        }
    }

    fn refresh_media(&mut self, network: Option<&NetworkCoordinator>, local_ip: IpAddr) {
        if let Some(ifaces) = network.and_then(|n| n.snapshot_interfaces().ok()) {
            let (active_if, active_media, best) = lan_media_summary(&ifaces, local_ip);
            self.active_if_name = active_if;
            self.active_media = active_media;
            self.best_available_media = best;
        }
    }

    fn on_network_change(
        &mut self,
        network: Option<&NetworkCoordinator>,
        local_ip: IpAddr,
        now_us: u64,
    ) {
        self.refresh_media(network, local_ip);
        self.scheduler.on_network_change(now_us);
    }

    fn cancel_in_flight(&mut self, now_us: u64) {
        if self.in_flight.take().is_some() {
            self.scheduler.set_in_flight(false, now_us);
        }
    }

    fn maybe_start_probe(
        &mut self,
        config: &crate::SessionRecoveryConfig,
        next_pair_generation: u64,
        active_path: PathKind,
        has_direct_lan_candidate: bool,
        now_us: u64,
    ) -> bool {
        if self.in_flight.is_some() || self.retired_overlap.is_some() {
            return false;
        }
        if !self.scheduler.should_probe_upgrade(
            now_us,
            active_path,
            self.active_media,
            self.best_available_media,
            has_direct_lan_candidate,
        ) {
            return false;
        }
        let provider = Arc::clone(&config.provider);
        let deadline = RECOVERY_PER_ATTEMPT_TIMEOUT;
        let req = ReplacementPairRequest {
            session_id: config.session_id.clone(),
            custody_generation: config.custody_generation,
            next_pair_generation,
            attempt: 1,
            max_attempts: 1,
            deadline,
            failure_kind: LegFailureKind::ProactiveUpgrade,
        };
        self.scheduler.set_in_flight(true, now_us);
        self.in_flight = Some(Box::pin(async move {
            tokio::time::timeout(deadline, provider.establish_replacement(req))
                .await
                .unwrap_or_else(|_| {
                    Err(RecoveryError::Transient(
                        "proactive upgrade timed out".into(),
                    ))
                })
        }));
        true
    }

    fn finish_retired_overlap(
        &mut self,
        direct_input: &DirectInputState,
        orig_transport: &PinnedViewerTransport,
        code: u32,
    ) {
        if let Some(retired) = self.retired_overlap.take() {
            let _ = direct_input.clear_mirror_control();
            close_pair(&retired.control, &retired.media, code);
            if retired.close_orig_transport {
                orig_transport.close();
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
#[allow(
    clippy::too_many_arguments,
    reason = "Each session worker takes ownership of its independent channel and shutdown handles"
)]
async fn run_pinned_viewer(
    cfg: PinnedViewerConfig,
    host: Arc<dyn ScreenShareHost>,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<PinnedViewerCommand>,
    telemetry: Arc<TelemetryHub>,
    direct_input: Arc<DirectInputState>,
    mut audio: Option<crate::audio::AudioPlayback>,
    mut mic: Option<crate::audio::MicGrant>,
    mut camera: Option<crate::camera::CameraGrant>,
    relay_clamp: Arc<crate::relay_clamp::RelayClampGovernor>,
    active_presentation: Arc<AtomicBool>,
    pifs_capabilities: Arc<std::sync::Mutex<Option<plugged_in_protocol::PifsCapabilities>>>,
    incoming_pifs_config: Arc<std::sync::Mutex<Option<IncomingPifsSlot>>>,
    incoming_pifs_manager: Arc<
        std::sync::Mutex<Option<std::sync::Weak<crate::pifs_service::PifsReceiverManager>>>,
    >,
    active_lazy_mounts: Arc<std::sync::Mutex<Vec<crate::pifs_service::ActiveLazyMountEntry>>>,
    inflight_transfers: Arc<
        std::sync::Mutex<std::collections::HashMap<u64, tokio::sync::watch::Sender<bool>>>,
    >,
    text_state: Arc<Mutex<TextCommitChannelState>>,
    text_wake: Arc<tokio::sync::Notify>,
    active_stream_gen_shared: Arc<AtomicU32>,
    decoded_frame_stream_gen_shared: Arc<AtomicU64>,
    bulk_cancelled_count_shared: Arc<AtomicU64>,
) {
    struct TextReadyDropGuard {
        text_state: Arc<Mutex<TextCommitChannelState>>,
    }
    impl Drop for TextReadyDropGuard {
        fn drop(&mut self) {
            self.text_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .set_ready(0, false);
        }
    }
    let _text_ready_guard = TextReadyDropGuard {
        text_state: Arc::clone(&text_state),
    };
    let mut text_conn_epoch = text_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .text_epoch;
    let local_addr = cfg
        .transport
        .peers()
        .0
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let allow_input = cfg.allow_input();
    let mut sleep_listener = ViewerSleepListener::register(cfg.power.as_ref());
    let mut sleep_ack: Option<SleepAck> = None;

    let pixel_format = cfg.pixel_format.unwrap_or(PixelFormat::Nv12);
    // Pre-warm platform hardware decoder XPC services (e.g., macOS `VTDecoderXPCService`) in
    // parallel with the QUIC handshake and remote encoder startup so Frame #1 avoids ~80-190 ms
    // of cold decoder service startup. Only warm the default NV12 VT slot when NV12 is negotiated.
    if cfg.decoder_factory.is_none() && pixel_format == PixelFormat::Nv12 {
        plugged_in_media::prewarm_platform_decoder_async();
    }

    let decoder_factory: Arc<dyn DecoderFactory> = cfg.decoder_factory.clone().map_or_else(
        || Arc::new(NativeDecoderFactory) as Arc<dyn DecoderFactory>,
        |f| Arc::new(plugged_in_media::RecoveringDecoderFactory(f)) as Arc<dyn DecoderFactory>,
    );
    let mut flight_prod = telemetry.create_producer();
    let mut reassembler = crate::viewer::new_viewer_reassembler();
    let mut cursor_filter = CursorDatagramFilter::default();

    // Dedicated decode + presentation OS thread so `ForwardInput`, `PICR`/`CLKR`, and
    // `media.recv_raw_datagram()` socket draining never stall behind synchronous hardware decode
    // or GPU presentation.
    let decode_queue = Arc::new(DecodeQueue::new());
    let decode_stats = Arc::new(SharedDecodeStats::default());
    let vack_notify = Arc::new(tokio::sync::Notify::new());
    let portal_tap = cfg.portal_tap.clone();
    if let Some(ref tap) = portal_tap {
        tap.set_viewer_keyframe_wakeup(Arc::clone(&vack_notify));
        tap.set_source_chroma(pixel_format_to_negotiated_chroma(pixel_format));
    }
    let portal_receiver = cfg.portal_receiver.clone();
    let portal_state_notify = Arc::new(tokio::sync::Notify::new());
    if let Some(ref sink) = portal_receiver {
        sink.set_portal_state_wakeup(Arc::clone(&portal_state_notify));
    }
    let static_tile_receiver = cfg.static_tile_receiver.clone();
    let gdr_loss_recovery = cfg.gdr_loss_recovery;
    let static_tile_dims = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let mut portal_streams: HashMap<u8, PortalStreamState> = HashMap::new();
    let mut portal_visible_mask: u16 = 0;
    let mut portal_hidden_mask: u16 = 0;
    let mut portal_acked_mask: u16 = 0;
    let mut portal_pending_prca: HashMap<u8, u32> = HashMap::new();
    let mut portal_prca_retries: HashMap<u8, (u32, u8, Instant)> = HashMap::new();
    let mut portal_revoked_mask: u16 = 0;
    let mut portal_revoked_input_ready_mask: u16 = 0;
    let mut portal_revoked_input_ready_gen = [0u32; 16];
    let mut portal_revoked_rect_reject_mask: u16 = 0;
    let mut portal_terminal_failed_mask: u16 = 0;
    // Generation history persists across hide/removal and pair replacements (H4, H6).
    let mut portal_max_seen_gen: HashMap<u8, (u32, plugged_in_protocol::PortalRect)> =
        HashMap::new();
    // Delivered frame watermark persists across hide/show (cleared only on full connection pair
    // reset) so delayed duplicate IDRs and stale P-frames cannot replay after reopen.
    let mut portal_last_delivered_frame: HashMap<u8, u32> = HashMap::new();
    let (control_tx, control_rx) = std::sync::mpsc::channel();
    let decode_spawned_at = Instant::now();
    let decode_thread = spawn_pinned_decoder_thread(
        Arc::clone(&decode_queue),
        Arc::clone(&decode_stats),
        Arc::clone(&vack_notify),
        decoder_factory,
        pixel_format,
        Arc::clone(&host),
        Arc::clone(&telemetry),
        control_rx,
        Arc::clone(&active_presentation),
        Arc::clone(&decoded_frame_stream_gen_shared),
    );

    let mut preset_tracker = QualityPresetTracker::new();

    let setup = {
        let mut setup_fut = Box::pin(establish_legs(&cfg));
        loop {
            tokio::select! {
                biased;
                cmd = cmd_rx.recv() => match cmd {
                    Some(PinnedViewerCommand::Shutdown) | None => break None,
                    Some(PinnedViewerCommand::CancelSound) => { if let Some(a) = &mut audio { a.cancel_request(); } }
                    Some(PinnedViewerCommand::Mute(muted)) => { if let Some(a) = &mut audio { a.mute(muted); } }
                    Some(PinnedViewerCommand::SendFileDrop(req)) => {
                        inflight_transfers
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&req.transfer_id);
                        let _ = req.result_tx.send(crate::pifs_service::ViewerFileDropOutcome::Failed(
                            crate::pifs_service::PifsError::Cancelled("session not connected yet".into()),
                        ));
                    }
                    Some(PinnedViewerCommand::SetIncomingPifs {
                        slot,
                        detached_manager,
                    }) => {
                        *incoming_pifs_config
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = slot;
                        if let Some(weak_mgr) = detached_manager
                            && let Some(mgr) = weak_mgr.upgrade()
                        {
                            let _ = tokio::task::spawn_blocking(move || mgr.teardown()).await;
                        }
                    }
                    Some(PinnedViewerCommand::SetQualityPreset(preset)) => {
                        preset_tracker.set_desired(preset);
                    }
                    Some(_) => {}
                },
                ack = sleep_listener.next_will_sleep() => {
                    sleep_ack = Some(ack);
                    break None;
                }
                res = &mut setup_fut => break Some(res),
            }
        }
    };
    let legs = match setup {
        Some(Ok(legs)) => legs,
        Some(Err(e)) => {
            active_presentation.store(false, Ordering::Release);
            *incoming_pifs_config
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            let _ = incoming_pifs_manager
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            host.on_notice(format!("Pinned screen viewer setup failed: {e}"));
            if let Some(ref tap) = portal_tap {
                tap.close();
            }
            cfg.transport.close();
            decode_queue.close();
            drop(control_tx);
            let _ = join_decoder_bounded(
                decode_thread,
                decode_spawned_at,
                host.as_ref(),
                active_presentation.as_ref(),
            )
            .await;
            sleep_listener.finish(None, sleep_ack);
            host.on_peer_disconnected(local_addr);
            return;
        }
        None => {
            active_presentation.store(false, Ordering::Release);
            *incoming_pifs_config
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            let _ = incoming_pifs_manager
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(ref tap) = portal_tap {
                tap.close();
            }
            cfg.transport.close();
            decode_queue.close();
            drop(control_tx);
            let _ = join_decoder_bounded(
                decode_thread,
                decode_spawned_at,
                host.as_ref(),
                active_presentation.as_ref(),
            )
            .await;
            sleep_listener.finish(None, sleep_ack);
            host.on_peer_disconnected(local_addr);
            return;
        }
    };
    let EstablishedLegs {
        mut early,
        mut control,
        mut media,
        label_addr,
        path,
        carrier,
        #[cfg(feature = "iroh-wan")]
        iroh_rig,
    } = legs;

    let _ = control_tx.send(control.clone());
    // Still required for legacy hosts and clock sync. Send before callbacks.
    send_clkp_probe(&control);
    // Announce strided FEC (`FLAG_FEC_STRIDED`) and `VO` audio lane capabilities; legacy hosts
    // ignore unknown 4-byte datagrams.
    let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_SFEC));
    let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO));
    let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_ARED));
    let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_APCM));
    let mic_cap_magic = mic.as_ref().map(|m| match m.track().codec {
        plugged_in_media::audio::Codec::Opus => &crate::MAGIC_UMIC,
        plugged_in_media::audio::Codec::PcmS16Le => &crate::MAGIC_UMPC,
    });
    if let Some(cap) = mic_cap_magic {
        let _ = control.send_raw_datagram(Bytes::from_static(cap));
    }
    if camera.is_some()
        && media.as_quinn().is_some()
        && control.as_quinn().is_some()
        && crate::camera::camera_direct_eligible(&media.network_path(), &control.network_path())
    {
        let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_UCAM));
    }
    let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_NACK));
    let _ = control.send_raw_datagram(Bytes::from_static(&plugged_in_protocol::MAGIC_PIKE));
    if gdr_loss_recovery {
        let _ = control.send_raw_datagram(Bytes::from_static(&plugged_in_media::MAGIC_GDR1));
    }
    if portal_receiver.as_ref().is_some_and(|r| r.is_ready()) {
        let _ = control.send_raw_datagram(Bytes::from_static(&plugged_in_protocol::MAGIC_PRTL));
    }
    if static_tile_receiver.is_some() {
        let _ = control.send_raw_datagram(Bytes::from_static(&plugged_in_protocol::MAGIC_RTIL));
    }
    if let Some((seq, preset)) = preset_tracker.pending_send() {
        let _ = control.send_raw_datagram(crate::encode_quality_preset_datagram(seq, preset));
    }

    let describe = |carrier, path, label_addr: SocketAddr| match (carrier, path) {
        (plugged_in_protocol::CarrierTier::IrohRelay { .. }, _) => (
            SessionTransportKind::DerpRelay,
            format!("Pinned iroh Relay ({label_addr})"),
        ),
        (plugged_in_protocol::CarrierTier::IrohDirect, PathKind::DirectLan) => (
            SessionTransportKind::DirectLan,
            format!("Pinned iroh Direct ({label_addr})"),
        ),
        (plugged_in_protocol::CarrierTier::IrohDirect, PathKind::Tailscale) => (
            SessionTransportKind::TailscaleDirect,
            format!("Pinned iroh Direct ({label_addr})"),
        ),
        (_, PathKind::DirectLan) => (
            SessionTransportKind::DirectLan,
            format!("Pinned QUIC Direct LAN ({label_addr})"),
        ),
        (_, PathKind::Tailscale) => (
            SessionTransportKind::TailscaleDirect,
            format!("Pinned QUIC Tailscale ({label_addr})"),
        ),
    };
    let (transport_kind, transport_label) = describe(carrier, path, label_addr);
    // Seed the ADR-006 relay clamp governor before publishing legs or starting bulk clipboard.
    // Both legs: clipboard rides `VO`, so a relayed control leg suppresses it even when `VI`
    // is direct.
    relay_clamp.observe_legs(
        media.carrier_tier(),
        &media.network_path(),
        control.carrier_tier(),
        &control.network_path(),
    );
    let mut viewer_portal_relay_abort = relay_clamp.clipboard_abort_signal();
    let _ = viewer_portal_relay_abort.rearm();
    let mut portal_suspended_for_relay =
        relay_clamp.is_relayed() || media.is_relayed() || control.is_relayed();
    let mut last_prsp_sent_at: Option<Instant> = None;
    let mut prsp_resume_retries: u8 = 0;
    direct_input.reset_portal_prsp_on_reconnect(portal_suspended_for_relay);
    if portal_suspended_for_relay && portal_receiver.is_some() {
        let (_changed, seq) = direct_input.transition_portal_relay(true);
        last_prsp_sent_at = Some(Instant::now());
        let wire = crate::portal::encode_portal_relay_suspend(true, seq);
        let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
    }
    // Publish the live `VO` control session before `on_peer_connected` so `forward_input`
    // immediately uses the direct datagram fast-path.
    direct_input.publish_legs(control.clone(), media.clone());
    text_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .set_ready(text_conn_epoch, true);
    host.on_transport_discovered(transport_kind, transport_label);
    host.on_peer_connected(label_addr);

    // Keep the local display awake strictly while this session is active.
    let display_assertion = cfg.power.as_ref().and_then(|p| {
        p.acquire_display_sleep_assertion("plugged-in pinned viewer session")
            .map_err(|e| {
                eprintln!(
                    "[plugged-in-session] pinned viewer display-sleep assertion unavailable ({e})"
                );
            })
            .ok()
    });

    // Concurrent `VO` bulk workload receiver, cancelled by this session's own shutdown watch
    // and gated by ADR-006 `HardNoRelay` (`relay_clamp`).
    let (bulk_shutdown_tx, bulk_shutdown_rx) = tokio::sync::watch::channel(false);
    let start_bulk = |control: &LegSession| {
        (cfg.bulk_expected_bytes > 0 || cfg.bulk_stats.is_some()).then(|| {
            tokio::spawn(receive_bulk_workload(
                control.clone(),
                Arc::clone(&relay_clamp),
                cfg.bulk_expected_bytes,
                cfg.bulk_stats.clone().unwrap_or_default(),
                bulk_shutdown_rx.clone(),
            ))
        })
    };

    let mut bulk_task = start_bulk(&control);
    let spawn_media_tile_task =
        |control: &LegSession,
         media: &LegSession,
         relay_clamp: &Arc<crate::relay_clamp::RelayClampGovernor>,
         sink: &Option<Arc<dyn crate::tile_lane::StaticTileReceiverSink>>,
         dims: &Arc<std::sync::atomic::AtomicU32>,
         tile_fence: &Arc<SharedDecodeStats>| {
            sink.as_ref().map(|sink| {
                let control = control.clone();
                let media = media.clone();
                let relay_clamp = Arc::clone(relay_clamp);
                let sink = Arc::clone(sink);
                let dims = Arc::clone(dims);
                let tile_fence = Arc::clone(tile_fence);
                let bulk_cancelled_count = Arc::clone(&bulk_cancelled_count_shared);
                tokio::spawn(async move {
                    let mut abort = relay_clamp.clipboard_abort_signal();
                    loop {
                        let relayed = relay_clamp.is_relayed()
                            || media.network_path().is_relayed()
                            || control.network_path().is_relayed();
                        if relayed || !abort.rearm() {
                            if media.is_closed() || control.is_closed() {
                                break;
                            }
                            let drain_res = tokio::select! {
                                biased;
                                () = async {
                                    if relay_clamp.is_relayed() {
                                        abort.resumed().await;
                                    } else {
                                        tokio::time::sleep(Duration::from_millis(50)).await;
                                    }
                                } => {
                                    continue;
                                }
                                res = media.recv_clipboard_bulk_chunks(|_| {
                                    Err(plugged_in_transport::TransportError::BulkCancelled)
                                }) => res,
                            };
                            match drain_res {
                                Ok(_) => {
                                    bulk_cancelled_count.fetch_add(1, Ordering::Release);
                                }
                                Err(err) if err.is_bulk_policy_cancelled() => {
                                    bulk_cancelled_count.fetch_add(1, Ordering::Release);
                                }
                                Err(plugged_in_transport::TransportError::Connection(_)) => break,
                                Err(_) if media.is_closed() => break,
                                Err(_) => {}
                            }
                            continue;
                        }
                        let item = tokio::select! {
                            biased;
                            () = abort.aborted() => {
                                continue;
                            }
                            res = media.recv_clipboard_bulk() => res,
                        };
                        let (_offer_id, mime, data) = match item {
                            Ok(item) => item,
                            Err(err) if err.is_bulk_policy_cancelled() => {
                                bulk_cancelled_count.fetch_add(1, Ordering::Release);
                                continue;
                            }
                            Err(plugged_in_transport::TransportError::Connection(_)) => break,
                            Err(_) => {
                                if media.is_closed() {
                                    break;
                                }
                                continue;
                            }
                        };
                        if mime != crate::tile_lane::STATIC_TILE_BULK_MIME {
                            continue;
                        }
                        if relay_clamp.is_relayed()
                            || media.network_path().is_relayed()
                            || control.network_path().is_relayed()
                            || abort.is_aborted()
                        {
                            bulk_cancelled_count.fetch_add(1, Ordering::Release);
                            continue;
                        }
                        if !tile_passes_fence(
                            &data,
                            tile_fence.active_tile_fence.load(Ordering::Acquire),
                        ) {
                            continue;
                        }
                        let packed = dims.load(Ordering::Acquire);
                        let (max_w, max_h) = if packed != 0 {
                            let w = (packed >> 16) as u16;
                            let h = (packed & 0xFFFF) as u16;
                            if w > 0 && h > 0 { (w, h) } else { (7680, 4320) }
                        } else {
                            (7680, 4320)
                        };
                        if let Some(tile) =
                            crate::tile_lane::StaticTileSessionReceiver::decode_wire_frame(
                                &data, max_w, max_h,
                            )
                            && !relay_clamp.is_relayed()
                            && !media.network_path().is_relayed()
                            && !control.network_path().is_relayed()
                        {
                            sink.on_static_tile(tile);
                        }
                    }
                })
            })
        };
    let mut media_tile_task = spawn_media_tile_task(
        &control,
        &media,
        &relay_clamp,
        &static_tile_receiver,
        &static_tile_dims,
        &decode_stats,
    );
    let pifs_sem = Arc::new(tokio::sync::Semaphore::new(
        crate::pifs_service::PIFS_MAX_CONCURRENT_TRANSFERS,
    ));
    let mut viewer_pifs_acceptor: Option<ViewerPifsAcceptor> = None;
    replace_viewer_pifs_acceptor(
        &mut viewer_pifs_acceptor,
        &control,
        &incoming_pifs_config,
        allow_input,
        &relay_clamp,
        &pifs_capabilities,
    )
    .await;

    // ~75 ms debounced wake / network-change rebind of both viewer endpoints.
    let mut rebind = RebindCoordinator::default_window(cfg.power.clone(), cfg.network.clone());

    let mut win_bytes: u64 = 0;
    let mut prev_fec_recovered: u64 = 0;
    let mut prev_presented: u64 = host.presented_frame_count().unwrap_or(0);
    let mut prev_rtel_presented: u64 = prev_presented;
    let mut last_hud = Instant::now();
    let mut last_rtel = Instant::now();
    let mut path_tick = tokio::time::interval(Duration::from_millis(100));
    path_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut hud_tick = tokio::time::interval(Duration::from_millis(250));
    let mut ack_tick = tokio::time::interval(Duration::from_millis(50));
    let mut key_snapshot_tick = tokio::time::interval(PINNED_KEY_SNAPSHOT_INTERVAL);
    key_snapshot_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut preset_retry_tick = tokio::time::interval(Duration::from_millis(150));
    preset_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Fast bounded startup `CLKP` retry (15 ms, max 20 attempts) so a lost or bind-raced initial
    // probe never stalls TTFF for a full 250 ms `hud_tick` interval; disarms on first `CLKR`.
    let mut startup_clkp_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_millis(15),
        Duration::from_millis(15),
    );
    startup_clkp_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut startup_clkr_seen = false;
    let mut startup_clkp_retries: u8 = 0;
    let mut ack_seq: u32 = 0;
    let mut last_vack_sent_us: u64 = 0;
    let mut active_stream_gen: u32 = 1;
    active_stream_gen_shared.store(active_stream_gen, Ordering::Release);
    decode_stats
        .active_stream_gen
        .store(active_stream_gen, Ordering::Release);
    decode_stats
        .active_tile_fence
        .store(pack_tile_fence(active_stream_gen, 0), Ordering::Release);
    let mut last_probe_ts_us: u64 = 0;
    let mut last_probe_rx_us: u64 = 0;
    let mut last_dims = (0u32, 0u32);
    let mut manual_keyframe_req = false;
    let mut sent_release_on_exit = false;
    let mut hud_ticks: u64 = 0;
    if (media.as_quinn().is_none() || control.as_quinn().is_none())
        && let Some(mut unavailable) = audio.take()
    {
        unavailable.finish(crate::audio::SoundState::Unavailable);
    }
    if (media.as_quinn().is_none()
        || control.as_quinn().is_none()
        || media.network_path().is_relayed()
        || control.network_path().is_relayed())
        && let Some(unavailable_mic) = mic.take()
    {
        unavailable_mic.revoke();
    }
    if (media.as_quinn().is_none()
        || control.as_quinn().is_none()
        || !crate::camera::camera_direct_eligible(&media.network_path(), &control.network_path()))
        && let Some(unavailable_cam) = camera.take()
    {
        unavailable_cam.revoke();
    }
    let mut host_supports_audio_vo = false;
    let mut host_supports_audio_red = false;
    let mut host_supports_audio_apcm = false;
    let mut host_supports_mic_vo = false;
    let mut host_supports_cam_vo = false;
    let mut host_supports_nack = false;
    let mut host_supports_piks_epoch = false;
    let mut host_supports_gdr = false;
    let mut host_supports_portal = false;
    let mut host_supports_static_tiles = false;
    let mut auvo_audio_on_vo = false;
    let mut mic_drainer = mic.as_ref().map(crate::audio::MicGrant::drainer);
    let mut cam_drainer = camera.as_ref().map(crate::camera::CameraGrant::drainer);
    let mic_both_direct: Arc<dyn Fn() -> bool + Send + Sync> = {
        let vo = control.clone();
        let vi = media.clone();
        Arc::new(move || {
            !vo.is_closed()
                && !vi.is_closed()
                && !vo.network_path().is_relayed()
                && !vi.network_path().is_relayed()
        })
    };
    let cam_both_direct: Arc<dyn Fn() -> bool + Send + Sync> = {
        let vo = control.clone();
        let vi = media.clone();
        Arc::new(move || {
            !vo.is_closed()
                && !vi.is_closed()
                && crate::camera::camera_direct_eligible(&vi.network_path(), &vo.network_path())
        })
    };
    let mut mic_renew = mic
        .as_ref()
        .map(|g| g.reader_paired(Arc::clone(&mic_both_direct)));
    let mut cam_renew = camera
        .as_ref()
        .map(|g| g.reader_paired(Arc::clone(&cam_both_direct)));
    let mut cam_tx_task = camera.as_ref().map(|grant| {
        let drainer = grant.drainer();
        let vo = control.clone();
        let vi = media.clone();
        let mut cam_shutdown = bulk_shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                let retry_sleep = async {
                    match drainer.next_retry_deadline() {
                        Some(deadline) => {
                            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await
                        }
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    biased;
                    changed = cam_shutdown.changed() => {
                        if changed.is_err() || *cam_shutdown.borrow() {
                            drainer.revoke();
                            drainer.drain_paired(&vo, &vi);
                            break;
                        }
                    }
                    () = vo.closed() => {
                        drainer.revoke();
                        break;
                    }
                    () = vi.closed() => {
                        drainer.revoke();
                        break;
                    }
                    () = drainer.ready() => {
                        drainer.drain_paired(&vo, &vi);
                        if vo.is_closed()
                            || vi.is_closed()
                            || !crate::camera::camera_direct_eligible(
                                &vi.network_path(),
                                &vo.network_path(),
                            )
                        {
                            drainer.revoke();
                            break;
                        }
                    }
                    () = retry_sleep => {
                        drainer.wake();
                        drainer.drain_paired(&vo, &vi);
                        if vo.is_closed()
                            || vi.is_closed()
                            || !crate::camera::camera_direct_eligible(
                                &vi.network_path(),
                                &vo.network_path(),
                            )
                        {
                            drainer.revoke();
                            break;
                        }
                    }
                }
            }
        })
    });
    let mut mic_tx_task = mic.as_ref().map(|grant| {
        let drainer = grant.drainer();
        let vo = control.clone();
        let vi = media.clone();
        let mut mic_shutdown = bulk_shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                let retry_sleep = async {
                    match drainer.next_retry_deadline() {
                        Some(deadline) => {
                            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await
                        }
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    biased;
                    changed = mic_shutdown.changed() => {
                        if changed.is_err() || *mic_shutdown.borrow() {
                            drainer.revoke();
                            drainer.drain_paired(&vo, &vi);
                            break;
                        }
                    }
                    () = vo.closed() => {
                        drainer.revoke();
                        break;
                    }
                    () = vi.closed() => {
                        drainer.revoke();
                        break;
                    }
                    () = drainer.ready() => {
                        drainer.drain_paired(&vo, &vi);
                        if vo.is_closed()
                            || vi.is_closed()
                            || vo.network_path().is_relayed()
                            || vi.network_path().is_relayed()
                        {
                            drainer.revoke();
                            break;
                        }
                    }
                    () = retry_sleep => {
                        drainer.wake();
                        drainer.drain_paired(&vo, &vi);
                        if vo.is_closed()
                            || vi.is_closed()
                            || vo.network_path().is_relayed()
                            || vi.network_path().is_relayed()
                        {
                            drainer.revoke();
                            break;
                        }
                    }
                }
            }
        })
    });
    let mut auvo_retry_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_millis(50),
        Duration::from_millis(50),
    );
    auvo_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut nack_retry_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_millis(50),
        Duration::from_millis(50),
    );
    nack_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut cap_retry_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_millis(250),
        Duration::from_millis(250),
    );
    cap_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut auvo_retries: u8 = 0;
    let mut ared_retries: u8 = 0;
    let mut apcm_retries: u8 = 0;
    let mut afbk_tick_count: u64 = 0;
    let mut afbk_seq: u32 = 0;
    let mut afbk_prev_missing: u64 = 0;
    let mut afbk_prev_delivered: u64 = 0;
    let mut umic_retries: u8 = 0;
    let mut ucam_retries: u8 = 0;
    let mut nack_retries: u8 = 0;
    let mut pike_retries: u8 = 0;
    let mut gdr_retries: u8 = 0;
    let mut prtl_retries: u8 = 0;
    let mut rtil_retries: u8 = 0;
    let mut portal_pkfr_retry_tick = tokio::time::interval(Duration::from_millis(50));
    portal_pkfr_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut portal_prsp_retry_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_millis(50),
        Duration::from_millis(50),
    );
    portal_prsp_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_rtt_us: u64 = u64::MAX;
    let mut renew = crate::audio::AudioPlayback::timer();

    let recovery = cfg.recovery.as_ref().filter(|c| c.enabled);
    let mut revocation = std::pin::pin!(cancelled(recovery));
    let mut replacement_peers = None;
    let mut pair_generation = 1;
    let mut active_path = path;
    let has_direct_lan_candidate = cfg
        .control_candidates
        .iter()
        .any(|(_, p)| *p == PathKind::DirectLan)
        && cfg
            .media_candidates
            .iter()
            .any(|(_, p)| *p == PathKind::DirectLan);
    let mut shadow_upgrade = ShadowUpgradeState::new(
        recovery.and(cfg.network.as_deref()),
        local_addr.ip(),
        active_path,
    );
    let mut close_code = APP_CLOSE_NORMAL;
    let mut lost = false;
    let mut blackout: Option<SessionRecoverySupervisor> = None;
    let mut before_recovery = 0;
    let mut status = RecoveryStatus {
        phase: RecoveryPhase::Idle,
        pair_generation,
        attempt: 0,
        max_attempts: recovery.map_or(0, |c| c.max_attempts.min(crate::RECOVERY_MAX_ATTEMPTS)),
        reason: None,
        next_retry_ms: None,
    };
    let report = |event: &RecoveryStatus, last_dims: (u32, u32)| {
        host.on_recovery_state(event.clone());
        if matches!(
            event.phase,
            RecoveryPhase::Reconnecting | RecoveryPhase::Recovered
        ) {
            host.on_stats(SessionStats {
                status: if event.phase == RecoveryPhase::Recovered {
                    SessionLinkStatus::Live
                } else {
                    SessionLinkStatus::Reconnecting
                },
                width: last_dims.0,
                height: last_dims.1,
                frames_rendered: decode_stats.frames_rendered.load(Ordering::Acquire),
                ..SessionStats::default()
            });
        }
    };
    'session: loop {
        if decode_stats.decoder_terminal.load(Ordering::Acquire) {
            break;
        }
        if lost {
            shadow_upgrade.cancel_in_flight(now_monotonic_us());
            shadow_upgrade.finish_retired_overlap(
                direct_input.as_ref(),
                &cfg.transport,
                APP_CLOSE_SUPERSEDED,
            );
            let Some(config) = recovery else { break };
            let Some(kind) =
                LegFailureKind::classify(control.close_disposition(), media.close_disposition())
            else {
                break;
            };
            if config.session_id != cfg.session_id {
                text_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .mark_shutdown();
                status.phase = RecoveryPhase::FailedTerminal;
                status.reason = Some("grant session mismatch".into());
                report(&status, last_dims);
                break;
            }
            direct_input.pause(&control, allow_input);
            direct_input.set_portal_host_negotiated(false);
            direct_input.set_piks_epoch_negotiated(false);
            let _ = text_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .begin_recovery();
            if let Some(a) = &mut audio {
                a.on_transport_loss();
            }
            if let Some(m) = mic.take() {
                m.revoke();
            }
            mic_drainer = None;
            mic_renew = None;
            if let Some(task) = mic_tx_task.take() {
                task.abort();
            }
            if let Some(c) = camera.take() {
                c.revoke();
            }
            cam_drainer = None;
            cam_renew = None;
            if let Some(task) = cam_tx_task.take() {
                task.abort();
            }
            before_recovery = decode_stats.frames_rendered.load(Ordering::Acquire);
            close_pair(&control, &media, APP_CLOSE_SUPERSEDED);
            if let Some(task) = bulk_task.take() {
                task.abort();
            }
            if let Some(task) = media_tile_task.take() {
                task.abort();
            }
            shutdown_viewer_pifs_acceptor(&mut viewer_pifs_acceptor).await;
            early = EarlyViewerData::default();
            reassembler = crate::viewer::new_viewer_reassembler();
            clear_portal_streams_with_hidden_rects(
                portal_receiver.as_ref(),
                &mut portal_streams,
                &mut portal_visible_mask,
                &mut portal_hidden_mask,
                &portal_max_seen_gen,
            );
            portal_acked_mask = 0;
            portal_pending_prca.clear();
            portal_prca_retries.clear();
            portal_revoked_mask = 0;
            portal_revoked_input_ready_mask = 0;
            portal_revoked_input_ready_gen = [0u32; 16];
            portal_revoked_rect_reject_mask = 0;
            portal_terminal_failed_mask = 0;
            portal_last_delivered_frame.clear();
            cursor_filter = CursorDatagramFilter::default();
            let ledger = blackout.get_or_insert_with(|| {
                SessionRecoverySupervisor::new(
                    now_monotonic_us(),
                    config.overall_budget,
                    config.max_attempts,
                )
            });
            let result = {
                let mut establish = Box::pin(replace_pair(
                    config,
                    pair_generation,
                    kind,
                    &mut rebind,
                    ledger,
                    |event| {
                        status = event;
                        report(&status, last_dims);
                    },
                ));
                loop {
                    tokio::select! {
                        biased;
                        ack = sleep_listener.next_will_sleep() => {
                            sleep_ack = Some(ack);
                            close_code = APP_CLOSE_SYSTEM_SLEEP;
                            break 'session;
                        }
                        () = &mut revocation => { close_code = APP_CLOSE_REVOKED; break 'session; }
                        cmd = cmd_rx.recv() => match cmd {
                            Some(PinnedViewerCommand::Shutdown) | None => {
                                close_code = APP_CLOSE_USER_STOP;
                                break 'session;
                            }
                            Some(PinnedViewerCommand::CancelSound) => {
                                if let Some(a) = &mut audio {
                                    a.cancel_request();
                                }
                            }
                            Some(PinnedViewerCommand::Mute(muted)) => {
                                if let Some(a) = &mut audio {
                                    a.mute(muted);
                                }
                            }
                            Some(PinnedViewerCommand::SendFileDrop(req)) => {
                                inflight_transfers
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .remove(&req.transfer_id);
                                let _ = req.result_tx.send(crate::pifs_service::ViewerFileDropOutcome::Failed(
                                    crate::pifs_service::PifsError::Cancelled("session recovering".into()),
                                ));
                            }
                            Some(PinnedViewerCommand::SetIncomingPifs {
                                slot,
                                detached_manager,
                            }) => {
                                *incoming_pifs_config
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) = slot;
                                if let Some(weak_mgr) = detached_manager
                                    && let Some(mgr) = weak_mgr.upgrade()
                                {
                                    let _ = tokio::task::spawn_blocking(move || mgr.teardown()).await;
                                }
                            }
                            Some(PinnedViewerCommand::SetQualityPreset(preset)) => {
                                preset_tracker.set_desired(preset);
                            }
                            Some(_) => continue,
                        },
                        () = vack_notify.notified() => {
                            if decode_stats.decoder_terminal.load(Ordering::Acquire) { break 'session; }
                        }
                        result = &mut establish => break result,
                    }
                }
            };
            let pair = match result {
                Ok(pair) => pair,
                Err(reason) => {
                    status.phase = RecoveryPhase::FailedTerminal;
                    status.reason = Some(reason);
                    status.next_retry_ms = None;
                    report(&status, last_dims);
                    break;
                }
            };
            if direct_input.deactivated.load(Ordering::Acquire) {
                close_pair(&pair.control, &pair.media, APP_CLOSE_USER_STOP);
                break;
            }
            lost = false;
            pair_generation = pair.pair_generation;
            active_path = pair.path;
            control = pair.control;
            media = pair.media;
            shadow_upgrade.refresh_media(
                cfg.network.as_deref(),
                pair.control_peer
                    .as_ref()
                    .and_then(|p| p.local_addr().ok())
                    .map_or_else(|| local_addr.ip(), |a| a.ip()),
            );
            if (media.as_quinn().is_none() || control.as_quinn().is_none())
                && let Some(mut unavailable) = audio.take()
            {
                unavailable.finish(crate::audio::SoundState::Unavailable);
            }
            if let Some(m) = mic.take() {
                m.revoke();
            }
            mic_drainer = None;
            mic_renew = None;
            if let Some(task) = mic_tx_task.take() {
                task.abort();
            }
            if let Some(c) = camera.take() {
                c.revoke();
            }
            cam_drainer = None;
            cam_renew = None;
            if let Some(task) = cam_tx_task.take() {
                task.abort();
            }
            host_supports_audio_vo = false;
            host_supports_audio_red = false;
            host_supports_audio_apcm = false;
            host_supports_mic_vo = false;
            host_supports_cam_vo = false;
            host_supports_nack = false;
            host_supports_piks_epoch = false;
            host_supports_gdr = false;
            host_supports_portal = false;
            host_supports_static_tiles = false;
            text_conn_epoch = text_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .begin_recovery();
            auvo_audio_on_vo = false;
            auvo_retries = 0;
            ared_retries = 0;
            apcm_retries = 0;
            umic_retries = 0;
            ucam_retries = 0;
            nack_retries = 0;
            pike_retries = 0;
            gdr_retries = 0;
            prtl_retries = 0;
            rtil_retries = 0;
            last_rtt_us = u64::MAX;
            reassembler.fence_nack_state();
            reassembler.set_gdr_enabled(false);
            if replacement_peers.is_none() {
                cfg.transport.close();
            }
            replacement_peers = Some((pair.control_peer, pair.media_peer));
            relay_clamp.observe_legs(
                media.carrier_tier(),
                &media.network_path(),
                control.carrier_tier(),
                &control.network_path(),
            );
            portal_suspended_for_relay =
                relay_clamp.is_relayed() || media.is_relayed() || control.is_relayed();
            let _ = viewer_portal_relay_abort.rearm();
            direct_input.reset_portal_prsp_on_reconnect(portal_suspended_for_relay);
            last_prsp_sent_at = None;
            prsp_resume_retries = 0;
            if portal_suspended_for_relay && portal_receiver.is_some() {
                let (_changed, seq) = direct_input.transition_portal_relay(true);
                last_prsp_sent_at = Some(Instant::now());
                let wire = crate::portal::encode_portal_relay_suspend(true, seq);
                let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
            }
            let (kind, label) = describe(pair.carrier, pair.path, pair.label_addr);
            host.on_transport_discovered(kind, label);
            bulk_task = start_bulk(&control);
            media_tile_task = spawn_media_tile_task(
                &control,
                &media,
                &relay_clamp,
                &static_tile_receiver,
                &static_tile_dims,
                &decode_stats,
            );
            replace_viewer_pifs_acceptor(
                &mut viewer_pifs_acceptor,
                &control,
                &incoming_pifs_config,
                allow_input,
                &relay_clamp,
                &pifs_capabilities,
            )
            .await;
            decode_queue.replace(pair_generation, control.clone());
            active_stream_gen = 0;
            active_stream_gen_shared.store(0, Ordering::Release);
            decode_stats.active_stream_gen.store(0, Ordering::Release);
            decode_stats.active_tile_fence.store(0, Ordering::Release);
            ack_seq = 0;
            last_vack_sent_us = 0;
            last_probe_ts_us = 0;
            last_probe_rx_us = 0;
            manual_keyframe_req = false;
            win_bytes = 0;
            prev_fec_recovered = 0;
            last_hud = Instant::now();
            let _ = control.send_raw_datagram(Bytes::copy_from_slice(&crate::MAGIC_RDY0));
            let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_SFEC));
            let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO));
            let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_ARED));
            let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_APCM));
            let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_NACK));
            let _ = control.send_raw_datagram(Bytes::from_static(&plugged_in_protocol::MAGIC_PIKE));
            if gdr_loss_recovery {
                let _ =
                    control.send_raw_datagram(Bytes::from_static(&plugged_in_media::MAGIC_GDR1));
            }
            if portal_receiver.as_ref().is_some_and(|r| r.is_ready()) {
                let _ =
                    control.send_raw_datagram(Bytes::from_static(&plugged_in_protocol::MAGIC_PRTL));
            }
            if static_tile_receiver.is_some() {
                let _ =
                    control.send_raw_datagram(Bytes::from_static(&plugged_in_protocol::MAGIC_RTIL));
            }
            preset_tracker.on_reconnect();
            if let Some((seq, preset)) = preset_tracker.pending_send() {
                let _ =
                    control.send_raw_datagram(crate::encode_quality_preset_datagram(seq, preset));
            }
            send_clkp_probe(&control);
            status.phase = RecoveryPhase::AwaitingFirstFrame;
            status.pair_generation = pair_generation;
            status.reason = None;
            status.next_retry_ms = None;
            report(&status, last_dims);
        }
        if let Some(ledger) = blackout.as_ref() {
            if ledger.remaining(now_monotonic_us()).is_zero() {
                status.phase = RecoveryPhase::FailedTerminal;
                status.reason = Some("first frame deadline expired".into());
                report(&status, last_dims);
                break;
            }
            if active_stream_gen != 0
                && decode_stats.visible_generation.load(Ordering::Acquire) == pair_generation
                && decode_stats.frames_rendered.load(Ordering::Acquire) > before_recovery
                && !control.is_closed()
                && !media.is_closed()
                && !direct_input.deactivated.load(Ordering::Acquire)
            {
                // A sleep or revocation already queued with the first picture
                // wins before input can be published.
                tokio::select! {
                    biased;
                    ack = sleep_listener.next_will_sleep() => {
                        sleep_ack = Some(ack);
                        close_code = APP_CLOSE_SYSTEM_SLEEP;
                        break;
                    }
                    () = &mut revocation => { close_code = APP_CLOSE_REVOKED; break; }
                    () = std::future::ready(()) => {}
                }
                direct_input.publish_legs(control.clone(), media.clone());
                text_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .set_ready(text_conn_epoch, true);
                status.phase = RecoveryPhase::Recovered;
                report(&status, last_dims);
                blackout = None;
            }
        }
        let mut was_waiting = reassembler.needs_keyframe();
        let portal_relayed = relay_clamp.is_relayed() || media.is_relayed() || control.is_relayed();
        let portal_suspend_needed = portal_relayed || portal_revoked_mask != 0;
        if portal_suspend_needed {
            if !portal_suspended_for_relay {
                portal_suspended_for_relay = true;
                prsp_resume_retries = 0;
                // Publish pending suspension BEFORE invoking the synchronous hide callback so
                // an immediate return to direct connectivity during the callback cannot bypass
                // the `PRSA` routing barrier (even without intervening input).
                if portal_receiver.is_some() {
                    let (changed, seq) = direct_input.transition_portal_relay(true);
                    if changed || !direct_input.is_portal_prsp_acked() {
                        last_prsp_sent_at = Some(Instant::now());
                        let wire = crate::portal::encode_portal_relay_suspend(true, seq);
                        let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
                    }
                }
                advance_portal_watermarks_from_streams(
                    &portal_streams,
                    &mut portal_last_delivered_frame,
                );
                clear_portal_streams_with_hidden_rects(
                    portal_receiver.as_ref(),
                    &mut portal_streams,
                    &mut portal_visible_mask,
                    &mut portal_hidden_mask,
                    &portal_max_seen_gen,
                );
                portal_acked_mask = 0;
                portal_pending_prca.clear();
                portal_prca_retries.clear();
            }
        } else {
            let (cur_suspended, cur_seq) = direct_input.portal_prsp_state();
            if portal_suspended_for_relay || (cur_suspended && cur_seq > 0) {
                portal_suspended_for_relay = false;
                let _ = viewer_portal_relay_abort.rearm();
                for state in portal_streams.values_mut() {
                    state.reasm = crate::viewer::new_viewer_reassembler();
                    state.reasm.mark_decode_error();
                    state.last_pkfr_at = None;
                    state.incomplete_since = None;
                }
                if portal_receiver.is_some() {
                    let (_changed, seq) = direct_input.transition_portal_relay(false);
                    prsp_resume_retries = 0;
                    last_prsp_sent_at = Some(Instant::now());
                    let wire = crate::portal::encode_portal_relay_suspend(false, seq);
                    let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
                }
            }
            if let Some(ref sink) = portal_receiver {
                for (&stream_id, state) in &mut portal_streams {
                    let was_portal_waiting = state.reasm.needs_keyframe();
                    drain_portal_stream_ready(
                        stream_id,
                        state,
                        was_portal_waiting,
                        sink.as_ref(),
                        &control,
                        &mut portal_last_delivered_frame,
                    );
                }
            }
        }
        let mut scheduled_vack = None;
        let mut ready_frames = Vec::new();
        let now_loop_us = now_monotonic_us();
        let nack_enabled = host_supports_nack
            && active_stream_gen > 0
            && !control.network_path().is_relayed()
            && !media.network_path().is_relayed()
            && media.carrier_tier() == plugged_in_protocol::CarrierTier::DirectLan
            && last_rtt_us < plugged_in_media::NACK_MAX_RTT_US;
        if !nack_enabled {
            reassembler.release_nack_holds();
            while let Ok(Some(ef)) = reassembler.poll_ready() {
                ready_frames.push(ef);
            }
            drain_reassembler_drops(
                &mut reassembler,
                decode_queue.as_ref(),
                host.as_ref(),
                telemetry.as_ref(),
                &mut flight_prod,
            );
            if !ready_frames.is_empty() {
                submit_ready_frames_to_decode_queue(
                    std::mem::take(&mut ready_frames),
                    decode_queue.as_ref(),
                    &mut reassembler,
                    host.as_ref(),
                    telemetry.as_ref(),
                    &mut flight_prod,
                    &mut last_probe_ts_us,
                    &mut last_probe_rx_us,
                    portal_tap.as_deref(),
                    active_stream_gen,
                );
            }
            if !was_waiting
                && reassembler.needs_keyframe()
                && active_stream_gen != 0
                && (pair_generation == 1
                    || decode_stats.decoder_generation.load(Ordering::Acquire) == pair_generation)
            {
                let _ = maybe_send_vack(
                    &control,
                    &reassembler,
                    active_stream_gen,
                    &mut manual_keyframe_req,
                    &mut ack_seq,
                    &mut last_vack_sent_us,
                    decode_stats.last_decoded_frame.load(Ordering::Acquire),
                    decode_stats.last_presented_frame.load(Ordering::Acquire),
                    last_probe_ts_us,
                    last_probe_rx_us,
                    win_bytes,
                    last_hud,
                    0,
                );
                was_waiting = true;
            }
        }
        let grace_wait = reassembler
            .next_grace_deadline_us()
            .map(|deadline_us| Duration::from_micros(deadline_us.saturating_sub(now_loop_us)));
        let nack_wait = reassembler
            .next_nack_check_us(now_loop_us, last_rtt_us, active_stream_gen, nack_enabled)
            .map(|deadline_us| Duration::from_micros(deadline_us.saturating_sub(now_loop_us)));
        let text_wait = if direct_input.is_portal_relay_awaiting_ack() {
            None
        } else {
            let state = text_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (state.supports_utf8_text && state.ready && state.text_epoch == text_conn_epoch)
                .then(|| state.queue.next_deadline_us())
                .flatten()
                .map(|deadline_us| {
                    if deadline_us == 0 {
                        Duration::ZERO
                    } else {
                        Duration::from_micros(deadline_us.saturating_sub(now_loop_us))
                    }
                })
        };
        tokio::select! {
            () = &mut revocation => { close_code = APP_CLOSE_REVOKED; break; }
            () = async {
                if !portal_suspended_for_relay {
                    viewer_portal_relay_abort.aborted().await;
                } else if relay_clamp.is_relayed() {
                    viewer_portal_relay_abort.resumed().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if portal_receiver.is_some() => {
                if !portal_suspended_for_relay {
                    let _ = viewer_portal_relay_abort.rearm();
                }
                continue;
            }
            () = portal_state_notify.notified(), if blackout.is_none() && portal_receiver.is_some() => {
                if let Some(ref sink) = portal_receiver {
                    let any_relayed =
                        relay_clamp.is_relayed() || media.is_relayed() || control.is_relayed();
                    let relayed_now = any_relayed
                        || portal_suspended_for_relay
                        || portal_revoked_mask != 0;
                    let sink_ready = sink.is_ready();
                    let mut failed_sids = [(0u8, PortalRevokeReason::NotReady); 16];
                    let mut failed_len = 0usize;
                    let mut ready_acks = [(0u8, 0u32); 16];
                    let mut ready_len = 0usize;
                    for (&sid, &(rect_gen, rect)) in &portal_max_seen_gen {
                        let bit = 1u16 << sid;
                        let visible_or_pending = (portal_visible_mask & bit) != 0
                            || portal_pending_prca.contains_key(&sid);
                        let stream_failed = (portal_terminal_failed_mask & bit) != 0
                            || sink.portal_stream_failed(sid);
                        let input_regressed = (portal_acked_mask & bit) != 0
                            && !sink.portal_input_ready(sid, rect_gen);
                        let lost_readiness = rect.visible
                            && visible_or_pending
                            && (stream_failed || !sink_ready || input_regressed);
                        if lost_readiness {
                            if failed_len < failed_sids.len() {
                                let reason = if stream_failed {
                                    PortalRevokeReason::StreamFailed
                                } else if !sink_ready {
                                    PortalRevokeReason::NotReady
                                } else {
                                    PortalRevokeReason::InputNotReady
                                };
                                failed_sids[failed_len] = (sid, reason);
                                failed_len += 1;
                            }
                        } else if !relayed_now
                            && portal_pending_prca.get(&sid) == Some(&rect_gen)
                            && sink_ready
                            && !stream_failed
                            && (portal_revoked_mask & bit) == 0
                            && sink.portal_input_ready(sid, rect_gen)
                            && ready_len < ready_acks.len()
                        {
                            ready_acks[ready_len] = (sid, rect_gen);
                            ready_len += 1;
                        }
                    }
                    if !sink_ready && (portal_visible_mask != 0 || !portal_pending_prca.is_empty()) {
                        for sid in plugged_in_protocol::PORTAL_STREAM_ID_MIN
                            ..=plugged_in_protocol::PORTAL_STREAM_ID_MAX
                        {
                            let bit = 1u16 << sid;
                            let active = (portal_visible_mask & bit) != 0
                                || portal_pending_prca.contains_key(&sid);
                            if active
                                && !failed_sids[..failed_len].iter().any(|&(s, _)| s == sid)
                                && failed_len < failed_sids.len()
                            {
                                failed_sids[failed_len] = (sid, PortalRevokeReason::NotReady);
                                failed_len += 1;
                            }
                        }
                    }
                    for &(sid, reason) in &failed_sids[..failed_len] {
                        revoke_portal_stream(
                            sid,
                            reason,
                            portal_receiver.as_ref(),
                            &mut portal_streams,
                            &mut portal_visible_mask,
                            &mut portal_hidden_mask,
                            &mut portal_acked_mask,
                            &mut portal_pending_prca,
                            &mut portal_prca_retries,
                            &mut portal_revoked_mask,
                            &mut portal_revoked_input_ready_mask,
                            &mut portal_revoked_input_ready_gen,
                            &mut portal_revoked_rect_reject_mask,
                            &mut portal_terminal_failed_mask,
                            &portal_max_seen_gen,
                            &mut portal_last_delivered_frame,
                            &control,
                            &direct_input,
                            &mut last_prsp_sent_at,
                        );
                    }
                    reconcile_recovered_portal_revocations(
                        sink.as_ref(),
                        any_relayed,
                        failed_len == 0,
                        &mut portal_revoked_mask,
                        &mut portal_revoked_input_ready_mask,
                        &mut portal_revoked_input_ready_gen,
                        &mut portal_revoked_rect_reject_mask,
                        &mut portal_terminal_failed_mask,
                        &mut portal_hidden_mask,
                        &portal_max_seen_gen,
                        &mut portal_suspended_for_relay,
                        &mut viewer_portal_relay_abort,
                        &mut portal_streams,
                        &control,
                        &direct_input,
                        &mut prsp_resume_retries,
                        &mut last_prsp_sent_at,
                    );
                    if failed_len == 0 && ready_len > 0 {
                        let now = Instant::now();
                        for &(sid, rect_gen) in &ready_acks[..ready_len] {
                            portal_pending_prca.remove(&sid);
                            portal_acked_mask |= 1u16 << sid;
                            let prca =
                                plugged_in_protocol::encode_portal_rect_ack(sid, rect_gen);
                            let _ = control.send_raw_datagram(Bytes::copy_from_slice(&prca));
                            // Schedule 3 spaced follow-up `MAGIC_PRCA` sends (+50 ms, +150 ms,
                            // +350 ms) so a dropped deferred `PRCA` recovers promptly (R44 M7).
                            portal_prca_retries
                                .insert(sid, (rect_gen, 3, now + Duration::from_millis(50)));
                        }
                    }
                }
            }
            cmd = cmd_rx.recv() => match cmd {
                Some(PinnedViewerCommand::ForwardInput(ev)) => {
                    if allow_input && pair_generation == 1 {
                        let tx_us = now_monotonic_us();
                        if direct_input.send_input_on(&control, &ev) {
                            record_viewer_input_trace(
                                &telemetry,
                                &mut flight_prod,
                                &ev,
                                ev.code,
                                tx_us,
                            );
                        }
                    }
                }
                Some(PinnedViewerCommand::ForwardFencedInput(fence_seq, ev)) => {
                    if allow_input && pair_generation == 1 {
                        let tx_us = now_monotonic_us();
                        if direct_input.send_fenced_input_on(&control, &ev, fence_seq) {
                            record_viewer_input_trace(
                                &telemetry,
                                &mut flight_prod,
                                &ev,
                                ev.code,
                                tx_us,
                            );
                        }
                    }
                }
                Some(PinnedViewerCommand::ReleaseAllNow) => {
                    if allow_input && blackout.is_none() {
                        release_all_traced(&control, &direct_input, &telemetry, &mut flight_prod);
                    }
                }
                Some(PinnedViewerCommand::SendTextFence(fence_seq)) => {
                    if allow_input && blackout.is_none() {
                        let pkt = crate::pinned::encode_ptxf_datagram(fence_seq);
                        let _ = control.send_raw_datagram(Bytes::copy_from_slice(&pkt));
                    }
                }
                Some(PinnedViewerCommand::NetworkChange(kind, network_id)) => {
                    #[cfg(feature = "iroh-wan")]
                    if pair_generation == 1 && let Some(rig) = iroh_rig.as_ref() {
                        // Debounced (75 ms) inside the rig; never stall the media loop.
                        let rig = rig.clone();
                        let network_id = network_id.clone();
                        tokio::spawn(async move {
                            let _ = rig.on_mobile_network_change(kind, network_id).await;
                        });
                    }
                    let _ = &network_id;
                    if kind != plugged_in_protocol::MobileNetworkKind::Offline {
                        if recovery.is_some() {
                            let cur_ip = viewer_peers(&cfg.transport, &replacement_peers)
                                .and_then(|(c, _)| c.local_addr().ok())
                                .map_or_else(|| local_addr.ip(), |a| a.ip());
                            shadow_upgrade.on_network_change(
                                cfg.network.as_deref(),
                                cur_ip,
                                now_monotonic_us(),
                            );
                        }
                        let ev = plugged_in_transport::RebindEvent {
                            seq: 0,
                            reason: plugged_in_transport::RebindReason::NetworkChange,
                            coalesced_events: 1,
                        };
                        rebind_viewer_endpoints(
                            viewer_peers(&cfg.transport, &replacement_peers),
                            &control,
                            &ev,
                            host.as_ref(),
                            &telemetry,
                            &media,
                        )
                        .await;
                    }
                }
                Some(PinnedViewerCommand::FramePresented(frame_id, present_ts_us)) => {
                    if blackout.is_some() { continue; }
                    decode_queue.push_control(DecodeControlMsg::FramePresented {
                        frame_id,
                        present_ts_us,
                    });
                }
                Some(PinnedViewerCommand::FrameOverwritten) => {
                    decode_stats
                        .overwritten_frames
                        .fetch_add(1, Ordering::Relaxed);
                }
                Some(PinnedViewerCommand::CancelSound) => { if let Some(a) = &mut audio { a.cancel_request(); } }
                Some(PinnedViewerCommand::Mute(muted)) => {
                    if let Some(a) = &mut audio { a.mute(muted); }
                }
                Some(PinnedViewerCommand::SetIncomingPifs {
                    slot,
                    detached_manager,
                }) => {
                    *incoming_pifs_config
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = slot;
                    replace_viewer_pifs_acceptor(
                        &mut viewer_pifs_acceptor,
                        &control,
                        &incoming_pifs_config,
                        allow_input,
                        &relay_clamp,
                        &pifs_capabilities,
                    )
                    .await;
                    if let Some(weak_mgr) = detached_manager
                        && let Some(mgr) = weak_mgr.upgrade()
                    {
                        let _ = tokio::task::spawn_blocking(move || mgr.teardown()).await;
                    }
                }
                Some(PinnedViewerCommand::SendFileDrop(req)) => {
                    let Some(quinn_ctrl) = control.as_quinn().cloned() else {
                        inflight_transfers
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&req.transfer_id);
                        let _ = req.result_tx.send(
                            crate::pifs_service::ViewerFileDropOutcome::Unsupported(
                                "control transport does not support PIFS".into(),
                            ),
                        );
                        continue;
                    };
                    let viewer_allow = allow_input;
                    let clamp = Arc::clone(&relay_clamp);
                    let sem = Arc::clone(&pifs_sem);
                    let shutdown_rx = bulk_shutdown_rx.clone();
                    let lazy_mounts = Arc::clone(&active_lazy_mounts);
                    let inflight = Arc::clone(&inflight_transfers);
                    let allowed_caps = *pifs_capabilities
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    tokio::spawn(async move {
                        let outcome = crate::pifs_service::execute_outgoing_file_drop(
                            quinn_ctrl,
                            req.transfer_id,
                            crate::pifs_service::PifsDirection::ViewerToHost,
                            viewer_allow,
                            clamp,
                            sem,
                            crate::pifs_service::PifsPacingConfig::default(),
                            allowed_caps,
                            lazy_mounts,
                            inflight,
                            req.paths,
                            req.origin,
                            req.target,
                            req.max_quota_bytes,
                            req.lazy_supported,
                            req.cancel_tx,
                            req.progress_tx,
                            shutdown_rx,
                        )
                        .await;
                        let _ = req.result_tx.send(outcome);
                    });
                }
                Some(PinnedViewerCommand::ForceKeyframe) => {
                    manual_keyframe_req = true;
                    reassembler.mark_decode_error();
                    scheduled_vack = Some(0);
                }
                Some(PinnedViewerCommand::RequestPortalKeyframe {
                    stream_id,
                    stream_gen,
                }) => {
                    if blackout.is_none()
                        && (plugged_in_protocol::PORTAL_STREAM_ID_MIN
                            ..=plugged_in_protocol::PORTAL_STREAM_ID_MAX)
                            .contains(&stream_id)
                    {
                        let relayed_now = relay_clamp.is_relayed()
                            || media.is_relayed()
                            || control.is_relayed()
                            || portal_suspended_for_relay
                            || portal_revoked_mask != 0;
                        if relayed_now {
                            if let Some(state) = portal_streams.get_mut(&stream_id) {
                                state.reasm.mark_decode_error();
                                if stream_gen != 0 {
                                    state.stream_gen = stream_gen;
                                }
                                state.last_pkfr_at = None;
                            }
                            continue;
                        }
                        let now = Instant::now();
                        let effective_gen = if let Some(state) = portal_streams.get_mut(&stream_id)
                        {
                            state.reasm.mark_decode_error();
                            if stream_gen != 0 {
                                state.stream_gen = stream_gen;
                            }
                            state.last_pkfr_at = Some(now);
                            state.stream_gen
                        } else {
                            stream_gen
                        };
                        let pkfr = plugged_in_protocol::encode_portal_keyframe_request(
                            stream_id,
                            effective_gen,
                        );
                        let _ = control.send_raw_datagram(Bytes::copy_from_slice(&pkfr));
                    }
                }
                Some(PinnedViewerCommand::PortalReady) => {
                    if blackout.is_none()
                        && let Some(ref sink) = portal_receiver
                        && sink.is_ready()
                    {
                        if !host_supports_portal {
                            prtl_retries = 0;
                            let _ = control.send_raw_datagram(Bytes::from_static(
                                &plugged_in_protocol::MAGIC_PRTL,
                            ));
                        }
                        let any_relayed =
                            relay_clamp.is_relayed() || media.is_relayed() || control.is_relayed();
                        reconcile_recovered_portal_revocations(
                            sink.as_ref(),
                            any_relayed,
                            true,
                            &mut portal_revoked_mask,
                            &mut portal_revoked_input_ready_mask,
                            &mut portal_revoked_input_ready_gen,
                            &mut portal_revoked_rect_reject_mask,
                            &mut portal_terminal_failed_mask,
                            &mut portal_hidden_mask,
                            &portal_max_seen_gen,
                            &mut portal_suspended_for_relay,
                            &mut viewer_portal_relay_abort,
                            &mut portal_streams,
                            &control,
                            &direct_input,
                            &mut prsp_resume_retries,
                            &mut last_prsp_sent_at,
                        );
                    }
                }
                Some(PinnedViewerCommand::SetQualityPreset(preset)) => {
                    preset_tracker.set_desired(preset);
                    if let Some((seq, preset)) = preset_tracker.pending_send() {
                        let _ = control
                            .send_raw_datagram(crate::encode_quality_preset_datagram(seq, preset));
                    }
                }
                Some(PinnedViewerCommand::Shutdown) | None => {
                    text_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .mark_shutdown();
                    close_code = APP_CLOSE_USER_STOP;
                    if allow_input {
                        deactivate_and_release_all_traced(
                            &control,
                            &direct_input,
                            &telemetry,
                            &mut flight_prod,
                        );
                        sent_release_on_exit = true;
                    } else {
                        direct_input.deactivate();
                    }
                    break;
                }
            },
            // System sleep, step 1: close text admission then ungated `ReleaseAll` before anything else is torn down.
            ack = sleep_listener.next_will_sleep() => {
                text_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .mark_shutdown();
                if allow_input {
                    deactivate_and_release_all_traced(
                        &control,
                        &direct_input,
                        &telemetry,
                        &mut flight_prod,
                    );
                    sent_release_on_exit = true;
                } else {
                    direct_input.deactivate();
                }
                close_code = APP_CLOSE_SYSTEM_SLEEP;
                sleep_ack = Some(ack);
                break;
            }
            _ = key_snapshot_tick.tick(), if allow_input && blackout.is_none() => {
                let _ = direct_input.send_periodic_snapshot_on(&control);
            }
            _ = startup_clkp_tick.tick(), if !startup_clkr_seen && decode_stats.frames_rendered.load(Ordering::Acquire) == 0 && startup_clkp_retries < 20 => {
                startup_clkp_retries = startup_clkp_retries.saturating_add(1);
                send_clkp_probe(&control);
                let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_SFEC));
            }
            _ = auvo_retry_tick.tick(), if (audio.is_some() || mic.is_some() || camera.is_some())
                && ((audio.is_some() && !host_supports_audio_vo && !auvo_audio_on_vo && auvo_retries < 10)
                    || (audio.is_some() && !host_supports_audio_apcm && apcm_retries < 10)
                    || (mic.is_some() && !host_supports_mic_vo && umic_retries < 10 && !control.network_path().is_relayed() && !media.network_path().is_relayed())
                    || (camera.is_some() && !host_supports_cam_vo && ucam_retries < 10 && !control.network_path().is_relayed() && !media.network_path().is_relayed())
                    || (!host_supports_audio_red && ared_retries < 10))
                && blackout.is_none() =>
            {
                if audio.is_some() && !host_supports_audio_vo && !auvo_audio_on_vo && auvo_retries < 10 {
                    auvo_retries = auvo_retries.saturating_add(1);
                    let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO));
                }
                if audio.is_some() && !host_supports_audio_apcm && apcm_retries < 10 {
                    apcm_retries = apcm_retries.saturating_add(1);
                    let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_APCM));
                }
                if mic.is_some()
                    && !host_supports_mic_vo
                    && umic_retries < 10
                    && !control.network_path().is_relayed()
                    && !media.network_path().is_relayed()
                {
                    umic_retries = umic_retries.saturating_add(1);
                    if let Some(cap) = mic_cap_magic {
                        let _ = control.send_raw_datagram(Bytes::from_static(cap));
                    }
                }
                if camera.is_some()
                    && !host_supports_cam_vo
                    && ucam_retries < 10
                    && crate::camera::camera_direct_eligible(
                        &media.network_path(),
                        &control.network_path(),
                    )
                {
                    ucam_retries = ucam_retries.saturating_add(1);
                    let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_UCAM));
                }
                if !host_supports_audio_red && ared_retries < 10 {
                    ared_retries = ared_retries.saturating_add(1);
                    let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_ARED));
                }
            }
            _ = nack_retry_tick.tick(), if !host_supports_nack
                && nack_retries < 10
                && blackout.is_none()
                && !control.network_path().is_relayed()
                && !media.network_path().is_relayed()
                && media.carrier_tier() == plugged_in_protocol::CarrierTier::DirectLan =>
            {
                nack_retries = nack_retries.saturating_add(1);
                let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_NACK));
            }
            _ = portal_prsp_retry_tick.tick(), if blackout.is_none()
                && portal_receiver.is_some()
                && (host_supports_portal || direct_input.is_portal_host_negotiated())
                && !direct_input.is_portal_prsp_acked() =>
            {
                let (desired_suspended, desired_seq) = direct_input.portal_prsp_state();
                let keep_retrying_resume = host_supports_portal
                    || direct_input.is_portal_host_negotiated()
                    || prsp_resume_retries < 20;
                if desired_seq > 0
                    && (desired_suspended || keep_retrying_resume)
                    && last_prsp_sent_at
                        .is_none_or(|t| t.elapsed() >= Duration::from_millis(45))
                {
                    if !desired_suspended {
                        prsp_resume_retries = prsp_resume_retries.saturating_add(1);
                    }
                    last_prsp_sent_at = Some(Instant::now());
                    let wire = crate::portal::encode_portal_relay_suspend(
                        desired_suspended,
                        desired_seq,
                    );
                    let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
                }
            }
            _ = portal_pkfr_retry_tick.tick(), if blackout.is_none()
                && portal_receiver.is_some()
                && !portal_suspended_for_relay =>
            {
                let relayed_now =
                    relay_clamp.is_relayed() || media.is_relayed() || control.is_relayed();
                if relayed_now {
                    continue;
                }
                let now = Instant::now();
                for (&stream_id, state) in &mut portal_streams {
                    let _ = state.reasm.drain_drops();
                    if state.visible {
                        if state.reasm.has_incomplete_frames()
                            && state.incomplete_since.is_some_and(|t| {
                                now.saturating_duration_since(t) >= Duration::from_millis(150)
                            })
                        {
                            state.reasm.mark_decode_error();
                            state.incomplete_since = Some(now);
                            send_portal_pkfr(stream_id, state, &control, now);
                        } else if state.reasm.needs_keyframe()
                            && state
                                .last_pkfr_at
                                .is_none_or(|t| now.duration_since(t) >= Duration::from_millis(150))
                        {
                            send_portal_pkfr(stream_id, state, &control, now);
                        }
                    }
                }
                if let Some(ref sink) = portal_receiver
                    && portal_revoked_mask == 0
                    && !portal_prca_retries.is_empty()
                {
                    let sink_ready = sink.is_ready();
                    portal_prca_retries.retain(|&sid, (rect_gen, remaining, next_send_at)| {
                        let bit = 1u16 << sid;
                        if !sink_ready
                            || (portal_visible_mask & bit) == 0
                            || (portal_acked_mask & bit) == 0
                            || portal_max_seen_gen.get(&sid).map(|&(g, _)| g) != Some(*rect_gen)
                            || sink.portal_stream_failed(sid)
                            || !sink.portal_input_ready(sid, *rect_gen)
                        {
                            return false;
                        }
                        if now < *next_send_at {
                            return true;
                        }
                        let prca = plugged_in_protocol::encode_portal_rect_ack(sid, *rect_gen);
                        let _ = control.send_raw_datagram(Bytes::copy_from_slice(&prca));
                        *remaining = remaining.saturating_sub(1);
                        if *remaining == 0 {
                            false
                        } else {
                            let delay_ms = match *remaining {
                                2 => 100,
                                _ => 200,
                            };
                            *next_send_at = now + Duration::from_millis(delay_ms);
                            true
                        }
                    });
                }
            }
            _ = cap_retry_tick.tick(), if blackout.is_none()
                && ((!host_supports_piks_epoch && pike_retries < 10)
                    || (portal_receiver.as_ref().is_some_and(|r| r.is_ready())
                        && !host_supports_portal
                        && prtl_retries < 10)
                    || (static_tile_receiver.is_some()
                        && !host_supports_static_tiles
                        && rtil_retries < 10)
                    || (gdr_loss_recovery && !host_supports_gdr && gdr_retries < 10)) =>
            {
                if !host_supports_piks_epoch && pike_retries < 10 {
                    pike_retries = pike_retries.saturating_add(1);
                    let _ = control.send_raw_datagram(Bytes::from_static(
                        &plugged_in_protocol::MAGIC_PIKE,
                    ));
                }
                if portal_receiver.as_ref().is_some_and(|r| r.is_ready())
                    && !host_supports_portal
                    && prtl_retries < 10
                {
                    prtl_retries = prtl_retries.saturating_add(1);
                    let _ = control.send_raw_datagram(Bytes::from_static(
                        &plugged_in_protocol::MAGIC_PRTL,
                    ));
                }
                if static_tile_receiver.is_some()
                    && !host_supports_static_tiles
                    && rtil_retries < 10
                {
                    rtil_retries = rtil_retries.saturating_add(1);
                    let _ = control.send_raw_datagram(Bytes::from_static(
                        &plugged_in_protocol::MAGIC_RTIL,
                    ));
                }
                if gdr_loss_recovery && !host_supports_gdr && gdr_retries < 10 {
                    gdr_retries = gdr_retries.saturating_add(1);
                    let _ = control.send_raw_datagram(Bytes::from_static(
                        &plugged_in_media::MAGIC_GDR1,
                    ));
                }
            }
            _ = text_wake.notified(), if blackout.is_none() => {
                let _ = try_transmit_queued_text(
                    &text_state,
                    text_conn_epoch,
                    &direct_input,
                    &control,
                    None,
                );
            }
            () = async {
                match text_wait {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            }, if text_wait.is_some() && blackout.is_none() => {
                let _ = try_transmit_queued_text(
                    &text_state,
                    text_conn_epoch,
                    &direct_input,
                    &control,
                    None,
                );
            }
            _ = preset_retry_tick.tick(), if preset_tracker.pending_send().is_some() && blackout.is_none() => {
                if let Some((seq, preset)) = preset_tracker.pending_send() {
                    let _ = control.send_raw_datagram(crate::encode_quality_preset_datagram(seq, preset));
                }
            }
            _ = ack_tick.tick() => {
                if decode_stats.decode_error_flag.swap(false, Ordering::AcqRel) {
                    if reassembler.gdr_enabled() || reassembler.gdr_wave_active() {
                        reassembler.notify_decoder_gdr_failure();
                    } else {
                        reassembler.mark_decode_error();
                    }
                }
                scheduled_vack = Some(45_000);
            }
            _ = hud_tick.tick() => {
                let mut ping = [0u8; 12];
                ping[0..4].copy_from_slice(&MAGIC_CLKP);
                ping[4..12].copy_from_slice(&now_monotonic_us().to_le_bytes());
                let _ = control.send_raw_datagram(Bytes::copy_from_slice(&ping));

                let frames_rendered = decode_stats.frames_rendered.load(Ordering::Acquire);
                let win_frames = decode_stats.win_frames.swap(0, Ordering::AcqRel);
                let dec_w = decode_stats.last_width.load(Ordering::Acquire);
                let dec_h = decode_stats.last_height.load(Ordering::Acquire);
                if dec_w > 0 && dec_h > 0 {
                    last_dims = (dec_w, dec_h);
                }
                let decoder_error = decode_stats.error();
                let dt = last_hud.elapsed().as_secs_f64().max(1e-3);
                let presented_now = host.presented_frame_count().unwrap_or(frames_rendered);
                let presented_delta = presented_now.saturating_sub(prev_presented);
                prev_presented = presented_now;
                let fps = if presented_delta > 0 {
                    presented_delta as f64 / dt
                } else {
                    win_frames as f64 / dt
                };
                let mbps = (win_bytes as f64 * 8.0) / (dt * 1_000_000.0);
                let stats = reassembler.stats();
                let needs_kf = reassembler.needs_keyframe();
                let fec_delta = stats.frames_fec_recovered.saturating_sub(prev_fec_recovered);
                prev_fec_recovered = stats.frames_fec_recovered;
                let status = if blackout.is_some() {
                    SessionLinkStatus::Reconnecting
                } else if decoder_error.is_some() {
                    SessionLinkStatus::Degraded
                } else if frames_rendered == 0 {
                    SessionLinkStatus::Waiting
                } else if win_frames == 0 && win_bytes == 0 {
                    SessionLinkStatus::IdleSkipping
                } else if fec_delta > 0 || needs_kf {
                    SessionLinkStatus::Degraded
                } else {
                    SessionLinkStatus::Live
                };
                let notice = if decoder_error.is_some() {
                    decoder_error
                } else if frames_rendered == 0 && hud_ticks >= 12 {
                    Some(
                        "Waiting for remote video stream — if sharing a Linux screen or Sidecar Display for the first time, approve the ScreenCast prompt on the remote host."
                            .into(),
                    )
                } else {
                    None
                };
                host.on_stats(SessionStats {
                    status,
                    width: last_dims.0,
                    height: last_dims.1,
                    fps,
                    bitrate_mbps: mbps,
                    decode_ms: f64::from_bits(decode_stats.last_dec_ms_bits.load(Ordering::Acquire)),
                    gpu_ms: f64::from_bits(decode_stats.last_gpu_ms_bits.load(Ordering::Acquire)),
                    zero_copy: decode_stats.last_zero_copy.load(Ordering::Acquire),
                    used_nv12_renderer: decode_stats.last_nv12_renderer.load(Ordering::Acquire),
                    frames_rendered,
                    fec_recovered: stats.frames_fec_recovered,
                    needs_keyframe: needs_kf,
                    notice,
                });
                telemetry.drain_producers();
                hud_ticks = hud_ticks.wrapping_add(1);
                if hud_ticks.is_multiple_of(4) {
                    if frames_rendered > 0 && blackout.is_none() {
                        let rtel_dt = last_rtel.elapsed().as_secs_f64().max(1e-3);
                        let rtel_frames = presented_now.saturating_sub(prev_rtel_presented);
                        prev_rtel_presented = presented_now;
                        last_rtel = Instant::now();
                        let fps_x10 = ((rtel_frames as f64 / rtel_dt) * 10.0)
                            .round()
                            .clamp(0.0, f64::from(u16::MAX))
                            as u16;
                        let rtel = decode_stats.take_rtel_snapshot(
                            active_stream_gen,
                            last_dims,
                            fps_x10,
                        );
                        if let Some(pkt) = crate::encode_rtel_datagram(&rtel) {
                            let _ = control.send_raw_datagram(pkt);
                        }
                    }
                    let net_rec = telemetry::FlightRecord::net_window(
                        now_monotonic_us(),
                        telemetry::TraceRole::Viewer,
                        media_path_code(&media),
                        false,
                        media.max_datagram_size().unwrap_or(1162) as u16,
                        0.0,
                        0.0,
                        0,
                        0.0,
                        0,
                        0,
                        0,
                        0,
                        mbps,
                    );
                    if !flight_prod.record(net_rec) {
                        telemetry.record_flight(net_rec);
                    }
                    telemetry.emit_record_if_tracing(net_rec);
                }
                win_bytes = 0;
                last_hud = Instant::now();
            }
            _ = path_tick.tick() => {
                // Sole writer of the session governor (handle readers are lock-free).
                relay_clamp.observe_legs(
                    media.carrier_tier(),
                    &media.network_path(),
                    control.carrier_tier(),
                    &control.network_path(),
                );
                if (media.network_path().is_relayed() || control.network_path().is_relayed())
                    && let Some(unavailable_mic) = mic.take()
                {
                    unavailable_mic.revoke();
                    mic_drainer = None;
                    mic_renew = None;
                    if let Some(task) = mic_tx_task.take() {
                        task.abort();
                    }
                }
                if !crate::camera::camera_direct_eligible(
                    &media.network_path(),
                    &control.network_path(),
                ) && let Some(unavailable_cam) = camera.take()
                {
                    unavailable_cam.revoke();
                    cam_drainer = None;
                    cam_renew = None;
                    if let Some(task) = cam_tx_task.take() {
                        task.abort();
                    }
                }
                if let Some(config) = recovery
                    && blackout.is_none()
                    && !lost
                    && let Some(next_gen) = pair_generation.checked_add(1)
                {
                    let _ = shadow_upgrade.maybe_start_probe(
                        config,
                        next_gen,
                        active_path,
                        has_direct_lan_candidate,
                        now_monotonic_us(),
                    );
                }
            }
            upgrade_res = async {
                match shadow_upgrade.in_flight.as_mut() {
                    Some(fut) => fut.await,
                    None => std::future::pending().await,
                }
            }, if shadow_upgrade.in_flight.is_some() => {
                shadow_upgrade.in_flight = None;
                let now_us = now_monotonic_us();
                shadow_upgrade.scheduler.set_in_flight(false, now_us);
                if let Ok(pair) = upgrade_res {
                    let valid = !lost
                        && blackout.is_none()
                        && !direct_input.deactivated.load(Ordering::Acquire)
                        && !pair.control.is_closed()
                        && !pair.media.is_closed()
                        && pair.pair_generation == pair_generation.saturating_add(1);
                    if !valid {
                        close_pair(&pair.control, &pair.media, APP_CLOSE_SUPERSEDED);
                    } else {
                        let old_control = control.clone();
                        let old_media = media.clone();
                        let old_if = shadow_upgrade.active_if_name.clone();
                        let close_orig_transport = replacement_peers.is_none();
                        let new_ip = pair
                            .control_peer
                            .as_ref()
                            .and_then(|p| p.local_addr().ok())
                            .map_or_else(|| local_addr.ip(), |a| a.ip());
                        shadow_upgrade.refresh_media(cfg.network.as_deref(), new_ip);
                        let new_if = shadow_upgrade.active_if_name.clone();
                        let overlap_until_us =
                            now_us.saturating_add(MBB_INPUT_OVERLAP_WINDOW.as_micros() as u64);
                        direct_input.set_mirror_control(
                            old_control.clone(),
                            Some(overlap_until_us),
                            new_if,
                            old_if,
                        );
                        shadow_upgrade.retired_overlap = Some(RetiredOverlap {
                            control: old_control,
                            media: old_media,
                            close_at: tokio::time::Instant::now() + MBB_INPUT_OVERLAP_WINDOW,
                            close_orig_transport,
                        });
                        pair_generation = pair.pair_generation;
                        active_path = pair.path;
                        control = pair.control;
                        media = pair.media;
                        if (media.as_quinn().is_none() || control.as_quinn().is_none())
                            && let Some(mut unavailable) = audio.take()
                        {
                            unavailable.finish(crate::audio::SoundState::Unavailable);
                        }
                        if let Some(m) = mic.take() {
                            m.revoke();
                        }
                        mic_drainer = None;
                        mic_renew = None;
                        if let Some(task) = mic_tx_task.take() {
                            task.abort();
                        }
                        if let Some(c) = camera.take() {
                            c.revoke();
                        }
                        cam_drainer = None;
                        cam_renew = None;
                        if let Some(task) = cam_tx_task.take() {
                            task.abort();
                        }
                        host_supports_audio_vo = false;
                        host_supports_audio_red = false;
                        host_supports_audio_apcm = false;
                        host_supports_mic_vo = false;
                        host_supports_cam_vo = false;
                        host_supports_nack = false;
                        host_supports_piks_epoch = false;
                        direct_input.set_piks_epoch_negotiated(false);
                        host_supports_gdr = false;
                        host_supports_portal = false;
                        host_supports_static_tiles = false;
                        text_conn_epoch = text_state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .begin_recovery();
                        auvo_audio_on_vo = false;
                        auvo_retries = 0;
                        ared_retries = 0;
                        apcm_retries = 0;
                        umic_retries = 0;
                        ucam_retries = 0;
                        nack_retries = 0;
                        pike_retries = 0;
                        gdr_retries = 0;
                        prtl_retries = 0;
                        rtil_retries = 0;
                        last_rtt_us = u64::MAX;
                        active_stream_gen = 0;
                        active_stream_gen_shared.store(0, Ordering::Release);
                        decode_stats.active_stream_gen.store(0, Ordering::Release);
                        decode_stats.active_tile_fence.store(0, Ordering::Release);
                        clear_portal_streams_with_hidden_rects(
                            portal_receiver.as_ref(),
                            &mut portal_streams,
                            &mut portal_visible_mask,
                            &mut portal_hidden_mask,
                            &portal_max_seen_gen,
                        );
                        portal_acked_mask = 0;
                        portal_pending_prca.clear();
                        portal_prca_retries.clear();
                        portal_revoked_mask = 0;
                        portal_revoked_input_ready_mask = 0;
                        portal_revoked_input_ready_gen = [0u32; 16];
                        portal_revoked_rect_reject_mask = 0;
                        portal_terminal_failed_mask = 0;
                        portal_last_delivered_frame.clear();
                        reassembler.fence_nack_state();
                        reassembler.set_gdr_enabled(false);
                        while let Ok(Some(ef)) = reassembler.poll_ready() {
                            ready_frames.push(ef);
                        }
                        replacement_peers = Some((pair.control_peer, pair.media_peer));
                        relay_clamp.observe_legs(
                            media.carrier_tier(),
                            &media.network_path(),
                            control.carrier_tier(),
                            &control.network_path(),
                        );
                        portal_suspended_for_relay = relay_clamp.is_relayed()
                            || media.is_relayed()
                            || control.is_relayed();
                        let _ = viewer_portal_relay_abort.rearm();
                        direct_input.reset_portal_prsp_on_reconnect(portal_suspended_for_relay);
                        last_prsp_sent_at = None;
                        prsp_resume_retries = 0;
                        if portal_suspended_for_relay && portal_receiver.is_some() {
                            let (_changed, seq) = direct_input.transition_portal_relay(true);
                            last_prsp_sent_at = Some(Instant::now());
                            let wire = crate::portal::encode_portal_relay_suspend(true, seq);
                            let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
                        }
                        let (kind, label) = describe(pair.carrier, pair.path, pair.label_addr);
                        host.on_transport_discovered(kind, label);
                        if let Some(task) = bulk_task.take() {
                            task.abort();
                        }
                        bulk_task = start_bulk(&control);
                        if let Some(task) = media_tile_task.take() {
                            task.abort();
                        }
                        media_tile_task = spawn_media_tile_task(
                            &control,
                            &media,
                            &relay_clamp,
                            &static_tile_receiver,
                            &static_tile_dims,
                            &decode_stats,
                        );
                        replace_viewer_pifs_acceptor(
                            &mut viewer_pifs_acceptor,
                            &control,
                            &incoming_pifs_config,
                            allow_input,
                            &relay_clamp,
                            &pifs_capabilities,
                        )
                        .await;
                        decode_queue.replace(pair_generation, control.clone());
                        direct_input.publish_legs(control.clone(), media.clone());
                        text_state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .set_ready(text_conn_epoch, true);
                        let _ = control.send_raw_datagram(Bytes::copy_from_slice(&crate::MAGIC_RDY0));
                        let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_SFEC));
                        let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO));
                        let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_ARED));
                        let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_APCM));
                        let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_NACK));
                        let _ = control.send_raw_datagram(Bytes::from_static(
                            &plugged_in_protocol::MAGIC_PIKE,
                        ));
                        if gdr_loss_recovery {
                            let _ = control.send_raw_datagram(Bytes::from_static(
                                &plugged_in_media::MAGIC_GDR1,
                            ));
                        }
                        if portal_receiver.as_ref().is_some_and(|r| r.is_ready()) {
                            let _ = control.send_raw_datagram(Bytes::from_static(
                                &plugged_in_protocol::MAGIC_PRTL,
                            ));
                        }
                        if static_tile_receiver.is_some() {
                            let _ = control.send_raw_datagram(Bytes::from_static(
                                &plugged_in_protocol::MAGIC_RTIL,
                            ));
                        }
                        send_clkp_probe(&control);
                        status.phase = RecoveryPhase::Recovered;
                        status.pair_generation = pair_generation;
                        status.reason = None;
                        status.next_retry_ms = None;
                        report(&status, last_dims);
                    }
                }
            }
            () = async {
                match shadow_upgrade.retired_overlap.as_ref() {
                    Some(retired) => tokio::time::sleep_until(retired.close_at).await,
                    None => std::future::pending().await,
                }
            }, if shadow_upgrade.retired_overlap.is_some() => {
                shadow_upgrade.finish_retired_overlap(
                    direct_input.as_ref(),
                    &cfg.transport,
                    APP_CLOSE_SUPERSEDED,
                );
            }
            _ = vack_notify.notified() => {
                if decode_stats.decoder_terminal.load(Ordering::Acquire) {
                    break;
                }
                if decode_stats.decode_error_flag.swap(false, Ordering::AcqRel) {
                    if reassembler.gdr_enabled() || reassembler.gdr_wave_active() {
                        reassembler.notify_decoder_gdr_failure();
                    } else {
                        reassembler.mark_decode_error();
                    }
                }
                if portal_tap
                    .as_ref()
                    .is_some_and(|tap| tap.take_upstream_keyframe_request())
                {
                    manual_keyframe_req = true;
                    scheduled_vack = Some(0);
                } else {
                    scheduled_vack = Some(PROMPT_VACK_MIN_INTERVAL_US);
                }
            }
            ev = rebind.next_rebind() => {
                if recovery.is_some() {
                    let cur_ip = viewer_peers(&cfg.transport, &replacement_peers)
                        .and_then(|(c, _)| c.local_addr().ok())
                        .map_or_else(|| local_addr.ip(), |a| a.ip());
                    shadow_upgrade.on_network_change(
                        cfg.network.as_deref(),
                        cur_ip,
                        now_monotonic_us(),
                    );
                }
                // Tier 3: rebind the active `iroh` rig at once (wake / network change).
                #[cfg(feature = "iroh-wan")]
                if pair_generation == 1 && let Some(rig) = iroh_rig.as_ref() {
                    let rig = rig.clone();
                    tokio::spawn(async move { rig.network_change().await });
                }
                rebind_viewer_endpoints(
                    viewer_peers(&cfg.transport, &replacement_peers),
                    &control,
                    &ev,
                    host.as_ref(),
                    &telemetry,
                    &media,
                )
                .await;
            }
            // `VO` control plane: CLKP/CLKR, SYNC, VCFG, PICR (+ late bind retransmits).
            res = async {
                match early.control.pop_front() {
                    Some(d) => Ok(d),
                    None => control.recv_raw_datagram().await,
                }
            } => {
                let Ok(dgram) = res else { lost = true; continue };
                if absorb_post_bind_datagram(&control, &dgram, BindLegRole::Control) {
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_AUVO {
                    host_supports_audio_vo = true;
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_ARED {
                    host_supports_audio_red = true;
                    if let Some(d) = &mic_drainer {
                        d.mark_vo_redundancy();
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_APCM {
                    host_supports_audio_apcm = true;
                    if let Some(a) = &mut audio {
                        a.enable_adaptive_pcm();
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_UCAM {
                    if !crate::camera::camera_direct_eligible(
                        &media.network_path(),
                        &control.network_path(),
                    ) {
                        if let Some(c) = camera.take() {
                            c.revoke();
                        }
                        cam_drainer = None;
                        cam_renew = None;
                        if let Some(task) = cam_tx_task.take() {
                            task.abort();
                        }
                    } else if let Some(d) = &cam_drainer {
                        host_supports_cam_vo = true;
                        d.mark_vo_active();
                        d.wake();
                    }
                    continue;
                }
                if crate::camera::uplink::is_viewer_camera_control_datagram(&dgram) {
                    if !crate::camera::camera_direct_eligible(
                        &media.network_path(),
                        &control.network_path(),
                    ) {
                        if let Some(c) = camera.take() {
                            c.revoke();
                        }
                        cam_drainer = None;
                        cam_renew = None;
                        if let Some(task) = cam_tx_task.take() {
                            task.abort();
                        }
                    } else if let Some(req) = &cam_renew
                        && req(&dgram)
                        && (dgram[0..4] == crate::camera::uplink::TAG_UCQ1
                            || dgram[0..4] == crate::camera::uplink::TAG_UCF1)
                        && let Some(d) = &cam_drainer
                    {
                        host_supports_cam_vo = true;
                        d.mark_vo_active();
                        d.wake();
                        let _ = control.send_raw_datagram(Bytes::from_static(&crate::MAGIC_UCAM));
                    }
                    continue;
                }
                if dgram.len() >= 4
                    && (dgram[0..4] == crate::MAGIC_UMIC || dgram[0..4] == crate::MAGIC_UMPC)
                {
                    let matches_codec = mic_drainer.as_ref().is_some_and(|d| {
                        (dgram[0..4] == crate::MAGIC_UMIC
                            && d.track().codec == plugged_in_media::audio::Codec::Opus)
                            || (dgram[0..4] == crate::MAGIC_UMPC
                                && d.track().codec == plugged_in_media::audio::Codec::PcmS16Le)
                    });
                    if control.network_path().is_relayed() || media.network_path().is_relayed() {
                        if let Some(m) = mic.take() {
                            m.revoke();
                        }
                        mic_drainer = None;
                        mic_renew = None;
                        if let Some(task) = mic_tx_task.take() {
                            task.abort();
                        }
                    } else if matches_codec && let Some(d) = &mic_drainer {
                        host_supports_mic_vo = true;
                        d.mark_vo_active();
                        d.wake();
                    }
                    continue;
                }
                if crate::audio::uplink::is_viewer_mic_control_datagram(&dgram) {
                    if control.network_path().is_relayed() || media.network_path().is_relayed() {
                        if let Some(m) = mic.take() {
                            m.revoke();
                        }
                        mic_drainer = None;
                        mic_renew = None;
                        if let Some(task) = mic_tx_task.take() {
                            task.abort();
                        }
                    } else if let Some(req) = &mic_renew
                        && req(&dgram)
                        && dgram[0..4] == crate::audio::uplink::TAG_UMQ1
                        && let Some(d) = &mic_drainer
                    {
                        host_supports_mic_vo = true;
                        d.mark_vo_active();
                        d.wake();
                        if let Some(cap) = mic_cap_magic {
                            let _ = control.send_raw_datagram(Bytes::from_static(cap));
                        }
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_NACK {
                    if dgram.len() == 4 {
                        host_supports_nack = true;
                    }
                    continue;
                }
                if dgram.len() == 4 && dgram[0..4] == plugged_in_protocol::MAGIC_PIKE {
                    host_supports_piks_epoch = true;
                    direct_input.on_piks_epoch_negotiated(&control);
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == plugged_in_media::MAGIC_GDR1 {
                    if dgram.len() == 4 && gdr_loss_recovery {
                        host_supports_gdr = true;
                        reassembler.set_gdr_enabled(true);
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == plugged_in_protocol::MAGIC_PRTL {
                    if dgram.len() == 4 {
                        host_supports_portal = true;
                        direct_input.set_portal_host_negotiated(true);
                        let now_relayed = relay_clamp.is_relayed()
                            || control.is_relayed()
                            || media.is_relayed();
                        if now_relayed {
                            let (_, seq) = direct_input.transition_portal_relay(true);
                            if seq > 0 {
                                let wire = crate::portal::encode_portal_relay_suspend(true, seq);
                                let _ = control.send_raw_datagram(Bytes::copy_from_slice(&wire));
                                last_prsp_sent_at = Some(Instant::now());
                            }
                        }
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == plugged_in_protocol::MAGIC_RTIL {
                    if dgram.len() == 4 {
                        host_supports_static_tiles = true;
                    }
                    continue;
                }
                if dgram.len() == crate::portal::PRSP_DATAGRAM_LEN
                    && dgram[0..4] == crate::portal::MAGIC_PRSA
                {
                    if let Some((suspended, seq)) =
                        crate::portal::decode_portal_relay_suspend_ack(&dgram)
                        && direct_input.ack_portal_prsp(suspended, seq)
                    {
                        text_wake.notify_one();
                    }
                    continue;
                }
                if dgram.len() > 4 && dgram[0..4] == plugged_in_protocol::MAGIC_PRCT {
                    if let Some(ref sink) = portal_receiver
                        && let Some(rect) = crate::portal::decode_portal_rect_datagram(&dgram)
                    {
                        direct_input.set_portal_host_negotiated(true);
                        let bit = 1u16 << rect.stream_id;
                        if !sink.is_ready() {
                            // If a previously visible stream regressed readiness, immediately
                            // revoke host portal routing via sequenced `MAGIC_PRSP(true)` without
                            // invoking `on_portal_rect` or emitting `MAGIC_PRCA` (H9, R43 H2).
                            if rect.visible
                                && ((portal_visible_mask & bit) != 0
                                    || portal_pending_prca.contains_key(&rect.stream_id))
                            {
                                revoke_portal_stream(
                                    rect.stream_id,
                                    PortalRevokeReason::NotReady,
                                    portal_receiver.as_ref(),
                                    &mut portal_streams,
                                    &mut portal_visible_mask,
                                    &mut portal_hidden_mask,
                                    &mut portal_acked_mask,
                                    &mut portal_pending_prca,
                                    &mut portal_prca_retries,
                                    &mut portal_revoked_mask,
                                    &mut portal_revoked_input_ready_mask,
                                    &mut portal_revoked_input_ready_gen,
                                    &mut portal_revoked_rect_reject_mask,
                                    &mut portal_terminal_failed_mask,
                                    &portal_max_seen_gen,
                                    &mut portal_last_delivered_frame,
                                    &control,
                                    &direct_input,
                                    &mut last_prsp_sent_at,
                                );
                            }
                            continue;
                        }
                        let any_relayed =
                            relay_clamp.is_relayed() || media.is_relayed() || control.is_relayed();
                        let fresh_gen = portal_max_seen_gen
                            .get(&rect.stream_id)
                            .is_none_or(|&(max_seen, _)| rect.generation > max_seen);
                        // R45 M5 / R46 M6-M7: A fresh visible generation arriving while
                        // `sink.is_ready()` and stream is NOT terminally failed recovers a
                        // transiently revoked stream (as long as no other stream remains
                        // permanently/actively revoked and transport is direct).
                        let recovered_on_fresh_prct = rect.visible
                            && fresh_gen
                            && !any_relayed
                            && portal_revoked_mask != 0
                            && (portal_terminal_failed_mask & bit) == 0
                            && !sink.portal_stream_failed(rect.stream_id)
                            && {
                                let mut remaining_revoked = portal_revoked_mask & !bit;
                                for sid in plugged_in_protocol::PORTAL_STREAM_ID_MIN
                                    ..=plugged_in_protocol::PORTAL_STREAM_ID_MAX
                                {
                                    let other_bit = 1u16 << sid;
                                    if (remaining_revoked & other_bit) == 0
                                        || (portal_terminal_failed_mask & other_bit) != 0
                                        || sink.portal_stream_failed(sid)
                                        || (portal_revoked_rect_reject_mask & other_bit) != 0
                                    {
                                        continue;
                                    }
                                    if (portal_revoked_input_ready_mask & other_bit) != 0 {
                                        let revoked_gen =
                                            portal_revoked_input_ready_gen[usize::from(sid)];
                                        let latest_gen =
                                            portal_max_seen_gen.get(&sid).map_or(0, |(g, _)| *g);
                                        if !sink.portal_input_ready(sid, revoked_gen)
                                            && !(latest_gen != revoked_gen
                                                && sink.portal_input_ready(sid, latest_gen))
                                        {
                                            continue;
                                        }
                                    }
                                    remaining_revoked &= !other_bit;
                                }
                                remaining_revoked == 0
                            };
                        let relayed_now = any_relayed
                            || (!recovered_on_fresh_prct
                                && (portal_suspended_for_relay || portal_revoked_mask != 0));
                        if rect.visible && relayed_now {
                            // Never accept or acknowledge visible layouts (including equal-gen
                            // duplicates) while relayed or revoked; signal the host to suspend
                            // portal routing via rate-limited sequenced `MAGIC_PRSP` (H11, R43 H2).
                            send_portal_prsp_if_due(
                                &control,
                                &direct_input,
                                &mut last_prsp_sent_at,
                                Instant::now(),
                            );
                            continue;
                        }
                        if let Some(&(max_seen, last_rect)) =
                            portal_max_seen_gen.get(&rect.stream_id)
                        {
                            if rect.generation < max_seen {
                                // Reject regressive portal layout generation (H4).
                                continue;
                            }
                            if rect.generation == max_seen {
                                // Only re-ack identical duplicate at equal generation when local
                                // stream visibility matches (H4/H9/H11). For visible duplicates,
                                // re-validate sink acceptance and decode failure so a rejecting
                                // or failed sink immediately revokes host routing instead of
                                // emitting a second `MAGIC_PRCA` (R43 H1/H2).
                                let local_matches = if rect.visible {
                                    (portal_visible_mask & bit) != 0
                                } else {
                                    (portal_visible_mask & bit) == 0
                                };
                                if rect.visible {
                                    if (portal_terminal_failed_mask & bit) != 0
                                        || sink.portal_stream_failed(rect.stream_id)
                                    {
                                        if (portal_visible_mask & bit) != 0
                                            || portal_pending_prca.contains_key(&rect.stream_id)
                                        {
                                            revoke_portal_stream(
                                                rect.stream_id,
                                                PortalRevokeReason::StreamFailed,
                                                portal_receiver.as_ref(),
                                                &mut portal_streams,
                                                &mut portal_visible_mask,
                                                &mut portal_hidden_mask,
                                                &mut portal_acked_mask,
                                                &mut portal_pending_prca,
                                                &mut portal_prca_retries,
                                                &mut portal_revoked_mask,
                                                &mut portal_revoked_input_ready_mask,
                                                &mut portal_revoked_input_ready_gen,
                                                &mut portal_revoked_rect_reject_mask,
                                                &mut portal_terminal_failed_mask,
                                                &portal_max_seen_gen,
                                                &mut portal_last_delivered_frame,
                                                &control,
                                                &direct_input,
                                                &mut last_prsp_sent_at,
                                            );
                                        }
                                    } else if rect == last_rect && local_matches {
                                        if !sink.is_ready()
                                            || !sink.on_portal_rect(rect, rect.generation)
                                        {
                                            let reason = if !sink.is_ready() {
                                                PortalRevokeReason::NotReady
                                            } else {
                                                PortalRevokeReason::RectRejected
                                            };
                                            revoke_portal_stream(
                                                rect.stream_id,
                                                reason,
                                                portal_receiver.as_ref(),
                                                &mut portal_streams,
                                                &mut portal_visible_mask,
                                                &mut portal_hidden_mask,
                                                &mut portal_acked_mask,
                                                &mut portal_pending_prca,
                                                &mut portal_prca_retries,
                                                &mut portal_revoked_mask,
                                                &mut portal_revoked_input_ready_mask,
                                                &mut portal_revoked_input_ready_gen,
                                                &mut portal_revoked_rect_reject_mask,
                                                &mut portal_terminal_failed_mask,
                                                &portal_max_seen_gen,
                                                &mut portal_last_delivered_frame,
                                                &control,
                                                &direct_input,
                                                &mut last_prsp_sent_at,
                                            );
                                        } else if sink
                                            .portal_input_ready(rect.stream_id, rect.generation)
                                        {
                                            portal_pending_prca.remove(&rect.stream_id);
                                            portal_acked_mask |= bit;
                                            let prca = plugged_in_protocol::encode_portal_rect_ack(
                                                rect.stream_id,
                                                rect.generation,
                                            );
                                            let _ = control
                                                .send_raw_datagram(Bytes::copy_from_slice(&prca));
                                        } else if (portal_acked_mask & bit) != 0 {
                                            revoke_portal_stream(
                                                rect.stream_id,
                                                PortalRevokeReason::InputNotReady,
                                                portal_receiver.as_ref(),
                                                &mut portal_streams,
                                                &mut portal_visible_mask,
                                                &mut portal_hidden_mask,
                                                &mut portal_acked_mask,
                                                &mut portal_pending_prca,
                                                &mut portal_prca_retries,
                                                &mut portal_revoked_mask,
                                                &mut portal_revoked_input_ready_mask,
                                                &mut portal_revoked_input_ready_gen,
                                                &mut portal_revoked_rect_reject_mask,
                                                &mut portal_terminal_failed_mask,
                                                &portal_max_seen_gen,
                                                &mut portal_last_delivered_frame,
                                                &control,
                                                &direct_input,
                                                &mut last_prsp_sent_at,
                                            );
                                        }
                                    }
                                } else if rect == last_rect && sink.is_ready() && local_matches {
                                    let prca = plugged_in_protocol::encode_portal_rect_ack(
                                        rect.stream_id,
                                        rect.generation,
                                    );
                                    let _ =
                                        control.send_raw_datagram(Bytes::copy_from_slice(&prca));
                                }
                                continue;
                            }
                        }
                        if rect.visible
                            && ((portal_terminal_failed_mask & bit) != 0
                                || sink.portal_stream_failed(rect.stream_id))
                        {
                            if (portal_visible_mask & bit) != 0
                                || portal_pending_prca.contains_key(&rect.stream_id)
                            {
                                revoke_portal_stream(
                                    rect.stream_id,
                                    PortalRevokeReason::StreamFailed,
                                    portal_receiver.as_ref(),
                                    &mut portal_streams,
                                    &mut portal_visible_mask,
                                    &mut portal_hidden_mask,
                                    &mut portal_acked_mask,
                                    &mut portal_pending_prca,
                                    &mut portal_prca_retries,
                                    &mut portal_revoked_mask,
                                    &mut portal_revoked_input_ready_mask,
                                    &mut portal_revoked_input_ready_gen,
                                    &mut portal_revoked_rect_reject_mask,
                                    &mut portal_terminal_failed_mask,
                                    &portal_max_seen_gen,
                                    &mut portal_last_delivered_frame,
                                    &control,
                                    &direct_input,
                                    &mut last_prsp_sent_at,
                                );
                            }
                            continue;
                        }
                        // R47 M6: Reject excess visible streams beyond `MAX_PORTAL_STREAMS`
                        // BEFORE invoking `sink.on_portal_rect`, marking visibility, or sending
                        // `MAGIC_PRCA`.
                        if rect.visible
                            && !portal_streams.contains_key(&rect.stream_id)
                            && portal_streams.len() >= plugged_in_protocol::MAX_PORTAL_STREAMS
                        {
                            continue;
                        }
                        if !sink.on_portal_rect(rect, rect.generation) {
                            // Do NOT mutate stream state or send `MAGIC_PRCA` until accepted (H9).
                            // If this stream was already visible or awaiting deferred PRCA, revoke
                            // host routing via sequenced `MAGIC_PRSP(true)` (R43 H2).
                            if rect.visible
                                && ((portal_visible_mask & bit) != 0
                                    || portal_pending_prca.contains_key(&rect.stream_id)
                                    || recovered_on_fresh_prct)
                            {
                                let reason = if !sink.is_ready() {
                                    PortalRevokeReason::NotReady
                                } else {
                                    PortalRevokeReason::RectRejected
                                };
                                revoke_portal_stream(
                                    rect.stream_id,
                                    reason,
                                    portal_receiver.as_ref(),
                                    &mut portal_streams,
                                    &mut portal_visible_mask,
                                    &mut portal_hidden_mask,
                                    &mut portal_acked_mask,
                                    &mut portal_pending_prca,
                                    &mut portal_prca_retries,
                                    &mut portal_revoked_mask,
                                    &mut portal_revoked_input_ready_mask,
                                    &mut portal_revoked_input_ready_gen,
                                    &mut portal_revoked_rect_reject_mask,
                                    &mut portal_terminal_failed_mask,
                                    &portal_max_seen_gen,
                                    &mut portal_last_delivered_frame,
                                    &control,
                                    &direct_input,
                                    &mut last_prsp_sent_at,
                                );
                            }
                            continue;
                        }
                        if recovered_on_fresh_prct {
                            portal_revoked_mask &= !bit;
                            portal_revoked_input_ready_mask &= !bit;
                            portal_revoked_input_ready_gen[usize::from(rect.stream_id)] = 0;
                            portal_revoked_rect_reject_mask &= !bit;
                            portal_hidden_mask &= !bit;
                            reconcile_recovered_portal_revocations(
                                sink.as_ref(),
                                any_relayed,
                                false,
                                &mut portal_revoked_mask,
                                &mut portal_revoked_input_ready_mask,
                                &mut portal_revoked_input_ready_gen,
                                &mut portal_revoked_rect_reject_mask,
                                &mut portal_terminal_failed_mask,
                                &mut portal_hidden_mask,
                                &portal_max_seen_gen,
                                &mut portal_suspended_for_relay,
                                &mut viewer_portal_relay_abort,
                                &mut portal_streams,
                                &control,
                                &direct_input,
                                &mut prsp_resume_retries,
                                &mut last_prsp_sent_at,
                            );
                        }
                        portal_max_seen_gen.insert(rect.stream_id, (rect.generation, rect));
                        portal_prca_retries.remove(&rect.stream_id);
                        if rect.visible {
                            let was_visible = (portal_visible_mask & bit) != 0;
                            portal_visible_mask |= bit;
                            portal_hidden_mask &= !bit;
                            if !was_visible {
                                if portal_streams.contains_key(&rect.stream_id)
                                    || portal_streams.len()
                                        < plugged_in_protocol::MAX_PORTAL_STREAMS
                                {
                                    let mut state = PortalStreamState::new(true);
                                    send_portal_pkfr(
                                        rect.stream_id,
                                        &mut state,
                                        &control,
                                        Instant::now(),
                                    );
                                    portal_streams.insert(rect.stream_id, state);
                                }
                            } else if let Some(state) = portal_streams.get_mut(&rect.stream_id) {
                                state.visible = true;
                                if state.reasm.has_incomplete_frames() {
                                    state.reasm.mark_decode_error();
                                    state.incomplete_since = None;
                                    send_portal_pkfr(
                                        rect.stream_id,
                                        state,
                                        &control,
                                        Instant::now(),
                                    );
                                }
                            }
                            if sink.portal_input_ready(rect.stream_id, rect.generation) {
                                portal_pending_prca.remove(&rect.stream_id);
                                portal_acked_mask |= bit;
                                let prca = plugged_in_protocol::encode_portal_rect_ack(
                                    rect.stream_id,
                                    rect.generation,
                                );
                                let _ = control.send_raw_datagram(Bytes::copy_from_slice(&prca));
                            } else {
                                portal_acked_mask &= !bit;
                                portal_pending_prca.insert(rect.stream_id, rect.generation);
                            }
                        } else {
                            portal_visible_mask &= !bit;
                            portal_hidden_mask |= bit;
                            portal_acked_mask &= !bit;
                            portal_pending_prca.remove(&rect.stream_id);
                            if let Some(removed) = portal_streams.remove(&rect.stream_id)
                                && let Some(max_fid) = removed.max_seen_frame_id
                            {
                                update_portal_last_delivered_frame(
                                    &mut portal_last_delivered_frame,
                                    rect.stream_id,
                                    max_fid,
                                );
                            }
                            let prca = plugged_in_protocol::encode_portal_rect_ack(
                                rect.stream_id,
                                rect.generation,
                            );
                            let _ = control.send_raw_datagram(Bytes::copy_from_slice(&prca));
                        }
                    }
                    continue;
                }
                if dgram[..] == crate::MAGIC_PCTL {
                    host.on_input_ignored();
                    continue;
                }
                if dgram.len() == crate::QUALITY_PRESET_DATAGRAM_LEN
                    && dgram[0..4] == crate::MAGIC_QPRA
                {
                    if let Some((seq, preset)) = crate::decode_quality_preset_ack_datagram(&dgram) {
                        preset_tracker.on_ack(seq, preset);
                    }
                    continue;
                }
                if dgram.len() > 4
                    && dgram[0..4] == crate::MAGIC_PTXC
                    && let Ok(ControlMessage::InputCapabilities(caps)) =
                        ControlMessage::from_bytes(&dgram[4..])
                {
                    text_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .on_ptxc(text_conn_epoch, caps.supports_utf8_text);
                    continue;
                }
                if dgram.len() > 4
                    && dgram[0..4] == crate::MAGIC_VGEO
                    && let Ok(ControlMessage::DisplayGeometry(geom)) =
                        ControlMessage::from_bytes(&dgram[4..])
                {
                    if geom.is_valid() || geom.is_clear() {
                        host.on_display_geometry(geom);
                    }
                    continue;
                }
                if dgram.len() > 4
                    && dgram[0..4] == crate::MAGIC_PTXA
                    && let Ok(ControlMessage::TextCommitAck(ack)) =
                        ControlMessage::from_bytes(&dgram[4..])
                {
                    let _ = try_transmit_queued_text(
                        &text_state,
                        text_conn_epoch,
                        &direct_input,
                        &control,
                        Some(ack),
                    );
                    continue;
                }
                if let Some(a) = &mut audio
                    && a.receive_on_lane(&dgram, Instant::now(), true)
                {
                    auvo_audio_on_vo = true;
                    host_supports_audio_vo = true;
                    if dgram.starts_with(b"PIA2") {
                        host_supports_audio_red = true;
                    }
                    continue;
                }
                if dgram.len() >= 20 && dgram[0..4] == MAGIC_CLKR {
                    startup_clkr_seen = true;
                    let t4 = now_monotonic_us();
                    let t1 = u64::from_le_bytes(dgram[4..12].try_into().unwrap_or([0; 8]));
                    let t_host = u64::from_le_bytes(dgram[12..20].try_into().unwrap_or([0; 8]));
                    let rtt_us = t4.saturating_sub(t1);
                    let rtt_ms = rtt_us as f64 / 1000.0;
                    if rtt_ms.is_finite() && rtt_ms < 5_000.0 {
                        last_rtt_us = rtt_us;
                        host.on_rtt_ms(rtt_ms);
                        // Pinned `CLKR` carries one host timestamp: t2 == t3.
                        host.on_clock_sync(t1, t_host, t_host, t4);
                        telemetry.record_clock_sync(
                            &mut flight_prod,
                            telemetry::TraceRole::Viewer,
                            t1,
                            t_host,
                            t_host,
                            t4,
                        );
                    }
                } else if dgram.len() >= 12 && dgram[0..4] == MAGIC_CLKP {
                    let t_rx = now_monotonic_us();
                    let mut reply = [0u8; 20];
                    reply[0..4].copy_from_slice(&MAGIC_CLKR);
                    reply[4..12].copy_from_slice(&dgram[4..12]);
                    reply[12..20].copy_from_slice(&t_rx.to_le_bytes());
                    let _ = control.send_raw_datagram(Bytes::copy_from_slice(&reply));
                } else if dgram.len() >= 4 && dgram[0..4] == MAGIC_SYNC {
                    // Host keepalive echo; nothing to do.
                } else if dgram.len() > 4
                    && dgram[0..4] == MAGIC_VCFG
                    && let Ok(ControlMessage::VideoStreamConfig {
                        stream_gen,
                        width,
                        height,
                        cursor_separated,
                        ..
                    }) = ControlMessage::from_bytes(&dgram[4..])
                {
                    if stream_gen == 0 || stream_gen < active_stream_gen {
                        // Reject regressive or zero `VCFG` `stream_gen` (M2).
                        continue;
                    }
                    if stream_gen > active_stream_gen {
                        active_stream_gen = stream_gen;
                        active_stream_gen_shared.store(active_stream_gen, Ordering::Release);
                        decode_stats
                            .active_stream_gen
                            .store(active_stream_gen, Ordering::Release);
                        advance_tile_fence_monotonic(
                            &decode_stats.active_tile_fence,
                            active_stream_gen,
                            0,
                        );
                        reassembler.fence_nack_state();
                        while let Ok(Some(ef)) = reassembler.poll_ready() {
                            ready_frames.push(ef);
                        }
                    }
                    if width > 0 && height > 0 {
                        last_dims = (u32::from(width), u32::from(height));
                        static_tile_dims.store(
                            (u32::from(width) << 16) | u32::from(height),
                            Ordering::Release,
                        );
                    }
                    if !cursor_separated {
                        // Host capture embeds the cursor: suppress any overlay cursor at once.
                        host.on_cursor(CursorUpdate::embedded_in_video(0));
                    }
                } else if let Some(pkt) = CursorDatagram::decode(&dgram)
                    && cursor_filter.accept(pkt)
                {
                    let rx_us = now_monotonic_us();
                    host.on_cursor(CursorUpdate::from_datagram(pkt));
                    let apply_us = now_monotonic_us();
                    let rec = telemetry::FlightRecord::cursor_trace(
                        apply_us,
                        telemetry::TraceRole::Viewer,
                        u64::from(pkt.seq),
                        0,
                        rx_us,
                        apply_us,
                        0,
                    );
                    if !flight_prod.record(rec) {
                        telemetry.record_flight(rec);
                    }
                    telemetry.emit_record_if_tracing(rec);
                }
            }
            _ = renew.tick(), if audio.is_some() => {
                if let Some(a) = &mut audio {
                    if host_supports_audio_vo {
                        a.tick_paired(&control, &media, Instant::now());
                        afbk_tick_count = afbk_tick_count.wrapping_add(1);
                        if host_supports_audio_apcm
                            && afbk_tick_count.is_multiple_of(5)
                            && let Some(tel) = a.telemetry()
                        {
                            let missing_delta = tel
                                .playout
                                .missing
                                .saturating_sub(afbk_prev_missing)
                                .min(u64::from(u32::MAX)) as u32;
                            let delivered_delta = tel
                                .playout
                                .delivered
                                .saturating_sub(afbk_prev_delivered)
                                .min(u64::from(u32::MAX)) as u32;
                            afbk_prev_missing = tel.playout.missing;
                            afbk_prev_delivered = tel.playout.delivered;
                            afbk_seq = afbk_seq.wrapping_add(1);
                            let window_max_gap_us =
                                a.take_window_max_arrival_gap_us().min(u64::from(u32::MAX)) as u32;
                            let fb = crate::AudioLinkFeedback {
                                seq: afbk_seq,
                                missing_delta,
                                delivered_delta,
                                max_gap_us: window_max_gap_us,
                            };
                            let _ = control.send_raw_datagram(crate::encode_audio_feedback(fb));
                        }
                    } else {
                        a.tick_paired(&media, &control, Instant::now());
                    }
                }
            }
            () = async {
                match grace_wait {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            }, if grace_wait.is_some() => {
                while let Ok(Some(ef)) = reassembler.poll_ready() {
                    ready_frames.push(ef);
                }
            }
            () = async {
                match nack_wait {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            }, if nack_enabled && nack_wait.is_some() => {
                let now_us = now_monotonic_us();
                for req in reassembler.poll_nacks(now_us, last_rtt_us, active_stream_gen, nack_enabled) {
                    if let Some(pkt) = req.encode() {
                        let _ = control.send_raw_datagram(pkt);
                    }
                }
            }
            // One media reader routes negotiated sound before video reassembly.
            // Batch-drain up to 31 additional immediately-ready datagrams (cancel-safe non-blocking
            // poll on Quinn/Iroh/SimSession) to amortise select!/tokio wakeups during IDR bursts.
            res = async {
                match early.media.pop_front() {
                    Some(d) => Ok(d),
                    None => media.recv_raw_datagram().await,
                }
            } => {
                let Ok(first_dgram) = res else { lost = true; continue };
                let mut next_dgram = Some(first_dgram);
                for _ in 0..32usize {
                    let dgram = match next_dgram.take() {
                        Some(d) => d,
                        None => {
                            let polled = match early.media.pop_front() {
                                Some(d) => Ok(d),
                                None => match try_recv_raw_datagram_now(&media) {
                                    Some(res) => res,
                                    None => break,
                                },
                            };
                            match polled {
                                Ok(d) => d,
                                Err(_) => {
                                    lost = true;
                                    break;
                                }
                            }
                        }
                    };
                    if absorb_post_bind_datagram(&media, &dgram, BindLegRole::Media) {
                        continue;
                    }
                    if dgram.len() > 9 && dgram[0..4] == plugged_in_protocol::MAGIC_PVID {
                        let portal_relayed = relay_clamp.is_relayed()
                            || media.is_relayed()
                            || control.is_relayed()
                            || portal_suspended_for_relay
                            || portal_revoked_mask != 0;
                        if portal_relayed {
                            if let Some((stream_id, slice_gen, inner_slice)) =
                                crate::portal::unwrap_portal_video_slice_with_generation(&dgram)
                                && let Some(hdr) =
                                    plugged_in_media::VideoSliceHeader::decode(&inner_slice)
                                && slice_gen.is_none_or(|g| {
                                    portal_max_seen_gen
                                        .get(&stream_id)
                                        .is_none_or(|&(max_g, _)| g <= max_g)
                                })
                            {
                                update_portal_last_delivered_frame(
                                    &mut portal_last_delivered_frame,
                                    stream_id,
                                    hdr.frame_id,
                                );
                            }
                            if !portal_suspended_for_relay {
                                portal_suspended_for_relay = true;
                                prsp_resume_retries = 0;
                                // Publish pending suspension BEFORE invoking the synchronous hide
                                // callback so direct connectivity returning during the callback
                                // still hits the `PRSA` routing barrier.
                                if portal_receiver.is_some() {
                                    let (changed, seq) = direct_input.transition_portal_relay(true);
                                    if changed || !direct_input.is_portal_prsp_acked() {
                                        last_prsp_sent_at = Some(Instant::now());
                                        let wire =
                                            crate::portal::encode_portal_relay_suspend(true, seq);
                                        let _ = control
                                            .send_raw_datagram(Bytes::copy_from_slice(&wire));
                                    }
                                }
                                advance_portal_watermarks_from_streams(
                                    &portal_streams,
                                    &mut portal_last_delivered_frame,
                                );
                                clear_portal_streams_with_hidden_rects(
                                    portal_receiver.as_ref(),
                                    &mut portal_streams,
                                    &mut portal_visible_mask,
                                    &mut portal_hidden_mask,
                                    &portal_max_seen_gen,
                                );
                                portal_acked_mask = 0;
                                portal_pending_prca.clear();
                                portal_prca_retries.clear();
                            } else if portal_receiver.is_some() {
                                send_portal_prsp_if_due(
                                    &control,
                                    &direct_input,
                                    &mut last_prsp_sent_at,
                                    Instant::now(),
                                );
                            }
                            continue;
                        }
                        if let Some(ref sink) = portal_receiver
                            && let Some((stream_id, slice_gen, inner_slice)) =
                                crate::portal::unwrap_portal_video_slice_with_generation(&dgram)
                        {
                            let bit = 1u16 << stream_id;
                            if (portal_hidden_mask & bit) != 0 || (portal_visible_mask & bit) == 0 {
                                if let Some(hdr) =
                                    plugged_in_media::VideoSliceHeader::decode(&inner_slice)
                                    && slice_gen.is_none_or(|g| {
                                        portal_max_seen_gen
                                            .get(&stream_id)
                                            .is_none_or(|&(max_g, _)| g <= max_g)
                                    })
                                {
                                    update_portal_last_delivered_frame(
                                        &mut portal_last_delivered_frame,
                                        stream_id,
                                        hdr.frame_id,
                                    );
                                }
                                // Discard pre-layout / hidden `PVID` slices cleanly until
                                // `MAGIC_PRCT(visible: true)` is accepted (H5).
                                continue;
                            }
                            if let Some(state) = portal_streams.get_mut(&stream_id)
                                && state.visible
                            {
                                let slice_frame_id =
                                    plugged_in_media::VideoSliceHeader::decode(&inner_slice)
                                        .map(|h| h.frame_id);
                                if let Some(slice_gen) = slice_gen
                                    && portal_max_seen_gen.get(&stream_id).map(|&(g, _)| g)
                                        != Some(slice_gen)
                                {
                                    // Drop pre-hide or mismatched-generation portal slices
                                    // immediately before feeding `reasm` or updating watermarks.
                                    // When an undelivered in-flight frame (e.g. a gen-1 final
                                    // static P-frame overtaken by visible `PRCT(gen=2)`) is
                                    // dropped, mark the reassembler awaiting an IDR and request
                                    // `PKFR` immediately so the portal self-heals (R43 M8).
                                    let is_stale_delivered = slice_frame_id.is_some_and(|fid| {
                                        portal_last_delivered_frame
                                            .get(&stream_id)
                                            .is_some_and(|&last_id| seq_le_u32(fid, last_id))
                                    });
                                    if !is_stale_delivered {
                                        let was_portal_waiting = state.reasm.needs_keyframe();
                                        state.reasm.mark_decode_error();
                                        let now = Instant::now();
                                        if !was_portal_waiting
                                            || state.last_pkfr_at.is_none_or(|t| {
                                                now.duration_since(t)
                                                    >= Duration::from_millis(150)
                                            })
                                        {
                                            send_portal_pkfr(stream_id, state, &control, now);
                                        }
                                    }
                                    continue;
                                }
                                if let Some(slice_frame_id) = slice_frame_id
                                    && let Some(&last_id) =
                                        portal_last_delivered_frame.get(&stream_id)
                                    && seq_le_u32(slice_frame_id, last_id)
                                {
                                    // Drop stale/duplicate portal slices across hide/show/relay so
                                    // `needs_keyframe` remains latched until a fresh IDR.
                                    continue;
                                }
                                let now = Instant::now();
                                let was_portal_waiting = state.reasm.needs_keyframe();
                                if let Ok(maybe_encoded) =
                                    state.reasm.push_datagram_bytes(inner_slice)
                                {
                                    if let Some(slice_frame_id) = slice_frame_id {
                                        state.note_seen_frame_id(slice_frame_id);
                                    }
                                    if let Some(encoded) = maybe_encoded {
                                        update_portal_last_delivered_frame(
                                            &mut portal_last_delivered_frame,
                                            stream_id,
                                            encoded.frame_id,
                                        );
                                        sink.on_portal_encoded_frame(stream_id, encoded);
                                        state.incomplete_since =
                                            state.reasm.has_incomplete_frames().then_some(now);
                                    } else if state.reasm.has_incomplete_frames() {
                                        state.incomplete_since.get_or_insert(now);
                                    } else {
                                        state.incomplete_since = None;
                                    }
                                }
                                drain_portal_stream_ready(
                                    stream_id,
                                    state,
                                    was_portal_waiting,
                                    sink.as_ref(),
                                    &control,
                                    &mut portal_last_delivered_frame,
                                );
                            }
                        }
                        continue;
                    }
                    win_bytes += dgram.len() as u64;
                    if let Some(a) = &mut audio
                        && a.receive_on_lane(&dgram, Instant::now(), false)
                    {
                        continue;
                    }
                    if let Ok(Some(encoded)) = reassembler.push_datagram_bytes(dgram) {
                        // Submit completed frames immediately so decode-queue overflow sets
                        // `needs_keyframe` before the next frame in the burst is reassembled.
                        let mut frame_batch = vec![encoded];
                        while let Ok(Some(next_ef)) = reassembler.poll_ready() {
                            frame_batch.push(next_ef);
                        }
                        drain_reassembler_drops(
                            &mut reassembler,
                            decode_queue.as_ref(),
                            host.as_ref(),
                            telemetry.as_ref(),
                            &mut flight_prod,
                        );
                        submit_ready_frames_to_decode_queue(
                            frame_batch,
                            decode_queue.as_ref(),
                            &mut reassembler,
                            host.as_ref(),
                            telemetry.as_ref(),
                            &mut flight_prod,
                            &mut last_probe_ts_us,
                            &mut last_probe_rx_us,
                            portal_tap.as_deref(),
                            active_stream_gen,
                        );
                    }
                    if nack_enabled {
                        let now_us = now_monotonic_us();
                        for req in reassembler.poll_nacks(
                            now_us,
                            last_rtt_us,
                            active_stream_gen,
                            nack_enabled,
                        ) {
                            if let Some(pkt) = req.encode() {
                                let _ = control.send_raw_datagram(pkt);
                            }
                        }
                    }
                }
            }
        }
        drain_reassembler_drops(
            &mut reassembler,
            decode_queue.as_ref(),
            host.as_ref(),
            telemetry.as_ref(),
            &mut flight_prod,
        );
        submit_ready_frames_to_decode_queue(
            ready_frames,
            decode_queue.as_ref(),
            &mut reassembler,
            host.as_ref(),
            telemetry.as_ref(),
            &mut flight_prod,
            &mut last_probe_ts_us,
            &mut last_probe_rx_us,
            portal_tap.as_deref(),
            active_stream_gen,
        );
        if portal_tap
            .as_ref()
            .is_some_and(|tap| tap.take_upstream_keyframe_request())
        {
            manual_keyframe_req = true;
            scheduled_vack = Some(0);
        }
        if active_stream_gen != 0
            && (pair_generation == 1
                || decode_stats.decoder_generation.load(Ordering::Acquire) == pair_generation)
            && let Some(interval) =
                vack_interval_us(was_waiting, reassembler.needs_keyframe(), scheduled_vack)
        {
            let _ = maybe_send_vack(
                &control,
                &reassembler,
                active_stream_gen,
                &mut manual_keyframe_req,
                &mut ack_seq,
                &mut last_vack_sent_us,
                decode_stats.last_decoded_frame.load(Ordering::Acquire),
                decode_stats.last_presented_frame.load(Ordering::Acquire),
                last_probe_ts_us,
                last_probe_rx_us,
                win_bytes,
                last_hud,
                interval,
            );
        }
    }

    // Close text admission and hide any active visible portals immediately upon exiting the
    // session loop, before any external callbacks (`on_peer_disconnected`, `report`,
    // `AudioSink::stop`) or resource drops run (R47 M5).
    clear_portal_streams_with_hidden_rects(
        portal_receiver.as_ref(),
        &mut portal_streams,
        &mut portal_visible_mask,
        &mut portal_hidden_mask,
        &portal_max_seen_gen,
    );
    if let Some(ref tap) = portal_tap {
        tap.close();
    }
    text_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .mark_shutdown();
    if blackout.is_some() && status.phase != RecoveryPhase::FailedTerminal {
        status.phase = if decode_stats.decoder_terminal.load(Ordering::Acquire) {
            RecoveryPhase::FailedTerminal
        } else {
            RecoveryPhase::Cancelled
        };
        status.reason = decode_stats.error();
        status.next_retry_ms = None;
        report(&status, last_dims);
    }
    // No rebind may race teardown; also unregisters its power/network listeners.
    shadow_upgrade.cancel_in_flight(now_monotonic_us());
    shadow_upgrade.finish_retired_overlap(direct_input.as_ref(), &cfg.transport, close_code);
    if let Some(task) = mic_tx_task.take() {
        task.abort();
    }
    drop(mic_drainer);
    drop(mic_renew);
    drop(mic);
    if let Some(task) = cam_tx_task.take() {
        task.abort();
    }
    if let Some(task) = media_tile_task.take() {
        task.abort();
    }
    drop(cam_drainer);
    drop(cam_renew);
    drop(camera);
    drop(audio);
    drop(rebind);
    // Step 1 (either leg closing, Shutdown, or system sleep): linearised `active = false` +
    // redundant ReleaseAll on `VO` (interactive only). F-13 (Bug 10): runs under `key_tracker`
    // before the decoder drain and join below, so neither a wedged decoder nor a racing KeyDown
    // can ever hold remote keys down.
    if allow_input && !sent_release_on_exit && !control.is_closed() {
        deactivate_and_release_all_traced(&control, &direct_input, &telemetry, &mut flight_prod);
    } else {
        // Disarm the direct-input fast-path before teardown closes `control`.
        direct_input.deactivate();
    }

    if let Some(config) = recovery {
        config.provider.cancel();
    }
    // Forward any queued `FramePresented` timestamps, close the decoder queue, and join the
    // dedicated decode thread (bounded) so in-flight frames drain and `decoder` drops cleanly.
    while let Ok(cmd) = cmd_rx.try_recv() {
        if let PinnedViewerCommand::FramePresented(frame_id, present_ts_us) = cmd {
            decode_queue.push_control(DecodeControlMsg::FramePresented {
                frame_id,
                present_ts_us,
            });
        }
    }
    decode_queue.close();
    let (mut pending_meta, decoder_faulted) = join_decoder_bounded(
        decode_thread,
        decode_spawned_at,
        host.as_ref(),
        active_presentation.as_ref(),
    )
    .await;
    if !decoder_faulted {
        let mut final_presented = decode_stats.last_presented_frame.load(Ordering::Acquire);
        while let Ok(cmd) = cmd_rx.try_recv() {
            if let PinnedViewerCommand::FramePresented(frame_id, present_ts_us) = cmd {
                handle_frame_presented_local(
                    frame_id,
                    present_ts_us,
                    &mut pending_meta,
                    &mut final_presented,
                    host.as_ref(),
                    &telemetry,
                    &mut flight_prod,
                    None,
                );
            }
        }
    }
    // F-13 Bug 12: unconditionally disarm presentation callbacks before disconnect so no
    // detached or late decoder activity can invoke `host.on_video_frame` / `on_frame_presented`.
    active_presentation.store(false, Ordering::Release);

    telemetry.drain_producers();
    // Step 2: cancel the bulk receiver and viewer PIFS acceptor, flush briefly, and close BOTH
    // legs so the host learns of the disconnect immediately.
    let _ = bulk_shutdown_tx.send(true);
    shutdown_viewer_pifs_acceptor(&mut viewer_pifs_acceptor).await;
    *incoming_pifs_config
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    let weak_incoming_mgr = incoming_pifs_manager
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(weak_mgr) = weak_incoming_mgr
        && let Some(mgr) = weak_mgr.upgrade()
    {
        let _ = tokio::task::spawn_blocking(move || mgr.teardown()).await;
    }
    if let Some(mut handle) = bulk_task
        && tokio::time::timeout(Duration::from_millis(200), &mut handle)
            .await
            .is_err()
    {
        handle.abort();
        // F-13 Bug 11: bound post-abort bulk wait (`100 ms`).
        let _ = tokio::time::timeout(Duration::from_millis(100), &mut handle).await;
    }
    if allow_input {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    close_pair(&control, &media, close_code);
    cfg.transport.close();
    #[cfg(feature = "iroh-wan")]
    if let Some(rig) = iroh_rig {
        let _ = tokio::time::timeout(Duration::from_millis(250), rig.close()).await;
    }
    if let Some((control_peer, media_peer)) = viewer_peers(&cfg.transport, &replacement_peers) {
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            tokio::join!(control_peer.wait_idle(), media_peer.wait_idle());
        })
        .await;
    }
    // Steps 3 + 4: release the display-sleep assertion, then acknowledge sleep strictly last.
    sleep_listener.finish(display_assertion, sleep_ack);
    host.on_peer_disconnected(local_addr);
}

/// Non-blocking single poll of `session.recv_raw_datagram()`.
/// Safe because `quinn::ReadDatagram`, `noq::ReadDatagram`, `IrohSession::recv_raw_datagram`,
/// and `SimSession::recv_raw_datagram` are all cancel-safe and check buffered datagrams first.
fn try_recv_raw_datagram_now(
    session: &impl TransportSession,
) -> Option<Result<Bytes, TransportError>> {
    let mut fut = std::pin::pin!(session.recv_raw_datagram());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(res) => Some(res),
        std::task::Poll::Pending => None,
    }
}

/// Tracks viewer-requested [`plugged_in_protocol::QualityPreset`] updates, sequence numbers,
/// reconnect reconciliation, and `QPRA` acknowledgements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QualityPresetTracker {
    desired_preset: plugged_in_protocol::QualityPreset,
    desired_seq: u64,
    acked_seq: u64,
}

impl QualityPresetTracker {
    const fn new() -> Self {
        Self {
            desired_preset: plugged_in_protocol::QualityPreset::Auto,
            desired_seq: 0,
            acked_seq: 0,
        }
    }

    fn set_desired(&mut self, preset: plugged_in_protocol::QualityPreset) {
        self.desired_preset = preset;
        self.desired_seq = self.desired_seq.wrapping_add(1).max(1);
    }

    const fn on_reconnect(&mut self) {
        self.acked_seq = 0;
    }

    fn on_ack(&mut self, seq: u64, preset: plugged_in_protocol::QualityPreset) -> bool {
        if seq == self.desired_seq && preset == self.desired_preset && seq > self.acked_seq {
            self.acked_seq = seq;
            true
        } else {
            false
        }
    }

    const fn pending_send(&self) -> Option<(u64, plugged_in_protocol::QualityPreset)> {
        if self.acked_seq < self.desired_seq {
            Some((self.desired_seq, self.desired_preset))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::viewer::REASSEMBLER_MAX_IN_FLIGHT_FRAMES;
    use std::net::Ipv4Addr;

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    #[tokio::test]
    async fn network_path_trace_follows_media_route_changes_on_one_socket() {
        use plugged_in_protocol::NetworkPath;
        use telemetry::PathKindCode;

        let endpoint =
            || QuicPeer::bind(SocketAddr::new(LOOPBACK, 0), PathKind::DirectLan).expect("bind");
        let server = endpoint();
        let client = endpoint();
        let addr = server.local_addr().expect("server address");
        let (accepted, connected) = tokio::join!(
            server.accept(),
            client.connect_with_role(addr, PathKind::DirectLan, SessionRole::Media)
        );
        let _other = accepted.expect("accept").expect("peer");
        let session = connected.expect("connect");
        let media = LegSession::from(session.clone());
        assert_eq!(media_path_code(&media), PathKindCode::DirectLan);
        session.set_network_path(NetworkPath::TailscalePeerRelay);
        assert_eq!(media_path_code(&media), PathKindCode::TailscalePeerRelay);
        session.set_network_path(NetworkPath::TailscaleDirect);
        assert_eq!(media_path_code(&media), PathKindCode::TailscaleDirect);
    }

    /// Which side's relay clamp engages first in the F-18 bulk abort test.
    #[derive(Clone, Copy, Debug)]
    enum FirstObserver {
        Host,
        Viewer,
    }

    /// F-18 Bug 6 / Blocker 2: a real backpressured multi-chunk `spawn_bulk_sender` ->
    /// `receive_bulk_workload` transfer over QUIC loopback is reset the moment either side's
    /// clamp engages on `TailscalePeerRelay`, never completes while relayed or inside the
    /// 4.999 s hold, and a fresh direct retry completes with the exact SHA-256 once both
    /// sides hold direct for 5.0 s, whichever side observed the relay first.
    async fn bulk_relay_abort_then_direct_retry(first: FirstObserver) {
        use crate::relay_clamp::RelayClampGovernor;
        use plugged_in_protocol::{CarrierTier, NetworkPath};
        use plugged_in_transport::{BulkPressureFeed, BulkYieldMode};

        const BYTES: usize = 4 * 1024 * 1024;
        let endpoint =
            || QuicPeer::bind(SocketAddr::new(LOOPBACK, 0), PathKind::DirectLan).expect("bind");
        let server = endpoint();
        let client = endpoint();
        let addr = server.local_addr().expect("server address");
        let (accepted, connected) =
            tokio::join!(server.accept(), client.connect(addr, PathKind::DirectLan));
        let host_session = connected.expect("connect");
        let viewer_session = accepted.expect("accept").expect("peer");

        let host_g = Arc::new(RelayClampGovernor::default());
        let viewer_g = Arc::new(RelayClampGovernor::default());
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let observe_all = |tier: CarrierTier, path: &NetworkPath, ms: u64| {
            host_g.observe_at(tier, path, at(ms));
            viewer_g.observe_at(tier, path, at(ms));
        };
        observe_all(CarrierTier::DirectLan, &NetworkPath::DirectLan, 0);

        // Backpressure: a fresh ABR drain pause makes the sender yield 20 ms per 16 KiB chunk
        // (~5 s for 4 MiB). It goes stale 500 ms after the refresher stops.
        let feed = BulkPressureFeed::new();
        let pressure_on = Arc::new(AtomicBool::new(true));
        let refresher = {
            let feed = feed.clone();
            let on = Arc::clone(&pressure_on);
            tokio::spawn(async move {
                while on.load(Ordering::Acquire) {
                    feed.update_abr_now(Some(20), true, 0);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
        };

        let host_stats = Arc::new(super::super::PinnedHostStats::new());
        let viewer_stats = Arc::new(PinnedViewerBulkStats::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let receiver = tokio::spawn(receive_bulk_workload(
            LegSession::from(viewer_session.clone()),
            Arc::clone(&viewer_g),
            BYTES,
            Arc::clone(&viewer_stats),
            shutdown_rx.clone(),
        ));
        let sender = super::super::host::spawn_bulk_sender(
            LegSession::from(host_session.clone()),
            Arc::clone(&host_g),
            super::super::PinnedBulkWorkloadConfig::new(BYTES, BulkYieldMode::Enabled),
            feed,
            Arc::clone(&host_stats),
            shutdown_rx,
        );

        // Wait until the transfer is genuinely in flight (several chunks received).
        tokio::time::timeout(Duration::from_secs(10), async {
            while viewer_stats.bytes_completed.load(Ordering::Acquire) < 64 * 1024 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("bulk transfer starts on the direct path");
        assert!(!viewer_stats.completed.load(Ordering::Acquire), "{first:?}");

        // Relay entry, observed by one side 200 ms before the other.
        let peer = NetworkPath::TailscalePeerRelay;
        let (a, b) = match first {
            FirstObserver::Host => (&host_g, &viewer_g),
            FirstObserver::Viewer => (&viewer_g, &host_g),
        };
        assert!(a.observe_at(CarrierTier::TailscaleRelay, &peer, at(1_000)));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(b.observe_at(CarrierTier::TailscaleRelay, &peer, at(1_200)));
        pressure_on.store(false, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(
            host_stats.bulk_relay_suppressed.load(Ordering::Acquire) >= 1,
            "{first:?}: the in-flight stream is reset as a policy cancel, not a failure"
        );
        assert!(!sender.is_finished(), "{first:?}: sender waits to retry");
        assert!(
            !receiver.is_finished(),
            "{first:?}: receiver waits to retry"
        );
        assert!(!viewer_stats.completed.load(Ordering::Acquire), "{first:?}");
        assert!(!host_stats.bulk_completed(), "{first:?}");

        // 4.999 s of direct on both legs/sides: still clamped, nothing completes.
        observe_all(CarrierTier::DirectLan, &NetworkPath::DirectLan, 2_000);
        observe_all(CarrierTier::DirectLan, &NetworkPath::DirectLan, 6_999);
        assert!(host_g.is_relayed() && viewer_g.is_relayed());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !viewer_stats.completed.load(Ordering::Acquire),
            "{first:?}: 4.999 s hold"
        );
        assert!(!host_stats.bulk_completed(), "{first:?}: 4.999 s hold");

        // 5.0 s: both lift; the fresh direct retry completes with the exact digest.
        observe_all(CarrierTier::DirectLan, &NetworkPath::DirectLan, 7_000);
        assert!(!host_g.is_relayed() && !viewer_g.is_relayed());
        tokio::time::timeout(Duration::from_secs(30), async {
            while !viewer_stats.completed.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("direct retry completes after the 5 s hold");
        assert!(viewer_stats.digest_ok.load(Ordering::Acquire), "{first:?}");
        assert_eq!(
            viewer_stats.received_sha256().as_deref(),
            Some(super::super::expected_bulk_workload_sha256_hex(BYTES).as_str())
        );
        tokio::time::timeout(Duration::from_secs(5), sender)
            .await
            .expect("sender exits after completion")
            .expect("sender task");
        assert!(host_stats.bulk_completed(), "{first:?}");
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), receiver).await;
        refresher.abort();
        host_session.close();
        viewer_session.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f18_bulk_abort_and_direct_retry_host_observes_relay_first() {
        bulk_relay_abort_then_direct_retry(FirstObserver::Host).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f18_bulk_abort_and_direct_retry_viewer_observes_relay_first() {
        bulk_relay_abort_then_direct_retry(FirstObserver::Viewer).await;
    }

    fn decode_job(frame_id: u32, is_keyframe: bool) -> DecodeFrameJob {
        DecodeFrameJob {
            encoded: EncodedFrame {
                frame_id,
                capture_seq: 100 + u64::from(frame_id),
                capture_ts_us: 0,
                source_pts_us: 0,
                encode_done_us: 0,
                last_injected_input_seq: 0,
                send_ts_us: 0,
                first_slice_rx_us: 0,
                fec_recovered: false,
                width: 16,
                height: 16,
                codec: plugged_in_media::VideoCodec::Hevc,
                is_keyframe,
                param_sets: None,
                hvcc_payload: vec![],
            },
            reasm_us: 0,
            stream_gen: 1,
        }
    }

    /// Frame ids `1..=MAX_DECODE_QUEUE_FRAMES` (the queue at exactly its cap).
    fn full_queue_ids() -> Vec<u32> {
        (1..=u32::try_from(MAX_DECODE_QUEUE_FRAMES).unwrap()).collect()
    }

    fn full_decode_queue() -> DecodeQueue {
        let queue = DecodeQueue::new();
        for fid in full_queue_ids() {
            let admission = queue.push_frame(decode_job(fid, false));
            assert!(!admission.overflow && admission.dropped.is_empty());
        }
        queue
    }

    fn pending_removals(state: &DecodeQueueState) -> Vec<u32> {
        state
            .control
            .iter()
            .filter_map(|msg| match msg {
                DecodeControlMsg::DropPendingMeta(fid) => Some(*fid),
                _ => None,
            })
            .collect()
    }

    fn attributed(ids: &[u32]) -> Vec<(u64, u32)> {
        ids.iter().map(|&fid| (100 + u64::from(fid), fid)).collect()
    }

    #[test]
    fn idr_replaces_full_queue_and_attributes_every_displaced_frame() {
        let queue = full_decode_queue();
        let ids = full_queue_ids();
        let next = u32::try_from(ids.len()).unwrap() + 1;
        let admission = queue.push_frame(decode_job(next, true));
        assert!(!admission.overflow);
        assert_eq!(admission.dropped, attributed(&ids));
        let state = queue.state.lock().unwrap();
        assert_eq!(pending_removals(&state), ids);
        assert_eq!(state.frames.len(), 1);
        assert_eq!(state.frames[0].encoded.frame_id, next);
        assert!(state.frames[0].encoded.is_keyframe);
    }

    #[test]
    fn overflow_discards_entire_chain_including_trigger_and_requests_recovery() {
        let queue = full_decode_queue();
        let mut ids = full_queue_ids();
        let next = u32::try_from(ids.len()).unwrap() + 1;
        let admission = queue.push_frame(decode_job(next, false));
        assert!(admission.overflow);
        ids.push(next);
        assert_eq!(admission.dropped, attributed(&ids));
        let state = queue.state.lock().unwrap();
        assert_eq!(pending_removals(&state), ids);
        assert!(state.frames.is_empty());
    }

    #[test]
    fn drained_batch_overflow_suppresses_dependent_p_frame_and_admits_subsequent_idr() {
        #[derive(Default)]
        struct DropRecorder {
            drops: Mutex<Vec<(&'static str, Option<u32>)>>,
        }
        impl ScreenShareHost for DropRecorder {
            fn on_video_frame(
                &self,
                _frame: &plugged_in_media::VideoFrame,
                _is_warmup: bool,
            ) -> crate::FramePresentation {
                crate::FramePresentation::default()
            }
            fn on_drop_event(
                &self,
                stage: &'static str,
                _capture_seq: u64,
                frame_id: Option<u32>,
                _detail: &str,
            ) {
                self.drops.lock().unwrap().push((stage, frame_id));
            }
        }

        // Fill the decode queue to capacity with prior frames 101..=108 so the drained
        // batch [P(1), P(2), I(3)] triggers overflow on P(1).
        let queue = DecodeQueue::new();
        for fid in 101..=(100 + u32::try_from(MAX_DECODE_QUEUE_FRAMES).unwrap()) {
            let admission = queue.push_frame(decode_job(fid, false));
            assert!(!admission.overflow);
        }

        let batch = vec![
            decode_job(1, false).encoded, // P(1): overflows queue -> mark_decode_error
            decode_job(2, false).encoded, // P(2): must be suppressed, never pushed to queue
            decode_job(3, true).encoded,  // I(3): independent IDR -> clears latch and queues
        ];

        let mut reassembler = FrameReassembler::default();
        let host = DropRecorder::default();
        let telemetry = TelemetryHub::in_memory();
        let mut flight_prod = telemetry.create_producer();
        let mut last_probe_ts_us = 0u64;
        let mut last_probe_rx_us = 0u64;

        submit_ready_frames_to_decode_queue(
            batch,
            &queue,
            &mut reassembler,
            &host,
            &telemetry,
            &mut flight_prod,
            &mut last_probe_ts_us,
            &mut last_probe_rx_us,
            None,
            1,
        );

        assert!(
            !reassembler.needs_keyframe(),
            "recovery IDR I(3) must leave reassembler ready without requesting another IDR"
        );
        {
            let state = queue.state.lock().unwrap();
            let queued_ids: Vec<u32> = state.frames.iter().map(|j| j.encoded.frame_id).collect();
            assert_eq!(
                queued_ids,
                vec![3],
                "P(2) must be suppressed after P(1) overflow while independent I(3) is queued"
            );
            assert!(state.frames[0].encoded.is_keyframe);
            let removed = pending_removals(&state);
            assert!(removed.contains(&1));
            assert!(removed.contains(&2));
            assert!(!removed.contains(&3));
        }

        // Subsequent dependent P(4) after the recovery IDR must survive and not be suppressed.
        submit_ready_frames_to_decode_queue(
            vec![decode_job(4, false).encoded],
            &queue,
            &mut reassembler,
            &host,
            &telemetry,
            &mut flight_prod,
            &mut last_probe_ts_us,
            &mut last_probe_rx_us,
            None,
            1,
        );
        let state = queue.state.lock().unwrap();
        let queued_ids: Vec<u32> = state.frames.iter().map(|j| j.encoded.frame_id).collect();
        assert_eq!(
            queued_ids,
            vec![3, 4],
            "dependent P(4) after recovery IDR I(3) must survive"
        );

        let drops = host.drops.lock().unwrap();
        assert!(
            drops
                .iter()
                .any(|&(stage, fid)| stage == "viewer_keyframe_wait_suppressed" && fid == Some(2)),
            "suppressed P(2) must emit viewer_keyframe_wait_suppressed drop event"
        );
        assert!(
            !drops.iter().any(|&(_, fid)| fid == Some(4)),
            "P(4) after recovery IDR must not be suppressed"
        );
    }

    /// D-009: a full recovery batch (`1` IDR + `REASSEMBLER_MAX_IN_FLIGHT_FRAMES - 1` buffered
    /// dependent P-frames) must fit in the decode queue without overflowing and re-requesting IDR.
    #[test]
    fn d009_short_burst_below_cap_is_absorbed_without_overflow() {
        assert_eq!(MAX_DECODE_QUEUE_FRAMES, REASSEMBLER_MAX_IN_FLIGHT_FRAMES);
        assert_eq!(MAX_DECODE_QUEUE_FRAMES, 10);
        let queue = DecodeQueue::new();
        for offset in 0..REASSEMBLER_MAX_IN_FLIGHT_FRAMES {
            let fid = u32::try_from(offset + 1).unwrap();
            let admission = queue.push_frame(decode_job(fid, offset == 0));
            assert!(
                !admission.overflow,
                "frame {fid} must queue without overflow"
            );
            assert!(admission.dropped.is_empty());
        }
        assert_eq!(
            queue.state.lock().unwrap().frames.len(),
            REASSEMBLER_MAX_IN_FLIGHT_FRAMES
        );
    }

    #[test]
    fn idr_preserves_warmup_for_ready_handshake() {
        let queue = DecodeQueue::new();
        queue.push_frame(decode_job(0, true));
        queue.push_frame(decode_job(1, true));
        queue.push_frame(decode_job(2, false));
        let admission = queue.push_frame(decode_job(3, true));
        assert_eq!(admission.dropped, [(101, 1), (102, 2)]);
        let state = queue.state.lock().unwrap();
        assert_eq!(state.frames.len(), 2);
        assert_eq!(state.frames[0].encoded.frame_id, 0);
        assert_eq!(state.frames[1].encoded.frame_id, 3);
    }

    #[test]
    fn recovery_edge_sends_without_tick_then_respects_retry_spacing() {
        let prompt = Some(PROMPT_VACK_MIN_INTERVAL_US);
        for scheduled in [None, prompt, Some(45_000)] {
            assert_eq!(vack_interval_us(false, true, scheduled), Some(0));
            assert_eq!(vack_interval_us(true, true, scheduled), scheduled);
            assert_eq!(vack_interval_us(false, false, scheduled), scheduled);
        }
        assert_eq!(vack_interval_us(true, false, None), None);
    }

    fn lan(addr: &str) -> CandidateAddr {
        CandidateAddr {
            addr: addr.parse().expect("addr"),
            kind: CandidateKind::DirectLan,
        }
    }

    #[tokio::test]
    async fn establish_legs_fails_closed_on_retired_cert_v1_pin_scheme() {
        for direction in [
            ScreenDialDirection::ViewerDialsHost,
            ScreenDialDirection::HostDialsViewer,
        ] {
            let (transport, advert) =
                PinnedViewerTransport::bind_for_direction(LOOPBACK, direction).expect("bind");
            let grant = ViewerSessionGrant {
                session_id: "scr-cert-v1".into(),
                host_label: "unit-host".into(),
                host_node_id: advert.control_node_id.to_hex(),
                host_media_node_id: Some(advert.media_node_id.to_hex()),
                pin_scheme: PinScheme::CertDerSha256V1,
                direction,
                permissions: ScreenPermission::ViewOnly,
                control_candidates: vec![lan("127.0.0.1:41000")],
                media_candidates: vec![lan("127.0.0.1:41001")],
                session_binding_token: "ab".repeat(16),
                expires_at_unix_s: 0,
                carrier_tier: None,
                iroh: None,
                relay: None,
                negotiated_chroma: None,
            };
            let cfg = PinnedViewerConfig::from_grant(&grant, transport).expect("grant shape ok");
            let Err(err) = establish_legs(&cfg).await else {
                panic!("{direction:?}: cert-v1 must not establish legs");
            };
            assert!(
                err.contains("cert-v1") && err.contains("spki-v2"),
                "{direction:?}: {err}"
            );
            cfg.transport.close();
        }
    }

    #[test]
    fn viewer_key_tracker_emits_periodic_while_held_and_immediate_on_release() {
        use plugged_in_protocol::hid::{KEY_A, KEY_B};

        let mut tracker = ViewerKeyTracker::default();
        assert_eq!(tracker.periodic_snapshot(), None);

        // Press KEY_A (seq 1): no immediate snapshot, periodic snapshot now active with KEY_A.
        let down = InputEvent::new(1, 10, InputKind::KeyDown, u16::from(KEY_A), 1, 0);
        assert_eq!(
            tracker.record_event(&down),
            DiscreteRecordOutcome::Accepted(None)
        );
        let periodic = tracker
            .periodic_snapshot()
            .expect("periodic snapshot active while KEY_A held");
        assert_eq!(periodic.seq, 1);
        assert!(periodic.held_keys.contains(KEY_A));
        assert_eq!(periodic.held_buttons, 0);

        // Press mouse button 1 (seq 2): periodic snapshot includes both KEY_A and button 1.
        let btn_down = InputEvent::new(2, 20, InputKind::MouseButton, 1, 1, 0);
        assert_eq!(
            tracker.record_event(&btn_down),
            DiscreteRecordOutcome::Accepted(None)
        );
        let periodic2 = tracker.periodic_snapshot().expect("periodic snapshot");
        assert_eq!(periodic2.seq, 2);
        assert!(periodic2.held_keys.contains(KEY_A));
        assert_eq!(periodic2.held_buttons, 0b10);

        // Release KEY_A (seq 3): immediate snapshot emitted with KEY_A cleared and button 1 held.
        let up = InputEvent::new(3, 30, InputKind::KeyUp, u16::from(KEY_A), 0, 0);
        let DiscreteRecordOutcome::Accepted(Some(after_key_up)) = tracker.record_event(&up) else {
            panic!("KeyUp must emit immediate PIKS snapshot");
        };
        assert_eq!(after_key_up.seq, 3);
        assert!(!after_key_up.held_keys.contains(KEY_A));
        assert_eq!(after_key_up.held_buttons, 0b10);

        // Release mouse button 1 (seq 4): immediate empty snapshot + 6 bounded empty tail ticks.
        let btn_up = InputEvent::new(4, 40, InputKind::MouseButton, 1, 0, 0);
        let DiscreteRecordOutcome::Accepted(Some(after_btn_up)) = tracker.record_event(&btn_up)
        else {
            panic!("ButtonUp must emit immediate PIKS snapshot");
        };
        assert_eq!(after_btn_up.seq, 4);
        assert!(!after_btn_up.has_held_inputs());
        for tick in 0..PINNED_EMPTY_SNAPSHOT_TAIL_TICKS {
            let tail = tracker
                .periodic_snapshot()
                .unwrap_or_else(|| panic!("expected empty PIKS tail tick {tick}"));
            assert_eq!(tail.seq, 4);
            assert!(!tail.has_held_inputs());
        }
        assert_eq!(
            tracker.periodic_snapshot(),
            None,
            "empty PIKS tail must stop after bounded window"
        );

        // Press KEY_A (seq 5) then unsequenced ReleaseAll (seq 0): keeps last_seq at 5 so
        // genuine caller KeyDown(6) is NOT rejected, emits empty PIKS(5) + 6 empty tail ticks.
        let down2 = InputEvent::new(5, 50, InputKind::KeyDown, u16::from(KEY_A), 1, 0);
        assert_eq!(
            tracker.record_event(&down2),
            DiscreteRecordOutcome::Accepted(None)
        );
        let after_release_all = tracker
            .record_release_all()
            .expect("ReleaseAll after sequenced press must emit immediate PIKS snapshot");
        assert_eq!(after_release_all.seq, 5);
        assert!(!after_release_all.has_held_inputs());
        for tick in 0..PINNED_EMPTY_SNAPSHOT_TAIL_TICKS {
            let tail = tracker
                .periodic_snapshot()
                .unwrap_or_else(|| panic!("expected ReleaseAll empty tail tick {tick}"));
            assert_eq!(tail.seq, 5);
            assert!(!tail.has_held_inputs());
        }
        assert_eq!(tracker.periodic_snapshot(), None);

        // Next genuine caller event KeyDown(6, KEY_A) MUST be accepted cleanly.
        let next_down = InputEvent::new(6, 60, InputKind::KeyDown, u16::from(KEY_A), 1, 0);
        assert_eq!(
            tracker.record_event(&next_down),
            DiscreteRecordOutcome::Accepted(None),
            "unsequenced ReleaseAll must not consume caller sequence 6"
        );
        assert!(tracker.held_keys.contains(KEY_A));

        // Cross-key concurrency: A-down(1), B-down(3), then A-up(2) MUST accept A-up(2)!
        let mut cross = ViewerKeyTracker::default();
        let a_down_1 = InputEvent::new(1, 10, InputKind::KeyDown, u16::from(KEY_A), 1, 0);
        let b_down_3 = InputEvent::new(3, 30, InputKind::KeyDown, u16::from(KEY_B), 1, 0);
        let a_up_2 = InputEvent::new(2, 20, InputKind::KeyUp, u16::from(KEY_A), 0, 0);
        assert_eq!(
            cross.record_event(&a_down_1),
            DiscreteRecordOutcome::Accepted(None)
        );
        assert_eq!(
            cross.record_event(&b_down_3),
            DiscreteRecordOutcome::Accepted(None)
        );
        let DiscreteRecordOutcome::Accepted(Some(after_a_up)) = cross.record_event(&a_up_2) else {
            panic!("concurrent A-up(2) after B-down(3) must be accepted");
        };
        assert!(!cross.held_keys.contains(KEY_A));
        assert!(cross.held_keys.contains(KEY_B));
        assert_eq!(after_a_up.seq, 3);
        assert!(!after_a_up.held_keys.contains(KEY_A));
        assert!(after_a_up.held_keys.contains(KEY_B));
    }

    #[tokio::test]
    async fn viewer_serialized_discrete_sender_rejects_stale_down1_after_up2() {
        use plugged_in_protocol::hid::KEY_A;
        use plugged_in_transport::{NetProfile, SimSession};

        let tele = Arc::new(TelemetryHub::in_memory());
        let direct = Arc::new(DirectInputState::new(&tele));
        direct.active.store(true, Ordering::Release);
        let (viewer_sim, host_sim) = SimSession::pair(NetProfile::LAN_CLEAN, 0xF06_B004);

        let down_1 = InputEvent::new(1, 10, InputKind::KeyDown, u16::from(KEY_A), 1, 0);
        let up_2 = InputEvent::new(2, 20, InputKind::KeyUp, u16::from(KEY_A), 0, 0);

        // Reproduce concurrent Sender A (`Down(1)`) paused before entering the tracker while
        // Sender B (`Up(2)`) completes first, then Sender A resumes with `Down(1)`.
        let d_b = Arc::clone(&direct);
        let sim_b = viewer_sim.clone();
        let b_accepted = std::thread::spawn(move || d_b.send_input_on(&sim_b, &up_2))
            .join()
            .expect("sender B join");
        assert!(b_accepted, "newer Up(2) must be accepted and transmitted");

        let d_a = Arc::clone(&direct);
        let sim_a = viewer_sim.clone();
        let a_accepted = std::thread::spawn(move || d_a.send_input_on(&sim_a, &down_1))
            .join()
            .expect("sender A join");
        assert!(
            !a_accepted,
            "stale Down(1) arriving after Up(2) must be rejected without mutating tracker"
        );

        // Verify the tracker has 0 held keys and the periodic heartbeat emits empty PIKS(2),
        // never a resurrected {KEY_A} hold.
        {
            let guard = direct.key_tracker.lock().expect("tracker lock");
            assert!(guard.held_keys.is_empty());
            assert_eq!(guard.held_buttons, 0);
            assert_eq!(guard.last_seq, 2);
        }
        let heartbeat = direct
            .send_periodic_snapshot_on(&viewer_sim)
            .expect("empty tail heartbeat active after Up(2)");
        assert_eq!(heartbeat.seq, 2);
        assert!(!heartbeat.has_held_inputs());

        // Drain all datagrams sent on `viewer_sim`: ONLY Up(2) (2 copies) + empty PIKS(2)
        // (2 immediate + 1 periodic) = 5 datagrams, NEVER Down(1)!
        let mut received = Vec::new();
        while let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(20), host_sim.recv_raw_datagram()).await
        {
            received.push(d);
        }
        assert_eq!(received.len(), 5);
        for d in &received {
            if d.len() == super::super::PINNED_INPUT_WIRE_LEN && d[0..4] == super::super::MAGIC_PIIN
            {
                let ev = InputEvent::decode(&d[4..]).expect("decode PIIN");
                assert_eq!(ev.kind, InputKind::KeyUp);
                assert_eq!(ev.seq, 2);
            } else {
                let snap = KeyStateSnapshot::decode_datagram(d).expect("decode PIKS");
                assert_eq!(snap.seq, 2);
                assert!(!snap.has_held_inputs());
            }
        }
    }

    /// F-13 Bug 10: a racing `KeyDown` (even one that passed the pre-lock `active == true` check
    /// before final release) can NEVER emit after `deactivate_and_release_all_on`.
    #[tokio::test]
    async fn f13_racing_key_down_never_emits_after_final_release() {
        use plugged_in_protocol::hid::{KEY_A, KEY_B};
        use plugged_in_transport::{NetProfile, SimSession};

        let tele = Arc::new(TelemetryHub::in_memory());
        let direct = Arc::new(DirectInputState::new(&tele));
        direct.active.store(true, Ordering::Release);
        let (viewer_sim, host_sim) = SimSession::pair(NetProfile::LAN_CLEAN, 0xF13_B010);

        let initial_down = InputEvent::new(1, 10, InputKind::KeyDown, u16::from(KEY_A), 1, 0);
        assert!(direct.send_input_on(&viewer_sim, &initial_down));

        // Deterministic interleaving: hold `key_tracker` on a helper thread that performs final
        // deactivation + ReleaseAll, while a racing sender is already inside `send_input_on`
        // waiting on `key_tracker` after observing `active == true`.
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let (release_done_tx, release_done_rx) = std::sync::mpsc::channel::<()>();

        let d_rel = Arc::clone(&direct);
        let sim_rel = viewer_sim.clone();
        let b_rel = Arc::clone(&barrier);
        let releaser = std::thread::spawn(move || {
            let guard = d_rel
                .key_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b_rel.wait();
            // Give the racing sender time to block on `key_tracker.lock()`.
            std::thread::sleep(Duration::from_millis(20));
            drop(guard);
            d_rel.deactivate_and_release_all_on(&sim_rel);
            let _ = release_done_tx.send(());
        });

        let d_race = Arc::clone(&direct);
        let sim_race = viewer_sim.clone();
        let b_race = Arc::clone(&barrier);
        let racer = std::thread::spawn(move || {
            b_race.wait();
            let mut sent_after_inactive = 0usize;
            for seq in 2..=20u64 {
                let ev = InputEvent::new(seq, 20 + seq, InputKind::KeyDown, u16::from(KEY_B), 1, 0);
                if d_race.send_input_on(&sim_race, &ev) && !d_race.active.load(Ordering::Acquire) {
                    sent_after_inactive += 1;
                }
            }
            sent_after_inactive
        });

        releaser.join().expect("releaser join");
        release_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("release done");
        let _ = racer.join().expect("racer join");

        // Any direct send after deactivation must be rejected cleanly.
        let late_down = InputEvent::new(99, 999, InputKind::KeyDown, u16::from(KEY_B), 1, 0);
        assert!(!direct.send_input_on(&viewer_sim, &late_down));
        assert!(direct.send_periodic_snapshot_on(&viewer_sim).is_none());

        // Inspect exact wire order: once the final `ReleaseAll` burst appears, ZERO `KeyDown`
        // datagrams may follow it.
        let mut received = Vec::new();
        while let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(30), host_sim.recv_raw_datagram()).await
        {
            received.push(d);
        }
        let mut saw_release_all = false;
        let mut key_downs_after_release = 0usize;
        for d in &received {
            if d.len() == super::super::PINNED_INPUT_WIRE_LEN && d[0..4] == super::super::MAGIC_PIIN
            {
                let ev = InputEvent::decode(&d[4..]).expect("decode PIIN");
                match ev.kind {
                    InputKind::ReleaseAll => saw_release_all = true,
                    InputKind::KeyDown if saw_release_all => key_downs_after_release += 1,
                    _ => {}
                }
            }
        }
        assert!(saw_release_all, "final ReleaseAll must appear on the wire");
        assert_eq!(
            key_downs_after_release, 0,
            "ZERO KeyDown datagrams may appear after final ReleaseAll"
        );
    }

    /// F-13 Bug 11: `try_deactivate_and_release_all_bounded` must return promptly when
    /// `key_tracker` is contended (even with live legs published) and must still mark
    /// `active = false` immediately.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f13_try_deactivate_and_release_bounded_does_not_hang_on_contended_key_tracker() {
        let endpoint =
            || QuicPeer::bind(SocketAddr::new(LOOPBACK, 0), PathKind::DirectLan).expect("bind");
        let server = endpoint();
        let client = endpoint();
        let addr = server.local_addr().expect("server addr");
        let (accepted, connected) = tokio::join!(
            server.accept(),
            client.connect_with_role(addr, PathKind::DirectLan, SessionRole::Input)
        );
        let _other = accepted.expect("accept").expect("peer");
        let session = connected.expect("connect");

        let tele = Arc::new(TelemetryHub::in_memory());
        let direct = Arc::new(DirectInputState::new(&tele));
        direct.publish_legs(LegSession::from(session.clone()), LegSession::from(session));

        // Hold `key_tracker` on a background thread while calling bounded deactivation.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (unlock_tx, unlock_rx) = std::sync::mpsc::channel::<()>();
        let d_hold = Arc::clone(&direct);
        let holder = std::thread::spawn(move || {
            let _guard = d_hold.key_tracker.lock().expect("lock key_tracker");
            let _ = locked_tx.send(());
            let _ = unlock_rx.recv_timeout(Duration::from_secs(5));
        });
        locked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder acquired lock");

        let d_call = Arc::clone(&direct);
        let (released, elapsed) = tokio::task::spawn_blocking(move || {
            let start = Instant::now();
            let released = d_call.try_deactivate_and_release_all_bounded(Duration::from_millis(40));
            (released, start.elapsed())
        })
        .await
        .expect("spawn_blocking");
        assert!(
            !released,
            "contended key_tracker must time out cleanly rather than hanging"
        );
        assert!(
            elapsed >= Duration::from_millis(30) && elapsed < Duration::from_millis(250),
            "bounded deactivate duration out of range: {elapsed:?}"
        );
        assert!(
            !direct.active.load(Ordering::Acquire),
            "active must flip false immediately even when key_tracker is contended"
        );
        assert!(direct.deactivated.load(Ordering::Acquire));

        let _ = unlock_tx.send(());
        holder.join().expect("holder join");
        server.close();
        client.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_input_skips_mouse_abs_flight_recording_without_trace_writer() {
        use plugged_in_protocol::hid::KEY_A;

        let endpoint =
            || QuicPeer::bind(SocketAddr::new(LOOPBACK, 0), PathKind::DirectLan).expect("bind");
        let server = endpoint();
        let client = endpoint();
        let addr = server.local_addr().expect("server addr");
        let (accepted, connected) = tokio::join!(
            server.accept(),
            client.connect_with_role(addr, PathKind::DirectLan, SessionRole::Input)
        );
        let _other = accepted.expect("accept").expect("peer");
        let session = connected.expect("connect");

        // 1. In-memory hub (no JSONL writer): MouseAbs skips flight ring + clock + upgrade,
        //    while discrete KeyDown is still recorded into the always-on flight ring.
        let tele_no_writer = Arc::new(TelemetryHub::in_memory());
        let direct = DirectInputState::new(&tele_no_writer);
        direct.publish_legs(
            LegSession::from(session.clone()),
            LegSession::from(session.clone()),
        );
        assert!(!direct.telemetry_has_writer);
        let move_ev = InputEvent::new(10, 100, InputKind::MouseAbs, 0, 1000, 2000);
        let key_ev = InputEvent::new(11, 110, InputKind::KeyDown, u16::from(KEY_A), 1, 0);
        assert_eq!(direct.try_send_input(&move_ev), TrySendOutcome::Handled);
        assert_eq!(direct.try_send_input(&key_ev), TrySendOutcome::Handled);

        let events = tele_no_writer.flight_recorder().to_trace_events("test");
        let seqs: Vec<(u64, String)> = events
            .iter()
            .filter_map(|e| match &e.event {
                telemetry::TraceEventKind::InputTrace { seq, kind, .. } => {
                    Some((*seq, kind.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(seqs, vec![(11, "KeyDown".to_owned())]);

        // 2. Hub with trace writer: both MouseAbs and KeyDown are recorded identically.
        let trace_path = std::env::temp_dir().join(format!(
            "plugged-in-viewer-input-fast-path-{}-{}.jsonl",
            std::process::id(),
            now_monotonic_us()
        ));
        let tele_with_writer =
            Arc::new(TelemetryHub::with_trace_out(&trace_path).expect("trace writer"));
        let direct_traced = DirectInputState::new(&tele_with_writer);
        direct_traced.publish_legs(LegSession::from(session.clone()), LegSession::from(session));
        assert!(direct_traced.telemetry_has_writer);
        assert_eq!(
            direct_traced.try_send_input(&move_ev),
            TrySendOutcome::Handled
        );
        assert_eq!(
            direct_traced.try_send_input(&key_ev),
            TrySendOutcome::Handled
        );

        let traced_events = tele_with_writer.flight_recorder().to_trace_events("test");
        let traced_seqs: Vec<(u64, String)> = traced_events
            .iter()
            .filter_map(|e| match &e.event {
                telemetry::TraceEventKind::InputTrace { seq, kind, .. } => {
                    Some((*seq, kind.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            traced_seqs,
            vec![(10, "MouseAbs".to_owned()), (11, "KeyDown".to_owned())]
        );

        drop(tele_with_writer);
        let _ = std::fs::remove_file(&trace_path);
        server.close();
        client.close();
    }

    #[tokio::test]
    async fn pinned_viewer_handle_exposes_live_audio_telemetry_snapshot() {
        use crate::audio::AudioSink as _;
        use plugged_in_media::audio::{AudioPlaybackTelemetry, Codec, DeviceClockStats, Track};

        struct StubTelemetrySink {
            packets: std::sync::atomic::AtomicU64,
        }
        impl crate::audio::AudioSink for StubTelemetrySink {
            fn failed(&self) -> bool {
                false
            }
            fn packet(&self, _bytes: &[u8]) {
                self.packets.fetch_add(1, Ordering::Relaxed);
            }
            fn mute(&self, _muted: bool) {}
            fn stop(&self) {}
            fn telemetry(&self) -> Option<AudioPlaybackTelemetry> {
                Some(AudioPlaybackTelemetry {
                    packets_received: self.packets.load(Ordering::Relaxed),
                    device: DeviceClockStats {
                        consumed_frames: 960,
                        ..DeviceClockStats::default()
                    },
                    ..AudioPlaybackTelemetry::default()
                })
            }
        }

        let sink = Arc::new(StubTelemetrySink {
            packets: std::sync::atomic::AtomicU64::new(7),
        });
        let playback = crate::audio::AudioPlayback::new(
            Track {
                generation: std::num::NonZeroU64::new(42).expect("nonzero"),
                codec: Codec::Opus,
            },
            Arc::clone(&sink) as Arc<dyn crate::audio::AudioSink>,
        );
        let control_peer = QuicPeer::bind_client_only(
            SocketAddr::new(LOOPBACK, 0),
            plugged_in_platform::TrafficClass::InteractiveVoice,
            plugged_in_platform::BufferProfile::Input,
        )
        .expect("bind control");
        let media_peer = QuicPeer::bind_client_only(
            SocketAddr::new(LOOPBACK, 0),
            plugged_in_platform::TrafficClass::InteractiveVideo,
            plugged_in_platform::BufferProfile::Media,
        )
        .expect("bind media");
        let transport = PinnedViewerTransport::Dial {
            control_peer,
            media_peer,
        };
        let cfg = PinnedViewerConfig {
            session_id: "telemetry-live-test".into(),
            pin_scheme: plugged_in_protocol::PinScheme::SpkiDerSha256V2,
            direction: ScreenDialDirection::ViewerDialsHost,
            transport,
            expected_host_control: NodeId::from_hex(&"1".repeat(64)).expect("ctrl pin"),
            expected_host_media: NodeId::from_hex(&"2".repeat(64)).expect("media pin"),
            control_candidates: Vec::new(),
            media_candidates: Vec::new(),
            session_binding_token: "a".repeat(32),
            permissions: ScreenPermission::ViewOnly,
            decoder_factory: None,
            recovery: None,
            telemetry: None,
            power: None,
            network: None,
            bulk_expected_bytes: 0,
            bulk_stats: None,
            relay_clamp: None,
            iroh: None,
            expires_at_unix_s: 0,
            pixel_format: None,
            portal_tap: None,
            portal_receiver: None,
            static_tile_receiver: None,
            gdr_loss_recovery: false,
        };
        struct NullHost;
        impl ScreenShareHost for NullHost {
            fn on_video_frame(
                &self,
                _frame: &plugged_in_media::VideoFrame,
                _is_warmup: bool,
            ) -> crate::FramePresentation {
                crate::FramePresentation::default()
            }
        }

        let handle = spawn_viewer(cfg, Arc::new(NullHost), Some(playback), None, None);
        let snap1 = handle
            .audio_telemetry()
            .expect("live viewer handle exposes audio telemetry");
        assert_eq!(snap1.packets_received, 7);
        assert_eq!(snap1.device.consumed_frames, 960);

        sink.packet(&[1, 2, 3]);
        let snap2 = handle.audio_telemetry().expect("updated snapshot");
        assert_eq!(snap2.packets_received, 8);
        drop(handle);
    }

    #[tokio::test]
    async fn dual_leg_mirror_gates_overlap_and_disjoint_nics() {
        let bind = SocketAddr::from(([127, 0, 0, 1], 0));
        let client =
            QuicPeer::bind_client_only(bind, TrafficClass::InteractiveVoice, BufferProfile::Input)
                .expect("client peer");
        let server = QuicPeer::bind_mutual_pinned(
            bind,
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            client.node_id(),
        )
        .expect("server peer");
        let addr = server.local_addr().expect("server addr");
        let (accepted, dialled) = tokio::try_join!(
            server.accept(),
            client.connect_pinned_with_role(
                addr,
                PathKind::DirectLan,
                SessionRole::Input,
                server.node_id()
            ),
        )
        .expect("connect");
        let accepted = accepted.expect("accepted session");
        let mirror_leg = LegSession::from(dialled);
        let now = now_monotonic_us();

        // Active overlap window mirrors even on a single radio.
        let active_overlap = DualLegMirror {
            control: mirror_leg.clone(),
            overlap_until_us: Some(now + 500_000),
            primary_if: Some("en0".into()),
            secondary_if: Some("en0".into()),
        };
        assert!(active_overlap.should_mirror(now));
        assert!(!active_overlap.should_mirror(now + 500_000));

        // Disjoint physical interfaces continue mirroring after the overlap window.
        let disjoint = DualLegMirror {
            control: mirror_leg.clone(),
            overlap_until_us: Some(now.saturating_sub(1)),
            primary_if: Some("bridge0".into()),
            secondary_if: Some("en0".into()),
        };
        assert!(disjoint.should_mirror(now));

        // Closed mirror leg never attempts mirroring.
        mirror_leg.close_with_reason(APP_CLOSE_SUPERSEDED, b"done");
        assert!(!disjoint.should_mirror(now));
        drop(accepted);
        client.close();
        server.close();
    }

    #[test]
    fn lan_media_summary_handles_thunderbolt_and_wildcard_sockets() {
        let iface = |name: &str, ip: &str| InterfaceAddr {
            if_name: name.into(),
            if_index: 1,
            ip: ip.parse().unwrap(),
            is_up: true,
            is_running: true,
            is_loopback: false,
            is_point_to_point: false,
            is_tunnel_or_virtual: false,
        };
        let wifi = iface("wlp2s0", "192.168.1.20");
        let tb = iface("thunderbolt0", "169.254.10.2");

        // Exact Wi-Fi match reports Wifi active and Thunderbolt best available.
        let (active_if, active_media, best) =
            lan_media_summary(&[wifi.clone(), tb.clone()], "192.168.1.20".parse().unwrap());
        assert_eq!(active_if.as_deref(), Some("wlp2s0"));
        assert_eq!(active_media, InterfaceMediaKind::Wifi);
        assert_eq!(best, Some(InterfaceMediaKind::Thunderbolt));

        // Wildcard 0.0.0.0 defaults active_media to best so it never spurs upgrades.
        let (active_if, active_media, best) =
            lan_media_summary(&[wifi, tb], "0.0.0.0".parse().unwrap());
        assert_eq!(active_if, None);
        assert_eq!(active_media, InterfaceMediaKind::Thunderbolt);
        assert_eq!(best, Some(InterfaceMediaKind::Thunderbolt));
    }

    #[tokio::test]
    async fn shadow_upgrade_state_paces_tailscale_and_thunderbolt_without_spamming() {
        use std::sync::atomic::AtomicUsize;

        struct CountingProvider {
            calls: AtomicUsize,
        }

        impl crate::ReplacementPairProvider for CountingProvider {
            fn establish_replacement(
                &self,
                req: ReplacementPairRequest,
            ) -> crate::ReplacementFuture<'_> {
                assert_eq!(req.failure_kind, LegFailureKind::ProactiveUpgrade);
                self.calls.fetch_add(1, Ordering::AcqRel);
                Box::pin(std::future::ready(Err(RecoveryError::Transient(
                    "direct unreachable".into(),
                ))))
            }
        }

        let provider = Arc::new(CountingProvider {
            calls: AtomicUsize::new(0),
        });
        let config = crate::SessionRecoveryConfig::new("upgrade-pace".into(), 1, provider.clone());

        let t0 = 1_000_000u64;
        let mut state = ShadowUpgradeState {
            scheduler: ProactiveUpgradeScheduler::default(),
            in_flight: None,
            retired_overlap: None,
            active_if_name: Some("wlp2s0".into()),
            active_media: InterfaceMediaKind::Wifi,
            best_available_media: Some(InterfaceMediaKind::Wifi),
        };
        // Simulate Tailscale fallback recorded at t0.
        state.scheduler.set_in_flight(true, t0);
        state.scheduler.set_in_flight(false, t0);

        // No probe before 15 s interval.
        assert!(!state.maybe_start_probe(&config, 2, PathKind::Tailscale, true, t0 + 5_000_000));
        assert_eq!(provider.calls.load(Ordering::Acquire), 0);

        // Fires once after 15 s interval, and blocks concurrent probes while in flight.
        assert!(state.maybe_start_probe(&config, 2, PathKind::Tailscale, true, t0 + 15_000_000));
        assert!(!state.maybe_start_probe(&config, 2, PathKind::Tailscale, true, t0 + 15_100_000));
        let res = state.in_flight.take().unwrap().await;
        assert!(res.is_err());
        state.scheduler.set_in_flight(false, t0 + 15_100_000);
        assert_eq!(provider.calls.load(Ordering::Acquire), 1);

        // Stays backed off after failed probe.
        assert!(!state.maybe_start_probe(&config, 2, PathKind::Tailscale, true, t0 + 20_000_000));

        // No probe on DirectLan when no better medium exists.
        assert!(!state.maybe_start_probe(&config, 2, PathKind::DirectLan, true, t0 + 40_000_000));

        // Network change exposing Thunderbolt triggers only after 75 ms debounce.
        state.best_available_media = Some(InterfaceMediaKind::Thunderbolt);
        state.scheduler.on_network_change(t0 + 40_000_000);
        assert!(!state.maybe_start_probe(&config, 2, PathKind::DirectLan, true, t0 + 40_050_000));
        assert!(state.maybe_start_probe(&config, 2, PathKind::DirectLan, true, t0 + 40_080_000));
        let _ = state.in_flight.take().unwrap().await;
        state.scheduler.set_in_flight(false, t0 + 40_090_000);
        assert_eq!(provider.calls.load(Ordering::Acquire), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn r2_five_lazy_mounts_do_not_exhaust_four_transfer_slots_and_revoked_mount_reaps() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("pi-r2-5lazy-{}-{nanos}", std::process::id()));
        let stage_dir = root.join("stage");
        let mount_root = root.join("mounts");
        fs::create_dir_all(&stage_dir).unwrap();
        fs::create_dir_all(&mount_root).unwrap();
        let sample = root.join("sample.bin");
        fs::write(&sample, b"lazy-slot-test-payload").unwrap();

        let (viewer_transport, advert) = PinnedViewerTransport::bind_for_direction(
            "127.0.0.1".parse().unwrap(),
            ScreenDialDirection::ViewerDialsHost,
        )
        .unwrap();
        let host_ctrl = QuicPeer::bind_mutual_pinned(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            advert.control_node_id,
        )
        .unwrap();
        let host_media = QuicPeer::bind_mutual_pinned(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            advert.media_node_id,
        )
        .unwrap();
        let host_ctrl_addr = host_ctrl.local_addr().unwrap();
        let host_media_addr = host_media.local_addr().unwrap();
        let host_ctrl_id = host_ctrl.node_id();
        let host_media_id = host_media.node_id();
        let session_id = "r2-five-lazy".to_string();
        let token = "0123456789abcdef".repeat(2);

        let slot = Arc::new(
            crate::binding::SingleUseBindSlot::new(&session_id, &token).expect("bind slot"),
        );
        let stats = Arc::new(crate::pinned::PinnedHostStats::new());
        let clamp = Arc::new(crate::relay_clamp::RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

        let mgr = Arc::new(crate::pifs_service::HostPifsManager::new(
            crate::pifs_service::HostPifsManagerConfig {
                staging_root: stage_dir.clone(),
                mount_root: mount_root.clone(),
                max_quota_bytes: 16 * 1024 * 1024,
                mode_pref: plugged_in_protocol::TransferMode::LazyMount,
                publish_to_clipboard: false,
                rpc_timeout: crate::pifs_service::PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: None,
            },
            Arc::clone(&stats),
        ));
        let use_real_mount = plugged_in_platform::host_supports_lazy_mount();
        let host_cfg = if use_real_mount {
            mgr.host_pifs_config(true, false)
        } else {
            let remote_fs_list: Arc<
                std::sync::Mutex<Vec<Arc<crate::pifs_service::PifsRemoteLazyFs>>>,
            > = Arc::new(std::sync::Mutex::new(Vec::new()));
            let list_cb = Arc::clone(&remote_fs_list);
            let stats_cb = Arc::clone(&stats);
            crate::pifs_service::HostPifsConfig {
                staging_root: stage_dir.clone(),
                max_quota_bytes: 16 * 1024 * 1024,
                mode_pref: plugged_in_protocol::TransferMode::LazyMount,
                allow_input: true,
                relay_in_use: false,
                rpc_timeout: crate::pifs_service::PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: None,
                on_drop: Some(Arc::new(move |outcome| {
                    if let crate::pifs_service::IncomingPifsOutcome::Lazy { fs, .. } = outcome {
                        let guard =
                            crate::pifs_service::ActiveLazyMountGuard::new(Arc::clone(&stats_cb));
                        list_cb.lock().unwrap().push(Arc::clone(&fs));
                        tokio::spawn(async move {
                            fs.wait_revoked().await;
                            drop(guard);
                        });
                    }
                })),
            }
        };

        let host_stats = Arc::clone(&stats);
        let host_task = tokio::spawn(async move {
            let (c, m) = tokio::try_join!(
                crate::pinned::accept_pinned_leg(
                    &host_ctrl,
                    crate::binding::BindLegRole::Control,
                    Arc::clone(&slot),
                    Duration::from_secs(5),
                ),
                crate::pinned::accept_pinned_leg(
                    &host_media,
                    crate::binding::BindLegRole::Media,
                    Arc::clone(&slot),
                    Duration::from_secs(5),
                ),
            )
            .expect("host accept both legs");
            let acceptor = tokio::spawn(crate::pifs_service::run_host_pifs_acceptor(
                c.clone(),
                true,
                clamp,
                host_cfg,
                host_stats,
                stop_rx.clone(),
            ));
            let mut rx = stop_rx;
            while !*rx.borrow_and_update() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
            let _ = acceptor.await;
            c.close();
            m.close();
        });

        let connected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let connected_host = Arc::clone(&connected);
        struct NullHost(Arc<std::sync::atomic::AtomicBool>);
        impl ScreenShareHost for NullHost {
            fn on_video_frame(
                &self,
                _frame: &plugged_in_media::VideoFrame,
                _is_warmup: bool,
            ) -> crate::FramePresentation {
                crate::FramePresentation::default()
            }

            fn on_peer_connected(&self, _peer_addr: SocketAddr) {
                self.0.store(true, std::sync::atomic::Ordering::Release);
            }
        }
        let viewer = spawn_pinned_viewer(
            PinnedViewerConfig {
                session_id,
                pin_scheme: plugged_in_protocol::PinScheme::SpkiDerSha256V2,
                direction: ScreenDialDirection::ViewerDialsHost,
                transport: viewer_transport,
                expected_host_control: host_ctrl_id,
                expected_host_media: host_media_id,
                control_candidates: vec![(host_ctrl_addr, PathKind::DirectLan)],
                media_candidates: vec![(host_media_addr, PathKind::DirectLan)],
                session_binding_token: token,
                permissions: ScreenPermission::Interactive,
                decoder_factory: None,
                recovery: None,
                telemetry: None,
                power: None,
                network: None,
                bulk_expected_bytes: 0,
                bulk_stats: None,
                relay_clamp: None,
                iroh: None,
                expires_at_unix_s: 0,
                pixel_format: None,
                portal_tap: None,
                portal_receiver: None,
                static_tile_receiver: None,
                gdr_loss_recovery: false,
            },
            Arc::new(NullHost(connected_host)),
        );
        viewer.set_pifs_capabilities(plugged_in_protocol::PifsCapabilities::eager_and_lazy());

        let deadline = Instant::now() + Duration::from_secs(5);
        while !connected.load(std::sync::atomic::Ordering::Acquire) {
            assert!(Instant::now() < deadline, "viewer failed to connect");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Send 5 lazy offers sequentially while keeping ALL 4 previous ones active.
        // Because `LazyMountActive` releases the 4-slot transfer permit immediately, the 5th
        // lazy offer MUST succeed!
        let mut handles = Vec::with_capacity(5);
        for i in 0..5 {
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let rx = viewer.send_file_drop(
                vec![sample.clone()],
                plugged_in_protocol::DropOrigin::CanvasDrop,
                None,
                16 * 1024 * 1024,
                true,
            );
            let outcome = tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .unwrap_or_else(|_| panic!("lazy offer {i} timed out"))
                .expect("drop outcome channel");
            match outcome {
                crate::pifs_service::ViewerFileDropOutcome::LazyMountActive { handle, .. } => {
                    handles.push(handle);
                }
                other => panic!("expected LazyMountActive for offer {i}, got {other:?}"),
            }
        }
        assert_eq!(handles.len(), 5);

        let mnt_deadline = Instant::now() + Duration::from_secs(5);
        while stats.active_lazy_mounts() < 5 {
            assert!(
                Instant::now() < mnt_deadline,
                "expected 5 active lazy mounts, got {}",
                stats.active_lazy_mounts()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(stats.active_lazy_mounts(), 5);

        // Revoke ONE mount mid-session and assert HostPifsManager reaps it immediately.
        let revoked = handles.remove(0);
        revoked.revoke();
        let _ = revoked.wait_closed().await;
        let reap_deadline = Instant::now() + Duration::from_secs(5);
        while stats.active_lazy_mounts() != 4 {
            assert!(
                Instant::now() < reap_deadline,
                "expected revoked mount to reap to 4 active mounts, got {}",
                stats.active_lazy_mounts()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Clean shutdown: revoke remaining handles, tear down manager, stop host.
        for h in handles {
            h.revoke();
            let _ = h.wait_closed().await;
        }
        let mgr_td = Arc::clone(&mgr);
        let _ = tokio::task::spawn_blocking(move || mgr_td.teardown()).await;
        let _ = stop_tx.send(true);
        viewer.shutdown();
        let _ = host_task.await;
        // Revoking the 4 handles above may already have popped them into in-flight
        // blocking unmount tasks before `mgr_td.teardown()` ran; wait briefly for those
        // unmount guards to drop cleanly.
        let final_reap_deadline = Instant::now() + Duration::from_secs(5);
        while stats.active_lazy_mounts() != 0 {
            assert!(
                Instant::now() < final_reap_deadline,
                "expected all remaining lazy mounts to reap to 0, got {}",
                stats.active_lazy_mounts()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(stats.active_lazy_mounts(), 0);

        let _ = fs::remove_dir_all(&root);
    }

    async fn spawn_pifs_loopback_session(
        label: &str,
        stage_dir: &std::path::Path,
        mount_root: &std::path::Path,
    ) -> (
        PinnedViewerHandle,
        Arc<crate::pifs_service::HostPifsManager>,
        Arc<crate::pinned::PinnedHostStats>,
        Arc<crate::relay_clamp::RelayClampGovernor>,
        tokio::sync::watch::Sender<bool>,
        tokio::sync::oneshot::Receiver<plugged_in_transport::PeerSession>,
        tokio::task::JoinHandle<()>,
    ) {
        let (viewer_transport, advert) = PinnedViewerTransport::bind_for_direction(
            "127.0.0.1".parse().unwrap(),
            ScreenDialDirection::ViewerDialsHost,
        )
        .unwrap();
        let host_ctrl = QuicPeer::bind_mutual_pinned(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::InteractiveVoice,
            BufferProfile::Input,
            advert.control_node_id,
        )
        .unwrap();
        let host_media = QuicPeer::bind_mutual_pinned(
            "127.0.0.1:0".parse().unwrap(),
            PathKind::DirectLan,
            TrafficClass::InteractiveVideo,
            BufferProfile::Media,
            advert.media_node_id,
        )
        .unwrap();
        let host_ctrl_addr = host_ctrl.local_addr().expect("host ctrl addr");
        let host_media_addr = host_media.local_addr().expect("host media addr");
        let host_ctrl_id = host_ctrl.node_id();
        let host_media_id = host_media.node_id();

        let session_id = label.to_string();
        let token = "0123456789abcdef".repeat(2);
        let slot = Arc::new(
            crate::binding::SingleUseBindSlot::new(&session_id, &token).expect("bind slot"),
        );
        let stats = Arc::new(crate::pinned::PinnedHostStats::new());
        let clamp = Arc::new(crate::relay_clamp::RelayClampGovernor::new(
            plugged_in_protocol::RelayFallbackPolicy::CappedRecovery,
        ));
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let mgr = Arc::new(crate::pifs_service::HostPifsManager::new(
            crate::pifs_service::HostPifsManagerConfig {
                staging_root: stage_dir.to_path_buf(),
                mount_root: mount_root.to_path_buf(),
                max_quota_bytes: 64 * 1024 * 1024,
                mode_pref: plugged_in_protocol::TransferMode::LazyMount,
                publish_to_clipboard: false,
                rpc_timeout: crate::pifs_service::PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: None,
            },
            Arc::clone(&stats),
        ));
        let use_real_mount = plugged_in_platform::host_supports_lazy_mount();
        let host_cfg = if use_real_mount {
            mgr.host_pifs_config(true, false)
        } else {
            let stats_cb = Arc::clone(&stats);
            crate::pifs_service::HostPifsConfig {
                staging_root: stage_dir.to_path_buf(),
                max_quota_bytes: 64 * 1024 * 1024,
                mode_pref: plugged_in_protocol::TransferMode::LazyMount,
                allow_input: true,
                relay_in_use: false,
                rpc_timeout: crate::pifs_service::PIFS_DEFAULT_RPC_TIMEOUT,
                allowed_capabilities: None,
                on_drop: Some(Arc::new(move |outcome| {
                    if let crate::pifs_service::IncomingPifsOutcome::Lazy { fs, .. } = outcome {
                        let guard =
                            crate::pifs_service::ActiveLazyMountGuard::new(Arc::clone(&stats_cb));
                        tokio::spawn(async move {
                            fs.wait_revoked().await;
                            drop(guard);
                        });
                    }
                })),
            }
        };

        let (ctrl_tx, ctrl_rx) = tokio::sync::oneshot::channel();
        let host_stats = Arc::clone(&stats);
        let host_clamp = Arc::clone(&clamp);
        let host_task = tokio::spawn(async move {
            let (c, m) = tokio::try_join!(
                crate::pinned::accept_pinned_leg(
                    &host_ctrl,
                    crate::binding::BindLegRole::Control,
                    Arc::clone(&slot),
                    Duration::from_secs(5),
                ),
                crate::pinned::accept_pinned_leg(
                    &host_media,
                    crate::binding::BindLegRole::Media,
                    Arc::clone(&slot),
                    Duration::from_secs(5),
                ),
            )
            .expect("host accept both legs");
            let _ = ctrl_tx.send(c.clone());
            let acceptor = tokio::spawn(crate::pifs_service::run_host_pifs_acceptor(
                c.clone(),
                true,
                host_clamp,
                host_cfg,
                host_stats,
                stop_rx.clone(),
            ));
            let mut rx = stop_rx;
            while !*rx.borrow_and_update() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
            let _ = acceptor.await;
            c.close();
            m.close();
        });

        let connected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let connected_host = Arc::clone(&connected);
        struct NullHost(Arc<std::sync::atomic::AtomicBool>);
        impl ScreenShareHost for NullHost {
            fn on_video_frame(
                &self,
                _frame: &plugged_in_media::VideoFrame,
                _is_warmup: bool,
            ) -> crate::FramePresentation {
                crate::FramePresentation::default()
            }

            fn on_peer_connected(&self, _peer_addr: SocketAddr) {
                self.0.store(true, std::sync::atomic::Ordering::Release);
            }
        }
        let viewer = spawn_pinned_viewer(
            PinnedViewerConfig {
                session_id,
                pin_scheme: plugged_in_protocol::PinScheme::SpkiDerSha256V2,
                direction: ScreenDialDirection::ViewerDialsHost,
                transport: viewer_transport,
                expected_host_control: host_ctrl_id,
                expected_host_media: host_media_id,
                control_candidates: vec![(host_ctrl_addr, PathKind::DirectLan)],
                media_candidates: vec![(host_media_addr, PathKind::DirectLan)],
                session_binding_token: token,
                permissions: ScreenPermission::Interactive,
                decoder_factory: None,
                recovery: None,
                telemetry: None,
                power: None,
                network: None,
                bulk_expected_bytes: 0,
                bulk_stats: None,
                relay_clamp: None,
                iroh: None,
                expires_at_unix_s: 0,
                pixel_format: None,
                portal_tap: None,
                portal_receiver: None,
                static_tile_receiver: None,
                gdr_loss_recovery: false,
            },
            Arc::new(NullHost(connected_host)),
        );
        viewer.set_pifs_capabilities(plugged_in_protocol::PifsCapabilities::eager_and_lazy());

        let deadline = Instant::now() + Duration::from_secs(5);
        while !connected.load(std::sync::atomic::Ordering::Acquire) {
            assert!(Instant::now() < deadline, "viewer failed to connect");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        (viewer, mgr, stats, clamp, stop_tx, ctrl_rx, host_task)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t2_2_bidirectional_host_to_viewer_eager_and_lazy_drop() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "plugged-in-t2-2-bidir-{}-{}",
            std::process::id(),
            now_monotonic_us()
        ));
        let host_src = root.join("host-src");
        let host_stage = root.join("host-stage");
        let host_mount = root.join("host-mount");
        let viewer_stage = root.join("viewer-stage");
        let viewer_mount = root.join("viewer-mount");
        for dir in [
            &host_src,
            &host_stage,
            &host_mount,
            &viewer_stage,
            &viewer_mount,
        ] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }

        let eager_payload = b"hello-from-host-eager-drop-0123456789".to_vec();
        let eager_file = host_src.join("host-eager.txt");
        std::fs::write(&eager_file, &eager_payload).expect("write eager");

        let lazy_len: usize = 1024 * 1024;
        let mut lazy_payload = vec![0xA5u8; lazy_len];
        lazy_payload[0..8].copy_from_slice(b"HEADMARK");
        lazy_payload[262_144..262_152].copy_from_slice(b"MIDMARK!");
        lazy_payload[786_432..786_440].copy_from_slice(b"TAILMARK");
        let lazy_file = host_src.join("host-lazy.bin");
        std::fs::write(&lazy_file, &lazy_payload).expect("write lazy");

        let (viewer, host_mgr, _host_stats, clamp, stop_tx, ctrl_rx, host_task) =
            spawn_pifs_loopback_session("t2-2-bidir", &host_stage, &host_mount).await;
        let host_ctrl = tokio::time::timeout(Duration::from_secs(5), ctrl_rx)
            .await
            .expect("ctrl_rx timeout")
            .expect("ctrl_rx");

        let viewer_mgr = Arc::new(
            crate::pifs_service::PifsReceiverManager::new_viewer_receiver(
                crate::pifs_service::PifsReceiverManagerConfig {
                    staging_root: viewer_stage.clone(),
                    mount_root: viewer_mount.clone(),
                    max_quota_bytes: 16 * 1024 * 1024,
                    mode_pref: plugged_in_protocol::TransferMode::LazyMount,
                    publish_to_clipboard: false,
                    rpc_timeout: crate::pifs_service::PIFS_DEFAULT_RPC_TIMEOUT,
                    allowed_capabilities: None,
                },
            ),
        );
        let weak_viewer_mgr = Arc::downgrade(&viewer_mgr);
        let events: Arc<std::sync::Mutex<Vec<crate::pifs_service::IncomingPifsEvent>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        viewer_mgr.set_event_callback(Arc::new(move |ev| {
            events_cb
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(ev);
        }));
        viewer.set_incoming_pifs_manager(&viewer_mgr, false);
        // Allow viewer loop to process SetIncomingPifs before opening host->viewer streams.
        tokio::time::sleep(Duration::from_millis(40)).await;

        let host_sender = crate::pifs_service::PinnedHostPifsSender::new(
            host_ctrl,
            true,
            clamp,
            stop_tx.subscribe(),
        );

        // 1. Host -> viewer eager drop -> exact bytes + 0o600 permissions in viewer staging dir.
        let eager_outcome = tokio::time::timeout(
            Duration::from_secs(5),
            host_sender.send_file_drop_to_viewer(
                vec![eager_file],
                plugged_in_protocol::DropOrigin::CanvasDrop,
                None,
                16 * 1024 * 1024,
                false,
            ),
        )
        .await
        .expect("host eager drop timeout");
        let eager_tid = match eager_outcome {
            crate::pifs_service::ViewerFileDropOutcome::EagerCompleted {
                transfer_id,
                total_bytes,
                ..
            } => {
                assert_eq!(total_bytes, eager_payload.len() as u64);
                transfer_id
            }
            other => panic!("expected EagerCompleted, got {other:?}"),
        };

        let staged_deadline = Instant::now() + Duration::from_secs(5);
        let staged_drop = loop {
            if let Some(d) = viewer_mgr
                .eager_drops()
                .into_iter()
                .find(|d| d.transfer_id == eager_tid)
            {
                break d;
            }
            assert!(
                Instant::now() < staged_deadline,
                "viewer staging did not record host eager drop"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        };
        assert_eq!(staged_drop.files.len(), 1);
        let staged_path = &staged_drop.files[0].staged_path;
        let canon_viewer_stage =
            std::fs::canonicalize(&viewer_stage).expect("canonicalize viewer_stage");
        assert!(
            staged_path.starts_with(&canon_viewer_stage),
            "staged_path {} must reside inside canonical viewer_stage {}",
            staged_path.display(),
            canon_viewer_stage.display()
        );
        assert_eq!(
            std::fs::read(staged_path).expect("read staged"),
            eager_payload
        );
        let mode = std::fs::metadata(staged_path)
            .expect("stat staged")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "staged host->viewer file must be 0o600");
        assert!(events.lock().unwrap().iter().any(|ev| matches!(
            ev,
            crate::pifs_service::IncomingPifsEvent::EagerReceived { transfer_id, total_bytes, .. }
                if *transfer_id == eager_tid && *total_bytes == eager_payload.len() as u64
        )));

        // 2. Host -> viewer lazy drop -> live kernel mount (when supported), exact sparse pread,
        // clean unmount and zero Arc leaks on teardown.
        let lazy_outcome = tokio::time::timeout(
            Duration::from_secs(5),
            host_sender.send_file_drop_to_viewer(
                vec![lazy_file],
                plugged_in_protocol::DropOrigin::CanvasDrop,
                None,
                16 * 1024 * 1024,
                true,
            ),
        )
        .await
        .expect("host lazy drop timeout");
        let host_supports_lazy = plugged_in_platform::host_supports_lazy_mount();
        let lazy_handle = if host_supports_lazy {
            let (lazy_tid, mount_confirmed, handle) = match lazy_outcome {
                crate::pifs_service::ViewerFileDropOutcome::LazyMountActive {
                    transfer_id,
                    mount_confirmed,
                    handle,
                    ..
                } => (transfer_id, mount_confirmed, handle),
                other => panic!("expected LazyMountActive, got {other:?}"),
            };
            assert!(
                mount_confirmed,
                "host->viewer lazy mount must emit FileMountReady"
            );
            let mount_dir = loop {
                if let Some(m) = viewer_mgr.active_mount_points().into_iter().next() {
                    break m;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            };
            let mounted_path = mount_dir.join("host-lazy.bin");
            let read_checks = tokio::task::spawn_blocking(move || {
                use std::io::{Read, Seek, SeekFrom};
                let mut f = std::fs::File::open(&mounted_path).expect("open mounted lazy file");
                let mut buf = [0u8; 8];
                f.seek(SeekFrom::Start(0)).unwrap();
                f.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"HEADMARK");
                f.seek(SeekFrom::Start(262_144)).unwrap();
                f.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"MIDMARK!");
                f.seek(SeekFrom::Start(786_432)).unwrap();
                f.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"TAILMARK");
            })
            .await;
            read_checks.expect("sparse pread checks");
            assert!(events.lock().unwrap().iter().any(|ev| matches!(
                ev,
                crate::pifs_service::IncomingPifsEvent::LazyMounted { transfer_id, .. }
                    if *transfer_id == lazy_tid
            )));
            Some((lazy_tid, handle))
        } else {
            match lazy_outcome {
                crate::pifs_service::ViewerFileDropOutcome::LazyMountActive {
                    transfer_id,
                    handle,
                    ..
                } => Some((transfer_id, handle)),
                crate::pifs_service::ViewerFileDropOutcome::EagerCompleted {
                    transfer_id,
                    total_bytes,
                    ..
                } => {
                    assert_eq!(total_bytes, lazy_payload.len() as u64);
                    let fallback_deadline = Instant::now() + Duration::from_secs(5);
                    let fallback_drop = loop {
                        if let Some(d) = viewer_mgr
                            .eager_drops()
                            .into_iter()
                            .find(|d| d.transfer_id != eager_tid && !d.files.is_empty())
                        {
                            break d;
                        }
                        assert!(
                            Instant::now() < fallback_deadline,
                            "viewer staging did not record fallback eager drop for {transfer_id}"
                        );
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    };
                    assert_eq!(
                        std::fs::read(&fallback_drop.files[0].staged_path)
                            .expect("read fallback staged"),
                        lazy_payload
                    );
                    None
                }
                other => panic!(
                    "expected LazyMountActive or EagerCompleted fallback when host lacks lazy mount, got {other:?}"
                ),
            }
        };

        let lazy_tid_for_event = lazy_handle.as_ref().map(|(tid, _)| *tid);
        if let Some((_, handle)) = lazy_handle {
            handle.revoke();
            let _ = handle.wait_closed().await;
        }
        viewer.shutdown();
        // Join the viewer thread deterministically so teardown completes before checking Weak.
        drop(viewer);

        let mgr_td = Arc::clone(&host_mgr);
        let _ = tokio::task::spawn_blocking(move || mgr_td.teardown()).await;
        let _ = stop_tx.send(true);
        let _ = host_task.await;

        assert_eq!(viewer_mgr.stats().active_lazy_mounts(), 0);
        assert!(viewer_mgr.active_mount_points().is_empty());
        if host_supports_lazy && let Some(lazy_tid) = lazy_tid_for_event {
            assert!(events.lock().unwrap().iter().any(|ev| matches!(
                ev,
                crate::pifs_service::IncomingPifsEvent::LazyUnmounted { transfer_id }
                    if *transfer_id == lazy_tid
            )));
        }
        drop(viewer_mgr);
        assert_eq!(
            weak_viewer_mgr.strong_count(),
            0,
            "PifsReceiverManager must not leak through any Arc cycle on viewer"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t2_3_progress_reports_monotonic_bytes_and_cancel_aborts_inflight_eager_transfer() {
        let root = std::env::temp_dir().join(format!(
            "plugged-in-t2-3-progress-{}-{}",
            std::process::id(),
            now_monotonic_us()
        ));
        let src = root.join("src");
        let stage = root.join("stage");
        let mount = root.join("mount");
        for dir in [&src, &stage, &mount] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        let bulk_bytes = 16 * 1024 * 1024;
        let big_file = src.join("cancel-me-16m.bin");
        let payload: Vec<u8> = (0..bulk_bytes).map(|i| (i * 17) as u8).collect();
        std::fs::write(&big_file, &payload).expect("write 16M");

        let (viewer, mgr, _stats, _clamp, stop_tx, _ctrl_rx, host_task) =
            spawn_pifs_loopback_session("t2-3-progress", &stage, &mount).await;

        let (outcome_rx, mut progress_rx) = viewer.send_file_drop_with_progress(
            vec![big_file],
            plugged_in_protocol::DropOrigin::CanvasDrop,
            None,
            (bulk_bytes as u64) * 2,
            false,
        );
        let tid = progress_rx.borrow().transfer_id;
        assert_ne!(tid, 0);

        let mut last_bytes = 0u64;
        let mut saw_positive = false;
        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < wait_deadline {
            let snap = progress_rx.borrow_and_update().clone();
            assert_eq!(snap.transfer_id, tid);
            assert_eq!(
                snap.direction,
                crate::pifs_service::PifsDirection::ViewerToHost
            );
            assert!(
                snap.bytes_transferred >= last_bytes,
                "progress must be monotonic: {} < {}",
                snap.bytes_transferred,
                last_bytes
            );
            last_bytes = snap.bytes_transferred;
            if snap.bytes_transferred > 0 {
                saw_positive = true;
                assert_eq!(snap.total_bytes, bulk_bytes as u64);
                break;
            }
            if progress_rx.changed().await.is_err() {
                break;
            }
        }
        assert!(
            saw_positive,
            "expected positive in-flight progress before cancel"
        );
        assert!(
            viewer.cancel_file_drop(tid),
            "cancel_file_drop must return true for in-flight transfer"
        );

        let outcome = tokio::time::timeout(Duration::from_secs(5), outcome_rx)
            .await
            .expect("cancelled transfer must resolve promptly")
            .expect("outcome channel");
        assert!(
            matches!(
                outcome,
                crate::pifs_service::ViewerFileDropOutcome::Failed(
                    crate::pifs_service::PifsError::Revoked
                        | crate::pifs_service::PifsError::Cancelled(_)
                )
            ),
            "expected cancelled/revoked outcome, got {outcome:?}"
        );
        assert!(
            mgr.eager_drops().iter().all(|d| d.transfer_id != tid),
            "aborted eager drop must not be recorded as completed"
        );

        let mgr_td = Arc::clone(&mgr);
        let _ = tokio::task::spawn_blocking(move || mgr_td.teardown()).await;
        let _ = stop_tx.send(true);
        viewer.shutdown();
        let _ = host_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t2_3_unmount_lazy_drop_revokes_single_mount_without_affecting_siblings() {
        let root = std::env::temp_dir().join(format!(
            "plugged-in-t2-3-unmount-{}-{}",
            std::process::id(),
            now_monotonic_us()
        ));
        let src = root.join("src");
        let stage = root.join("stage");
        let mount = root.join("mount");
        for dir in [&src, &stage, &mount] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        let sample = src.join("lazy-sibling.bin");
        std::fs::write(&sample, vec![0x42u8; 64 * 1024]).expect("write sample");

        let (viewer, mgr, stats, _clamp, stop_tx, _ctrl_rx, host_task) =
            spawn_pifs_loopback_session("t2-3-unmount", &stage, &mount).await;

        let mut handles = Vec::new();
        let mut tids = Vec::new();
        for i in 0..3 {
            let rx = viewer.send_file_drop(
                vec![sample.clone()],
                plugged_in_protocol::DropOrigin::CanvasDrop,
                None,
                16 * 1024 * 1024,
                true,
            );
            let outcome = tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .unwrap_or_else(|_| panic!("lazy drop {i} timeout"))
                .expect("outcome");
            match outcome {
                crate::pifs_service::ViewerFileDropOutcome::LazyMountActive {
                    transfer_id,
                    handle,
                    ..
                } => {
                    tids.push(transfer_id);
                    handles.push(handle);
                }
                other => panic!("expected LazyMountActive for {i}, got {other:?}"),
            }
        }

        let mnt_deadline = Instant::now() + Duration::from_secs(5);
        while stats.active_lazy_mounts() < 3 {
            assert!(
                Instant::now() < mnt_deadline,
                "expected 3 active lazy mounts"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(viewer.active_lazy_mounts().len(), 3);

        // Unmount ONLY the middle mount (tids[1]).
        assert!(viewer.unmount_lazy_drop(tids[1]));
        assert!(
            !viewer.unmount_lazy_drop(tids[1]),
            "second unmount of same id must return false"
        );
        let middle = handles.remove(1);
        let closure = tokio::time::timeout(Duration::from_secs(5), middle.wait_closed())
            .await
            .expect("revoked middle mount must close");
        assert_eq!(closure, crate::pifs_service::LazyOfferClosure::Revoked);

        let reap_deadline = Instant::now() + Duration::from_secs(5);
        while stats.active_lazy_mounts() != 2 {
            assert!(
                Instant::now() < reap_deadline,
                "expected 2 remaining mounts, got {}",
                stats.active_lazy_mounts()
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let summaries = viewer.active_lazy_mounts();
        assert_eq!(summaries.len(), 2);
        let summary_ids: Vec<u64> = summaries.iter().map(|s| s.transfer_id).collect();
        assert!(summary_ids.contains(&tids[0]));
        assert!(summary_ids.contains(&tids[2]));
        assert!(!summary_ids.contains(&tids[1]));
        assert!(!handles[0].is_closed());
        assert!(!handles[1].is_closed());

        // Cleanup siblings.
        assert!(viewer.unmount_lazy_drop(tids[0]));
        assert!(viewer.unmount_lazy_drop(tids[2]));
        for h in handles {
            let _ = h.wait_closed().await;
        }
        let mgr_td = Arc::clone(&mgr);
        let _ = tokio::task::spawn_blocking(move || mgr_td.teardown()).await;
        let _ = stop_tx.send(true);
        viewer.shutdown();
        let _ = host_task.await;
        let final_reap_deadline = Instant::now() + Duration::from_secs(5);
        while stats.active_lazy_mounts() != 0 || !viewer.active_lazy_mounts().is_empty() {
            assert!(
                Instant::now() < final_reap_deadline,
                "expected 0 remaining mounts, got stats={} viewer={}",
                stats.active_lazy_mounts(),
                viewer.active_lazy_mounts().len()
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn w2_immediate_cancel_before_scan_aborts_transfer_cleanly() {
        let root = std::env::temp_dir().join(format!(
            "plugged-in-w2-imm-cancel-{}-{}",
            std::process::id(),
            now_monotonic_us()
        ));
        let src = root.join("src");
        let stage = root.join("stage");
        let mount = root.join("mount");
        std::fs::create_dir_all(&src).unwrap();
        let file = src.join("never-sent.bin");
        std::fs::write(&file, vec![0xABu8; 2 * 1024 * 1024]).unwrap();

        let (viewer, mgr, stats, clamp, stop_tx, ctrl_rx, host_task) =
            spawn_pifs_loopback_session("w2-imm-cancel", &stage, &mount).await;
        let host_ctrl = tokio::time::timeout(Duration::from_secs(5), ctrl_rx)
            .await
            .expect("ctrl_rx timeout")
            .expect("ctrl_rx");
        viewer.set_pifs_capabilities(plugged_in_protocol::PifsCapabilities::eager_and_lazy());

        // 1. Viewer direction: cancel on the very next line after submitting.
        let (result_rx, progress_rx) = viewer.send_file_drop_with_progress(
            vec![file.clone()],
            plugged_in_protocol::DropOrigin::CanvasDrop,
            None,
            16 * 1024 * 1024,
            false,
        );
        let tid = progress_rx.borrow().transfer_id;
        assert!(
            viewer.cancel_file_drop(tid),
            "immediate cancel_file_drop must match newly submitted transfer"
        );
        let outcome = tokio::time::timeout(Duration::from_secs(5), result_rx)
            .await
            .expect("outcome timeout")
            .expect("result_rx");
        assert!(
            matches!(
                outcome,
                crate::pifs_service::ViewerFileDropOutcome::Failed(
                    crate::pifs_service::PifsError::Revoked
                )
            ),
            "expected immediate cancel to return Revoked, got {outcome:?}"
        );
        assert_eq!(progress_rx.borrow().bytes_transferred, 0);
        assert_eq!(stats.pifs_drops_accepted(), 0);

        // 2. Host direction: cancel the actual transfer_id exposed by progress_rx
        // immediately after submitting and verify it aborts before sending bytes.
        let host_sender = crate::pifs_service::PinnedHostPifsSender::new(
            host_ctrl,
            true,
            clamp,
            stop_tx.subscribe(),
        );
        let (host_result_rx, host_progress_rx) = host_sender.send_file_drop_with_progress(
            vec![file],
            plugged_in_protocol::DropOrigin::CanvasDrop,
            None,
            16 * 1024 * 1024,
            false,
        );
        let host_tid = host_progress_rx.borrow().transfer_id;
        assert_ne!(host_tid, 0);
        assert!(
            host_sender.cancel_file_drop(host_tid),
            "immediate host cancel_file_drop must match newly submitted transfer"
        );
        let host_outcome = tokio::time::timeout(Duration::from_secs(5), host_result_rx)
            .await
            .expect("host outcome timeout")
            .expect("host_result_rx");
        assert!(
            matches!(
                host_outcome,
                crate::pifs_service::ViewerFileDropOutcome::Failed(
                    crate::pifs_service::PifsError::Revoked
                )
            ),
            "expected immediate host cancel to return Revoked, got {host_outcome:?}"
        );
        assert_eq!(host_progress_rx.borrow().bytes_transferred, 0);
        assert!(!host_sender.cancel_file_drop(u64::MAX - 1));

        let mgr_td = Arc::clone(&mgr);
        let _ = tokio::task::spawn_blocking(move || mgr_td.teardown()).await;
        let _ = stop_tx.send(true);
        viewer.shutdown();
        let _ = host_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn w2_clearing_viewer_receiver_revokes_active_transfer_and_shares_stats() {
        let root = std::env::temp_dir().join(format!(
            "plugged-in-w2-clear-recv-{}-{}",
            std::process::id(),
            now_monotonic_us()
        ));
        let host_src = root.join("host-src");
        let host_stage = root.join("host-stage");
        let host_mount = root.join("host-mount");
        let viewer_stage = root.join("viewer-stage");
        let viewer_mount = root.join("viewer-mount");
        std::fs::create_dir_all(&host_src).unwrap();
        let eager_file = host_src.join("ok.bin");
        std::fs::write(&eager_file, b"ok").unwrap();
        let lazy_file = host_src.join("active.bin");
        std::fs::write(&lazy_file, vec![0x42u8; 64 * 1024]).unwrap();

        let (viewer, host_mgr, _host_stats, clamp, stop_tx, ctrl_rx, host_task) =
            spawn_pifs_loopback_session("w2-clear-recv", &host_stage, &host_mount).await;
        let host_ctrl = tokio::time::timeout(Duration::from_secs(5), ctrl_rx)
            .await
            .expect("ctrl_rx timeout")
            .expect("ctrl_rx");

        let viewer_mgr = Arc::new(
            crate::pifs_service::PifsReceiverManager::new_viewer_receiver(
                crate::pifs_service::PifsReceiverManagerConfig {
                    staging_root: viewer_stage,
                    mount_root: viewer_mount,
                    max_quota_bytes: 16 * 1024 * 1024,
                    mode_pref: plugged_in_protocol::TransferMode::LazyMount,
                    publish_to_clipboard: false,
                    rpc_timeout: crate::pifs_service::PIFS_DEFAULT_RPC_TIMEOUT,
                    allowed_capabilities: None,
                },
            ),
        );
        viewer.set_incoming_pifs_manager(&viewer_mgr, false);
        tokio::time::sleep(Duration::from_millis(40)).await;

        let host_sender = crate::pifs_service::PinnedHostPifsSender::new(
            host_ctrl,
            true,
            clamp,
            stop_tx.subscribe(),
        );
        let eager_out = host_sender
            .send_file_drop_to_viewer(
                vec![eager_file],
                plugged_in_protocol::DropOrigin::CanvasDrop,
                None,
                16 * 1024 * 1024,
                false,
            )
            .await;
        assert!(matches!(
            eager_out,
            crate::pifs_service::ViewerFileDropOutcome::EagerCompleted { .. }
        ));
        // Medium #10: viewer_mgr.stats() MUST share the exact stats instance with the acceptor.
        assert_eq!(
            viewer_mgr.stats().pifs_drops_accepted(),
            1,
            "viewer receiver stats must record accepted drops on manager.stats()"
        );

        let lazy_out = host_sender
            .send_file_drop_to_viewer(
                vec![lazy_file],
                plugged_in_protocol::DropOrigin::CanvasDrop,
                None,
                16 * 1024 * 1024,
                true,
            )
            .await;
        let lazy_handle = match lazy_out {
            crate::pifs_service::ViewerFileDropOutcome::LazyMountActive { handle, .. } => {
                Some(handle)
            }
            crate::pifs_service::ViewerFileDropOutcome::EagerCompleted { .. }
                if !plugged_in_platform::host_supports_lazy_mount() =>
            {
                None
            }
            other => panic!("unexpected lazy outcome: {other:?}"),
        };

        // High #4: clearing the viewer receiver shuts down the acceptor and revokes children.
        viewer.clear_incoming_pifs_manager();
        if let Some(handle) = lazy_handle {
            tokio::time::timeout(Duration::from_secs(3), handle.wait_closed())
                .await
                .expect("clearing viewer receiver must revoke active lazy transfer");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(viewer_mgr.stats().active_lazy_mounts(), 0);
        assert!(viewer_mgr.active_mount_points().is_empty());

        let mgr_td = Arc::clone(&host_mgr);
        let _ = tokio::task::spawn_blocking(move || mgr_td.teardown()).await;
        let _ = stop_tx.send(true);
        viewer.shutdown();
        let _ = host_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dropping_viewer_shutdown_guard_synchronously_revokes_mic_grant() {
        struct DummyHost;
        impl ScreenShareHost for DummyHost {
            fn on_video_frame(
                &self,
                _frame: &plugged_in_media::VideoFrame,
                _is_keyframe: bool,
            ) -> crate::FramePresentation {
                crate::FramePresentation::default()
            }
        }

        let track = crate::audio::desktop_mic_track(&[0x42u8; 32]);
        let (mic_source, mic_grant) = crate::audio::MicSource::grant(track);
        let mic_revoke = mic_grant.drainer();
        let (cmd_tx, _cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let telemetry = Arc::new(TelemetryHub::in_memory());
        let direct_input = Arc::new(DirectInputState::new(&telemetry));
        let host: Arc<dyn ScreenShareHost> = Arc::new(DummyHost);
        let guard = PinnedViewerShutdownGuard {
            tx: cmd_tx,
            allow_input: false,
            direct_input,
            text_state: Arc::new(Mutex::new(TextCommitChannelState::new())),
            mic_revoke: Some(mic_revoke),
            camera_revoke: None,
            active_presentation: Arc::new(AtomicBool::new(true)),
            host: Arc::downgrade(&host),
            spawned_at: Instant::now(),
            join: std::sync::Mutex::new(None),
        };
        assert!(!mic_source.revoked());
        drop(guard);
        // Even with _cmd_rx never polled and no viewer loop running, mic_source
        // MUST be revoked synchronously during Drop.
        assert!(mic_source.revoked());
        // mic_grant is still alive here, proving revocation came from the guard itself.
        drop(mic_grant);
    }

    #[test]
    fn quality_preset_tracker_requires_matching_seq_and_preset_and_resyncs_on_reconnect() {
        use plugged_in_protocol::QualityPreset;

        let mut tracker = QualityPresetTracker::new();
        assert_eq!(tracker.pending_send(), None);

        // (c) Setting a preset during setup preserves it for sending once connected.
        tracker.set_desired(QualityPreset::CrispText);
        assert_eq!(tracker.pending_send(), Some((1, QualityPreset::CrispText)));

        // (a) Matching seq with mismatched preset MUST NOT clear retries.
        assert!(!tracker.on_ack(1, QualityPreset::Auto));
        assert!(!tracker.on_ack(1, QualityPreset::LowLatencyMotion));
        assert_eq!(tracker.pending_send(), Some((1, QualityPreset::CrispText)));

        // Older/newer seq also MUST NOT clear retries.
        assert!(!tracker.on_ack(0, QualityPreset::CrispText));
        assert!(!tracker.on_ack(2, QualityPreset::CrispText));
        assert_eq!(tracker.pending_send(), Some((1, QualityPreset::CrispText)));

        // (b) Matching seq AND preset stops retries.
        assert!(tracker.on_ack(1, QualityPreset::CrispText));
        assert_eq!(tracker.pending_send(), None);
        // Duplicate ack is ignored.
        assert!(!tracker.on_ack(1, QualityPreset::CrispText));

        // (d) Reconnect forces re-sync of the desired preset even after prior ack.
        tracker.on_reconnect();
        assert_eq!(tracker.pending_send(), Some((1, QualityPreset::CrispText)));
        assert!(tracker.on_ack(1, QualityPreset::CrispText));
        assert_eq!(tracker.pending_send(), None);

        // Changing preset during recovery bumps seq and reconciles on reconnect.
        tracker.set_desired(QualityPreset::LowLatencyMotion);
        tracker.on_reconnect();
        assert_eq!(
            tracker.pending_send(),
            Some((2, QualityPreset::LowLatencyMotion))
        );
        assert!(!tracker.on_ack(1, QualityPreset::CrispText));
        assert!(!tracker.on_ack(2, QualityPreset::CrispText));
        assert!(tracker.on_ack(2, QualityPreset::LowLatencyMotion));
        assert_eq!(tracker.pending_send(), None);
    }

    #[test]
    fn quality_preset_handle_defaults_to_auto_and_updates_atomically() {
        use plugged_in_protocol::QualityPreset;

        struct StubHost;
        impl ScreenShareHost for StubHost {
            fn on_video_frame(
                &self,
                _frame: &plugged_in_media::VideoFrame,
                _is_warmup: bool,
            ) -> crate::config::FramePresentation {
                crate::config::FramePresentation::default()
            }
        }

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let guard_tx = tx.clone();
        let telemetry = Arc::new(TelemetryHub::in_memory());
        let direct_input = Arc::new(DirectInputState::new(&telemetry));
        let active_presentation = Arc::new(AtomicBool::new(true));
        let handle = PinnedViewerHandle {
            tx,
            allow_input: false,
            direct_input: Arc::clone(&direct_input),
            mic_revoke: None,
            camera_revoke: None,
            sound: None,
            audio_telemetry: None,
            quality_preset: Arc::new(AtomicU8::new(QualityPreset::Auto as u8)),
            active_stream_gen: Arc::new(AtomicU32::new(1)),
            decoded_frame_stream_gen: Arc::new(AtomicU64::new(0)),
            bulk_cancelled_count: Arc::new(AtomicU64::new(0)),
            text_state: Arc::new(Mutex::new(TextCommitChannelState::new())),
            text_wake: Arc::new(tokio::sync::Notify::new()),
            relay_clamp: Arc::new(crate::relay_clamp::RelayClampGovernor::default()),
            pifs_capabilities: Arc::new(std::sync::Mutex::new(None)),
            incoming_pifs_config: Arc::new(std::sync::Mutex::new(None)),
            incoming_pifs_manager: Arc::new(std::sync::Mutex::new(None)),
            active_lazy_mounts: Arc::new(std::sync::Mutex::new(Vec::new())),
            inflight_transfers: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            _shutdown_guard: Arc::new(PinnedViewerShutdownGuard {
                tx: guard_tx,
                allow_input: false,
                direct_input,
                text_state: Arc::new(Mutex::new(TextCommitChannelState::new())),
                mic_revoke: None,
                camera_revoke: None,
                active_presentation,
                host: std::sync::Weak::<StubHost>::new(),
                spawned_at: Instant::now(),
                join: std::sync::Mutex::new(None),
            }),
        };

        assert_eq!(handle.quality_preset(), QualityPreset::Auto);
        handle.set_quality_preset(QualityPreset::CrispText);
        assert_eq!(handle.quality_preset(), QualityPreset::CrispText);
        assert!(matches!(
            rx.try_recv(),
            Ok(PinnedViewerCommand::SetQualityPreset(
                QualityPreset::CrispText
            ))
        ));

        handle.set_quality_preset(QualityPreset::LowLatencyMotion);
        assert_eq!(handle.quality_preset(), QualityPreset::LowLatencyMotion);
        assert!(matches!(
            rx.try_recv(),
            Ok(PinnedViewerCommand::SetQualityPreset(
                QualityPreset::LowLatencyMotion
            ))
        ));
    }

    #[test]
    fn text_commit_channel_begin_recovery_gates_admission_and_ignores_stale_epoch() {
        let mut state = TextCommitChannelState::new();
        assert!(!state.can_admit());
        assert!(!state.enqueue("hello"));

        let epoch0 = state.text_epoch;
        state.set_ready(epoch0, true);
        state.on_ptxc(epoch0, true);
        assert!(state.can_admit());
        assert!(state.enqueue("hello"));

        let epoch1 = state.begin_recovery();
        assert_ne!(epoch1, epoch0);
        assert!(!state.ready);
        assert!(!state.supports_utf8_text);
        assert!(!state.can_admit());
        assert!(state.queue.is_empty());
        assert_eq!(state.last_fenced_seq, 0);
        assert!(!state.enqueue("during recovery"));

        // Stale-epoch PTXC(true) and set_ready must be ignored.
        state.set_ready(epoch0, true);
        state.on_ptxc(epoch0, true);
        assert!(!state.can_admit());
        assert!(!state.enqueue("still gated"));

        // New-epoch PTXC(true) alone does not open admission before set_ready(epoch1, true).
        state.on_ptxc(epoch1, true);
        assert!(state.supports_utf8_text);
        assert!(!state.ready);
        assert!(!state.can_admit());
        assert!(!state.enqueue("waiting for ready"));

        state.set_ready(epoch1, true);
        assert!(state.can_admit());
        assert!(state.enqueue("after recovery"));
        assert!(!state.queue.is_empty());

        // New-epoch PTXC(false) disables admission and cancels queued chunks.
        state.on_ptxc(epoch1, false);
        assert!(!state.can_admit());
        assert!(state.queue.is_empty());
    }

    #[test]
    fn text_commit_channel_recovery_requires_ready_after_ptxc_and_closes_on_exit() {
        let mut state = TextCommitChannelState::new();
        state.set_ready(0, true);
        state.on_ptxc(0, true);
        assert!(state.can_admit());

        let new_epoch = state.begin_recovery();
        state.on_ptxc(new_epoch, true);
        assert!(!state.can_admit());
        assert!(!state.enqueue("blocked while blackout active"));

        state.set_ready(new_epoch, true);
        assert!(state.can_admit());
        assert!(state.enqueue("admitted after ready"));
        assert!(!state.queue.is_empty());

        // Shutdown/exit closes admission and clears queued chunks regardless of epoch.
        state.set_ready(0, false);
        assert!(!state.can_admit());
        assert!(state.queue.is_empty());
        assert!(!state.enqueue("blocked after exit"));
    }

    #[test]
    fn text_commit_channel_cancel_and_fence_is_monotonic_and_clears_queue() {
        let mut state = TextCommitChannelState::new();
        state.set_ready(0, true);
        state.on_ptxc(0, true);
        assert_eq!(state.cancel_and_fence(), None);

        assert!(state.enqueue("first"));
        // Poll first chunk into in-flight state.
        let sent = state.queue.poll_transmit(100).expect("chunk 1");
        assert_eq!(sent.seq, 1);
        assert!(state.enqueue("second"));

        assert_eq!(state.cancel_and_fence(), Some(2));
        assert!(state.queue.is_empty());
        assert_eq!(state.cancel_and_fence(), None);

        assert!(state.enqueue("third"));
        assert_eq!(state.cancel_and_fence(), Some(3));
        assert!(state.queue.is_empty());
        assert_eq!(state.cancel_and_fence(), None);
    }

    #[tokio::test]
    async fn fenced_input_tracks_held_modifiers_mouse_drag_and_rejects_after_final_release() {
        use plugged_in_protocol::{KeyStateSnapshot, hid};
        let (viewer_sim, host_sim) =
            plugged_in_transport::SimSession::pair(plugged_in_transport::NetProfile::LAN_CLEAN, 77);
        let telemetry = Arc::new(TelemetryHub::in_memory());
        let direct = DirectInputState::new(&telemetry);
        direct.active.store(true, Ordering::Release);

        // 1. Hold Ctrl via fenced PIFN (simulating Ctrl press right after a text commit).
        let ctrl_down = InputEvent::new(
            1,
            100,
            InputKind::KeyDown,
            u16::from(hid::KEY_LEFT_CTRL),
            1,
            0,
        );
        assert!(direct.send_fenced_input_on(&viewer_sim, &ctrl_down, 5));

        // 2. Tap 'c' while Ctrl is held: fenced KeyDown('c') then KeyUp('c') must emit a PIKS
        //    snapshot that STILL contains LeftCtrl (never an empty snapshot!).
        let c_down = InputEvent::new(2, 110, InputKind::KeyDown, u16::from(hid::KEY_C), 1, 0);
        let c_up = InputEvent::new(3, 120, InputKind::KeyUp, u16::from(hid::KEY_C), 0, 0);
        assert!(direct.send_fenced_input_on(&viewer_sim, &c_down, 5));
        assert!(direct.send_input_on(&viewer_sim, &c_up));

        // 3. Start a mouse drag via fenced MouseButton press.
        let drag_down = InputEvent::new(4, 130, InputKind::MouseButton, 1, 1, 0);
        assert!(direct.send_fenced_input_on(&viewer_sim, &drag_down, 5));

        // Inspect transmitted datagrams on host_sim: PIFN must be sent for fenced presses and
        // every periodic/release snapshot must still include LeftCtrl and mouse button 1.
        let mut pifn_count = 0usize;
        let mut last_snapshot: Option<KeyStateSnapshot> = None;
        while let Ok(Ok(dgram)) =
            tokio::time::timeout(Duration::from_millis(50), host_sim.recv_raw_datagram()).await
        {
            if dgram.len() == crate::pinned::PINNED_FENCED_INPUT_WIRE_LEN
                && dgram[0..4] == crate::pinned::MAGIC_PIFN
            {
                let (fence, _ev) =
                    crate::pinned::decode_pifn_datagram(&dgram).expect("decode PIFN");
                assert_eq!(fence, 5);
                pifn_count += 1;
            } else if let Some(snap) = KeyStateSnapshot::decode_datagram(&dgram) {
                last_snapshot = Some(snap);
            }
        }
        assert_eq!(pifn_count, 3);
        let snap = last_snapshot.expect("expected PIKS snapshot after key release");
        assert!(snap.held_keys.contains(hid::KEY_LEFT_CTRL));

        // Verify periodic snapshot tracks both held LeftCtrl and held mouse button 1.
        let periodic = direct
            .send_periodic_snapshot_on(&viewer_sim)
            .expect("held Ctrl + drag must emit periodic snapshot");
        assert!(periodic.held_keys.contains(hid::KEY_LEFT_CTRL));
        assert_eq!(periodic.held_buttons & (1 << 1), 1 << 1);

        // 4. Final deactivation/release must block any subsequent fenced KeyDown.
        direct.deactivate_and_release_all_on(&viewer_sim);
        let late_down = InputEvent::new(5, 140, InputKind::KeyDown, u16::from(hid::KEY_A), 1, 0);
        assert!(!direct.send_fenced_input_on(&viewer_sim, &late_down, 6));
    }

    #[test]
    fn viewer_handle_shutdown_synchronously_closes_text_admission_and_blocks_late_ready() {
        use plugged_in_protocol::QualityPreset;

        struct StubHost;
        impl ScreenShareHost for StubHost {
            fn on_video_frame(
                &self,
                _frame: &plugged_in_media::VideoFrame,
                _is_warmup: bool,
            ) -> crate::config::FramePresentation {
                crate::config::FramePresentation::default()
            }
        }

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let guard_tx = tx.clone();
        let telemetry = Arc::new(TelemetryHub::in_memory());
        let direct_input = Arc::new(DirectInputState::new(&telemetry));
        let text_state = Arc::new(Mutex::new(TextCommitChannelState::new()));
        {
            let mut st = text_state.lock().unwrap();
            st.set_ready(0, true);
            st.on_ptxc(0, true);
        }
        let handle = PinnedViewerHandle {
            tx,
            allow_input: true,
            direct_input: Arc::clone(&direct_input),
            mic_revoke: None,
            camera_revoke: None,
            sound: None,
            audio_telemetry: None,
            quality_preset: Arc::new(AtomicU8::new(QualityPreset::Auto as u8)),
            active_stream_gen: Arc::new(AtomicU32::new(1)),
            decoded_frame_stream_gen: Arc::new(AtomicU64::new(0)),
            bulk_cancelled_count: Arc::new(AtomicU64::new(0)),
            text_state: Arc::clone(&text_state),
            text_wake: Arc::new(tokio::sync::Notify::new()),
            relay_clamp: Arc::new(crate::relay_clamp::RelayClampGovernor::default()),
            pifs_capabilities: Arc::new(std::sync::Mutex::new(None)),
            incoming_pifs_config: Arc::new(std::sync::Mutex::new(None)),
            incoming_pifs_manager: Arc::new(std::sync::Mutex::new(None)),
            active_lazy_mounts: Arc::new(std::sync::Mutex::new(Vec::new())),
            inflight_transfers: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            _shutdown_guard: Arc::new(PinnedViewerShutdownGuard {
                tx: guard_tx,
                allow_input: true,
                direct_input,
                text_state: Arc::clone(&text_state),
                mic_revoke: None,
                camera_revoke: None,
                active_presentation: Arc::new(AtomicBool::new(true)),
                host: std::sync::Weak::<StubHost>::new(),
                spawned_at: Instant::now(),
                join: std::sync::Mutex::new(None),
            }),
        };

        assert!(handle.supports_text_commit());
        assert!(handle.send_text_commit("queued before shutdown"));

        // Explicit shutdown must synchronously close admission and clear queued text
        // BEFORE the viewer loop even receives PinnedViewerCommand::Shutdown.
        handle.shutdown();
        assert!(!handle.supports_text_commit());
        assert!(!handle.send_text_commit("rejected during teardown"));
        assert!(text_state.lock().unwrap().queue.is_empty());

        // A late `set_ready(0, true)` racing with shutdown must NOT reopen admission.
        text_state.lock().unwrap().set_ready(0, true);
        assert!(!handle.supports_text_commit());
        assert!(!handle.send_text_commit("still rejected after late ready"));

        // Confirm Shutdown command was queued (receiver has not yet processed it).
        let mut saw_shutdown = false;
        while let Ok(cmd) = rx.try_recv() {
            if matches!(cmd, PinnedViewerCommand::Shutdown) {
                saw_shutdown = true;
            }
        }
        assert!(saw_shutdown);
    }

    #[test]
    fn shared_decode_stats_rtel_snapshot_computes_percentiles_and_resets_window() {
        let stats = SharedDecodeStats::default();
        stats.last_zero_copy.store(true, Ordering::Release);
        stats.last_nv12_renderer.store(true, Ordering::Release);
        stats.overwritten_frames.store(3, Ordering::Relaxed);

        for i in 1u32..=20 {
            stats.record_decode_gpu(i * 100, i * 10);
            stats.record_present_to_vsync(i * 1_000);
        }

        let snap = stats.take_rtel_snapshot(5, (2160, 1620), 600);
        assert_eq!(snap.stream_gen, 5);
        assert_eq!(snap.decode_p50_us, 1_000);
        assert_eq!(snap.decode_p95_us, 1_900);
        assert_eq!(snap.present_to_vsync_p50_us, 10_000);
        assert_eq!(snap.present_to_vsync_p95_us, 19_000);
        assert_eq!(snap.gpu_p50_us, 100);
        assert_eq!(snap.overwritten_frames, 3);
        assert_eq!(snap.width, 2160);
        assert_eq!(snap.height, 1620);
        assert_eq!(snap.fps_x10, 600);
        assert!(snap.zero_copy);
        assert!(snap.nv12_renderer);

        // Window samples reset cleanly while cumulative overwritten count persists.
        let empty = stats.take_rtel_snapshot(5, (2160, 1620), 0);
        assert_eq!(empty.decode_p50_us, 0);
        assert_eq!(empty.present_to_vsync_p50_us, 0);
        assert_eq!(empty.overwritten_frames, 3);
    }

    #[test]
    fn r3_m2_active_tile_fence_rejects_stale_gen_callback_after_vcfg_advance() {
        let fence = AtomicU64::new(pack_tile_fence(4, 10));
        // Deliver VCFG(5) while gen 4's render callback is blocked.
        assert!(advance_tile_fence_monotonic(&fence, 5, 0));
        assert_eq!(fence.load(Ordering::Acquire), pack_tile_fence(5, 0));

        // Release blocked gen 4's callback -> MUST NOT regress active_tile_fence back to gen 4.
        assert!(!advance_tile_fence_monotonic(&fence, 4, 10));
        assert!(!advance_tile_fence_monotonic(&fence, 4, 999));
        assert_eq!(fence.load(Ordering::Acquire), pack_tile_fence(5, 0));

        // Gen 5 frames advance monotonically, while earlier frames in gen 5 are rejected.
        assert!(advance_tile_fence_monotonic(&fence, 5, 7));
        assert!(!advance_tile_fence_monotonic(&fence, 5, 3));
        assert_eq!(fence.load(Ordering::Acquire), pack_tile_fence(5, 7));

        let make_tile = |frame_id: u32, stream_gen: u32| {
            let mut wire = vec![0u8; plugged_in_protocol::STATIC_TILE_HEADER_LEN];
            wire[0..4].copy_from_slice(&plugged_in_protocol::MAGIC_RTIL);
            wire[4..8].copy_from_slice(&frame_id.to_le_bytes());
            wire[8..12].copy_from_slice(&stream_gen.to_le_bytes());
            wire
        };
        let packed = fence.load(Ordering::Acquire);
        assert!(!tile_passes_fence(&make_tile(99, 4), packed));
        assert!(!tile_passes_fence(&make_tile(6, 5), packed));
        assert!(tile_passes_fence(&make_tile(7, 5), packed));
    }
}
