//! Dual-channel (`VO` control + `VI` media) mutually-pinned host streamer.

use std::fmt;

use std::sync::Arc;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicI64, AtomicU8, AtomicU32, AtomicU64, Ordering,
};
use std::time::{Duration, Instant};

use crate::session_recovery::{cancelled, close_pair, replace_pair};
use crate::{LegFailureKind, SessionRecoverySupervisor};
use bytes::Bytes;
use plugged_in_media::{EncodedFrame, ReceiverVideoCapability, now_monotonic_us};
use plugged_in_platform::{
    DisplaySleepAssertionGuard, HostCursorSampler, InputInjector, ModifierPolicy,
    NetworkCoordinator, NoopInjector, PhysicalWakePolicy, PowerCoordinator, PowerEvent,
    PowerListenerGuard, SeatLease, SleepAck,
};
use plugged_in_protocol::{
    CarrierTier, CursorOwner, CursorOwnershipDecision, ReceiverKeyState, ScreenPermission,
};
use plugged_in_transport::{
    APP_CLOSE_NORMAL, APP_CLOSE_REVOKED, APP_CLOSE_SUPERSEDED, APP_CLOSE_SYSTEM_SLEEP,
    APP_CLOSE_USER_STOP, BulkPressureFeed, BulkTransferStats, BulkYieldMode, BulkYieldPolicy,
    NetworkPath, PerPathBulkYielder, QuicPeer, RebindCoordinator, RebindEvent, TransportSession,
};

use super::encoder::run_pinned_blocking_encoder;
use super::{
    PINNED_BULK_WORKLOAD_MIME, PINNED_BULK_WORKLOAD_OFFER_ID, PINNED_INJECTOR_INIT_TIMEOUT,
    fill_bulk_workload_chunk,
};
use crate::audio::AudioGrant;
use crate::binding::{BindLegRole, absorb_post_bind_datagram};
use crate::config::HostSourceMode;
use crate::host_streamer::{HostCursor, spawn_cursor_sender};
use crate::leg_pair::LegSession;
use crate::media_send::{
    DeferredFlushReport, DeferredParityQueue, FrameSendError, HostRecoverySuppressor,
    PendingHostFrameTelemetry, SEND_BUFFER_HEADROOM, SLICE_RETX_MAX_RTT_US, SliceRetxCache,
    commit_pending_frame_telemetry, effective_max_dgram, send_scheduled_with_retx_and_flags,
};
use crate::recovery::{
    FirstPictureRecoveryConfig, ForcedIdrThrottle, GateAckOutcome, GenerationFencedAbrGate,
    next_stream_generation, wire_stream_gen,
};
use crate::relay_clamp::RelayClampGovernor;
use crate::runtime::{emit_rebind_trace, network_path_code, rebind_endpoints};
use crate::telemetry_hub::TelemetryHub;
use crate::{
    InputInjectorGuard, PinnedControlDatagramOutcome, PinnedHostInputProcessor,
    encode_ptxc_datagram, encode_vcfg_datagram, encode_vgeo_datagram, telemetry,
};

/// Lock-free live telemetry updated by [`run_pinned_host_streamer`].
#[derive(Debug, Default)]
pub struct PinnedHostStats {
    replacement_generation: AtomicU64,
    replacement_ready: tokio::sync::Notify,
    pub frames_sent: AtomicU64,
    pub bitrate_kbps: AtomicU32,
    pub width: AtomicU32,
    pub height: AtomicU32,
    pub injected_events: AtomicU64,
    /// Count of viewer control/feedback datagrams (`VACK`, `CLKP`, `SYNC`, `RDY0`, `PIIN`, `PIKS`)
    /// received on the `VO` control session.
    pub control_packets_rx: AtomicU64,
    /// Last pair whose own stream generation received a first-picture VACK.
    pub confirmed_pair_generation: AtomicU64,
    /// Frames whose remaining slices were aborted because the live media path
    /// `max_datagram_size()` shrank mid-frame (`TransportError::OversizedDatagram`).
    pub oversized_datagram_drops: AtomicU64,
    /// Frames given up on part-sent because the send buffer did not drain in time.
    pub frames_shed: AtomicU64,
    /// Frames held back because they depended on one that was shed.
    pub frames_held: AtomicU64,
    /// Debounced wake / network-change rebinds handled (`W3-03`).
    pub rebinds: AtomicU64,
    /// Endpoint `rebind_and_flush()` calls that failed during those rebinds.
    pub rebind_failures: AtomicU64,
    /// ABR `min_rtt` re-anchors from a rebind or a `media_session.network_path()` change.
    pub path_switches: AtomicU64,
    /// Resolved single cursor owner (`CursorOwner as u8`; default `PicrOverlay`).
    pub cursor_owner: AtomicU8,
    /// Set when this viewer's input was ignored because another device is in control, until
    /// the viewer has been told.
    input_ignored: AtomicBool,
    /// Whether host capture composites the cursor into video frames.
    pub capture_shows_cursor: AtomicBool,
    /// Configured synthetic bulk workload size (`0` = no workload).
    pub bulk_target_bytes: AtomicU64,
    /// Bulk payload bytes written on the `VO` `-10` uni-stream (set on completion).
    pub bulk_bytes_sent: AtomicU64,
    /// Adaptive chunks written for the bulk workload (set on completion).
    pub bulk_chunks_sent: AtomicU64,
    /// Chunks before which the per-path yielder backed off (set on completion).
    pub bulk_yield_events: AtomicU64,
    /// Total yield time across the bulk transfer in microseconds (set on completion).
    pub bulk_total_yield_us: AtomicU64,
    /// Wall-clock duration of the bulk transfer in microseconds (set on completion).
    pub bulk_duration_us: AtomicU64,
    /// `true` once the whole bulk workload was written and the stream finished.
    pub bulk_completed: AtomicBool,
    /// Whether the bulk workload ran with adaptive yielding enabled.
    pub bulk_yielding_enabled: AtomicBool,
    /// Whether Apple Silicon VideoToolbox hardware acceleration was active (`WX-02b`).
    pub vt_hw_accel: AtomicBool,
    /// Whether `kVTCompressionPropertyKey_DataRateLimits` was enabled on the encoder (`WX-02b`).
    pub vt_data_rate_limits_enabled: AtomicBool,
    /// Active headroom multiplier in milli-units (e.g. `1750` = `1.75×`; `0` when OFF).
    pub vt_data_rate_limit_mult_milli: AtomicU32,
    /// Whether `vt_data_rate_limits_os_status` was populated by a `VTSessionSetProperty` call.
    pub vt_data_rate_limits_has_status: AtomicBool,
    /// Exact `OSStatus` returned by `VTSessionSetProperty(kVTCompressionPropertyKey_DataRateLimits)`.
    pub vt_data_rate_limits_os_status: AtomicI32,
    /// Readback byte ceiling from `VTSessionCopyProperty(DataRateLimits)` (`0` if unset/none).
    pub vt_data_rate_limits_readback_bytes: AtomicI64,
    /// Readback window duration in milliseconds (`1000` for `1.0 s`, `0` if unset/none).
    pub vt_data_rate_limits_readback_window_ms: AtomicU32,
    /// Live `VI` carrier tier ([`CarrierTier::to_code`]).
    pub carrier_tier: AtomicU8,
    /// `true` while the `VI` leg is relayed over HTTPS/TCP and `CappedRecovery`-clamped.
    pub relayed_low_bandwidth: AtomicBool,
    /// Bulk transfers aborted because the leg entered `IrohRelay` (`HardNoRelay`).
    pub bulk_relay_suppressed: AtomicU64,
    /// Accepted `STRS` stress directives.
    pub stress_directives_applied: AtomicU64,
    /// Refused (unauthorized) `STRS` stress directives.
    pub stress_directives_refused: AtomicU64,
    /// Active viewer-requested [`plugged_in_protocol::QualityPreset`] (`u8` tag, default `Auto = 0`).
    quality_preset: AtomicU8,
    /// Count of duplicate or out-of-window `PIIN` input datagrams dropped by
    /// [`DualLegInputDeduper`](crate::DualLegInputDeduper) on the `VO` control leg.
    pub input_duplicates_dropped: AtomicU64,
    /// Native capture/encode/control workers detached or faulted at teardown (F-13).
    /// Non-zero means the session did NOT exit cleanly: a wedged or panicked worker occurred.
    pub abandoned_workers: AtomicU64,
    /// Age (time since spawn) of the most recently abandoned worker, in milliseconds.
    pub last_abandoned_worker_age_ms: AtomicU64,
    /// Name and fault line of the most recently abandoned worker.
    last_abandoned_worker: std::sync::Mutex<Option<String>>,
    /// Shared bounded collector of every abandoned/faulted worker with exact name, spawn time,
    /// teardown wait, and disposition (F-13).
    fault_collector: super::FaultCollector,
    /// Optional `PIFS` v1 host acceptor configuration (set before session launch).
    pifs_config: std::sync::Mutex<Option<crate::pifs_service::HostPifsConfig>>,
    /// Negotiated `PIFS` v1 capabilities for this session (`None` when unnegotiated).
    pifs_capabilities: std::sync::Mutex<Option<plugged_in_protocol::PifsCapabilities>>,
    /// Host-to-viewer `PIFS` v1 sender populated once the Quinn `VO` control leg is live.
    pifs_sender: std::sync::Mutex<Option<crate::pifs_service::PinnedHostPifsSender>>,
    /// Accepted incoming `PIFS` file offers (Rung 1 eager + Rung 2 lazy).
    pifs_drops_accepted: AtomicU64,
    /// Rejected or failed incoming `PIFS` file offers.
    pifs_drops_rejected: AtomicU64,
    /// Rung 2 lazy mounts accepted on this session.
    pifs_lazy_mounts_active: AtomicU64,
    /// Most recent 1 Hz redacted viewer runtime telemetry (`RTEL`) with arrival timestamp.
    viewer_rtel: std::sync::Mutex<Option<(Instant, plugged_in_protocol::ViewerRuntimeTelemetry)>>,
    /// Whether bilateral `MAGIC_GDR1` loss recovery negotiated on the active pair.
    gdr_negotiated: AtomicBool,
    /// Headless integration-test override allowing `MAGIC_GDR1` negotiation without hardware
    /// VA-API GDR support. Never enabled in production.
    gdr_test_verified_override: AtomicBool,
    /// Active GDR recovery wave state (`0 = idle`, `1 = wave start pending`, `2 = wave active`).
    gdr_wave_state: AtomicU8,
}

impl PinnedHostStats {
    /// Returns `true` when bilateral `MAGIC_GDR1` loss recovery is active on the current pair.
    #[must_use]
    pub fn gdr_loss_recovery_negotiated(&self) -> bool {
        self.gdr_negotiated.load(Ordering::Acquire)
    }

    pub(crate) fn set_gdr_negotiated(&self, active: bool) {
        self.gdr_negotiated.store(active, Ordering::Release);
    }

    /// Test-only override permitting `MAGIC_GDR1` negotiation in headless loopback tests when
    /// the local host GPU lacks verified GDR loss recovery. Never set in production.
    #[doc(hidden)]
    pub fn set_gdr_test_verified_override(&self, verified: bool) {
        self.gdr_test_verified_override
            .store(verified, Ordering::Release);
    }

    fn gdr_test_verified_override(&self) -> bool {
        self.gdr_test_verified_override.load(Ordering::Acquire)
    }

    /// Test-only hook arming a GDR recovery wave so the production `media_task` sender emits
    /// `FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START` on the next P-frame and `FLAG_GDR_RECOVERY` on
    /// subsequent P-frames until a keyframe or [`Self::clear_gdr_wave_for_test`].
    #[doc(hidden)]
    pub fn arm_gdr_wave_for_test(&self) {
        self.gdr_wave_state.store(1, Ordering::Release);
    }

    /// Test-only hook clearing any armed GDR recovery wave.
    #[doc(hidden)]
    pub fn clear_gdr_wave_for_test(&self) {
        self.gdr_wave_state.store(0, Ordering::Release);
    }

    fn take_gdr_wave_slice_flags(&self) -> u16 {
        loop {
            match self.gdr_wave_state.load(Ordering::Acquire) {
                1 => {
                    if self
                        .gdr_wave_state
                        .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return plugged_in_media::FLAG_GDR_RECOVERY
                            | plugged_in_media::FLAG_GDR_WAVE_START;
                    }
                }
                2 => return plugged_in_media::FLAG_GDR_RECOVERY,
                _ => return 0,
            }
        }
    }
    /// Wake only the pair preceding a validated seat rendezvous. A wake that races
    /// transport failure cannot tear down the newly installed pair.
    pub fn request_pair_replacement(&self, generation: u64) {
        self.replacement_generation
            .fetch_max(generation, Ordering::SeqCst);
        self.replacement_ready.notify_waiters();
    }

    /// Record that this viewer's input was ignored because another device is in control.
    pub fn note_input_ignored(&self) {
        self.input_ignored.store(true, Ordering::Relaxed);
    }

    async fn replacement_requested(&self, active: u64) {
        loop {
            let notified = self.replacement_ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.replacement_generation.load(Ordering::SeqCst) > active {
                return;
            }
            notified.await;
        }
    }

    #[must_use]
    pub fn new() -> Self {
        let s = Self::default();
        s.carrier_tier
            .store(CarrierTier::Unavailable.to_code(), Ordering::Release);
        s
    }

    /// Store the latest 1 Hz redacted viewer runtime telemetry (`RTEL`) snapshot.
    pub(crate) fn set_viewer_rtel(&self, rtel: plugged_in_protocol::ViewerRuntimeTelemetry) {
        *self
            .viewer_rtel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((Instant::now(), rtel));
    }

    /// Read the latest viewer runtime telemetry snapshot if received within the last 5 seconds.
    #[must_use]
    pub fn viewer_rtel(&self) -> Option<plugged_in_protocol::ViewerRuntimeTelemetry> {
        let guard = self
            .viewer_rtel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.and_then(|(seen_at, rtel)| {
            (seen_at.elapsed() <= Duration::from_secs(5)).then_some(rtel)
        })
    }

    /// Record a worker detached or faulted at teardown (F-13) so callers report a fault, not a
    /// clean exit.
    pub(crate) fn record_abandoned_worker(&self, worker: &super::AbandonedWorker) {
        let age_ms = u64::try_from(worker.age.as_millis()).unwrap_or(u64::MAX);
        self.last_abandoned_worker_age_ms
            .store(age_ms, Ordering::Release);
        *self
            .last_abandoned_worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(worker.notice());
        self.fault_collector.record(worker.clone());
        self.abandoned_workers.fetch_add(1, Ordering::AcqRel);
    }

    /// Native workers abandoned or faulted at teardown (`0` = every worker exited cleanly).
    #[must_use]
    pub fn abandoned_workers(&self) -> u64 {
        self.abandoned_workers.load(Ordering::Acquire)
    }

    /// Fault line of the most recently abandoned worker (name, wait and age), if any.
    #[must_use]
    pub fn last_abandoned_worker(&self) -> Option<String> {
        self.last_abandoned_worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Every recorded teardown worker fault as `(name, age, waited, disposition, notice)`.
    ///
    /// Preserves distinct worker identities and actual spawn-based ages when multiple workers
    /// abandon or panic during the same teardown.
    #[must_use]
    pub fn abandoned_worker_records(
        &self,
    ) -> Vec<(String, Duration, Duration, &'static str, String)> {
        self.fault_collector
            .snapshot()
            .into_iter()
            .map(|w| {
                let notice = w.notice();
                (
                    w.name.to_owned(),
                    w.age,
                    w.waited,
                    w.disposition.as_str(),
                    notice,
                )
            })
            .collect()
    }

    /// Live companion carrier tier of the `VI` leg.
    #[must_use]
    pub fn carrier_tier(&self) -> CarrierTier {
        CarrierTier::from_code(self.carrier_tier.load(Ordering::Acquire))
    }

    /// `Relayed · Low-Bandwidth` HUD pill state.
    #[must_use]
    pub fn is_relayed_low_bandwidth(&self) -> bool {
        self.relayed_low_bandwidth.load(Ordering::Acquire)
    }

    /// Active viewer-requested [`plugged_in_protocol::QualityPreset`].
    #[must_use]
    pub fn quality_preset(&self) -> plugged_in_protocol::QualityPreset {
        plugged_in_protocol::QualityPreset::from_u8(self.quality_preset.load(Ordering::Acquire))
    }

    /// Update the active [`plugged_in_protocol::QualityPreset`] for the encoder loop to apply live.
    pub fn set_quality_preset(&self, preset: plugged_in_protocol::QualityPreset) {
        self.quality_preset.store(preset as u8, Ordering::Release);
    }

    #[must_use]
    pub fn frames_sent(&self) -> u64 {
        self.frames_sent.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bitrate_kbps(&self) -> u32 {
        self.bitrate_kbps.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn width(&self) -> u32 {
        self.width.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn height(&self) -> u32 {
        self.height.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn injected_events(&self) -> u64 {
        self.injected_events.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn control_packets_rx(&self) -> u64 {
        self.control_packets_rx.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn input_duplicates_dropped(&self) -> u64 {
        self.input_duplicates_dropped.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn oversized_datagram_drops(&self) -> u64 {
        self.oversized_datagram_drops.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn rebinds(&self) -> u64 {
        self.rebinds.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn rebind_failures(&self) -> u64 {
        self.rebind_failures.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn path_switches(&self) -> u64 {
        self.path_switches.load(Ordering::Acquire)
    }

    /// Resolved single cursor owner for the current stream.
    #[must_use]
    pub fn cursor_owner(&self) -> CursorOwner {
        if self.cursor_owner.load(Ordering::Acquire) == CursorOwner::EmbeddedInVideo as u8 {
            CursorOwner::EmbeddedInVideo
        } else {
            CursorOwner::PicrOverlay
        }
    }

    /// Whether host capture composites the cursor into video frames.
    #[must_use]
    pub fn capture_shows_cursor(&self) -> bool {
        self.capture_shows_cursor.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bulk_target_bytes(&self) -> u64 {
        self.bulk_target_bytes.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bulk_bytes_sent(&self) -> u64 {
        self.bulk_bytes_sent.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bulk_chunks_sent(&self) -> u64 {
        self.bulk_chunks_sent.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bulk_yield_events(&self) -> u64 {
        self.bulk_yield_events.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bulk_total_yield_us(&self) -> u64 {
        self.bulk_total_yield_us.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bulk_duration_us(&self) -> u64 {
        self.bulk_duration_us.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bulk_completed(&self) -> bool {
        self.bulk_completed.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bulk_yielding_enabled(&self) -> bool {
        self.bulk_yielding_enabled.load(Ordering::Acquire)
    }

    fn store_bulk_start(&self, workload: PinnedBulkWorkloadConfig) {
        self.bulk_target_bytes
            .store(workload.payload_bytes as u64, Ordering::Release);
        self.bulk_yielding_enabled.store(
            workload.yield_policy.mode == BulkYieldMode::Enabled,
            Ordering::Release,
        );
    }

    fn store_bulk_completed(&self, transfer: &BulkTransferStats) {
        self.bulk_bytes_sent
            .store(transfer.bytes_sent, Ordering::Release);
        self.bulk_chunks_sent
            .store(transfer.chunks_sent, Ordering::Release);
        self.bulk_yield_events
            .store(transfer.yield_events, Ordering::Release);
        self.bulk_total_yield_us
            .store(transfer.total_yield_us, Ordering::Release);
        self.bulk_duration_us
            .store(transfer.duration_us, Ordering::Release);
        // Published last so a reader that sees `true` also sees the transfer summary.
        self.bulk_completed.store(true, Ordering::Release);
    }

    pub(super) fn store_cursor_decision(&self, decision: CursorOwnershipDecision) {
        self.cursor_owner
            .store(decision.owner as u8, Ordering::Release);
        self.capture_shows_cursor
            .store(decision.capture_shows_cursor, Ordering::Release);
    }

    /// Opt this host session into accepting incoming `PIFS` v1 bi-streams on `VO`.
    /// Must be configured before [`run_pinned_host_streamer`] begins its active loop.
    pub fn set_pifs_config(&self, config: crate::pifs_service::HostPifsConfig) {
        *self
            .pifs_config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(config);
    }

    /// Clear the attached `PIFS` v1 host acceptor configuration, releasing callback references
    /// deterministically even if a session task is aborted.
    pub fn clear_pifs_config(&self) {
        *self
            .pifs_config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Current `PIFS` v1 host acceptor configuration, if enabled.
    #[must_use]
    pub fn pifs_config(&self) -> Option<crate::pifs_service::HostPifsConfig> {
        self.pifs_config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Record negotiated `PIFS` v1 capabilities for both host acceptance and host-to-viewer sends.
    pub fn set_pifs_capabilities(&self, caps: plugged_in_protocol::PifsCapabilities) {
        *self
            .pifs_capabilities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(caps);
        if let Some(sender) = self.pifs_sender() {
            sender.set_capabilities(caps);
        }
    }

    /// Negotiated `PIFS` v1 capabilities for this host session, if recorded.
    #[must_use]
    pub fn pifs_capabilities(&self) -> Option<plugged_in_protocol::PifsCapabilities> {
        *self
            .pifs_capabilities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Host-to-viewer `PIFS` v1 sender handle while the Quinn `VO` control leg is live.
    #[must_use]
    pub fn pifs_sender(&self) -> Option<crate::pifs_service::PinnedHostPifsSender> {
        self.pifs_sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set_pifs_sender(&self, sender: crate::pifs_service::PinnedHostPifsSender) {
        *self
            .pifs_sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sender);
    }

    pub(crate) fn clear_pifs_sender(&self) {
        *self
            .pifs_sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Initiate a host-to-viewer `PIFS` v1 file drop over the live Quinn `VO` leg.
    pub async fn send_file_drop_to_viewer(
        &self,
        paths: Vec<std::path::PathBuf>,
        origin: plugged_in_protocol::DropOrigin,
        target: Option<plugged_in_protocol::DropTargetHint>,
        max_quota_bytes: u64,
        lazy_supported: bool,
    ) -> crate::pifs_service::ViewerFileDropOutcome {
        let Some(sender) = self.pifs_sender() else {
            return crate::pifs_service::ViewerFileDropOutcome::Unsupported(
                "host PIFS sender is not connected".into(),
            );
        };
        sender
            .send_file_drop_to_viewer(paths, origin, target, max_quota_bytes, lazy_supported)
            .await
    }

    #[must_use]
    pub fn pifs_drops_accepted(&self) -> u64 {
        self.pifs_drops_accepted.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn pifs_drops_rejected(&self) -> u64 {
        self.pifs_drops_rejected.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn pifs_lazy_mounts_active(&self) -> u64 {
        self.pifs_lazy_mounts_active.load(Ordering::Acquire)
    }

    /// Alias for [`Self::pifs_lazy_mounts_active`]: number of live kernel-mounted lazy `PIFS`
    /// filesystems currently held on this host session.
    #[must_use]
    pub fn active_lazy_mounts(&self) -> u64 {
        self.pifs_lazy_mounts_active()
    }

    pub(crate) fn record_pifs_accepted(&self) {
        self.pifs_drops_accepted.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn record_pifs_rejected(&self) {
        self.pifs_drops_rejected.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn inc_pifs_lazy_mounts(&self) {
        self.pifs_lazy_mounts_active.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn dec_pifs_lazy_mounts(&self) {
        self.pifs_lazy_mounts_active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Synthetic low-priority bulk workload streamed on the `VO` leg's `-10` uni-stream
/// concurrently with live video (`W3-05`). The payload comes from
/// [`fill_bulk_workload_chunk`](super::fill_bulk_workload_chunk), so viewers can verify it
/// against [`expected_bulk_workload_sha256_hex`](super::expected_bulk_workload_sha256_hex).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedBulkWorkloadConfig {
    /// Payload size in bytes (`0` disables the workload).
    pub payload_bytes: usize,
    /// Tunables for the session's own [`PerPathBulkYielder`].
    pub yield_policy: BulkYieldPolicy,
}

impl PinnedBulkWorkloadConfig {
    /// Default yield tunables with the given mode.
    #[must_use]
    pub fn new(payload_bytes: usize, yield_mode: BulkYieldMode) -> Self {
        Self {
            payload_bytes,
            yield_policy: BulkYieldPolicy::for_mode(yield_mode),
        }
    }
}

/// Per-session policy for macOS VideoToolbox `kVTCompressionPropertyKey_DataRateLimits`
/// (`[mult * bps / 8, 1.0]`, updated coherently on `set_bitrate_kbps`).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum VtDataRateLimitsMode {
    /// Inherit [`plugged_in_media::EncoderConfig::default_vt_data_rate_limit_multiplier`].
    #[default]
    Default,
    /// Explicitly disable `DataRateLimits` (unconstrained).
    Off,
    /// Explicitly enable `DataRateLimits` with the specified 1-second headroom multiplier
    /// (e.g., `1.5`, `1.75`, `2.0`).
    Multiplier(f64),
}

impl VtDataRateLimitsMode {
    /// Resolve this override to the concrete `EncoderConfig::data_rate_limit_multiplier` value.
    #[must_use]
    pub fn resolve(self) -> Option<f64> {
        match self {
            Self::Default => {
                plugged_in_media::EncoderConfig::default_vt_data_rate_limit_multiplier()
            }
            Self::Off => None,
            Self::Multiplier(m) if m.is_finite() && m > 0.0 => Some(m),
            Self::Multiplier(_) => None,
        }
    }
}

/// Configuration for [`run_pinned_host_streamer`] operating over two already-bound
/// mutually-pinned sessions: `control_session` (`VO`) and `media_session` (`VI`).
pub struct PinnedHostConfig {
    pub recovery: Option<crate::SessionRecoveryConfig>,
    /// `VO` control/input leg (`SessionRole::Input`): `VCFG`, `CLKP`/`CLKR`, `SYNC`, `RDY0`,
    /// `VACK`, `PICR`, and `PIIN` (only when `permissions == Interactive`).
    pub control_session: LegSession,
    /// `VI` media leg (`SessionRole::Media`): `PIVD` FEC video slices only.
    pub media_session: LegSession,
    pub source: HostSourceMode,
    /// Host-authoritative interaction scope. `ViewOnly` never instantiates an injector and
    /// hard-refuses every `PIIN` frame.
    pub permissions: ScreenPermission,
    /// Single owned [`SeatLease`] passed from `plugged-in-agent` / `SeatService` so input
    /// injection never acquires a competing lease.
    pub seat_lease: Option<Arc<SeatLease>>,
    /// When `true`, use [`NoopInjector`] instead of OS input injection (for headless tests).
    pub use_noop_injector: bool,
    /// Optional caller-provided injector (takes precedence over `use_noop_injector` and native
    /// injection). Dropped unused when `permissions == ViewOnly`.
    pub custom_injector: Option<Box<dyn InputInjector>>,
    /// Optional structured drop telemetry / flight recorder sink.
    pub telemetry: Option<Arc<TelemetryHub>>,
    pub shutdown: tokio::sync::watch::Receiver<bool>,
    pub stats: Arc<PinnedHostStats>,
    /// Optional process power coordinator. When set, the session holds a display-sleep
    /// assertion while active and tears down (input -> media -> display -> sleep ack) on
    /// [`PowerEvent::SystemWillSleep`].
    pub power: Option<Arc<PowerCoordinator>>,
    /// Strictly opt-in physical monitor wake on attach (default OFF; never for
    /// [`HostSourceMode::Virtual`]). Only consulted when `power` is set.
    pub physical_wake_policy: PhysicalWakePolicy,
    /// Optional network-change source. Together with `power` (`SystemDidWake`), it drives a
    /// ~75 ms debounced port-preserving `rebind_and_flush()` of `control_peer` / `media_peer`,
    /// an ABR `min_rtt` re-anchor, and a recovery IDR.
    pub network: Option<Arc<NetworkCoordinator>>,
    /// Endpoint owning `control_session`, rebound on wake / network change (skipped if `None`).
    pub control_peer: Option<Arc<QuicPeer>>,
    /// Endpoint owning `media_session`, rebound on wake / network change (skipped if `None`;
    /// rebound once when it is the same endpoint as `control_peer`).
    pub media_peer: Option<Arc<QuicPeer>>,
    /// Requested cursor owner (default [`CursorOwner::PicrOverlay`]). Falls back to
    /// [`CursorOwner::EmbeddedInVideo`] when the cursor sampler cannot produce `PICR`.
    pub cursor_owner: Option<CursorOwner>,
    /// Optional host cursor sampler (defaults to
    /// [`native_cursor_sampler`](plugged_in_platform::native_cursor_sampler)).
    pub cursor_sampler: Option<Arc<dyn HostCursorSampler>>,
    /// Optional per-session media pressure feed for bulk senders on this session. The host
    /// publishes ABR state (`VACK` + encoder polls) and paired `VI` path stats into it. When
    /// `None` and `bulk_workload` is set, a private per-session feed is created.
    pub bulk_pressure_feed: Option<BulkPressureFeed>,
    /// Optional synthetic bulk workload streamed on `VO` concurrently with video.
    pub bulk_workload: Option<PinnedBulkWorkloadConfig>,
    /// Optional explicit initial/max encoder target bitrate in kbps (`None` = default 20 Mbps init,
    /// 35 Mbps max). Used by high-rate benchmark suites so ABR targets a reproducible ceiling.
    pub target_bitrate_kbps: Option<u32>,
    /// When `true` with `HostSourceMode::Synthetic`, generate deterministic high-entropy frames
    /// (`generate_high_entropy_test_card_with_format`) to exercise encoder rate control.
    pub high_entropy_synthetic: bool,
    /// Optional per-session override for macOS VideoToolbox `kVTCompressionPropertyKey_DataRateLimits`.
    pub vt_data_rate_limits_mode: VtDataRateLimitsMode,
    /// Optional receiver hardware decoder ceiling (e.g. `ReceiverVideoCapability::hevc_1080p60()`
    /// for mobile SoCs such as Qualcomm SM6375 with a hard `1920x1088` HEVC ceiling).
    pub receiver_video_capability: Option<ReceiverVideoCapability>,
    /// Optional explicit virtual display width requested by the viewer (never inferred from
    /// `receiver_video_capability` upper bounds).
    pub requested_width: Option<u32>,
    /// Optional explicit virtual display height requested by the viewer (never inferred from
    /// `receiver_video_capability` upper bounds).
    pub requested_height: Option<u32>,
    /// Optional negotiated video pixel format (`None` defaults to `PixelFormat::Nv12`).
    pub pixel_format: Option<plugged_in_media::PixelFormat>,
    /// Locked Decision 3 relay governor (`None` = fresh default `CappedRecovery` governor).
    /// Clamps video to `<= 1.5 Mbps` / `<= 30 fps` while the `VI` leg is relayed over
    /// HTTPS/TCP and lifts the clamp the instant a direct path returns.
    pub relay_clamp: Option<Arc<RelayClampGovernor>>,
    /// Host-side `diagnostics_stress` / owner permission gating `STRS` stress directives.
    pub diagnostics_stress: bool,
    /// Active Tier 3 `iroh` rig owning `control_session` / `media_session` when they are
    /// `LegSession::Iroh`: rebound (`network_change`) alongside the `quinn` endpoints on
    /// every debounced wake / network change. Always `None` without `iroh-wan`.
    pub iroh_rig: Option<crate::IrohRigHandle>,
    /// Optional Phase 3B/3C/3D zero-reencode HEVC portal attachment.
    pub portal: Option<crate::portal::PortalHostAttachment>,
    /// Optional Phase 4A `StaticRefiner` v2 `MAGIC_RTIL` lossless RGB dirty-tile feed sent on the
    /// `VI` bulk lane strictly when idle and never competing with video frames or input.
    pub static_tile_rx: Option<tokio::sync::mpsc::Receiver<Bytes>>,
    /// Opt-in flag for bilateral `MAGIC_GDR1` Gradual Decoder Refresh loss recovery negotiation.
    /// Defaults to `false` (fail closed to IDR). Even when `true`, Linux hosts only echo
    /// `MAGIC_GDR1` when `probe_vaapi_gdr_capabilities().is_loss_recovery_ready()` returns `true`.
    pub gdr_loss_recovery: bool,
}

impl PinnedHostConfig {
    /// Headless test source. Exercise the normal sender, feedback and input
    /// readers with synthetic encoded pictures without a GPU or a seat lease.
    #[doc(hidden)]
    pub async fn run_synthetic_frames(
        self,
        frames: std::sync::mpsc::Receiver<EncodedFrame>,
    ) -> Result<(), String> {
        if self.source != HostSourceMode::Synthetic || !self.use_noop_injector {
            return Err("synthetic frames require a synthetic source and no OS injector".into());
        }
        run_streamer(self, None, None, None, None, None, Some(frames)).await
    }

    /// Headless test source with optional uplink [`crate::camera::CameraSink`], guaranteeing
    /// zero GPU / VA-API encoder initialisation across startup and shutdown.
    #[doc(hidden)]
    pub async fn run_synthetic_frames_with_camera(
        self,
        frames: std::sync::mpsc::Receiver<EncodedFrame>,
        camera: Option<crate::camera::CameraSink>,
    ) -> Result<(), String> {
        if self.source != HostSourceMode::Synthetic || !self.use_noop_injector {
            return Err("synthetic frames require a synthetic source and no OS injector".into());
        }
        run_streamer(self, None, None, None, None, camera, Some(frames)).await
    }

    /// Linux benchmark hook. The caller supplies synthetic NV12 pixels for each frame and
    /// may observe accepted input through a custom in-memory injector.
    #[cfg(target_os = "linux")]
    pub async fn run_synthetic_benchmark(
        self,
        render: impl FnMut(u32, u32, u32) -> plugged_in_media::Nv12Buffer + Send + 'static,
    ) -> Result<(), String> {
        self.run_synthetic_av_benchmark(render, None).await
    }

    /// The same generated-pixel benchmark with an optional, separately
    /// granted audio track. No desktop capture or OS input injection.
    #[cfg(target_os = "linux")]
    pub async fn run_synthetic_av_benchmark(
        self,
        render: impl FnMut(u32, u32, u32) -> plugged_in_media::Nv12Buffer + Send + 'static,
        audio: Option<AudioGrant>,
    ) -> Result<(), String> {
        if self.source != HostSourceMode::Synthetic
            || !self.use_noop_injector
            || self.high_entropy_synthetic
        {
            return Err("benchmark requires synthetic source and no OS injection".into());
        }
        run_streamer(self, None, Some(Box::new(render)), audio, None, None, None).await
    }

    /// Rebind the session endpoints (debounced ~75 ms) on network changes from `network`.
    #[must_use]
    pub fn with_network(mut self, network: Arc<NetworkCoordinator>) -> Self {
        self.network = Some(network);
        self
    }

    /// Endpoints owning the `VO` / `VI` sessions, rebound on wake / network change.
    #[must_use]
    pub fn with_endpoints(
        mut self,
        control_peer: Arc<QuicPeer>,
        media_peer: Arc<QuicPeer>,
    ) -> Self {
        self.control_peer = Some(control_peer);
        self.media_peer = Some(media_peer);
        self
    }

    /// Request a cursor owner (resolved against the sampler's `PICR` support at stream start).
    #[must_use]
    pub fn with_cursor_owner(mut self, owner: CursorOwner) -> Self {
        self.cursor_owner = Some(owner);
        self
    }

    /// Use a custom host cursor sampler instead of the native one.
    #[must_use]
    pub fn with_cursor_sampler(mut self, sampler: Arc<dyn HostCursorSampler>) -> Self {
        self.cursor_sampler = Some(sampler);
        self
    }

    /// Publish this session's ABR and paired media pressure into `feed`.
    #[must_use]
    pub fn with_bulk_pressure_feed(mut self, feed: BulkPressureFeed) -> Self {
        self.bulk_pressure_feed = Some(feed);
        self
    }

    /// Stream a synthetic bulk workload on `VO` concurrently with video.
    #[must_use]
    pub fn with_bulk_workload(mut self, workload: PinnedBulkWorkloadConfig) -> Self {
        self.bulk_workload = Some(workload);
        self
    }

    /// Clamp host capture/encode resolution to `capability` (e.g. `1920x1080` for mobile viewers).
    #[must_use]
    pub fn with_receiver_video_capability(mut self, capability: ReceiverVideoCapability) -> Self {
        self.receiver_video_capability = Some(capability);
        self
    }

    /// Set explicit requested virtual display dimensions (distinct from decoder upper bounds).
    #[must_use]
    pub fn with_requested_display_size(mut self, width: u32, height: u32) -> Self {
        self.requested_width = Some(width);
        self.requested_height = Some(height);
        self
    }

    /// Opt-in runtime composition hook attaching a zero-reencode HEVC portal source, optional
    /// direct-input bridge, and optional live [`plugged_in_protocol::PortalRect`] watch stream.
    ///
    /// Wired by the multi-hop coordinator / FFI layer (`PluggedInViewerSession` / Apple FFI);
    /// defaults to `None` (fail-closed off) for ordinary single-hop sessions.
    #[must_use]
    pub fn with_portal(mut self, attachment: crate::portal::PortalHostAttachment) -> Self {
        self.portal = Some(attachment);
        self
    }

    /// Configure the outer viewer's advertised [`plugged_in_protocol::VideoChromaCapabilities`]
    /// on an attached portal so incompatible late chroma publication retires the portal
    /// dynamically (R44 M5).
    #[must_use]
    pub fn with_portal_viewer_chroma(
        mut self,
        viewer_video_chroma: Option<plugged_in_protocol::VideoChromaCapabilities>,
    ) -> Self {
        if let Some(ref mut portal) = self.portal {
            portal.viewer_video_chroma = viewer_video_chroma;
        }
        self
    }

    /// Opt-in runtime composition hook attaching a Phase 4A `MAGIC_RTIL` lossless RGB dirty-tile
    /// receiver drained strictly behind video frames, input activity, relay clamping, and ABR
    /// stress.
    ///
    /// Wired by the multi-hop coordinator / FFI layer (`PluggedInViewerSession` / Apple FFI);
    /// defaults to `None` (fail-closed off) for ordinary single-hop sessions.
    #[must_use]
    pub fn with_static_tile_rx(mut self, rx: tokio::sync::mpsc::Receiver<Bytes>) -> Self {
        self.static_tile_rx = Some(rx);
        self
    }

    /// Opt-in hook enabling bilateral `MAGIC_GDR1` Gradual Decoder Refresh loss recovery
    /// negotiation (fail-closed `false` by default for ordinary single-hop sessions).
    ///
    /// Even when set to `true`, the host only echoes `MAGIC_GDR1` on Linux when
    /// `plugged_in_media::probe_vaapi_gdr_capabilities()` reports `is_loss_recovery_ready()`.
    #[must_use]
    pub fn with_gdr_loss_recovery(mut self, enabled: bool) -> Self {
        self.gdr_loss_recovery = enabled;
        self
    }
}

impl fmt::Debug for PinnedHostConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedHostConfig")
            .field("control_remote_addr", &self.control_session.remote_addr())
            .field("media_remote_addr", &self.media_session.remote_addr())
            .field("source", &self.source)
            .field("permissions", &self.permissions)
            .field("has_seat_lease", &self.seat_lease.is_some())
            .field("use_noop_injector", &self.use_noop_injector)
            .field("has_custom_injector", &self.custom_injector.is_some())
            .field("has_telemetry", &self.telemetry.is_some())
            .field("has_power", &self.power.is_some())
            .field("physical_wake_policy", &self.physical_wake_policy)
            .field("has_network", &self.network.is_some())
            .field("has_control_peer", &self.control_peer.is_some())
            .field("has_media_peer", &self.media_peer.is_some())
            .field("cursor_owner", &self.cursor_owner)
            .field("has_cursor_sampler", &self.cursor_sampler.is_some())
            .field("has_bulk_pressure_feed", &self.bulk_pressure_feed.is_some())
            .field("bulk_workload", &self.bulk_workload)
            .field("requested_width", &self.requested_width)
            .field("requested_height", &self.requested_height)
            .field("has_portal", &self.portal.is_some())
            .field("has_static_tile_rx", &self.static_tile_rx.is_some())
            .field("gdr_loss_recovery", &self.gdr_loss_recovery)
            .finish_non_exhaustive()
    }
}

/// RAII guard guaranteeing the dedicated OS capture thread and internal tasks stop immediately
/// even if `run_pinned_host_streamer` is aborted or dropped mid-stream on a static screen.
struct HostStopGuard {
    stop_flag: Arc<AtomicBool>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    input_wake: Arc<(std::sync::Mutex<u64>, std::sync::Condvar)>,
}

impl Drop for HostStopGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        if let Ok(_guard) = self.input_wake.0.lock() {
            self.input_wake.1.notify_all();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinnedSendOutcome {
    Sent,
    DroppedCongested,
    Rejected,
    /// Live path MTU shrank mid-frame; remaining slices aborted, session still healthy.
    OversizedDatagram {
        attempted: usize,
        max_allowed: Option<usize>,
    },
    Closed,
}

/// Slice + send one frame on the `VI` media leg (generic over [`TransportSession`] so
/// deterministic `SimSession` tests exercise the exact production code).
#[cfg(test)]
pub(crate) async fn send_encoded_frame_pinned<S: TransportSession>(
    media_session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
) -> PinnedSendOutcome {
    send_encoded_frame_pinned_counted(
        media_session,
        frame,
        max_dgram,
        fec_group_size,
        false,
        None,
        None,
        None,
        0,
    )
    .await
    .0
}

/// Handle one incoming Direct-LAN `MAGIC_NACK` capability probe or `MAGIC_SNK1` selective
/// slice retransmit request on `VO` BEFORE [`PinnedHostInputProcessor`] so neither ever
/// refreshes the host input deadman timer or perturbs ABR state.
///
/// Returns `true` when the datagram belonged to the `NACK`/`SNK1` namespace (even if malformed
/// or rejected by policy gates) and must not be forwarded further.
pub(crate) fn handle_nack_control_datagram<C: TransportSession, M: TransportSession>(
    ctrl_session: &C,
    media_session: &M,
    media_tier: CarrierTier,
    dgram: &[u8],
    peer_supports_nack: &AtomicBool,
    retx_cache: &std::sync::Mutex<SliceRetxCache>,
    current_wire_gen: u32,
) -> bool {
    if dgram.len() < 4 {
        return false;
    }
    let is_nack_cap = dgram[0..4] == crate::MAGIC_NACK;
    let is_snk1 = dgram[0..4] == crate::MAGIC_SNK1;
    if !is_nack_cap && !is_snk1 {
        return false;
    }
    let direct_lan = !ctrl_session.network_path().is_relayed()
        && !media_session.network_path().is_relayed()
        && media_tier == CarrierTier::DirectLan;
    if is_nack_cap {
        if dgram.len() == 4 && direct_lan {
            peer_supports_nack.store(true, Ordering::Release);
            let _ = ctrl_session.send_raw_datagram(Bytes::from_static(&crate::MAGIC_NACK));
        }
        return true;
    }
    // Always consume `SNK1` before `input_processor`, even if gated out or malformed.
    if !direct_lan
        || !peer_supports_nack.load(Ordering::Acquire)
        || current_wire_gen == 0
        || media_session.rtt().as_micros() >= u128::from(SLICE_RETX_MAX_RTT_US)
    {
        return true;
    }
    let Some(req) = crate::SliceNackRequest::decode(dgram) else {
        return true;
    };
    if req.stream_gen != current_wire_gen {
        return true;
    }
    let slices = match retx_cache.lock() {
        Ok(mut cache) => cache.lookup_slices(req.stream_gen, req.frame_id, &req.indices),
        Err(_) => return true,
    };
    for slice in slices {
        if media_session
            .max_datagram_size()
            .is_some_and(|mtu| slice.len() <= mtu)
            && media_session.datagram_send_buffer_space() >= slice.len() + SEND_BUFFER_HEADROOM
        {
            let _ = media_session.send_raw_datagram(slice);
        }
    }
    true
}

/// [`send_encoded_frame_pinned`] plus the slice count, total wire-with-FEC bytes handed to
/// QUIC (`0` unless `Sent`), deferred parity slices for 1–3 slice non-keyframe frames, and
/// whether a second staggered parity flush should be scheduled.
#[allow(clippy::too_many_arguments)]
async fn send_encoded_frame_pinned_counted<S: TransportSession>(
    media_session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    strided_fec: bool,
    target_bitrate_kbps: Option<u32>,
    audio: Option<&AudioGrant>,
    retx: Option<(&std::sync::Mutex<SliceRetxCache>, u32)>,
    slice_flags: u16,
) -> (PinnedSendOutcome, u16, u32, Vec<Bytes>, bool) {
    let outcome = match send_scheduled_with_retx_and_flags(
        media_session,
        frame,
        max_dgram,
        fec_group_size,
        true,
        strided_fec,
        target_bitrate_kbps,
        audio,
        retx,
        slice_flags,
    )
    .await
    {
        Ok(report) => {
            return (
                PinnedSendOutcome::Sent,
                report.slice_count,
                report.wire_with_fec_bytes,
                report.deferred_parity,
                report.deferred_parity_repeat,
            );
        }
        Err(FrameSendError::OversizedDatagram {
            attempted,
            max_allowed,
        }) => PinnedSendOutcome::OversizedDatagram {
            attempted,
            max_allowed,
        },
        Err(FrameSendError::Backpressure | FrameSendError::Rejected)
            if media_session.is_closed() =>
        {
            PinnedSendOutcome::Closed
        }
        Err(FrameSendError::Backpressure) => PinnedSendOutcome::DroppedCongested,
        Err(FrameSendError::Rejected) => PinnedSendOutcome::Rejected,
        Err(FrameSendError::Disconnected) => PinnedSendOutcome::Closed,
    };
    (outcome, 0, 0, Vec::new(), false)
}

/// Recover from a mid-session media path-MTU shrink without touching either session: count the
/// drop, emit a structured `host_oversized_datagram` record, and request a recovery IDR.
pub(crate) fn handle_pinned_oversized_datagram(
    stats: &PinnedHostStats,
    telemetry: Option<&TelemetryHub>,
    abr: &std::sync::Mutex<GenerationFencedAbrGate>,
    frame: &EncodedFrame,
    attempted: usize,
    max_allowed: Option<usize>,
) {
    stats
        .oversized_datagram_drops
        .fetch_add(1, Ordering::AcqRel);
    if let Some(tele) = telemetry {
        tele.record_drop(
            None,
            telemetry::TraceRole::Host,
            "host_oversized_datagram",
            frame.capture_seq,
            Some(frame.frame_id),
            &format!(
                "pinned media datagram ({attempted} B) exceeds live max_datagram_size ({max_allowed:?}); remaining slices aborted and IDR requested"
            ),
        );
    }
    let _ = abr.lock().map(|mut g| g.request_manual_keyframe());
}

/// Send-loop timestamps for one successfully transmitted frame.
#[derive(Debug, Clone, Copy)]
struct HostSendTiming {
    /// Encoder-thread `enc_start_us` carried alongside the frame.
    enc_start_us: u64,
    /// Sender dequeue time (stamped into `ef.send_ts_us`).
    send_us: u64,
    /// All slices handed to QUIC.
    tx_done_us: u64,
    slice_count: u16,
    wire_with_fec_bytes: u32,
    fec_group: usize,
    abr_kbps: u32,
}

/// Build `FrameHost` + `HostStages` (all 7 host stages, telescoping to `host_total_us`) for a
/// sent frame, mirroring the legacy host streamer so pinned traces have zero host gaps.
fn build_pinned_frame_host(ef: &EncodedFrame, t: HostSendTiming) -> PendingHostFrameTelemetry {
    let origin_us = if ef.source_pts_us > 0 {
        ef.source_pts_us
    } else {
        ef.capture_ts_us
    };
    let pts_to_deq_us = ef.capture_ts_us.saturating_sub(origin_us);
    let enc_in_us = if t.enc_start_us >= ef.capture_ts_us {
        t.enc_start_us
    } else {
        ef.capture_ts_us
    };
    let deq_to_enc_us = enc_in_us.saturating_sub(ef.capture_ts_us);
    let enc_end_us = if ef.encode_done_us >= enc_in_us {
        ef.encode_done_us
    } else {
        t.send_us
    };
    let encode_us = enc_end_us.saturating_sub(enc_in_us);
    let ch_queue_us = t.send_us.saturating_sub(enc_end_us);
    let quic_tx_us = t.tx_done_us.saturating_sub(t.send_us);
    let host_total_us = t.tx_done_us.saturating_sub(origin_us);
    let wire_bytes = ef.hvcc_payload.len().min(u32::MAX as usize) as u32;
    let rec = telemetry::FlightRecord::frame_host(
        t.tx_done_us,
        ef.capture_seq,
        ef.frame_id,
        ef.is_keyframe,
        false,
        wire_bytes,
        t.wire_with_fec_bytes,
        t.slice_count,
        t.fec_group as u32,
        t.abr_kbps,
        ef.last_injected_input_seq,
        origin_us,
        host_total_us,
    );
    let clamp = |v: u64| v.min(u64::from(u32::MAX)) as u32;
    let stages_rec = telemetry::FlightRecord::host_stages(
        t.tx_done_us,
        ef.frame_id,
        clamp(pts_to_deq_us),
        clamp(deq_to_enc_us),
        0,
        clamp(encode_us),
        0,
        clamp(ch_queue_us),
        clamp(quic_tx_us),
    );
    PendingHostFrameTelemetry::new(
        rec,
        stages_rec,
        pts_to_deq_us,
        deq_to_enc_us,
        encode_us,
        ch_queue_us,
        quic_tx_us,
    )
}

/// Fast-cadence (`50 ms`) retry attempts for unacked `MAGIC_PRCT` portal layout updates before
/// switching to a gentle `500 ms` keepalive cadence (`PORTAL_RECT_KEEPALIVE_TICKS * 50 ms`).
const MAX_PORTAL_RECT_RETRIES: u32 = 50;
const PORTAL_RECT_KEEPALIVE_TICKS: u32 = 10;

fn host_gdr_loss_recovery_ready(opt_in: bool, test_verified_override: bool) -> bool {
    if !opt_in {
        return false;
    }
    if test_verified_override {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        plugged_in_media::probe_vaapi_gdr_capabilities()
            .is_some_and(|caps| caps.is_loss_recovery_ready())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn prestarted_source_matches(
    source: HostSourceMode,
    prestarted_source: HostSourceMode,
    prestarted_external: bool,
    cursor_external: bool,
    owner_matches: bool,
) -> bool {
    (source == HostSourceMode::Synthetic && prestarted_source == HostSourceMode::Synthetic)
        || (matches!(source, HostSourceMode::Display | HostSourceMode::Virtual)
            && prestarted_source == source
            && prestarted_external == cursor_external
            && owner_matches)
}

struct ReleasedInjector {
    lease: Option<SeatLease>,
    backend: Box<dyn InputInjector>,
    /// `true` when `backend` is already wrapped in [`BoundsTrackingInjector`], preventing nested
    /// re-wrapping across recovery pair replacements.
    bounds_wrapped: bool,
}

#[derive(Clone, Copy, Debug)]
struct StampedDisplayBounds {
    bounds: plugged_in_platform::DisplayBounds,
    publication_gen: Option<u64>,
}

/// Generation-stamped logical bounds slot shared between the capture/encoder thread and the
/// input injector wrapper so secondary virtual display origin/size updates propagate lock-free
/// on the input hot path.
#[derive(Default)]
pub(super) struct ActiveDisplayBounds {
    generation: AtomicU64,
    bounds: std::sync::Mutex<Option<StampedDisplayBounds>>,
}

impl ActiveDisplayBounds {
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(super) fn update(&self, bounds: plugged_in_platform::DisplayBounds) {
        self.set_stamped(bounds, None);
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(super) fn update_virtual(
        &self,
        bounds: plugged_in_platform::DisplayBounds,
        publication_gen: u64,
    ) {
        self.set_stamped(bounds, Some(publication_gen));
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn set_stamped(
        &self,
        bounds: plugged_in_platform::DisplayBounds,
        publication_gen: Option<u64>,
    ) {
        *self
            .bounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(StampedDisplayBounds {
            bounds,
            publication_gen,
        });
        self.generation.fetch_add(1, Ordering::Release);
    }

    fn load_if_changed(&self, seen_gen: &mut u64) -> Option<StampedDisplayBounds> {
        let cur = self.generation.load(Ordering::Acquire);
        if cur == *seen_gen {
            return None;
        }
        *seen_gen = cur;
        *self
            .bounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn current_stamped(&self) -> Option<StampedDisplayBounds> {
        *self
            .bounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn current_valid(&self) -> Option<StampedDisplayBounds> {
        let stamped = self.current_stamped()?;
        let b = stamped.bounds;
        (b.x.is_finite()
            && b.y.is_finite()
            && b.width.is_finite()
            && b.height.is_finite()
            && b.width > 0.0
            && b.height > 0.0)
            .then_some(stamped)
    }
}

/// Prepare a reused injector across recovery pair replacement, rebinding unchanged valid virtual
/// display bounds immediately after invalidation so input never remains `Unavailable` (H10-host).
fn prepare_reused_injector(
    guard: ReleasedInjector,
    ctrl_display_bounds: &Arc<ActiveDisplayBounds>,
    require_explicit_virtual_bounds: bool,
) -> Box<dyn InputInjector> {
    let mut injector = if guard.bounds_wrapped {
        guard.backend
    } else {
        Box::new(BoundsTrackingInjector::new(
            guard.backend,
            Arc::clone(ctrl_display_bounds),
        ))
    };
    if require_explicit_virtual_bounds {
        injector.set_require_explicit_display_bounds(true);
        injector.invalidate_display_bounds();
        if let Some(stamped) = ctrl_display_bounds.current_valid().or_else(|| {
            ctrl_display_bounds
                .current_stamped()
                .filter(|s| s.publication_gen.is_some())
        }) {
            let b = stamped.bounds;
            injector.set_display_bounds_with_generation(
                b.x,
                b.y,
                b.width,
                b.height,
                stamped.publication_gen,
            );
        }
    }
    injector
}

/// Wraps any host [`InputInjector`] and forwards updated [`ActiveDisplayBounds`] before pointer
/// injection or warping so macOS `MacInputInjector` stays pinned to a secondary virtual display.
struct BoundsTrackingInjector {
    inner: Box<dyn InputInjector>,
    shared: Arc<ActiveDisplayBounds>,
    seen_gen: u64,
}

impl BoundsTrackingInjector {
    fn new(inner: Box<dyn InputInjector>, shared: Arc<ActiveDisplayBounds>) -> Self {
        let mut wrapper = Self {
            inner,
            shared,
            seen_gen: 0,
        };
        wrapper.sync_bounds();
        wrapper
    }

    fn sync_bounds(&mut self) {
        if let Some(stamped) = self.shared.load_if_changed(&mut self.seen_gen) {
            let b = stamped.bounds;
            self.inner.set_display_bounds_with_generation(
                b.x,
                b.y,
                b.width,
                b.height,
                stamped.publication_gen,
            );
        }
    }
}

impl InputInjector for BoundsTrackingInjector {
    fn inject(
        &mut self,
        event: &plugged_in_protocol::InputEvent,
    ) -> Result<(), plugged_in_platform::PlatformError> {
        self.sync_bounds();
        self.inner.inject(event)
    }

    fn warp_normalized(
        &mut self,
        norm_x: f64,
        norm_y: f64,
    ) -> Result<(), plugged_in_platform::PlatformError> {
        self.sync_bounds();
        self.inner.warp_normalized(norm_x, norm_y)
    }

    fn reset_mouse_accumulator(&mut self) {
        self.inner.reset_mouse_accumulator();
    }

    fn set_display_bounds(&mut self, x: f64, y: f64, width: f64, height: f64) {
        self.inner.set_display_bounds(x, y, width, height);
    }

    fn set_display_bounds_with_generation(
        &mut self,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        publication_gen: Option<u64>,
    ) {
        self.inner
            .set_display_bounds_with_generation(x, y, width, height, publication_gen);
    }

    fn set_require_explicit_display_bounds(&mut self, require: bool) {
        self.inner.set_require_explicit_display_bounds(require);
    }

    fn invalidate_display_bounds(&mut self) {
        self.inner.invalidate_display_bounds();
    }

    fn poll_inactivity(&mut self) {
        self.inner.poll_inactivity();
    }

    fn supports_text_commit(&self) -> bool {
        self.inner.supports_text_commit()
    }

    fn inject_text(&mut self, text: &str) -> Result<bool, plugged_in_platform::PlatformError> {
        self.inner.inject_text(text)
    }

    fn release_all(
        &mut self,
        key_state: &mut ReceiverKeyState,
    ) -> Result<(), plugged_in_platform::PlatformError> {
        self.inner.release_all(key_state)
    }
}

fn alloc_portal_rect_gen(counter: &AtomicU32) -> u32 {
    loop {
        let cur = counter.load(Ordering::Acquire);
        let allocated = if cur == 0 { 1 } else { cur };
        let next = if allocated == u32::MAX {
            1
        } else {
            allocated + 1
        };
        if counter
            .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return allocated;
        }
    }
}

fn build_pinned_input_guard(
    seat_lease: Option<&Arc<SeatLease>>,
    use_noop_injector: bool,
    display_bounds: Arc<ActiveDisplayBounds>,
    require_explicit_display_bounds: bool,
) -> Option<InputInjectorGuard> {
    let wrap = |mut injector: Box<dyn InputInjector>| -> Box<dyn InputInjector> {
        if require_explicit_display_bounds {
            injector.set_require_explicit_display_bounds(true);
            injector.invalidate_display_bounds();
        }
        Box::new(BoundsTrackingInjector::new(injector, display_bounds))
    };
    if use_noop_injector {
        return Some(InputInjectorGuard {
            _owned_lease: None,
            injector: wrap(Box::new(NoopInjector)),
            key_state: ReceiverKeyState::default(),
        });
    }
    if let Some(lease) = seat_lease {
        return match plugged_in_platform::native_injector_with_lease(
            lease.as_ref(),
            ModifierPolicy::Physical,
        ) {
            Ok(injector) => Some(InputInjectorGuard {
                _owned_lease: None,
                injector: wrap(injector),
                key_state: ReceiverKeyState::default(),
            }),
            Err(e) => {
                eprintln!(
                    "[plugged-in-session] pinned host input injection unavailable ({e}); continuing video-only"
                );
                None
            }
        };
    }
    match SeatLease::acquire("plugged-in-screen-host") {
        Ok(lease) => {
            match plugged_in_platform::native_injector_with_lease(&lease, ModifierPolicy::Physical)
            {
                Ok(injector) => Some(InputInjectorGuard {
                    _owned_lease: Some(lease),
                    injector: wrap(injector),
                    key_state: ReceiverKeyState::default(),
                }),
                Err(e) => {
                    eprintln!(
                        "[plugged-in-session] pinned host input injection unavailable ({e}); continuing video-only"
                    );
                    None
                }
            }
        }
        Err(e) => {
            eprintln!(
                "[plugged-in-session] pinned host input injection skipped ({e}); continuing video-only"
            );
            None
        }
    }
}

/// Waits briefly for the `PICR` cursor task to observe the stop flag, then always aborts it
/// with a bounded post-abort grace (F-13).
/// Thread name of the dedicated capture/encode worker (reported if teardown abandons it).
const ENCODER_THREAD_NAME: &str = "plugged-in-screen-host";
/// Thread name reported when an unreleased prestart worker is abandoned or panics on drop.
const PRESTART_THREAD_NAME: &str = "plugged-in-pinned-host-prestart";
/// Name reported when the `VO` control/input task is abandoned or panics at teardown (F-13).
const CTRL_TASK_NAME: &str = "plugged-in-pinned-host-input";
/// Name reported when the `PICR` cursor sender task misses its teardown grace or panics (F-13).
const CURSOR_TASK_NAME: &str = "plugged-in-pinned-host-cursor";
/// Name reported when the synthetic bulk sender task misses its teardown grace or panics (F-13).
const BULK_TASK_NAME: &str = "plugged-in-pinned-host-bulk";
/// Wait for the `VO` control task to see the stop and drop its injector guard.
const CTRL_TASK_STOP_BUDGET: Duration = Duration::from_millis(500);
/// Grace after aborting the control task. A task stuck inside a synchronous injector call
/// never sees the abort, so it is detached and reported after this (F-13).
const CTRL_TASK_ABORT_GRACE: Duration = Duration::from_millis(250);

/// Bounded async-task stop helper shared across `control`, `cursor`, and `bulk` workers (F-13).
///
/// Records missed stop grace (`Cancelled`), post-abort wedged tasks (`TimedOut`), and task panics
/// (`Panicked`) into `stats` with the worker's exact name and actual spawn time.
async fn stop_tokio_task_bounded(
    mut handle: tokio::task::JoinHandle<()>,
    name: &'static str,
    spawned_at: Instant,
    stop_budget: Duration,
    abort_grace: Duration,
    stats: &PinnedHostStats,
) -> bool {
    let stop_started = Instant::now();
    match tokio::time::timeout(stop_budget, &mut handle).await {
        Ok(Ok(())) => false,
        Ok(Err(err)) => {
            let (disposition, detail) = if err.is_panic() {
                (
                    super::WorkerFaultDisposition::Panicked,
                    Some(super::panic_payload_message(err.into_panic().as_ref())),
                )
            } else {
                (
                    super::WorkerFaultDisposition::Cancelled,
                    Some("task cancelled before clean teardown".to_owned()),
                )
            };
            let worker = super::AbandonedWorker::new(
                name,
                spawned_at,
                stop_started.elapsed(),
                disposition,
                detail,
            );
            eprintln!("[plugged-in-session] {}", worker.notice());
            stats.record_abandoned_worker(&worker);
            true
        }
        Err(_timeout) => {
            handle.abort();
            let worker = match tokio::time::timeout(abort_grace, &mut handle).await {
                Ok(Err(err)) if err.is_panic() => super::AbandonedWorker::new(
                    name,
                    spawned_at,
                    stop_started.elapsed(),
                    super::WorkerFaultDisposition::Panicked,
                    Some(super::panic_payload_message(err.into_panic().as_ref())),
                ),
                Ok(_) => super::AbandonedWorker::new(
                    name,
                    spawned_at,
                    stop_started.elapsed(),
                    super::WorkerFaultDisposition::Cancelled,
                    Some("missed stop budget and was aborted".to_owned()),
                ),
                Err(_abort_timeout) => super::AbandonedWorker::new(
                    name,
                    spawned_at,
                    stop_started.elapsed(),
                    super::WorkerFaultDisposition::TimedOut,
                    None,
                ),
            };
            eprintln!("[plugged-in-session] {}", worker.notice());
            stats.record_abandoned_worker(&worker);
            true
        }
    }
}

/// Waits briefly for the `PICR` cursor task to observe the stop flag, then always aborts it
/// with a bounded post-abort grace and records any missed grace or panic into `stats` (F-13).
async fn stop_cursor_task(
    cursor_task: tokio::task::JoinHandle<()>,
    cursor_spawned_at: Instant,
    stats: &PinnedHostStats,
) {
    let _ = stop_tokio_task_bounded(
        cursor_task,
        CURSOR_TASK_NAME,
        cursor_spawned_at,
        Duration::from_millis(500),
        Duration::from_millis(100),
        stats,
    )
    .await;
}

/// Teardown step 1: stop `PIIN` intake and await the control task (bounded, abort fallback) so
/// `InputInjectorGuard::drop` runs `release_all()` before any media drain or session close.
///
/// Bounded at [`CTRL_TASK_STOP_BUDGET`] + [`CTRL_TASK_ABORT_GRACE`] (F-13). Only a task wedged
/// inside a synchronous injector call outlives that: it owns the injector, so nothing else
/// can release through it. It is detached and recorded in `stats` as faulted with its age;
/// its guard still releases at its next await point, when the abort lands.
async fn stop_ctrl_and_release_input(
    internal_shutdown_tx: &tokio::sync::watch::Sender<bool>,
    ctrl_task: tokio::task::JoinHandle<()>,
    ctrl_spawned_at: Instant,
    stats: &PinnedHostStats,
) {
    let _ = internal_shutdown_tx.send(true);
    let _ = stop_tokio_task_bounded(
        ctrl_task,
        CTRL_TASK_NAME,
        ctrl_spawned_at,
        CTRL_TASK_STOP_BUDGET,
        CTRL_TASK_ABORT_GRACE,
        stats,
    )
    .await;
}

/// Teardown: join the capture/encode thread within [`super::HOST_ENCODER_JOIN_BUDGET`]
/// (F-13). A worker wedged in a native call (VideoToolbox callback, GStreamer `STATE_NULL`) or
/// panicked is recorded in `stats` as faulted with its actual spawn age. Returns `true` when it
/// did not exit cleanly.
async fn join_encoder_bounded(
    enc_thread: std::thread::JoinHandle<()>,
    enc_spawned_at: Instant,
    stats: &PinnedHostStats,
) -> bool {
    match super::join_bounded_async(
        enc_thread,
        ENCODER_THREAD_NAME,
        enc_spawned_at,
        super::HOST_ENCODER_JOIN_BUDGET,
    )
    .await
    {
        super::BoundedJoin::Abandoned(worker) | super::BoundedJoin::Panicked { worker, .. } => {
            eprintln!("[plugged-in-session] {}", worker.notice());
            stats.record_abandoned_worker(&worker);
            true
        }
        super::BoundedJoin::Joined(()) | super::BoundedJoin::SelfDetached => false,
    }
}

/// Slot for one live host worker tracked by [`HostWorkersGuard`] so an external abort of
/// `run_streamer` (e.g. Seat's outer deadline) still records every unresolved worker identity
/// and exact spawn time into `PinnedHostStats` (F-13).
struct TrackedHostWorker {
    name: &'static str,
    spawned_at: Instant,
    teardown_started: Option<Instant>,
    abort_handle: Option<tokio::task::AbortHandle>,
}

struct HostWorkersGuard {
    stats: Arc<PinnedHostStats>,
    media_rx: Option<tokio::task::AbortHandle>,
    audio_tx: Option<tokio::task::AbortHandle>,
    ctrl: Option<TrackedHostWorker>,
    cursor: Option<TrackedHostWorker>,
    bulk: Option<TrackedHostWorker>,
    encoder: Option<TrackedHostWorker>,
}

impl HostWorkersGuard {
    fn new(stats: Arc<PinnedHostStats>) -> Self {
        Self {
            stats,
            media_rx: None,
            audio_tx: None,
            ctrl: None,
            cursor: None,
            bulk: None,
            encoder: None,
        }
    }

    fn record_unresolved(stats: &PinnedHostStats, slot: &mut Option<TrackedHostWorker>) {
        let Some(worker) = slot.take() else {
            return;
        };
        if let Some(abort) = worker.abort_handle {
            abort.abort();
        }
        let (waited, disposition, detail) = match worker.teardown_started {
            Some(started) => (
                started.elapsed(),
                super::WorkerFaultDisposition::TimedOut,
                Some("outer session teardown aborted while waiting for worker".to_owned()),
            ),
            None => (
                Duration::ZERO,
                super::WorkerFaultDisposition::Cancelled,
                Some("outer session teardown aborted worker before clean join".to_owned()),
            ),
        };
        let record = super::AbandonedWorker::new(
            worker.name,
            worker.spawned_at,
            waited,
            disposition,
            detail,
        );
        eprintln!("[plugged-in-session] {}", record.notice());
        stats.record_abandoned_worker(&record);
    }
}

impl Drop for HostWorkersGuard {
    fn drop(&mut self) {
        if let Some(abort) = self.media_rx.take() {
            abort.abort();
        }
        if let Some(abort) = self.audio_tx.take() {
            abort.abort();
        }
        Self::record_unresolved(&self.stats, &mut self.ctrl);
        Self::record_unresolved(&self.stats, &mut self.bulk);
        Self::record_unresolved(&self.stats, &mut self.cursor);
        Self::record_unresolved(&self.stats, &mut self.encoder);
    }
}

/// Per-session power state: display-sleep assertion, sleep listener, and the `SleepAck` queue.
struct HostPowerSession {
    display_assertion: Option<DisplaySleepAssertionGuard>,
    listener: Option<PowerListenerGuard>,
    sleep_tx: tokio::sync::mpsc::UnboundedSender<SleepAck>,
    sleep_rx: tokio::sync::mpsc::UnboundedReceiver<SleepAck>,
}

impl HostPowerSession {
    /// Optionally wake a physical monitor (opt-in, never virtual), hold the display-sleep
    /// assertion, and subscribe to `SystemWillSleep`.
    fn start(
        power: Option<&Arc<PowerCoordinator>>,
        policy: PhysicalWakePolicy,
        source: HostSourceMode,
    ) -> Self {
        const REASON: &str = "plugged-in pinned host session";
        let (sleep_tx, sleep_rx) = tokio::sync::mpsc::unbounded_channel::<SleepAck>();
        let Some(power) = power else {
            return Self {
                display_assertion: None,
                listener: None,
                sleep_tx,
                sleep_rx,
            };
        };
        let _ = power.declare_user_activity(policy, source == HostSourceMode::Virtual, REASON);
        let display_assertion = match power.acquire_display_sleep_assertion(REASON) {
            Ok(guard) => Some(guard),
            Err(e) => {
                eprintln!(
                    "[plugged-in-session] pinned host display-sleep assertion unavailable ({e})"
                );
                None
            }
        };
        let tx = sleep_tx.clone();
        let listener = power.register_listener(move |ev| {
            if let PowerEvent::SystemWillSleep { ack } = ev {
                // A closed channel drops `ack`, releasing this share of the barrier.
                let _ = tx.send(ack);
            }
        });
        Self {
            display_assertion,
            listener: Some(listener),
            sleep_tx,
            sleep_rx,
        }
    }

    /// Next `SystemWillSleep` barrier share (pends forever without a coordinator).
    async fn next_will_sleep(&mut self) -> SleepAck {
        loop {
            // `sleep_tx` is owned by `self`, so `recv` never yields `None`.
            if let Some(ack) = self.sleep_rx.recv().await {
                return ack;
            }
        }
    }

    /// Teardown steps 3 + 4: release the display-sleep assertion, then acknowledge the
    /// triggering sleep (and any that raced in during teardown) strictly last.
    fn finish(self, sleep_ack: Option<SleepAck>) {
        let Self {
            display_assertion,
            listener,
            sleep_tx,
            mut sleep_rx,
        } = self;
        // Step 3: release display-sleep assertion (no display-mode restore is owned here).
        drop(display_assertion);
        drop(listener);
        drop(sleep_tx);
        // Step 4: acknowledge sleep.
        if let Some(ack) = sleep_ack {
            ack.acknowledge();
        }
        while let Ok(ack) = sleep_rx.try_recv() {
            ack.acknowledge();
        }
    }
}

/// Publish the gate's live ABR state (drain pause, stress window, EMA queue) to a session's
/// bulk pressure feed. `now_us` is on the ABR's own clock; the feed stamps its own clock.
pub(super) fn publish_abr_pressure(
    feed: &BulkPressureFeed,
    gate: &GenerationFencedAbrGate,
    now_us: u64,
    drain_pause_ms: Option<u64>,
) {
    let abr = gate.abr();
    // Saturating float -> int cast; NaN and negative queues read as 0.
    let abr_queue_us = (abr.ema_queue_ms().max(0.0) * 1000.0) as u64;
    feed.update_abr_now(drain_pause_ms, abr.is_stressed(now_us), abr_queue_us);
}

/// Minimum interval between paired `VI` media stats publications to the bulk pressure feed.
const PAIRED_MEDIA_STATS_INTERVAL: Duration = Duration::from_millis(20);

/// Resolves once `rx` reads `true` or its sender is gone.
async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Back-off after the viewer cancels a bulk stream by policy while this side's own clamp has
/// not engaged (the viewer observed the relay first). The host clamp normally follows within
/// one 100 ms path tick; the back-off only bounds a retry loop if it never does.
const BULK_PEER_CANCEL_BACKOFF: Duration = Duration::from_secs(1);

/// Stream the synthetic bulk workload on the `VO` `-10` uni-stream, paced by this session's own
/// [`PerPathBulkYielder`] fed by its own [`BulkPressureFeed`]. Internal shutdown (disconnect,
/// shutdown, `SystemWillSleep`) cancels the transfer at once.
///
/// ADR-006 `HardNoRelay`: a relay clamp entry drops the send future, which resets the stream
/// with `BULK_POLICY_CANCEL_CODE` (no queued bytes keep draining over the relay). A viewer-side
/// policy cancel (`TransportError::BulkCancelled`) is retryable too. Either way the sender
/// waits for the 5 s direct hold to lift and starts a fresh transfer, whichever side observed
/// the relay first.
pub(super) fn spawn_bulk_sender(
    control_session: LegSession,
    relay_clamp: Arc<RelayClampGovernor>,
    workload: PinnedBulkWorkloadConfig,
    feed: BulkPressureFeed,
    stats: Arc<PinnedHostStats>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut yielder = PerPathBulkYielder::new(workload.yield_policy).with_pressure_feed(feed);
        let mut abort = relay_clamp.clipboard_abort_signal();
        loop {
            // Never start (or continue) bulk clipboard bytes while relayed (`IrohRelay`,
            // `TailscaleDerp`, or `TailscalePeerRelay` on either leg); resume only after 5 s of
            // continuous direct stability.
            if !abort.rearm() {
                tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown_rx) => return,
                    () = abort.resumed() => {}
                }
                continue;
            }
            let send = control_session.send_clipboard_bulk_stream_paced(
                PINNED_BULK_WORKLOAD_OFFER_ID,
                PINNED_BULK_WORKLOAD_MIME,
                workload.payload_bytes,
                &mut yielder,
                fill_bulk_workload_chunk,
            );
            let res = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => return,
                () = abort.aborted() => {
                    // `send` is dropped here: `RESET_STREAM(BULK_POLICY_CANCEL_CODE)`.
                    stats.bulk_relay_suppressed.fetch_add(1, Ordering::AcqRel);
                    continue;
                }
                res = send => res,
            };
            match res {
                Ok(transfer) => {
                    stats.store_bulk_completed(&transfer);
                    return;
                }
                Err(e) if e.is_bulk_policy_cancelled() || abort.is_aborted() => {
                    stats.bulk_relay_suppressed.fetch_add(1, Ordering::AcqRel);
                    if !abort.is_aborted() {
                        // The viewer saw the relay first: give our clamp a moment to follow
                        // so the loop top waits for the lift instead of spinning.
                        tokio::select! {
                            biased;
                            () = wait_for_shutdown(&mut shutdown_rx) => return,
                            () = abort.aborted() => {}
                            () = tokio::time::sleep(BULK_PEER_CANCEL_BACKOFF) => {}
                        }
                    }
                }
                Err(e) => {
                    if !control_session.is_closed() {
                        eprintln!("[plugged-in-session] pinned host bulk workload failed: {e}");
                    }
                    return;
                }
            }
        }
    })
}

/// Teardown step 2 helper: wait briefly for the (already signalled) bulk sender, then abort
/// with a bounded post-abort grace and record any missed grace or panic into `stats` (F-13).
async fn stop_bulk_task(
    bulk_task: Option<(tokio::task::JoinHandle<()>, Instant)>,
    stats: &PinnedHostStats,
) {
    let Some((handle, spawned_at)) = bulk_task else {
        return;
    };
    let _ = stop_tokio_task_bounded(
        handle,
        BULK_TASK_NAME,
        spawned_at,
        Duration::from_millis(200),
        Duration::from_millis(100),
        stats,
    )
    .await;
}

// A VACK travels over VO but describes the VI sender.
fn media_congestion_events(media: &impl TransportSession) -> u64 {
    media.stats().path.congestion_events
}

fn wake_encoder(wake: &(std::sync::Mutex<u64>, std::sync::Condvar)) {
    // Pair with the encoder's deadline recheck without fabricating a PIIN sequence.
    let _guard = wake
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    wake.1.notify_one();
}

fn recover_congested_frame(
    abr: &std::sync::Mutex<GenerationFencedAbrGate>,
    wake: &(std::sync::Mutex<u64>, std::sync::Condvar),
) {
    if let Ok(mut gate) = abr.lock() {
        gate.request_manual_keyframe();
    }
    wake_encoder(wake);
}

fn recover_congested_frame_throttled(
    abr: &std::sync::Mutex<GenerationFencedAbrGate>,
    wake: &(std::sync::Mutex<u64>, std::sync::Condvar),
    throttle: &std::sync::Mutex<ForcedIdrThrottle>,
    srtt: Duration,
) -> bool {
    let allow = throttle
        .lock()
        .is_ok_and(|mut t| t.allow_congested_idr(Instant::now(), srtt));
    if allow {
        recover_congested_frame(abr, wake);
    }
    allow
}

/// Control directives signal directly; periodic fallback polling runs at 40 Hz (25 ms) so
/// non-directive carrier changes stay well within the <= 80 ms detection bound while cutting
/// wakeups 12.5x versus the previous 2 ms loop.
const CARRIER_FALLBACK_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// A frame that takes this long to hand to the network, about one and a half frame intervals at
/// 60 fps, delays the ones after it and is worth a line in the session log.
const SLOW_FRAME_MS: f64 = 25.0;

async fn carrier_changed(signal: &tokio::sync::Notify) {
    let _ = tokio::time::timeout(CARRIER_FALLBACK_POLL_INTERVAL, signal.notified()).await;
}

/// Re-anchor ABR `min_rtt` for a new path (`on_path_switch`) so the new base RTT is not read as
/// a standing-queue cliff; with `request_idr`, also force a recovery keyframe.
fn reanchor_abr_on_path_switch(
    abr: &std::sync::Mutex<GenerationFencedAbrGate>,
    stats: &PinnedHostStats,
    request_idr: bool,
) {
    if let Ok(mut g) = abr.lock() {
        g.on_path_switch(now_monotonic_us(), None);
        if request_idr {
            g.request_manual_keyframe();
        }
    }
    stats.path_switches.fetch_add(1, Ordering::AcqRel);
}

/// Debounced wake / network change: port-preserving `rebind_and_flush()` of the host
/// endpoints, ABR `min_rtt` re-anchor, recovery IDR, and a structured trace event.
async fn rebind_host_endpoints(
    control_peer: Option<&QuicPeer>,
    media_peer: Option<&QuicPeer>,
    ev: &RebindEvent,
    abr: &std::sync::Mutex<GenerationFencedAbrGate>,
    stats: &PinnedHostStats,
    telemetry: Option<&TelemetryHub>,
    path_code: telemetry::PathKindCode,
) {
    let started = std::time::Instant::now();
    let peers: Vec<&QuicPeer> = control_peer.into_iter().chain(media_peer).collect();
    let failures = rebind_endpoints(&peers).await;
    reanchor_abr_on_path_switch(abr, stats, true);
    stats.rebinds.fetch_add(1, Ordering::AcqRel);
    stats
        .rebind_failures
        .fetch_add(failures.len() as u64, Ordering::AcqRel);
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    if let Some(tele) = telemetry {
        emit_rebind_trace(
            tele,
            telemetry::TraceRole::Host,
            path_code,
            ev,
            elapsed_us,
            failures.len(),
        );
    }
    if !failures.is_empty() {
        eprintln!(
            "[plugged-in-session] pinned host rebind #{} failed: {}",
            ev.seq,
            failures.join(", ")
        );
    }
}

// A single waiter consumes a per-session permit, including CLKP arriving
// before this future is polled. Never infer readiness from cumulative stats.
async fn viewer_activity(control: Option<&impl TransportSession>, activity: &tokio::sync::Notify) {
    if let Some(session) = control {
        tokio::select! {
            () = crate::binding::receive_bind_ready(session) => {}
            () = activity.notified() => {}
        }
    } else {
        activity.notified().await;
    }
}

fn initial_abr_gate(
    stream_generation: u64,
    initial_kbps: u32,
    max_kbps: u32,
    media_session: &impl TransportSession,
) -> GenerationFencedAbrGate {
    let mut gate = GenerationFencedAbrGate::new(
        stream_generation,
        initial_kbps,
        750,
        max_kbps,
        FirstPictureRecoveryConfig::default(),
    );
    let rtt = media_session.rtt();
    if !rtt.is_zero() {
        gate.on_path_switch(now_monotonic_us(), Some(rtt.as_secs_f64() * 1_000.0));
    }
    gate
}

type EncoderJob = Box<dyn FnOnce() + Send>;

/// Own the worker across leg establishment. Only the release message contains
/// the session, source and frame sender. Closing the channel cancels startup.
struct EncoderStartup {
    release: Option<std::sync::mpsc::Sender<EncoderJob>>,
    thread: Option<std::thread::JoinHandle<()>>,
    spawned_at: Instant,
    stats: Option<Arc<PinnedHostStats>>,
}

impl EncoderStartup {
    fn start(prepare: impl FnOnce() + Send + 'static) -> std::io::Result<Self> {
        let (tx, rx) = std::sync::mpsc::channel::<EncoderJob>();
        let thread = std::thread::Builder::new()
            .name(ENCODER_THREAD_NAME.into())
            .spawn(move || {
                prepare();
                if let Ok(run) = rx.recv() {
                    run();
                }
            })?;
        Ok(Self {
            release: Some(tx),
            thread: Some(thread),
            spawned_at: Instant::now(),
            stats: None,
        })
    }

    /// Attach a host stats sink so an abandoned or panicked prestart worker is reported on drop.
    fn attach_stats(&mut self, stats: Arc<PinnedHostStats>) {
        self.stats = Some(stats);
    }

    /// When the worker thread was spawned (its age is reported if teardown abandons it).
    fn spawned_at(&self) -> Instant {
        self.spawned_at
    }

    fn release(mut self, job: EncoderJob) -> std::io::Result<std::thread::JoinHandle<()>> {
        self.release
            .take()
            .expect("unreleased worker")
            .send(job)
            .map_err(|_| std::io::Error::other("encoder preparation failed"))?;
        Ok(self.thread.take().expect("unreleased worker"))
    }
}

impl Drop for EncoderStartup {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(worker) = self.thread.take() {
            match super::join_bounded_blocking(
                worker,
                PRESTART_THREAD_NAME,
                self.spawned_at,
                super::HOST_ENCODER_JOIN_BUDGET,
            ) {
                super::BoundedJoin::Abandoned(abandoned)
                | super::BoundedJoin::Panicked {
                    worker: abandoned, ..
                } => {
                    // A wedged or panicked prepare step (portal, PipeWire, VideoToolbox) must
                    // not hang teardown and must be surfaced in the shared fault collector.
                    eprintln!("[plugged-in-session] {}", abandoned.notice());
                    if let Some(ref stats) = self.stats {
                        stats.record_abandoned_worker(&abandoned);
                    }
                }
                super::BoundedJoin::Joined(()) | super::BoundedJoin::SelfDetached => {}
            }
        }
    }
}

/// Pre-bind worker for synthetic sources, persisted Linux monitor PipeWire prebuild,
/// or macOS pre-authorized display capture.
/// Never opens a virtual display or requests fresh capture consent.
pub struct PrestartedMonitorCapture {
    cancel: Arc<AtomicBool>,
    released: bool,
    source: HostSourceMode,
    worker: Option<EncoderStartup>,
    prewarmed_encoder: Arc<std::sync::Mutex<Option<super::encoder::PrewarmedHostEncoder>>>,
    #[cfg(target_os = "macos")]
    mac_capturer: Arc<std::sync::Mutex<Option<plugged_in_media::macos::MacScreenCapturer>>>,
    #[cfg(target_os = "linux")]
    owner: CursorOwner,
    #[cfg(target_os = "linux")]
    external: bool,
    #[cfg(target_os = "linux")]
    linux_prebuilt: Arc<std::sync::Mutex<Option<super::encoder::LinuxPrebuiltPipeWire>>>,
    #[cfg(target_os = "linux")]
    linux_session:
        Arc<std::sync::Mutex<Option<plugged_in_platform::linux::LinuxScreenCastSession>>>,
    #[cfg(target_os = "linux")]
    linux_prestart_error: Arc<std::sync::Mutex<Option<String>>>,
}

impl fmt::Debug for PrestartedMonitorCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(target_os = "linux")]
        {
            let ready = self
                .linux_prebuilt
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some();
            f.debug_struct("PrestartedMonitorCapture")
                .field("source", &self.source)
                .field("owner", &self.owner)
                .field("external", &self.external)
                .field("prebuilt_ready", &ready)
                .finish()
        }
        #[cfg(target_os = "macos")]
        {
            let ready = self
                .mac_capturer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some();
            f.debug_struct("PrestartedMonitorCapture")
                .field("source", &self.source)
                .field("capturer_ready", &ready)
                .finish()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            f.debug_struct("PrestartedMonitorCapture")
                .field("source", &self.source)
                .finish()
        }
    }
}

impl PrestartedMonitorCapture {
    /// Prepare a capture-free encoder worker and, when eligible, restore a monitor using
    /// default negotiation parameters (conservative `60 fps` cap, `20_000 kbps`).
    #[must_use]
    pub fn try_start(source: HostSourceMode, cursor_owner: Option<CursorOwner>) -> Option<Self> {
        Self::try_start_for(source, cursor_owner, None, None)
    }

    /// Prepare a pre-bind worker with optional negotiated video capability and initial bitrate.
    ///
    /// - Linux `Display`: overlaps `xdg-desktop-portal` restoration + PipeWire VA-API encoder
    ///   prebuild (held after frame #1 IDR) when a persisted restore token exists.
    /// - macOS `Display`: re-arms VideoToolbox prewarm and starts `ScreenCaptureKit` ONLY when
    ///   Screen Recording TCC permission is already granted (never triggers a modal prompt).
    /// - `Synthetic`: prewarms the platform encoder off the TTFF critical path.
    #[must_use]
    pub fn try_start_for(
        source: HostSourceMode,
        cursor_owner: Option<CursorOwner>,
        capability: Option<ReceiverVideoCapability>,
        initial_bitrate_kbps: Option<u32>,
    ) -> Option<Self> {
        Self::try_start_for_with_format(
            source,
            cursor_owner,
            capability,
            None,
            initial_bitrate_kbps,
        )
    }

    /// Variant of [`Self::try_start_for`] that honours the negotiated video `pixel_format`
    /// (`None` defaults to `PixelFormat::Nv12`).
    #[must_use]
    pub fn try_start_for_with_format(
        source: HostSourceMode,
        cursor_owner: Option<CursorOwner>,
        capability: Option<ReceiverVideoCapability>,
        pixel_format: Option<plugged_in_media::PixelFormat>,
        initial_bitrate_kbps: Option<u32>,
    ) -> Option<Self> {
        let resolved_pixel_format = pixel_format.unwrap_or(plugged_in_media::PixelFormat::Nv12);
        #[cfg(target_os = "linux")]
        {
            let owner = cursor_owner.unwrap_or(CursorOwner::PicrOverlay);
            match source {
                HostSourceMode::Synthetic => {
                    let _ = (capability, initial_bitrate_kbps);
                    let cancel = Arc::new(AtomicBool::new(false));
                    let cancel_bg = Arc::clone(&cancel);
                    let prewarmed_encoder = Arc::new(std::sync::Mutex::new(None));
                    let slot = Arc::clone(&prewarmed_encoder);
                    let worker = EncoderStartup::start(move || {
                        if cancel_bg.load(Ordering::Acquire) {
                            return;
                        }
                        if let Some(enc) =
                            super::encoder::prewarm_host_encoder(source, resolved_pixel_format)
                        {
                            if cancel_bg.load(Ordering::Acquire) {
                                drop(enc);
                                return;
                            }
                            *slot
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(enc);
                        }
                    })
                    .ok();
                    Some(Self {
                        cancel,
                        released: false,
                        source,
                        worker,
                        prewarmed_encoder,
                        owner,
                        external: false,
                        linux_prebuilt: Arc::new(std::sync::Mutex::new(None)),
                        linux_session: Arc::new(std::sync::Mutex::new(None)),
                        linux_prestart_error: Arc::new(std::sync::Mutex::new(None)),
                    })
                }
                HostSourceMode::Display => Self::start_linux_mode(
                    plugged_in_platform::linux::ScreenCastMode::Monitor,
                    HostSourceMode::Display,
                    owner,
                    false,
                    capability,
                    resolved_pixel_format,
                    initial_bitrate_kbps,
                ),
                HostSourceMode::Virtual => Self::start_linux_mode(
                    plugged_in_platform::linux::ScreenCastMode::Virtual,
                    HostSourceMode::Virtual,
                    owner,
                    false,
                    capability,
                    resolved_pixel_format,
                    initial_bitrate_kbps,
                ),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = initial_bitrate_kbps;
            if !matches!(source, HostSourceMode::Synthetic | HostSourceMode::Display) {
                return None;
            }
            let owner = cursor_owner.unwrap_or(CursorOwner::PicrOverlay);
            let expected_cfg = (source == HostSourceMode::Display).then(|| {
                let sampler = plugged_in_platform::native_cursor_sampler();
                let decision =
                    plugged_in_protocol::resolve_cursor_ownership(owner, sampler.supports_picr());
                let cap = resolve_receiver_video_capability(capability);
                let native_pixels = plugged_in_platform::query_captured_display_pixel_size(None);
                let clamped =
                    super::encoder::resolve_macos_capture_mode(source, native_pixels, None, cap);
                plugged_in_media::macos::MacCaptureConfig {
                    display_id: None,
                    width: clamped.width,
                    height: clamped.height,
                    fps: clamped.fps,
                    pixel_format: resolved_pixel_format,
                    matrix: plugged_in_media::ColorMatrix::Bt709Full,
                    shows_cursor: decision.capture_shows_cursor,
                    queue_depth: 4,
                }
            });
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_bg = Arc::clone(&cancel);
            let prewarmed_encoder = Arc::new(std::sync::Mutex::new(None));
            let mac_capturer = Arc::new(std::sync::Mutex::new(None));
            let cap_slot = Arc::clone(&mac_capturer);
            let worker = EncoderStartup::start(move || {
                if let Some(cfg) = expected_cfg {
                    plugged_in_media::macos::codec::rearm_hevc_encoder_prewarm();
                    if cancel_bg.load(Ordering::Acquire)
                        || !plugged_in_media::macos::has_screen_capture_permission()
                    {
                        return;
                    }
                    if let Ok(cap) = plugged_in_media::macos::MacScreenCapturer::start(cfg, None) {
                        if cancel_bg.load(Ordering::Acquire) {
                            // Drop immediately so the macOS menu-bar indicator clears with zero leaks.
                            drop(cap);
                            return;
                        }
                        *cap_slot
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cap);
                    }
                } else {
                    let _ = super::encoder::prewarm_host_encoder(source, resolved_pixel_format);
                }
            })
            .ok();
            Some(Self {
                cancel,
                released: false,
                source,
                worker,
                prewarmed_encoder,
                mac_capturer,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (cursor_owner, capability, initial_bitrate_kbps);
            if source != HostSourceMode::Synthetic {
                return None;
            }
            let cancel = Arc::new(AtomicBool::new(false));
            let prewarmed_encoder = Arc::new(std::sync::Mutex::new(None));
            let slot = Arc::clone(&prewarmed_encoder);
            let worker = EncoderStartup::start(move || {
                if let Some(enc) =
                    super::encoder::prewarm_host_encoder(source, resolved_pixel_format)
                {
                    *slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(enc);
                }
            })
            .ok();
            Some(Self {
                cancel,
                released: false,
                source,
                worker,
                prewarmed_encoder,
            })
        }
    }

    #[cfg(target_os = "linux")]
    fn start_linux_mode(
        mode: plugged_in_platform::linux::ScreenCastMode,
        source: HostSourceMode,
        owner: CursorOwner,
        external: bool,
        capability: Option<ReceiverVideoCapability>,
        pixel_format: plugged_in_media::PixelFormat,
        initial_bitrate_kbps: Option<u32>,
    ) -> Option<Self> {
        let pending = match mode {
            plugged_in_platform::linux::ScreenCastMode::Monitor => {
                plugged_in_platform::linux::PendingLinuxScreenCast::prestart_stream(owner, external)
            }
            plugged_in_platform::linux::ScreenCastMode::Virtual => {
                plugged_in_platform::linux::PendingLinuxScreenCast::prestart_virtual_stream(
                    owner, external,
                )
            }
        }?;
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let prewarmed_encoder = Arc::new(std::sync::Mutex::new(None));
        let linux_prebuilt = Arc::new(std::sync::Mutex::new(None));
        let linux_session = Arc::new(std::sync::Mutex::new(None));
        let linux_prestart_error = Arc::new(std::sync::Mutex::new(None));
        let slot = Arc::clone(&linux_prebuilt);
        let session_slot = Arc::clone(&linux_session);
        let err_slot = Arc::clone(&linux_prestart_error);
        let worker = EncoderStartup::start(move || {
            // Overlap GStreamer/VA-API plugin registry warmup with the already-running D-Bus
            // ScreenCast restoration thread before finishing the portal session.
            plugged_in_media::linux::prewarm_vaapi_encoder_plugins();
            let session = match pending.finish(Some(cancel_bg.as_ref())) {
                Ok(session) => session,
                Err(err) => {
                    if !cancel_bg.load(Ordering::Acquire) {
                        *err_slot
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(err.to_string());
                    }
                    return;
                }
            };
            // Virtual streams without `PLUGGED_IN_RAW_ADMISSION=1` have no held encoder
            // constructor, so hand the prestarted portal session straight to the encoder thread
            // instead of dropping it and triggering a second portal round-trip.
            if mode == plugged_in_platform::linux::ScreenCastMode::Virtual
                && !super::encoder::latest_enabled()
            {
                if cancel_bg.load(Ordering::Acquire) {
                    drop(session);
                    return;
                }
                *session_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(session);
                return;
            }
            if let Some(prebuilt) = super::encoder::prebuild_linux_pipewire(
                session,
                capability,
                pixel_format,
                initial_bitrate_kbps,
                cancel_bg.as_ref(),
            ) {
                if cancel_bg.load(Ordering::Acquire) {
                    drop(prebuilt);
                    return;
                }
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(prebuilt);
            }
        })
        .ok()?;
        Some(Self {
            cancel,
            released: false,
            source,
            worker: Some(worker),
            prewarmed_encoder,
            owner,
            external,
            linux_prebuilt,
            linux_session,
            linux_prestart_error,
        })
    }

    /// Test-only helper for deterministic Tier A bounded-teardown tests (F-13): spawns the
    /// `plugged-in-screen-host` worker running `prepare` so teardown can verify OS input release
    /// ordering and bounded encoder join without requiring a physical GPU or display portal.
    #[doc(hidden)]
    pub fn from_test_worker(
        source: HostSourceMode,
        prepare: impl FnOnce() + Send + 'static,
    ) -> std::io::Result<Self> {
        Ok(Self {
            cancel: Arc::new(AtomicBool::new(false)),
            released: false,
            source,
            worker: Some(EncoderStartup::start(prepare)?),
            prewarmed_encoder: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "macos")]
            mac_capturer: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "linux")]
            owner: CursorOwner::PicrOverlay,
            #[cfg(target_os = "linux")]
            external: false,
            #[cfg(target_os = "linux")]
            linux_prebuilt: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "linux")]
            linux_session: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "linux")]
            linux_prestart_error: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    /// Attach a host stats sink so an abandoned or panicked prestart worker is reported on drop.
    pub fn attach_stats(&mut self, stats: Arc<PinnedHostStats>) {
        if let Some(worker) = self.worker.as_mut() {
            worker.attach_stats(stats);
        }
    }

    /// Cancel any in-flight prestart and await bounded teardown off the Tokio runtime so any
    /// abandoned/panicked prestart worker fault is recorded into attached `stats` before return.
    pub async fn cancel_bounded(self) {
        self.cancel.store(true, Ordering::Release);
        let budget = super::HOST_ENCODER_JOIN_BUDGET + Duration::from_millis(250);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let join = handle.spawn_blocking(move || drop(self));
            let _ = tokio::time::timeout(budget, join).await;
        } else {
            drop(self);
        }
    }

    /// Cancel any in-flight prestart and run blocking teardown off the Tokio runtime.
    pub fn cancel_in_background(self) {
        self.cancel.store(true, Ordering::Release);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || drop(self));
        } else {
            let _ = std::thread::Builder::new()
                .name("plugged-in-prestart-cancel".into())
                .spawn(move || drop(self));
        }
    }

    pub(super) fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    fn take_worker_for_release(&mut self) -> Option<EncoderStartup> {
        self.released = true;
        self.worker.take()
    }

    pub(super) fn take_prewarmed_encoder(
        &mut self,
    ) -> Option<super::encoder::PrewarmedHostEncoder> {
        self.prewarmed_encoder
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    #[cfg(target_os = "macos")]
    pub(super) fn take_mac_capturer(
        &mut self,
    ) -> Option<plugged_in_media::macos::MacScreenCapturer> {
        self.mac_capturer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn take_linux_prebuilt(&mut self) -> Option<super::encoder::LinuxPrebuiltPipeWire> {
        self.linux_prebuilt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn take_linux_session(
        &mut self,
    ) -> Option<plugged_in_platform::linux::LinuxScreenCastSession> {
        self.linux_session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn take_linux_prestart_error(&mut self) -> Option<String> {
        self.linux_prestart_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn matches_owner(&self, owner: CursorOwner) -> bool {
        self.owner == owner
    }
}

impl Drop for PrestartedMonitorCapture {
    fn drop(&mut self) {
        // 1. Signal cancellation FIRST (unless already handed off to the live streamer's
        //    shared `stop_flag`, which owns cancellation from that point onward).
        if !self.released {
            self.cancel.store(true, Ordering::Release);
        }
        // 2. Close the release channel and join the preparation worker BEFORE touching any slot
        //    so no closure can write into a slot after drop begins.
        drop(self.worker.take());
        // 3. Drop slot contents (on Linux `PrebuiltPipeWire` drops `encoder` before `session`).
        drop(self.take_prewarmed_encoder());
        #[cfg(target_os = "macos")]
        drop(self.take_mac_capturer());
        #[cfg(target_os = "linux")]
        drop(self.take_linux_prebuilt());
    }
}

/// Run the dual-channel (`VO` control + `VI` media) mutually-pinned screen-sharing host.
///
/// Hardware capture and HEVC encode run exclusively on a dedicated OS thread
/// (`plugged-in-screen-host`), never blocking the Tokio runtime or KVM hot path. Video slices
/// go strictly on `media_session`, sliced per frame against its live `max_datagram_size()`;
/// a mid-session MTU shrink aborts only the affected frame and requests an IDR.
///
/// Exits when `cfg.shutdown` becomes `true`, EITHER session closes, or (with `cfg.power`) the
/// system is about to sleep. Teardown follows the canonical strict order:
/// 1. stop `PIIN` intake and release held keys/buttons immediately,
/// 2. stop capture, drop queued media, close both sessions (a bounded 400 ms drain only on a
///    graceful shutdown with a trace writer, after input is already released),
/// 3. release the display-sleep assertion,
/// 4. acknowledge `SystemWillSleep` to the OS.
pub async fn run_pinned_host_streamer(cfg: PinnedHostConfig) -> Result<(), String> {
    run_pinned_host_streamer_prestarted(cfg, None).await
}

/// Variant of [`run_pinned_host_streamer`] that accepts a [`PrestartedMonitorCapture`] initiated
/// during QUIC handshake/accept so persisted Linux `Display` sessions overlap portal D-Bus setup
/// with QUIC establishment (`W3-03`).
pub async fn run_pinned_host_streamer_prestarted(
    cfg: PinnedHostConfig,
    prestarted_capture: Option<PrestartedMonitorCapture>,
) -> Result<(), String> {
    run_streamer(cfg, prestarted_capture, None, None, None, None, None).await
}

/// Run one pinned host with a separate, single-use grant for an externally
/// authorised source. Without a matching viewer request, video stays silent.
pub async fn run_pinned_host_with_audio(
    cfg: PinnedHostConfig,
    grant: AudioGrant,
) -> Result<(), String> {
    run_streamer(cfg, None, None, Some(grant), None, None, None).await
}

/// Run a seat session. The seat alone owns the optional local sound grant.
pub async fn run_desktop_host(
    cfg: PinnedHostConfig,
    prestarted: Option<PrestartedMonitorCapture>,
    grant: Option<AudioGrant>,
) -> Result<(), String> {
    run_streamer(cfg, prestarted, None, grant, None, None, None).await
}

/// Run a seat session with optional downlink desktop audio and optional uplink
/// host virtual microphone sink.
pub async fn run_desktop_host_with_mic(
    cfg: PinnedHostConfig,
    prestarted: Option<PrestartedMonitorCapture>,
    audio: Option<AudioGrant>,
    mic: Option<crate::audio::MicSink>,
) -> Result<(), String> {
    run_streamer(cfg, prestarted, None, audio, mic, None, None).await
}

/// Run a seat session with optional downlink desktop audio, optional uplink
/// host virtual microphone sink, and optional uplink host virtual camera sink.
pub async fn run_desktop_host_with_camera(
    cfg: PinnedHostConfig,
    prestarted: Option<PrestartedMonitorCapture>,
    audio: Option<AudioGrant>,
    mic: Option<crate::audio::MicSink>,
    camera: Option<crate::camera::CameraSink>,
) -> Result<(), String> {
    run_streamer(cfg, prestarted, None, audio, mic, camera, None).await
}

/// Additive media-enabled host entry point accepting optional prestarted capture,
/// downlink [`AudioGrant`], and uplink [`crate::audio::MicSink`].
pub async fn run_pinned_host_with_media(
    cfg: PinnedHostConfig,
    prestarted: Option<PrestartedMonitorCapture>,
    audio: Option<AudioGrant>,
    mic: Option<crate::audio::MicSink>,
) -> Result<(), String> {
    run_streamer(cfg, prestarted, None, audio, mic, None, None).await
}

/// Additive media-enabled host entry point accepting optional prestarted capture,
/// downlink [`AudioGrant`], uplink [`crate::audio::MicSink`], and uplink
/// [`crate::camera::CameraSink`].
pub async fn run_pinned_host_with_camera(
    cfg: PinnedHostConfig,
    prestarted: Option<PrestartedMonitorCapture>,
    audio: Option<AudioGrant>,
    mic: Option<crate::audio::MicSink>,
    camera: Option<crate::camera::CameraSink>,
) -> Result<(), String> {
    run_streamer(cfg, prestarted, None, audio, mic, camera, None).await
}

pub(super) type SyntheticRenderer =
    Box<dyn FnMut(u32, u32, u32) -> plugged_in_media::Nv12Buffer + Send>;

fn cancel_queued_static_tiles(
    static_tile_rx: &mut Option<crate::tile_lane::StaticTileWireReceiver>,
    in_flight: &mut Option<tokio::task::JoinHandle<()>>,
    cancel_epoch: &AtomicU64,
) {
    let mut cancelled = false;
    if let Some(rx) = static_tile_rx.as_mut() {
        while rx.try_recv().is_ok() {
            cancelled = true;
        }
    }
    if let Some(task) = in_flight.take() {
        task.abort();
        cancelled = true;
    }
    if cancelled {
        cancel_epoch.fetch_add(1, Ordering::AcqRel);
    }
}

#[allow(clippy::too_many_lines)]
async fn run_streamer(
    mut cfg: PinnedHostConfig,
    mut prestarted_capture: Option<PrestartedMonitorCapture>,
    renderer: Option<SyntheticRenderer>,
    mut audio: Option<AudioGrant>,
    mut mic: Option<crate::audio::MicSink>,
    mut camera: Option<crate::camera::CameraSink>,
    synthetic_frames: Option<std::sync::mpsc::Receiver<EncodedFrame>>,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    plugged_in_media::macos::codec::rearm_hevc_encoder_prewarm();
    #[cfg(not(target_os = "macos"))]
    plugged_in_media::prewarm_platform_encoder_async();
    let cursor = HostCursor::new(cfg.source, cfg.cursor_owner, cfg.cursor_sampler.take());
    if let Some(decision) = cursor.decision() {
        cfg.stats.store_cursor_decision(decision);
    }
    if let Some(prestarted) = prestarted_capture.as_mut() {
        prestarted.attach_stats(Arc::clone(&cfg.stats));
    }
    // `0` = primary/default display; the encoder thread stores the virtual/physical display id.
    let active_display_id = Arc::new(AtomicU32::new(0));
    let active_display_geometry: Arc<
        std::sync::Mutex<Option<plugged_in_platform::CapturedDisplayGeometry>>,
    > = Arc::new(std::sync::Mutex::new(None));
    let active_display_bounds = Arc::new(ActiveDisplayBounds::default());
    // On macOS virtual-display hosts, claim the originating `VirtualDisplayBoundsGuard` owner
    // token and publish its `awaiting_gen` into `active_display_bounds` BEFORE spawning
    // `ctrl_task` or the encoder thread so this session's pinned injector binds to its own owner
    // immediately and cannot adopt a superseding session before valid geometry arrives (R42 #3).
    #[cfg(target_os = "macos")]
    let mut initial_vd_bounds_guard = (cfg.source == HostSourceMode::Virtual).then(|| {
        let guard = plugged_in_platform::macos::inject::VirtualDisplayBoundsGuard::awaiting();
        active_display_bounds.update_virtual(
            plugged_in_platform::DisplayBounds {
                x: 0.0,
                y: 0.0,
                width: 0.0,
                height: 0.0,
            },
            guard.awaiting_gen(),
        );
        guard
    });
    let requested_dims = cfg.requested_width.zip(cfg.requested_height);
    let recovery = cfg.recovery.take().filter(|c| c.enabled);
    let mut control_session = cfg.control_session;
    let mut media_session = cfg.media_session;
    if *cfg.shutdown.borrow()
        || (recovery.is_none() && (control_session.is_closed() || media_session.is_closed()))
    {
        if let Some(prestarted) = prestarted_capture {
            prestarted.cancel_in_background();
        }
        close_pair(
            &control_session,
            &media_session,
            if *cfg.shutdown.borrow() {
                APP_CLOSE_USER_STOP
            } else {
                APP_CLOSE_NORMAL
            },
        );
        return Ok(());
    }

    let source = cfg.source;
    // Keep `worker` owned by `prestarted_capture` until viewer readiness so any early
    // shutdown/disconnect cancels and joins preparation off the Tokio runtime.
    let mut prestarted_capture = match prestarted_capture {
        #[cfg(target_os = "linux")]
        Some(p)
            if prestarted_source_matches(
                source,
                p.source,
                p.external,
                cursor.external,
                p.matches_owner(cursor.requested),
            ) =>
        {
            Some(p)
        }
        #[cfg(not(target_os = "linux"))]
        Some(p) if p.source == source => Some(p),
        Some(p) => {
            p.cancel_in_background();
            None
        }
        None => None,
    };
    let pixel_format = cfg
        .pixel_format
        .unwrap_or(plugged_in_media::PixelFormat::Nv12);
    // Overlap persisted Linux `Monitor` and `Virtual` ScreenCast setup with `CLKP` /
    // `first_viewer_activity` (tokenless hosts still return `None` without prompting).
    #[cfg(target_os = "linux")]
    if prestarted_capture.is_none()
        && matches!(source, HostSourceMode::Display | HostSourceMode::Virtual)
    {
        let sc_mode = if source == HostSourceMode::Virtual {
            plugged_in_platform::linux::ScreenCastMode::Virtual
        } else {
            plugged_in_platform::linux::ScreenCastMode::Monitor
        };
        prestarted_capture = PrestartedMonitorCapture::start_linux_mode(
            sc_mode,
            source,
            cursor.requested,
            cursor.external,
            cfg.receiver_video_capability,
            pixel_format,
            cfg.target_bitrate_kbps,
        );
        if let Some(prestarted) = prestarted_capture.as_mut() {
            prestarted.attach_stats(Arc::clone(&cfg.stats));
        }
    }
    let mut power = HostPowerSession::start(cfg.power.as_ref(), cfg.physical_wake_policy, source);
    // ~75 ms debounced wake / network-change rebind (inert without `power` and `network`).
    let mut rebind = RebindCoordinator::default_window(cfg.power.clone(), cfg.network.clone());
    // Host-authoritative: input is permitted strictly for `Interactive` sessions.
    let allow_input = cfg.permissions == ScreenPermission::Interactive;
    let require_explicit_virtual_bounds = source == HostSourceMode::Virtual;
    if allow_input
        && require_explicit_virtual_bounds
        && let Some(ref mut injector) = cfg.custom_injector
    {
        injector.set_require_explicit_display_bounds(true);
        injector.invalidate_display_bounds();
    }
    // Defense in depth: never hold virtual mic/camera sinks on view-only sessions.
    if !allow_input {
        if let Some(mut m) = mic.take() {
            m.finish(crate::audio::MicState::Unavailable);
        }
        if let Some(mut c) = camera.take() {
            c.finish(crate::camera::CameraState::Unavailable);
        }
    }
    let stats = cfg.stats;
    let telemetry = cfg.telemetry;
    let relay_clamp = cfg
        .relay_clamp
        .take()
        .unwrap_or_else(|| Arc::new(RelayClampGovernor::default()));
    let stress = Arc::clone(media_session.stress());
    let diagnostics_stress = cfg.diagnostics_stress;
    let mut last_tier = media_session.carrier_tier();
    // ADR-006 §5 over both legs: clipboard rides `VO`, so a relayed control leg clamps (and
    // suppresses clipboard) even while `VI` is direct.
    relay_clamp.observe_legs(
        last_tier,
        &media_session.network_path(),
        control_session.carrier_tier(),
        &control_session.network_path(),
    );
    stats
        .carrier_tier
        .store(relay_clamp.carrier_tier().to_code(), Ordering::Release);
    stats
        .relayed_low_bandwidth
        .store(relay_clamp.is_relayed_low_bandwidth(), Ordering::Release);

    // Strictly per-session bulk pressure feed (caller-supplied, or private when a workload runs).
    let bulk_workload = cfg.bulk_workload.filter(|w| w.payload_bytes > 0);
    let bulk_feed: Option<BulkPressureFeed> = cfg
        .bulk_pressure_feed
        .take()
        .or_else(|| cfg.bulk_workload.is_some().then(BulkPressureFeed::new));
    if let Some(workload) = bulk_workload {
        stats.store_bulk_start(workload);
    }

    let stream_generation = next_stream_generation();
    let mut wire_gen = wire_stream_gen(stream_generation);
    // Share the prestart cancel flag as `stop_flag` so post-release shutdown/disconnect also
    // aborts any still-in-flight prestart preparation immediately.
    let stop_flag = prestarted_capture
        .as_ref()
        .map(PrestartedMonitorCapture::cancel_flag)
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let initial_kbps = cfg
        .target_bitrate_kbps
        .unwrap_or(20_000)
        .clamp(750, 120_000);
    let max_kbps = cfg
        .target_bitrate_kbps
        .map_or(35_000, |k| k.clamp(750, 120_000));
    let high_entropy_synthetic = cfg.high_entropy_synthetic;
    let vt_data_rate_limits_mode = cfg.vt_data_rate_limits_mode;
    let receiver_video_capability =
        resolve_receiver_video_capability(cfg.receiver_video_capability);
    let gate = initial_abr_gate(stream_generation, initial_kbps, max_kbps, &media_session);
    let abr = Arc::new(std::sync::Mutex::new(gate));
    stats.bitrate_kbps.store(initial_kbps, Ordering::Release);

    let input_wake = Arc::new((std::sync::Mutex::new(0u64), std::sync::Condvar::new()));
    let host_stop_guard = HostStopGuard {
        stop_flag: Arc::clone(&stop_flag),
        shutdown_tx: tokio::sync::watch::channel(false).0,
        input_wake: Arc::clone(&input_wake),
    };
    let mut workers_guard = HostWorkersGuard::new(Arc::clone(&stats));

    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<(EncodedFrame, usize, u64)>(2);
    let (err_tx, mut err_rx) = tokio::sync::oneshot::channel::<String>();

    let mut portal_attachment = cfg.portal.take();
    if let Some(ref portal) = portal_attachment
        && !(plugged_in_protocol::PORTAL_STREAM_ID_MIN..=plugged_in_protocol::PORTAL_STREAM_ID_MAX)
            .contains(&portal.stream_id)
    {
        return Err(format!(
            "invalid portal stream_id {} (expected {}..={})",
            portal.stream_id,
            plugged_in_protocol::PORTAL_STREAM_ID_MIN,
            plugged_in_protocol::PORTAL_STREAM_ID_MAX
        ));
    }
    struct PortalTapPauseGuard(Option<Arc<crate::portal::PortalFrameTap>>);
    impl Drop for PortalTapPauseGuard {
        fn drop(&mut self) {
            if let Some(ref tap) = self.0 {
                tap.set_wire_generation(0);
            }
        }
    }

    let portal_stream_id = portal_attachment.as_ref().map_or(0, |p| p.stream_id);
    let portal_tap = portal_attachment.as_ref().map(|p| Arc::clone(&p.frame_tap));
    // R47 M4 / R48 M8: Cancel-safe RAII guard ensures any attached upstream portal tap is paused
    // (`wire_generation = 0`) whether the host exits normally, returns early, or is aborted.
    let _portal_tap_pause_guard = PortalTapPauseGuard(portal_tap.clone());
    let portal_viewer_chroma = portal_attachment
        .as_ref()
        .and_then(|p| p.viewer_video_chroma);
    let portal_chroma_retired =
        Arc::new(AtomicBool::new(portal_tap.as_ref().is_some_and(|t| {
            !portal_tap_chroma_compatible(t, portal_viewer_chroma)
        })));
    let portal_rect_rx_template = portal_attachment.as_ref().and_then(|p| p.rect_rx.clone());
    let initial_valid_portal_rect = portal_rect_rx_template
        .as_ref()
        .and_then(|rx| *rx.borrow())
        .filter(|r| r.stream_id == portal_stream_id && r.is_valid());
    let initial_portal_visible = !portal_chroma_retired.load(Ordering::Acquire)
        && initial_valid_portal_rect.is_some_and(|r| r.visible);
    let persisted_portal_rect = Arc::new(std::sync::Mutex::new(initial_valid_portal_rect));
    let portal_visible = Arc::new(AtomicBool::new(initial_portal_visible));
    let portal_wire_gen = Arc::new(AtomicU32::new(0));
    // Single authoritative monotonic generation allocator owned by host.rs (H4).
    let next_portal_rect_gen = Arc::new(AtomicU32::new(1));
    let portal_tap_closed = Arc::new(AtomicBool::new(
        portal_tap.as_ref().is_some_and(|t| t.is_closed()),
    ));
    let initial_portal_text_ack_rx = portal_attachment
        .as_mut()
        .and_then(|p| p.text_ack_rx.take());
    let returned_portal_bridge = Arc::new(std::sync::Mutex::new({
        let mut bridge = portal_attachment
            .as_mut()
            .and_then(|p| p.input_bridge.take());
        if let Some(b) = bridge.as_mut() {
            b.set_allow_input(allow_input);
        }
        if let Some(rx) = initial_portal_text_ack_rx
            && let Some(b) = bridge.as_mut()
        {
            let _ = b.attach_text_ack_rx(portal_stream_id, rx);
        }
        bridge
    }));
    let gdr_loss_recovery = cfg.gdr_loss_recovery;
    let peer_supports_static_tiles = Arc::new(AtomicBool::new(false));
    let static_tile_last_input_us = Arc::new(AtomicU64::new(0));
    let static_tile_cancel_epoch = Arc::new(AtomicU64::new(0));
    let (mut static_tile_rx, mut auto_static_tile_hooks) = match cfg.static_tile_rx.take() {
        Some(rx) => (Some(rx), None),
        None => {
            let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(64);
            (
                Some(rx),
                Some(crate::tile_lane::StaticTileEncoderHooks {
                    tx,
                    peer_supports_static_tiles: Arc::clone(&peer_supports_static_tiles),
                    last_input_us: Arc::clone(&static_tile_last_input_us),
                    cancel_epoch: Arc::clone(&static_tile_cancel_epoch),
                }),
            )
        }
    };

    let mut startup = Some((frame_tx, err_tx, renderer, synthetic_frames));
    let mut encoder = None;
    let last_injected_input_seq = Arc::new(AtomicU64::new(0));
    // Only the released backend and lease survive a pair change. The guard
    // itself must always be dropped on the bounded control worker.
    let returned_guard = Arc::new(std::sync::Mutex::new(None::<ReleasedInjector>));
    let release_failed = Arc::new(AtomicBool::new(false));
    let mut pair_generation = 1_u64;
    let mut accept_frames_after = 0;
    let mut shutdown_requested = false;
    let mut sleep_ack: Option<SleepAck> = None;
    let mut revoked = false;
    let mut blackout: Option<SessionRecoverySupervisor> = None;
    let mut revocation = std::pin::pin!(cancelled(recovery.as_ref()));

    loop {
        let internal_shutdown_tx = &host_stop_guard.shutdown_tx;
        internal_shutdown_tx.send_replace(false);
        let internal_shutdown_rx = internal_shutdown_tx.subscribe();
        let ctrl_release_failed = Arc::clone(&release_failed);
        let first_viewer_activity = Arc::new(tokio::sync::Notify::new());
        let remote_ip = media_session.remote_addr().ip();
        let mut require_idr = pair_generation > 1;
        let mut disconnected = false;
        let mut superseded = false;
        // Audio grants never survive pair replacement (including direct-to-direct)
        // and require direct native legs on both control and media.
        if pair_generation > 1
            && let Some(grant) = audio.take()
        {
            grant.revoke();
        }
        if pair_generation > 1
            && let Some(mut m) = mic.take()
        {
            m.finish(crate::audio::MicState::Unavailable);
        }
        if pair_generation > 1
            && let Some(mut c) = camera.take()
        {
            c.finish(crate::camera::CameraState::Unavailable);
        }
        audio = audio
            .filter(|_| media_session.as_quinn().is_some() && control_session.as_quinn().is_some());
        if let Some(mut m) = mic.take() {
            if media_session.as_quinn().is_some()
                && control_session.as_quinn().is_some()
                && !media_session.network_path().is_relayed()
                && !control_session.network_path().is_relayed()
            {
                mic = Some(m);
            } else {
                m.finish(crate::audio::MicState::Unavailable);
            }
        }
        if let Some(mut c) = camera.take() {
            if media_session.as_quinn().is_some()
                && control_session.as_quinn().is_some()
                && crate::camera::camera_direct_eligible(
                    &media_session.network_path(),
                    &control_session.network_path(),
                )
            {
                camera = Some(c);
            } else {
                c.finish(crate::camera::CameraState::Unavailable);
            }
        }
        let audio_legs_open: Arc<dyn Fn() -> bool + Send + Sync> = {
            let vo = control_session.clone();
            let vi = media_session.clone();
            Arc::new(move || !vo.is_closed() && !vi.is_closed())
        };
        if let Some(grant) = audio.as_ref() {
            grant.set_route_check(Arc::clone(&audio_legs_open));
        }
        let peer_supports_audio_vo = Arc::new(AtomicBool::new(false));
        // Advertise `AUVO` on `VO` when native legs support optional audio so modern
        // viewers switch `PAQ1` renewals and audio playback onto `VO` (`AC_VO` / DSCP EF).
        // `ARED`, `APCM`, and `UMIC` are only echoed in `ctrl_task` in direct reply to a
        // viewer request so a dropped initial viewer request still triggers retries until echoed.
        if audio.is_some() {
            let _ = control_session.send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO));
        }
        let renew = audio
            .as_ref()
            .map(|g| g.reader_paired(Arc::clone(&audio_legs_open)));
        let ctrl_renew = audio
            .as_ref()
            .map(|g| g.reader_paired(Arc::clone(&audio_legs_open)));
        let ctrl_vo_drainer = audio.as_ref().map(AudioGrant::drainer);
        // Dedicated host audio drain task: wakes on `AudioDrainer::ready` independently of video
        // frame pacing and drains onto `VO` when `MAGIC_AUVO` is negotiated, else legacy `VI`.
        let audio_tx_task = audio.as_ref().map(|grant| {
            let drainer = grant.drainer();
            let vo = control_session.clone();
            let vi = media_session.clone();
            let use_vo = Arc::clone(&peer_supports_audio_vo);
            let mut audio_tx_shutdown = internal_shutdown_rx.clone();
            let mut ext_shutdown = cfg.shutdown.clone();
            let audio_stats = Arc::clone(&stats);
            let audio_can_recover = recovery.is_some();
            let audio_recovery = recovery.clone();
            tokio::spawn(async move {
                let mut audio_revocation = std::pin::pin!(cancelled(audio_recovery.as_ref()));
                let revoke_and_notify = || {
                    drainer.revoke();
                    if use_vo.load(Ordering::Acquire) {
                        drainer.drain_paired(&vo, &vi);
                    } else {
                        drainer.drain_paired(&vi, &vo);
                    }
                };
                loop {
                    tokio::select! {
                        biased;
                        changed = audio_tx_shutdown.changed() => {
                            if changed.is_err() || *audio_tx_shutdown.borrow() {
                                revoke_and_notify();
                                break;
                            }
                        }
                        changed = ext_shutdown.changed() => {
                            if changed.is_err() || *ext_shutdown.borrow() {
                                revoke_and_notify();
                                break;
                            }
                        }
                        () = &mut audio_revocation => {
                            revoke_and_notify();
                            break;
                        }
                        () = audio_stats.replacement_requested(pair_generation), if audio_can_recover => {
                            revoke_and_notify();
                            break;
                        }
                        () = vo.closed() => {
                            revoke_and_notify();
                            break;
                        }
                        () = vi.closed() => {
                            revoke_and_notify();
                            break;
                        }
                        () = drainer.ready() => {
                            if vo.network_path().is_relayed() || vi.network_path().is_relayed() {
                                // Relayed legs always run Opus + PIA2, never 1.5 Mbps raw PCM.
                                drainer.set_adaptive_pcm_active(false);
                            }
                            if use_vo.load(Ordering::Acquire) {
                                drainer.drain_paired(&vo, &vi);
                            } else {
                                drainer.drain_paired(&vi, &vo);
                            }
                            if vo.is_closed() || vi.is_closed() {
                                drainer.revoke();
                                break;
                            }
                        }
                    }
                }
            })
        });
        workers_guard.audio_tx = audio_tx_task
            .as_ref()
            .map(tokio::task::JoinHandle::abort_handle);
        // `VI` media reader: the viewer never sends desktop video media after binding; absorb late
        // `MAGIC_BIND` retransmits (re-ACK with `MAGIC_BOK`), forward optional uplink camera
        // `CVCF`/`CVSL` datagrams, and forward optional audio renewals.
        let media_rx_session = media_session.clone();
        let media_rx_ctrl_session = control_session.clone();
        let cam_media_ingress = camera
            .as_ref()
            .map(crate::camera::CameraSink::media_ingress);
        let mut media_rx_shutdown = internal_shutdown_rx.clone();
        let media_rx_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = media_rx_shutdown.changed() => {
                        if changed.is_err() || *media_rx_shutdown.borrow() {
                            break;
                        }
                    }
                    res = media_rx_session.recv_raw_datagram() => match res {
                        Ok(d) => {
                            if absorb_post_bind_datagram(&media_rx_session, &d, BindLegRole::Media) {
                                continue;
                            }
                            if let Some(ingress) = &cam_media_ingress
                                && ingress.receive_on_vi(
                                    &d,
                                    Instant::now(),
                                    &media_rx_session,
                                    &media_rx_ctrl_session,
                                )
                            {
                                continue;
                            }
                            if let Some(request) = &renew {
                                let _ = request(&d);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        });
        workers_guard.media_rx = Some(media_rx_task.abort_handle());

        // `VO` control/feedback + optional input-injection reader.
        let ctrl_session = control_session.clone();
        let feedback_media = media_session.clone();
        let carrier_signal = Arc::new(tokio::sync::Notify::new());
        let ctrl_carrier_signal = Arc::clone(&carrier_signal);
        let ctrl_abr = Arc::clone(&abr);
        let ctrl_stats = Arc::clone(&stats);
        let mut ctrl_shutdown_rx = internal_shutdown_rx.clone();
        let ctrl_lease = cfg.seat_lease.clone();
        let ctrl_noop = cfg.use_noop_injector;
        let ctrl_custom = if allow_input {
            cfg.custom_injector.take()
        } else {
            // ViewOnly: never keep (let alone use) any injector.
            drop(cfg.custom_injector.take());
            None
        };
        let ctrl_first_rx = Arc::clone(&first_viewer_activity);

        let ctrl_input_seq = Arc::clone(&last_injected_input_seq);
        let ctrl_input_wake = Arc::clone(&input_wake);
        let ctrl_tele = telemetry.clone();
        let ctrl_stress = Arc::clone(&stress);
        let ctrl_bulk_feed = bulk_feed.clone();
        let forced_idr_throttle = Arc::new(std::sync::Mutex::new(ForcedIdrThrottle::new()));
        let ctrl_idr_throttle = Arc::clone(&forced_idr_throttle);
        let peer_supports_strided_fec = Arc::new(AtomicBool::new(false));
        let ctrl_strided_fec = Arc::clone(&peer_supports_strided_fec);
        let peer_supports_nack = Arc::new(AtomicBool::new(false));
        let ctrl_peer_supports_nack = Arc::clone(&peer_supports_nack);
        let peer_supports_gdr = Arc::new(AtomicBool::new(false));
        let ctrl_peer_supports_gdr = Arc::clone(&peer_supports_gdr);
        stats.set_gdr_negotiated(false);
        let supports_utf8_text = Arc::new(AtomicBool::new(false));
        let ctrl_supports_utf8_text = Arc::clone(&supports_utf8_text);
        let ctrl_display_geometry = Arc::clone(&active_display_geometry);
        let ctrl_display_bounds = Arc::clone(&active_display_bounds);
        let retx_cache = Arc::new(std::sync::Mutex::new(SliceRetxCache::new()));
        let ctrl_retx_cache = Arc::clone(&retx_cache);
        let ctrl_audio_vo = Arc::clone(&peer_supports_audio_vo);
        let ctrl_has_audio = audio.is_some();
        let mut ctrl_audio_apcm = false;
        let mut ctrl_audio_codec_ctrl = crate::audio::HostAudioCodecController::new();
        let ctrl_audio_epoch = Instant::now();
        let peer_supports_portal = Arc::new(AtomicBool::new(false));
        let ctrl_peer_supports_portal = Arc::clone(&peer_supports_portal);
        let ctrl_portal_visible = Arc::clone(&portal_visible);
        let ctrl_portal_wire_gen = Arc::clone(&portal_wire_gen);
        peer_supports_static_tiles.store(false, Ordering::Release);
        let ctrl_peer_supports_static_tiles = Arc::clone(&peer_supports_static_tiles);
        let ctrl_static_tile_last_input_us = Arc::clone(&static_tile_last_input_us);
        let static_tile_cancel = Arc::new(tokio::sync::Notify::new());
        let ctrl_static_tile_cancel = Arc::clone(&static_tile_cancel);
        let ctrl_portal_tap = portal_tap.clone();
        let ctrl_portal_tap_closed = Arc::clone(&portal_tap_closed);
        let ctrl_portal_chroma_retired = Arc::clone(&portal_chroma_retired);
        let ctrl_relay_clamp = Arc::clone(&relay_clamp);
        let ctrl_next_portal_rect_gen = Arc::clone(&next_portal_rect_gen);
        let ctrl_portal_bridge_slot = Arc::clone(&returned_portal_bridge);
        let ctrl_persisted_portal_rect = Arc::clone(&persisted_portal_rect);
        let mut ctrl_portal_rect_rx = portal_rect_rx_template.clone();
        let ctrl_first_rx_portal = Arc::clone(&first_viewer_activity);
        struct UnavailableMicOnDrop(Option<crate::audio::MicSink>);
        impl Drop for UnavailableMicOnDrop {
            fn drop(&mut self) {
                if let Some(mut m) = self.0.take() {
                    m.finish(crate::audio::MicState::Unavailable);
                }
            }
        }
        let mut ctrl_mic_guard = UnavailableMicOnDrop(mic.take());
        let outer_cam_revoke = camera
            .as_ref()
            .map(crate::camera::CameraSink::revoke_handle);
        struct UnavailableCameraOnDrop(Option<crate::camera::CameraSink>);
        impl Drop for UnavailableCameraOnDrop {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    c.finish(crate::camera::CameraState::Unavailable);
                }
            }
        }
        let mut ctrl_cam_guard = UnavailableCameraOnDrop(camera.take());

        let reusable = Arc::clone(&returned_guard);
        let can_recover = recovery.is_some();
        let mut grant_stop = cfg.shutdown.clone();
        let ctrl_spawned_at = Instant::now();
        let ctrl_task = tokio::spawn(async move {
            let ctrl_flight_prod = ctrl_tele.as_deref().map(TelemetryHub::create_producer);
            // NEVER instantiate an injector when permissions != Interactive.
            // Build injector off-thread concurrently so the `VO` reader immediately answers initial
            // `CLKP` probes and wakes `first_viewer_activity` instead of blocking TTFF on injector
            // setup (SeatLease / uinput / portal prompts).
            let (initial_guard, mut injector_init_rx) = if !allow_input {
                (None, None)
            } else if let Some(guard) = reusable
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                let lease = guard.lease;
                let injector = prepare_reused_injector(
                    ReleasedInjector {
                        lease: None,
                        backend: guard.backend,
                        bounds_wrapped: guard.bounds_wrapped,
                    },
                    &ctrl_display_bounds,
                    require_explicit_virtual_bounds,
                );
                (
                    Some(InputInjectorGuard {
                        _owned_lease: lease,
                        injector,
                        key_state: ReceiverKeyState::default(),
                    }),
                    None,
                )
            } else if let Some(mut injector) = ctrl_custom {
                if require_explicit_virtual_bounds {
                    injector.set_require_explicit_display_bounds(true);
                    injector.invalidate_display_bounds();
                }
                (
                    Some(InputInjectorGuard {
                        _owned_lease: None,
                        injector: Box::new(BoundsTrackingInjector::new(
                            injector,
                            Arc::clone(&ctrl_display_bounds),
                        )),
                        key_state: ReceiverKeyState::default(),
                    }),
                    None,
                )
            } else {
                let (tx, rx) = tokio::sync::oneshot::channel::<Option<InputInjectorGuard>>();
                let bounds_for_init = Arc::clone(&ctrl_display_bounds);
                tokio::spawn(async move {
                    let guard = match tokio::time::timeout(
                        PINNED_INJECTOR_INIT_TIMEOUT,
                        tokio::task::spawn_blocking(move || {
                            build_pinned_input_guard(
                                ctrl_lease.as_ref(),
                                ctrl_noop,
                                bounds_for_init,
                                require_explicit_virtual_bounds,
                            )
                        }),
                    )
                    .await
                    {
                        Ok(Ok(guard)) => guard,
                        Ok(Err(_)) | Err(_) => {
                            eprintln!(
                                "[plugged-in-session] pinned host injector init timed out; continuing video-only"
                            );
                            None
                        }
                    };
                    let _ = tx.send(guard);
                });
                (None, Some(rx))
            };

            let mut input_processor = PinnedHostInputProcessor::new_for_host(
                allow_input,
                initial_guard,
                Arc::clone(&ctrl_stats),
                ctrl_first_rx,
                ctrl_input_seq,
                ctrl_input_wake,
                ctrl_tele,
                ctrl_flight_prod,
            );
            if let Some(bridge) = ctrl_portal_bridge_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                input_processor.set_portal_bridge(Some(bridge));
            }
            let chroma_incompatible_at_start = ctrl_portal_tap
                .as_ref()
                .is_some_and(|t| !portal_tap_chroma_compatible(t, portal_viewer_chroma));
            if chroma_incompatible_at_start {
                ctrl_portal_chroma_retired.store(true, Ordering::Release);
            }
            let mut portal_retired = ctrl_portal_tap_closed.load(Ordering::Acquire)
                || ctrl_portal_chroma_retired.load(Ordering::Acquire)
                || ctrl_portal_tap.as_ref().is_some_and(|t| t.is_closed());
            let mut last_raw_portal_rect: Option<plugged_in_protocol::PortalRect> =
                if portal_retired {
                    None
                } else {
                    let mut persisted = ctrl_persisted_portal_rect
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(rx) = ctrl_portal_rect_rx.as_mut() {
                        match *rx.borrow_and_update() {
                            Some(rect) if rect.stream_id == portal_stream_id && rect.is_valid() => {
                                *persisted = Some(rect);
                            }
                            None => {
                                *persisted = None;
                            }
                            Some(_) => {
                                // Ignore mismatched or invalid layout retained in the watch
                                // channel; keep the last validated layout across pair replacement
                                // (R39 M1).
                            }
                        }
                    }
                    *persisted
                };
            let mut last_portal_rect: Option<plugged_in_protocol::PortalRect> =
                last_raw_portal_rect.map(|rect| plugged_in_protocol::PortalRect {
                    generation: alloc_portal_rect_gen(&ctrl_next_portal_rect_gen),
                    ..rect
                });
            let mut acked_portal_generation: Option<(u8, u32)> = None;
            let mut pending_portal_rect: Option<(plugged_in_protocol::PortalRect, u32)> =
                last_portal_rect.map(|wire_rect| (wire_rect, wire_rect.generation));
            let mut portal_rect_retries: u32 = 0;
            let initial_wire_gen = if !portal_retired && last_portal_rect.is_some_and(|r| r.visible)
            {
                last_portal_rect.map_or(0, |r| r.generation)
            } else {
                0
            };
            if let Some(ref tap) = ctrl_portal_tap {
                tap.set_wire_generation(initial_wire_gen);
            }
            ctrl_portal_wire_gen.store(initial_wire_gen, Ordering::Release);
            ctrl_portal_visible.store(initial_wire_gen != 0, Ordering::Release);
            // Never activate portal routing before `MAGIC_PRTL` negotiation and exact `MAGIC_PRCA`
            // acknowledgement for `(stream_id, wire_gen)`. ViewOnly sessions MUST clear locally
            // without emitting any upstream datagrams (H8).
            let tx_seq = input_processor.last_transition_seq();
            if let Some(bridge) = input_processor.portal_bridge_mut() {
                if allow_input {
                    bridge.clear_all_rects_and_release(tx_seq, now_monotonic_us());
                } else {
                    bridge.clear_all_rects_local();
                }
                if portal_retired {
                    bridge.note_transition_seq(tx_seq);
                    bridge.unregister_stream(portal_stream_id);
                }
            }
            let mut portal_rect_retry_tick = tokio::time::interval(Duration::from_millis(50));
            portal_rect_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let initial_text_cap = input_processor.supports_text_commit();
            ctrl_supports_utf8_text.store(initial_text_cap, Ordering::Release);
            if let Some(pkt) = encode_ptxc_datagram(initial_text_cap) {
                let _ = ctrl_session.send_raw_datagram(pkt);
            }
            let _ = ctrl_session
                .send_raw_datagram(Bytes::from_static(&plugged_in_protocol::MAGIC_PIKE));
            let mut ctrl_relay_abort = ctrl_relay_clamp.clipboard_abort_signal();
            let _ = ctrl_relay_abort.rearm();
            let mut portal_suspended_for_relay = ctrl_relay_clamp.is_relayed()
                || ctrl_session.is_relayed()
                || feedback_media.is_relayed();
            let mut viewer_portal_relayed = false;
            let mut last_viewer_prsp_seq: u64 = 0;
            if let Some(bridge) = input_processor.portal_bridge_mut() {
                bridge.set_relay_suspended(portal_suspended_for_relay);
            }
            if portal_suspended_for_relay {
                ctrl_portal_visible.store(false, Ordering::Release);
                ctrl_portal_wire_gen.store(0, Ordering::Release);
                if let Some(ref tap) = ctrl_portal_tap {
                    tap.set_wire_generation(0);
                }
                acked_portal_generation = None;
                if !pending_portal_rect.is_some_and(|(r, _)| !r.visible) {
                    pending_portal_rect = None;
                    portal_rect_retries = 0;
                }
            }
            let mut deadman_tick = tokio::time::interval(Duration::from_millis(100));
            deadman_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut told_input_ignored: Option<Instant> = None;
            let mut mic_renew_tick = crate::audio::MicSink::timer();
            let mut cam_renew_tick = crate::camera::CameraSink::timer();

            loop {
                let _ = retire_portal_if_chroma_incompatible(
                    &mut portal_retired,
                    &ctrl_portal_chroma_retired,
                    portal_viewer_chroma,
                    portal_stream_id,
                    ctrl_portal_tap.as_ref(),
                    &ctrl_portal_visible,
                    &ctrl_portal_wire_gen,
                    &ctrl_peer_supports_portal,
                    &ctrl_next_portal_rect_gen,
                    &mut last_raw_portal_rect,
                    &mut last_portal_rect,
                    &mut acked_portal_generation,
                    &mut pending_portal_rect,
                    &mut portal_rect_retries,
                    &mut input_processor,
                    &ctrl_session,
                );
                let relay_now = ctrl_relay_clamp.is_relayed()
                    || ctrl_session.is_relayed()
                    || feedback_media.is_relayed()
                    || viewer_portal_relayed;
                reconcile_ctrl_portal_relay(
                    relay_now,
                    &mut portal_suspended_for_relay,
                    &mut ctrl_relay_abort,
                    portal_retired,
                    portal_stream_id,
                    allow_input,
                    ctrl_portal_tap.as_ref(),
                    &ctrl_portal_tap_closed,
                    &ctrl_portal_visible,
                    &ctrl_portal_wire_gen,
                    &ctrl_peer_supports_portal,
                    &ctrl_next_portal_rect_gen,
                    last_raw_portal_rect,
                    &mut last_portal_rect,
                    &mut acked_portal_generation,
                    &mut pending_portal_rect,
                    &mut portal_rect_retries,
                    &mut input_processor,
                    &ctrl_session,
                );
                let dgram = tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut grant_stop), if can_recover => break,
                    changed = ctrl_shutdown_rx.changed() => {
                        if changed.is_err() || *ctrl_shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    () = async {
                        if !portal_suspended_for_relay {
                            ctrl_relay_abort.aborted().await;
                        } else if ctrl_relay_clamp.is_relayed() {
                            ctrl_relay_abort.resumed().await;
                        } else {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    } => {
                        if !portal_suspended_for_relay {
                            let _ = ctrl_relay_abort.rearm();
                        }
                        continue;
                    }
                    init_res = async {
                        match injector_init_rx.as_mut() {
                            Some(rx) => rx.await,
                            None => std::future::pending().await,
                        }
                    }, if injector_init_rx.is_some() => {
                        injector_init_rx = None;
                        if let Ok(guard) = init_res {
                            input_processor.install_injector_guard(guard);
                            let text_cap = input_processor.supports_text_commit();
                            ctrl_supports_utf8_text.store(text_cap, Ordering::Release);
                            if let Some(pkt) = encode_ptxc_datagram(text_cap) {
                                let _ = ctrl_session.send_raw_datagram(pkt);
                            }
                        }
                        continue;
                    }
                    _ = mic_renew_tick.tick(), if ctrl_mic_guard.0.is_some() => {
                        if let Some(m) = &mut ctrl_mic_guard.0 {
                            let keep = m.tick_paired(&ctrl_session, &feedback_media, Instant::now());
                            if !keep && !m.has_pending_notice() {
                                ctrl_mic_guard.0 = None;
                            }
                        }
                        continue;
                    }
                    _ = cam_renew_tick.tick(), if ctrl_cam_guard.0.is_some() => {
                        if let Some(c) = &mut ctrl_cam_guard.0 {
                            let keep = c.tick_paired(&ctrl_session, &feedback_media, Instant::now());
                            if !keep && !c.has_pending_notice() {
                                ctrl_cam_guard.0 = None;
                            }
                        }
                        continue;
                    }
                    () = async {
                        match ctrl_portal_tap.as_ref() {
                            Some(tap) => {
                                tokio::select! {
                                    () = tap.wait_closed() => {}
                                    () = tap.wait_chroma_incompatible(portal_viewer_chroma) => {}
                                }
                            }
                            None => std::future::pending::<()>().await,
                        }
                    }, if !portal_retired && ctrl_portal_tap.is_some() =>
                    {
                        let tap_closed_now =
                            ctrl_portal_tap.as_ref().is_some_and(|t| t.is_closed());
                        let chroma_incompat_now = ctrl_portal_tap
                            .as_ref()
                            .is_some_and(|t| !portal_tap_chroma_compatible(t, portal_viewer_chroma));
                        if !tap_closed_now && !chroma_incompat_now {
                            continue;
                        }
                        if !tap_closed_now {
                            ctrl_portal_chroma_retired.store(true, Ordering::Release);
                        }
                        let emit_hidden =
                            tap_closed_now || ctrl_peer_supports_portal.load(Ordering::Acquire);
                        retire_portal_stream(
                            &mut portal_retired,
                            portal_stream_id,
                            ctrl_portal_tap.as_ref(),
                            &ctrl_portal_visible,
                            &ctrl_portal_wire_gen,
                            &ctrl_peer_supports_portal,
                            &ctrl_next_portal_rect_gen,
                            &mut last_raw_portal_rect,
                            &mut last_portal_rect,
                            &mut acked_portal_generation,
                            &mut pending_portal_rect,
                            &mut portal_rect_retries,
                            &mut input_processor,
                            &ctrl_session,
                            emit_hidden,
                        );
                        continue;
                    }
                    portal_rect_res = async {
                        match ctrl_portal_rect_rx.as_mut() {
                            Some(rx) => rx.changed().await,
                            None => std::future::pending().await,
                        }
                    }, if ctrl_portal_rect_rx.is_some() => {
                        match portal_rect_res {
                            Ok(()) => {
                                let next = ctrl_portal_rect_rx
                                    .as_mut()
                                    .and_then(|rx| *rx.borrow_and_update());
                                if retire_portal_if_chroma_incompatible(
                                    &mut portal_retired,
                                    &ctrl_portal_chroma_retired,
                                    portal_viewer_chroma,
                                    portal_stream_id,
                                    ctrl_portal_tap.as_ref(),
                                    &ctrl_portal_visible,
                                    &ctrl_portal_wire_gen,
                                    &ctrl_peer_supports_portal,
                                    &ctrl_next_portal_rect_gen,
                                    &mut last_raw_portal_rect,
                                    &mut last_portal_rect,
                                    &mut acked_portal_generation,
                                    &mut pending_portal_rect,
                                    &mut portal_rect_retries,
                                    &mut input_processor,
                                    &ctrl_session,
                                ) || portal_retired
                                    || ctrl_portal_tap_closed.load(Ordering::Acquire)
                                    || ctrl_portal_tap.as_ref().is_some_and(|t| t.is_closed())
                                {
                                    continue;
                                }
                                // R38 M5: Reject layout updates whose `stream_id` does not match
                                // this attachment (or whose bounds are invalid) before touching
                                // video gating or input routing so a mismatched stream update can
                                // never stop video while leaving stale routing active.
                                if let Some(rect) = next
                                    && (rect.stream_id != portal_stream_id || !rect.is_valid())
                                {
                                    continue;
                                }
                                if next == last_raw_portal_rect {
                                    continue;
                                }
                                last_raw_portal_rect = next;
                                *ctrl_persisted_portal_rect
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
                                if portal_suspended_for_relay {
                                    // Defer advertising/activating visible portal rects until relay
                                    // lifts back to direct transport.
                                    if next.is_none() || next.is_some_and(|r| !r.visible) {
                                        ctrl_portal_visible.store(false, Ordering::Release);
                                        ctrl_portal_wire_gen.store(0, Ordering::Release);
                                        if let Some(ref tap) = ctrl_portal_tap {
                                            tap.set_wire_generation(0);
                                        }
                                        acked_portal_generation = None;
                                        if !pending_portal_rect.is_some_and(|(r, _)| !r.visible) {
                                            pending_portal_rect = None;
                                            portal_rect_retries = 0;
                                        }
                                        last_portal_rect = pending_portal_rect
                                            .filter(|(r, _)| !r.visible)
                                            .map(|(r, _)| r);
                                    }
                                    continue;
                                }
                                match next {
                                    Some(rect) => {
                                        let wire_gen =
                                            alloc_portal_rect_gen(&ctrl_next_portal_rect_gen);
                                        let wire_rect = plugged_in_protocol::PortalRect {
                                            generation: wire_gen,
                                            ..rect
                                        };
                                        last_portal_rect = Some(wire_rect);
                                        let prev_visible = if wire_rect.visible {
                                            if let Some(ref tap) = ctrl_portal_tap {
                                                tap.set_wire_generation(wire_gen);
                                            }
                                            ctrl_portal_wire_gen.store(wire_gen, Ordering::Release);
                                            ctrl_portal_visible.swap(true, Ordering::AcqRel)
                                        } else {
                                            let prev =
                                                ctrl_portal_visible.swap(false, Ordering::AcqRel);
                                            ctrl_portal_wire_gen.store(0, Ordering::Release);
                                            if let Some(ref tap) = ctrl_portal_tap {
                                                tap.set_wire_generation(0);
                                            }
                                            prev
                                        };
                                        if wire_rect.visible && !prev_visible
                                            && let Some(ref tap) = ctrl_portal_tap
                                        {
                                            tap.request_upstream_keyframe();
                                        }
                                        // Suspend routing on every layout/generation change until
                                        // the viewer acks this exact `(stream_id, wire_gen)` via
                                        // `MAGIC_PRCA` (H4). ViewOnly clears locally only (H8).
                                        let tx_seq = input_processor.last_transition_seq();
                                        if let Some(bridge) =
                                            input_processor.portal_bridge_mut()
                                        {
                                            if allow_input {
                                                bridge.remove_rect_with_seq(
                                                    portal_stream_id,
                                                    tx_seq,
                                                );
                                            } else {
                                                bridge.remove_rect_local(portal_stream_id);
                                            }
                                        }
                                        acked_portal_generation = None;
                                        pending_portal_rect = Some((wire_rect, wire_gen));
                                        portal_rect_retries = 0;
                                        if ctrl_peer_supports_portal.load(Ordering::Acquire)
                                            && let Some(pkt) =
                                                crate::portal::encode_portal_rect_datagram(
                                                    &wire_rect,
                                                )
                                        {
                                            let _ = ctrl_session.send_raw_datagram(pkt);
                                        }
                                    }
                                    None => {
                                        ctrl_portal_visible.store(false, Ordering::Release);
                                        ctrl_portal_wire_gen.store(0, Ordering::Release);
                                        if let Some(ref tap) = ctrl_portal_tap {
                                            tap.set_wire_generation(0);
                                        }
                                        let tx_seq = input_processor.last_transition_seq();
                                        if let Some(bridge) = input_processor.portal_bridge_mut() {
                                            if allow_input {
                                                bridge.remove_rect_with_seq(portal_stream_id, tx_seq);
                                            } else {
                                                bridge.remove_rect_local(portal_stream_id);
                                            }
                                        }
                                        last_portal_rect = None;
                                        acked_portal_generation = None;
                                        let hidden_gen =
                                            alloc_portal_rect_gen(&ctrl_next_portal_rect_gen);
                                        let hidden = plugged_in_protocol::PortalRect {
                                            stream_id: portal_stream_id,
                                            norm_x: 0.0,
                                            norm_y: 0.0,
                                            norm_w: 0.0,
                                            norm_h: 0.0,
                                            z_order: 0,
                                            visible: false,
                                            generation: hidden_gen,
                                        };
                                        pending_portal_rect = Some((hidden, hidden_gen));
                                        portal_rect_retries = 0;
                                        if ctrl_peer_supports_portal.load(Ordering::Acquire)
                                            && let Some(pkt) =
                                                crate::portal::encode_portal_rect_datagram(&hidden)
                                        {
                                            let _ = ctrl_session.send_raw_datagram(pkt);
                                        }
                                    }
                                }
                            }
                            Err(_) => {
                                ctrl_portal_rect_rx = None;
                                if !portal_retired {
                                    portal_retired = true;
                                    ctrl_portal_visible.store(false, Ordering::Release);
                                    ctrl_portal_wire_gen.store(0, Ordering::Release);
                                    if let Some(ref tap) = ctrl_portal_tap {
                                        tap.set_wire_generation(0);
                                    }
                                    let tx_seq = input_processor.last_transition_seq();
                                    if let Some(bridge) = input_processor.portal_bridge_mut() {
                                        bridge.note_transition_seq(tx_seq);
                                        bridge.unregister_stream(portal_stream_id);
                                    }
                                    last_raw_portal_rect = None;
                                    last_portal_rect = None;
                                    acked_portal_generation = None;
                                    let hidden_gen =
                                        alloc_portal_rect_gen(&ctrl_next_portal_rect_gen);
                                    let hidden = plugged_in_protocol::PortalRect {
                                        stream_id: portal_stream_id,
                                        norm_x: 0.0,
                                        norm_y: 0.0,
                                        norm_w: 0.0,
                                        norm_h: 0.0,
                                        z_order: 0,
                                        visible: false,
                                        generation: hidden_gen,
                                    };
                                    pending_portal_rect = Some((hidden, hidden_gen));
                                    portal_rect_retries = 0;
                                    if ctrl_peer_supports_portal.load(Ordering::Acquire)
                                        && let Some(pkt) =
                                            crate::portal::encode_portal_rect_datagram(&hidden)
                                    {
                                        let _ = ctrl_session.send_raw_datagram(pkt);
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    _ = portal_rect_retry_tick.tick(), if pending_portal_rect.is_some_and(|(r, _)| {
                        !r.visible
                            || portal_rect_retries < MAX_PORTAL_RECT_RETRIES
                            || (!portal_retired && !portal_suspended_for_relay)
                    }) && ctrl_peer_supports_portal.load(Ordering::Acquire) =>
                    {
                        if retire_portal_if_chroma_incompatible(
                            &mut portal_retired,
                            &ctrl_portal_chroma_retired,
                            portal_viewer_chroma,
                            portal_stream_id,
                            ctrl_portal_tap.as_ref(),
                            &ctrl_portal_visible,
                            &ctrl_portal_wire_gen,
                            &ctrl_peer_supports_portal,
                            &ctrl_next_portal_rect_gen,
                            &mut last_raw_portal_rect,
                            &mut last_portal_rect,
                            &mut acked_portal_generation,
                            &mut pending_portal_rect,
                            &mut portal_rect_retries,
                            &mut input_processor,
                            &ctrl_session,
                        ) {
                            continue;
                        }
                        if let Some((rect, _gen)) = pending_portal_rect {
                            let should_send = if portal_rect_retries < MAX_PORTAL_RECT_RETRIES {
                                portal_rect_retries = portal_rect_retries.saturating_add(1);
                                true
                            } else if !rect.visible
                                || (!portal_retired && !portal_suspended_for_relay)
                            {
                                // Gentle 500 ms keepalive cadence (every 10th 50 ms tick) without
                                // overflowing `portal_rect_retries` so slow decoders, lost
                                // deferred `PRCA` packets, and retirement/suspension hides
                                // recover cleanly until acknowledged (R44 M7, R46 H5).
                                let phase = portal_rect_retries - MAX_PORTAL_RECT_RETRIES;
                                let next_phase = (phase + 1) % PORTAL_RECT_KEEPALIVE_TICKS;
                                portal_rect_retries = MAX_PORTAL_RECT_RETRIES + next_phase;
                                next_phase == 0
                            } else {
                                false
                            };
                            if should_send
                                && let Some(pkt) =
                                    crate::portal::encode_portal_rect_datagram(&rect)
                            {
                                let _ = ctrl_session.send_raw_datagram(pkt);
                            }
                        }
                        continue;
                    }
                    maybe_portal_ack = input_processor.recv_portal_text_ack(),
                        if input_processor.has_portal_text_ack_rx() =>
                    {
                        if let Some(ack) = maybe_portal_ack
                            && let Some(pkt) = crate::encode_ptxa_datagram(&ack)
                        {
                            let _ = ctrl_session.send_raw_datagram(pkt);
                        }
                        continue;
                    }
                    _ = deadman_tick.tick() => {
                        let _ = input_processor.tick(now_monotonic_us());
                        if told_input_ignored
                            .is_none_or(|at| at.elapsed() >= Duration::from_millis(400))
                            && ctrl_stats.input_ignored.swap(false, Ordering::Relaxed)
                        {
                            told_input_ignored = Some(Instant::now());
                            let _ = ctrl_session
                                .send_raw_datagram(Bytes::from_static(&crate::MAGIC_PCTL));
                        }
                        continue;
                    }
                    res = ctrl_session.recv_raw_datagram() => match res {
                        Ok(d) => d,
                        Err(_) => break,
                    }
                };

                if can_recover && (ctrl_session.is_closed() || feedback_media.is_closed()) {
                    break;
                }
                // Re-check dynamic portal chroma compatibility BEFORE handling any incoming `VO`
                // datagram so late `P444_8`/`P010` publication retires the portal before `PRTL`,
                // `PRCA`, or `KeyDown` can route into an incompatible stream (R44 M5).
                let _ = retire_portal_if_chroma_incompatible(
                    &mut portal_retired,
                    &ctrl_portal_chroma_retired,
                    portal_viewer_chroma,
                    portal_stream_id,
                    ctrl_portal_tap.as_ref(),
                    &ctrl_portal_visible,
                    &ctrl_portal_wire_gen,
                    &ctrl_peer_supports_portal,
                    &ctrl_next_portal_rect_gen,
                    &mut last_raw_portal_rect,
                    &mut last_portal_rect,
                    &mut acked_portal_generation,
                    &mut pending_portal_rect,
                    &mut portal_rect_retries,
                    &mut input_processor,
                    &ctrl_session,
                );
                // Re-check relay state immediately before handling any incoming `VO` datagram so
                // a `KeyDown` racing relay entry never forwards to a frozen portal.
                let relay_before_dgram = ctrl_relay_clamp.is_relayed()
                    || ctrl_session.is_relayed()
                    || feedback_media.is_relayed()
                    || viewer_portal_relayed;
                reconcile_ctrl_portal_relay(
                    relay_before_dgram,
                    &mut portal_suspended_for_relay,
                    &mut ctrl_relay_abort,
                    portal_retired,
                    portal_stream_id,
                    allow_input,
                    ctrl_portal_tap.as_ref(),
                    &ctrl_portal_tap_closed,
                    &ctrl_portal_visible,
                    &ctrl_portal_wire_gen,
                    &ctrl_peer_supports_portal,
                    &ctrl_next_portal_rect_gen,
                    last_raw_portal_rect,
                    &mut last_portal_rect,
                    &mut acked_portal_generation,
                    &mut pending_portal_rect,
                    &mut portal_rect_retries,
                    &mut input_processor,
                    &ctrl_session,
                );
                // Late `MAGIC_BIND` retransmit on the control leg (dialer missed our `MAGIC_BOK`).
                if absorb_post_bind_datagram(&ctrl_session, &dgram, BindLegRole::Control) {
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_SFEC {
                    ctrl_strided_fec.store(true, Ordering::Release);
                    continue;
                }
                if dgram.len() == 4 && dgram[0..4] == plugged_in_protocol::MAGIC_PIKE {
                    let _ = ctrl_session
                        .send_raw_datagram(Bytes::from_static(&plugged_in_protocol::MAGIC_PIKE));
                    continue;
                }
                if dgram.len() == 4 && dgram[0..4] == plugged_in_protocol::MAGIC_RTIL {
                    ctrl_first_rx_portal.notify_one();
                    ctrl_peer_supports_static_tiles.store(true, Ordering::Release);
                    let _ = ctrl_session
                        .send_raw_datagram(Bytes::from_static(&plugged_in_protocol::MAGIC_RTIL));
                    continue;
                }
                if dgram.len() == 4 && dgram[0..4] == plugged_in_media::MAGIC_GDR1 {
                    if host_gdr_loss_recovery_ready(
                        gdr_loss_recovery,
                        ctrl_stats.gdr_test_verified_override(),
                    ) {
                        ctrl_peer_supports_gdr.store(true, Ordering::Release);
                        ctrl_stats.set_gdr_negotiated(true);
                        let _ = ctrl_session
                            .send_raw_datagram(Bytes::from_static(&plugged_in_media::MAGIC_GDR1));
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == plugged_in_protocol::MAGIC_PRTL {
                    if let Some(ref tap) = ctrl_portal_tap {
                        if portal_retired && pending_portal_rect.is_none() {
                            continue;
                        }
                        ctrl_first_rx_portal.notify_one();
                        ctrl_peer_supports_portal.store(true, Ordering::Release);
                        let _ = ctrl_session.send_raw_datagram(Bytes::from_static(
                            &plugged_in_protocol::MAGIC_PRTL,
                        ));
                        if portal_suspended_for_relay {
                            if let Some((rect, _)) = pending_portal_rect
                                && !rect.visible
                                && let Some(pkt) = crate::portal::encode_portal_rect_datagram(&rect)
                            {
                                let _ = ctrl_session.send_raw_datagram(pkt);
                            }
                            continue;
                        }
                        let rect_to_send = pending_portal_rect
                            .map(|(rect, _)| rect)
                            .or(last_portal_rect);
                        if let Some(rect) = rect_to_send {
                            if acked_portal_generation != Some((rect.stream_id, rect.generation)) {
                                pending_portal_rect = Some((rect, rect.generation));
                                portal_rect_retries = 0;
                            }
                            if let Some(pkt) = crate::portal::encode_portal_rect_datagram(&rect) {
                                let _ = ctrl_session.send_raw_datagram(pkt);
                            }
                        }
                        if ctrl_portal_visible.load(Ordering::Acquire) {
                            tap.request_upstream_keyframe();
                        }
                    }
                    continue;
                }
                if dgram.len() == plugged_in_protocol::PORTAL_RECT_ACK_WIRE_LEN
                    && dgram[0..4] == plugged_in_protocol::MAGIC_PRCA
                {
                    if ctrl_peer_supports_portal.load(Ordering::Acquire)
                        && let Some((sid, rect_gen)) =
                            plugged_in_protocol::decode_portal_rect_ack(&dgram)
                        && sid == portal_stream_id
                        && let Some((pending_rect, pending_gen)) = pending_portal_rect
                        && pending_rect.stream_id == sid
                        && pending_gen == rect_gen
                    {
                        pending_portal_rect = None;
                        portal_rect_retries = 0;
                        if pending_rect.visible && !portal_retired && !portal_suspended_for_relay {
                            acked_portal_generation = Some((sid, rect_gen));
                            if allow_input {
                                let tx_seq = input_processor.last_transition_seq();
                                if let Some(bridge) = input_processor.portal_bridge_mut() {
                                    let _ = bridge.upsert_rect_with_seq(pending_rect, tx_seq);
                                }
                            }
                        } else if !pending_rect.visible {
                            acked_portal_generation = None;
                            let tx_seq = input_processor.last_transition_seq();
                            if let Some(bridge) = input_processor.portal_bridge_mut() {
                                if allow_input {
                                    bridge.remove_rect_with_seq(sid, tx_seq);
                                } else {
                                    bridge.remove_rect_local(sid);
                                }
                            }
                        }
                    }
                    continue;
                }
                if dgram.len() == crate::portal::PRSP_DATAGRAM_LEN
                    && dgram[0..4] == crate::portal::MAGIC_PRSP
                {
                    let Some((suspended, seq)) = crate::portal::decode_portal_relay_suspend(&dgram)
                    else {
                        continue;
                    };
                    if seq < last_viewer_prsp_seq {
                        // Stale out-of-order transition: drop completely without mutating state
                        // or emitting `MAGIC_PRSA`.
                        continue;
                    }
                    if seq == last_viewer_prsp_seq {
                        // Duplicate retry of the current transition: re-acknowledge current state
                        // without re-transitioning or burning layout generations.
                        let ack = crate::portal::encode_portal_relay_suspend_ack(
                            viewer_portal_relayed,
                            last_viewer_prsp_seq,
                        );
                        let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&ack));
                        continue;
                    }
                    last_viewer_prsp_seq = seq;
                    viewer_portal_relayed = suspended;
                    let ack = crate::portal::encode_portal_relay_suspend_ack(suspended, seq);
                    let _ = ctrl_session.send_raw_datagram(Bytes::copy_from_slice(&ack));
                    let host_relay_now = ctrl_relay_clamp.is_relayed()
                        || ctrl_session.is_relayed()
                        || feedback_media.is_relayed();
                    let was_suspended = portal_suspended_for_relay;
                    let effective_relay = suspended || host_relay_now;
                    reconcile_ctrl_portal_relay(
                        effective_relay,
                        &mut portal_suspended_for_relay,
                        &mut ctrl_relay_abort,
                        portal_retired,
                        portal_stream_id,
                        allow_input,
                        ctrl_portal_tap.as_ref(),
                        &ctrl_portal_tap_closed,
                        &ctrl_portal_visible,
                        &ctrl_portal_wire_gen,
                        &ctrl_peer_supports_portal,
                        &ctrl_next_portal_rect_gen,
                        last_raw_portal_rect,
                        &mut last_portal_rect,
                        &mut acked_portal_generation,
                        &mut pending_portal_rect,
                        &mut portal_rect_retries,
                        &mut input_processor,
                        &ctrl_session,
                    );
                    if !suspended
                        && !host_relay_now
                        && !was_suspended
                        && !portal_suspended_for_relay
                        && !portal_retired
                        && !ctrl_portal_tap_closed.load(Ordering::Acquire)
                        && let Some(ref tap) = ctrl_portal_tap
                        && !tap.is_closed()
                        && let Some(raw_rect) = last_raw_portal_rect
                        && raw_rect.visible
                    {
                        // Viewer exited a brief viewer-first relay even if `PRSP(true, ...)` was
                        // dropped before reaching us: suspend any stale route and always allocate
                        // a fresh layout generation + IDR so recovery never deadlocks on a stale
                        // pending generation.
                        let tx_seq = input_processor.last_transition_seq();
                        if let Some(bridge) = input_processor.portal_bridge_mut() {
                            if allow_input {
                                bridge.remove_rect_with_seq(portal_stream_id, tx_seq);
                            } else {
                                bridge.remove_rect_local(portal_stream_id);
                            }
                        }
                        acked_portal_generation = None;
                        let wire_gen = alloc_portal_rect_gen(&ctrl_next_portal_rect_gen);
                        let wire_rect = plugged_in_protocol::PortalRect {
                            generation: wire_gen,
                            ..raw_rect
                        };
                        last_portal_rect = Some(wire_rect);
                        tap.set_wire_generation(wire_gen);
                        ctrl_portal_wire_gen.store(wire_gen, Ordering::Release);
                        ctrl_portal_visible.store(true, Ordering::Release);
                        pending_portal_rect = Some((wire_rect, wire_gen));
                        portal_rect_retries = 0;
                        if ctrl_peer_supports_portal.load(Ordering::Acquire)
                            && let Some(pkt) =
                                crate::portal::encode_portal_rect_datagram(&wire_rect)
                        {
                            let _ = ctrl_session.send_raw_datagram(pkt);
                        }
                        tap.request_upstream_keyframe();
                    }
                    continue;
                }
                if dgram.len() == plugged_in_protocol::PORTAL_KEYFRAME_REQUEST_WIRE_LEN
                    && dgram[0..4] == plugged_in_protocol::MAGIC_PKFR
                {
                    if !portal_suspended_for_relay && !portal_retired {
                        if let Some((sid, _stream_gen)) =
                            plugged_in_protocol::decode_portal_keyframe_request(&dgram)
                            && let Some(ref tap) = ctrl_portal_tap
                            && sid == portal_stream_id
                        {
                            tap.request_upstream_keyframe();
                            continue;
                        }
                        let _ = input_processor.handle_control_datagram(
                            &ctrl_session,
                            &dgram,
                            now_monotonic_us(),
                        );
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_AUVO {
                    if ctrl_has_audio {
                        if !ctrl_audio_vo.swap(true, Ordering::AcqRel)
                            && let Some(d) = &ctrl_vo_drainer
                        {
                            d.mark_vo_active();
                            d.wake();
                        }
                        let _ =
                            ctrl_session.send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO));
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_ARED {
                    if ctrl_has_audio && let Some(d) = &ctrl_vo_drainer {
                        d.mark_vo_redundancy();
                    }
                    if let Some(m) = &mut ctrl_mic_guard.0 {
                        m.set_peer_ared(true);
                    }
                    if ctrl_has_audio || ctrl_mic_guard.0.is_some() {
                        let _ =
                            ctrl_session.send_raw_datagram(Bytes::from_static(&crate::MAGIC_ARED));
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_APCM {
                    if ctrl_has_audio && let Some(d) = &ctrl_vo_drainer {
                        ctrl_audio_apcm = true;
                        d.mark_vo_adaptive_pcm();
                        let relayed = ctrl_session.network_path().is_relayed()
                            || feedback_media.network_path().is_relayed();
                        let mtu_ok = ctrl_session
                            .max_datagram_size()
                            .is_some_and(|mtu| mtu >= plugged_in_media::audio::MAX_DATAGRAM);
                        let rtt_ms = ctrl_session.rtt().as_millis() as u32;
                        let use_pcm = mtu_ok
                            && ctrl_audio_codec_ctrl.observe(
                                ctrl_audio_epoch.elapsed().as_millis() as u64,
                                true,
                                ctrl_session.carrier_tier(),
                                relayed,
                                rtt_ms,
                                0,
                                0,
                                5_000,
                            );
                        d.set_adaptive_pcm_active(use_pcm);
                        let _ =
                            ctrl_session.send_raw_datagram(Bytes::from_static(&crate::MAGIC_APCM));
                    }
                    continue;
                }
                if dgram.len() == crate::AUDIO_FEEDBACK_DATAGRAM_LEN
                    && dgram[0..4] == crate::MAGIC_AFBK
                {
                    if ctrl_has_audio
                        && let Some(d) = &ctrl_vo_drainer
                        && let Some(fb) = crate::decode_audio_feedback(&dgram)
                    {
                        let relayed = ctrl_session.network_path().is_relayed()
                            || feedback_media.network_path().is_relayed();
                        let mtu_ok = ctrl_session
                            .max_datagram_size()
                            .is_some_and(|mtu| mtu >= plugged_in_media::audio::MAX_DATAGRAM);
                        let rtt_ms = ctrl_session.rtt().as_millis() as u32;
                        let use_pcm = mtu_ok
                            && ctrl_audio_codec_ctrl.observe(
                                ctrl_audio_epoch.elapsed().as_millis() as u64,
                                ctrl_audio_apcm,
                                ctrl_session.carrier_tier(),
                                relayed,
                                rtt_ms,
                                fb.missing_delta,
                                fb.delivered_delta,
                                fb.max_gap_us,
                            );
                        d.set_adaptive_pcm_active(use_pcm);
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_UCAM {
                    if let Some(c) = &mut ctrl_cam_guard.0
                        && !c.handle_ucam_on_vo(&ctrl_session, &feedback_media)
                        && !c.has_pending_notice()
                    {
                        ctrl_cam_guard.0 = None;
                    }
                    continue;
                }
                if crate::camera::uplink::is_host_camera_control_datagram(&dgram) {
                    if let Some(c) = &mut ctrl_cam_guard.0 {
                        if !crate::camera::camera_direct_eligible(
                            &feedback_media.network_path(),
                            &ctrl_session.network_path(),
                        ) {
                            c.finish(crate::camera::CameraState::Unavailable);
                            ctrl_cam_guard.0 = None;
                        } else {
                            let _ = c.receive_control_on_vo(&dgram, Instant::now());
                            if dgram.len() >= 4 && matches!(&dgram[0..4], b"CAMR" | b"CAMF") {
                                let _ =
                                    c.tick_paired(&ctrl_session, &feedback_media, Instant::now());
                            }
                        }
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_UMIC {
                    if let Some(m) = &mut ctrl_mic_guard.0
                        && !m.handle_umic_on_vo(&ctrl_session, &feedback_media)
                        && !m.has_pending_notice()
                    {
                        ctrl_mic_guard.0 = None;
                    }
                    continue;
                }
                if dgram.len() >= 4 && dgram[0..4] == crate::MAGIC_UMPC {
                    if let Some(m) = &mut ctrl_mic_guard.0
                        && !m.handle_umpc_on_vo(&ctrl_session, &feedback_media)
                        && !m.has_pending_notice()
                    {
                        ctrl_mic_guard.0 = None;
                    }
                    continue;
                }
                if crate::audio::uplink::is_host_mic_control_datagram(&dgram)
                    || plugged_in_media::audio::MicTrack::is_mic(&dgram)
                {
                    if let Some(m) = &mut ctrl_mic_guard.0 {
                        if ctrl_session.network_path().is_relayed()
                            || feedback_media.network_path().is_relayed()
                        {
                            m.finish(crate::audio::MicState::Unavailable);
                            ctrl_mic_guard.0 = None;
                        } else {
                            let rearmed = dgram.len() >= 4
                                && dgram[0..4] == crate::audio::uplink::TAG_MICR
                                && m.handle_rearm(&dgram);
                            if !rearmed {
                                let _ = m.receive_on_lane(&dgram, Instant::now(), true);
                            } else {
                                let _ =
                                    m.tick_paired(&ctrl_session, &feedback_media, Instant::now());
                            }
                        }
                    }
                    continue;
                }
                if dgram.len() >= 4
                    && (dgram[0..4] == crate::MAGIC_NACK || dgram[0..4] == crate::MAGIC_SNK1)
                {
                    let current_wire_gen =
                        ctrl_abr.lock().map(|g| g.wire_stream_gen()).unwrap_or(0);
                    let _ = handle_nack_control_datagram(
                        &ctrl_session,
                        &feedback_media,
                        feedback_media.carrier_tier(),
                        &dgram,
                        &ctrl_peer_supports_nack,
                        &ctrl_retx_cache,
                        current_wire_gen,
                    );
                    continue;
                }
                if dgram.len() == 13
                    && dgram[0..4] == *b"PAQ1"
                    && let Some(request) = &ctrl_renew
                {
                    if request(&dgram) {
                        if !ctrl_audio_vo.swap(true, Ordering::AcqRel)
                            && let Some(d) = &ctrl_vo_drainer
                        {
                            d.mark_vo_active();
                            d.wake();
                        }
                        let _ =
                            ctrl_session.send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO));
                    }
                    continue;
                }

                let rx_us = now_monotonic_us();
                match input_processor.handle_control_datagram(&ctrl_session, &dgram, rx_us) {
                    PinnedControlDatagramOutcome::Ready0 => {
                        let current_wire_gen = if let Ok(mut g) = ctrl_abr.lock() {
                            g.request_manual_keyframe();
                            g.wire_stream_gen()
                        } else {
                            wire_gen
                        };
                        let text_cap = input_processor.supports_text_commit();
                        ctrl_supports_utf8_text.store(text_cap, Ordering::Release);
                        if let Some(pkt) = encode_ptxc_datagram(text_cap) {
                            let _ = ctrl_session.send_raw_datagram(pkt);
                        }
                        let _ = ctrl_session.send_raw_datagram(Bytes::from_static(
                            &plugged_in_protocol::MAGIC_PIKE,
                        ));
                        let w = ctrl_stats.width.load(Ordering::Acquire);
                        let h = ctrl_stats.height.load(Ordering::Acquire);
                        let cap_geom = ctrl_display_geometry
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .as_ref()
                            .copied();
                        if w > 0
                            && h > 0
                            && let Some(cap_geom) = cap_geom
                        {
                            let geom = plugged_in_protocol::DisplayGeometryData {
                                display_id: cap_geom.display_id,
                                generation: current_wire_gen,
                                logical_w: cap_geom.logical_w.min(u32::from(u16::MAX)) as u16,
                                logical_h: cap_geom.logical_h.min(u32::from(u16::MAX)) as u16,
                                scale_milli: cap_geom.scale_milli.min(u32::from(u16::MAX)) as u16,
                                encoded_w: w.min(u32::from(u16::MAX)) as u16,
                                encoded_h: h.min(u32::from(u16::MAX)) as u16,
                            };
                            if geom.is_valid()
                                && let Some(pkt) = encode_vgeo_datagram(&geom)
                            {
                                let _ = ctrl_session.send_raw_datagram(pkt);
                            }
                        }
                    }
                    PinnedControlDatagramOutcome::VideoAck(ack) => {
                        let ce = media_congestion_events(&feedback_media);
                        let mut ack_accepted = false;
                        if let Ok(mut g) = ctrl_abr.lock() {
                            g.set_quic_congestion_events(ce);
                            let outcome = g.on_wire_video_ack(rx_us, &ack);
                            if let GateAckOutcome::Accepted { drain_pause_ms, .. } = outcome {
                                ack_accepted = true;
                                if can_recover && g.is_first_picture_acknowledged() {
                                    ctrl_stats
                                        .confirmed_pair_generation
                                        .store(pair_generation, Ordering::Release);
                                }
                                if let Some(ref feed) = ctrl_bulk_feed {
                                    publish_abr_pressure(feed, &g, rx_us, drain_pause_ms);
                                }
                            }
                        }
                        if ack_accepted
                            && !ack.needs_keyframe
                            && ack.last_decoded_frame > 0
                            && let Ok(mut throttle) = ctrl_idr_throttle.lock()
                        {
                            throttle.on_idr_acked(ack.last_decoded_frame);
                        }
                    }
                    PinnedControlDatagramOutcome::ViewerRuntimeTelemetry(rtel) => {
                        ctrl_stats.set_viewer_rtel(rtel);
                    }
                    PinnedControlDatagramOutcome::StressDirective(directive) => {
                        match ctrl_stress.apply_directive(
                            directive,
                            diagnostics_stress,
                            now_monotonic_us(),
                        ) {
                            Ok(()) => {
                                ctrl_carrier_signal.notify_one();
                                ctrl_stats
                                    .stress_directives_applied
                                    .fetch_add(1, Ordering::AcqRel)
                            }
                            Err(_) => ctrl_stats
                                .stress_directives_refused
                                .fetch_add(1, Ordering::AcqRel),
                        };
                    }
                    PinnedControlDatagramOutcome::QualityPreset(preset) => {
                        ctrl_stats.set_quality_preset(preset);
                    }
                    PinnedControlDatagramOutcome::TextCommit { accepted, .. }
                    | PinnedControlDatagramOutcome::InputEvent { accepted, .. } => {
                        if accepted {
                            ctrl_static_tile_last_input_us.store(rx_us, Ordering::Release);
                            ctrl_static_tile_cancel.notify_one();
                        }
                        let live = input_processor.supports_text_commit();
                        if ctrl_supports_utf8_text.swap(live, Ordering::AcqRel) != live
                            && let Some(pkt) = encode_ptxc_datagram(live)
                        {
                            let _ = ctrl_session.send_raw_datagram(pkt);
                        }
                    }
                    PinnedControlDatagramOutcome::ClockProbe
                    | PinnedControlDatagramOutcome::Sync
                    | PinnedControlDatagramOutcome::KeyStateSnapshot { .. }
                    | PinnedControlDatagramOutcome::TextFence(_)
                    | PinnedControlDatagramOutcome::Ignored => {}
                }
            }
            // Revoke camera synchronously BEFORE releasing held input or awaiting teardown.
            drop(ctrl_cam_guard);
            // Preserve the seat/injector only after bounded release succeeds. A fresh
            // processor owns the next sequence window and snapshot ordering state.
            if can_recover && let Some(mut guard) = input_processor.input_guard.take() {
                if guard.release_held() {
                    guard.injector.reset_mouse_accumulator();
                    let released = ReleasedInjector {
                        lease: guard._owned_lease.take(),
                        backend: std::mem::replace(&mut guard.injector, Box::new(NoopInjector)),
                        bounds_wrapped: true,
                    };
                    *reusable
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(released);
                } else {
                    ctrl_release_failed.store(true, Ordering::Release);
                }
            }
            // Drop input_processor FIRST so held-key ReleaseAll never waits on mic teardown,
            // then finish any remaining active mic sink as Unavailable (never Stopped).
            if can_recover && let Some(mut bridge) = input_processor.take_portal_bridge() {
                // Release held keys/buttons on every active portal (if interactive) and clear
                // rects before saving for the replacement pair (which must re-negotiate
                // PRTL + PRCA).
                if allow_input {
                    bridge.clear_all_rects_and_release(
                        input_processor.last_transition_seq(),
                        now_monotonic_us(),
                    );
                } else {
                    bridge.clear_all_rects_local();
                }
                bridge.set_relay_suspended(false);
                *ctrl_portal_bridge_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(bridge);
            }
            drop(input_processor);
            drop(ctrl_mic_guard);
        });
        workers_guard.ctrl = Some(TrackedHostWorker {
            name: CTRL_TASK_NAME,
            spawned_at: ctrl_spawned_at,
            teardown_started: None,
            abort_handle: Some(ctrl_task.abort_handle()),
        });

        let active = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut cfg.shutdown) => { shutdown_requested = true; false }
            ack = power.next_will_sleep() => { sleep_ack = Some(ack); false }
            () = &mut revocation => { revoked = true; false }
            () = stats.replacement_requested(pair_generation), if can_recover => {
                superseded = true;
                disconnected = true;
                false
            }
            () = control_session.closed() => { disconnected = true; false }
            () = media_session.closed() => { disconnected = true; false }
            () = async {
                if pair_generation == 1 {
                    viewer_activity(control_session.as_quinn(), &first_viewer_activity).await;
                }
            } => true,
        };
        if !active && let Some(revoke) = &outer_cam_revoke {
            revoke.finish(crate::camera::CameraState::Unavailable);
        }

        let mut deferred_parity = DeferredParityQueue::default();
        let mut pending_frame_tele: Option<PendingHostFrameTelemetry> = None;
        let mut host_tx_prod = telemetry.as_deref().map(TelemetryHub::create_producer);
        let mut cursor_worker = None;
        let mut bulk_worker = None;
        let mut host_media_log = crate::host_media_log::HostMediaLogger::disabled();
        let mut pifs_acceptor: Option<(
            tokio::sync::watch::Sender<bool>,
            tokio::task::JoinHandle<()>,
        )> = None;
        let mut pifs_sender_shutdown: Option<tokio::sync::watch::Sender<bool>> = None;
        if active {
            if let Some((frame_tx, err_tx, renderer, synthetic_frames)) = startup.take() {
                let worker = prestarted_capture
                    .as_mut()
                    .and_then(PrestartedMonitorCapture::take_worker_for_release);

                let prestarted_capture = prestarted_capture.take();
                let enc_abr = Arc::clone(&abr);
                let enc_input_seq = Arc::clone(&last_injected_input_seq);
                let enc_input_wake = Arc::clone(&input_wake);
                let enc_tele = telemetry.clone();
                let enc_stop = Arc::clone(&stop_flag);
                let enc_stats = Arc::clone(&stats);
                let enc_cursor = cursor.clone();
                let enc_display_id = Arc::clone(&active_display_id);
                let enc_display_geometry = Arc::clone(&active_display_geometry);
                let enc_display_bounds = Arc::clone(&active_display_bounds);
                let enc_bulk_feed = bulk_feed.clone();
                let enc_wan_hooks = super::encoder::EncoderWanHooks::new(
                    Arc::clone(&relay_clamp),
                    Arc::clone(&stress),
                );
                #[cfg(target_os = "linux")]
                let enc_wan_hooks = {
                    let mut hooks = enc_wan_hooks;
                    if source != HostSourceMode::Synthetic && super::encoder::latest_enabled() {
                        hooks.media_queue = media_session.as_quinn().cloned();
                    }
                    hooks
                };

                let enc_static_tile_hooks = auto_static_tile_hooks.take();
                #[cfg(target_os = "macos")]
                let enc_vd_bounds_guard = initial_vd_bounds_guard.take();
                let run_encoder = move || {
                    if let Some(frames) = synthetic_frames {
                        while !enc_stop.load(Ordering::Acquire) {
                            match frames.recv_timeout(Duration::from_millis(20)) {
                                Ok(frame) => {
                                    let enc_start = frame.capture_ts_us;
                                    if let Ok(mut gate) = enc_abr.lock() {
                                        gate.note_frame_sent(
                                            enc_start,
                                            frame.frame_id,
                                            frame.is_keyframe,
                                        );
                                    }
                                    if frame_tx.blocking_send((frame, 0, enc_start)).is_err() {
                                        break;
                                    }
                                }
                                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                            }
                        }
                        return;
                    }
                    if let Err(err) = run_pinned_blocking_encoder(
                        source,
                        frame_tx,
                        enc_abr,
                        enc_input_seq,
                        enc_input_wake,
                        enc_tele,
                        enc_stop,
                        enc_stats,
                        enc_display_id,
                        enc_display_geometry,
                        enc_display_bounds,
                        enc_cursor,
                        enc_bulk_feed,
                        initial_kbps,
                        high_entropy_synthetic,
                        vt_data_rate_limits_mode,
                        receiver_video_capability,
                        requested_dims,
                        pixel_format,
                        prestarted_capture,
                        enc_wan_hooks,
                        renderer,
                        enc_static_tile_hooks,
                        #[cfg(target_os = "macos")]
                        enc_vd_bounds_guard,
                    ) {
                        let _ = err_tx.send(err);
                    }
                };
                let had_prestarted = worker.is_some();
                let enc_spawned_at = worker
                    .as_ref()
                    .map_or_else(Instant::now, EncoderStartup::spawned_at);
                let spawned = match worker {
                    Some(worker) => worker.release(Box::new(run_encoder)),
                    None => std::thread::Builder::new()
                        .name(ENCODER_THREAD_NAME.into())
                        .spawn(run_encoder),
                };
                let enc_thread = match spawned {
                    Ok(t) => t,
                    Err(e) => {
                        let failed_worker = super::AbandonedWorker::new(
                            if had_prestarted {
                                PRESTART_THREAD_NAME
                            } else {
                                ENCODER_THREAD_NAME
                            },
                            enc_spawned_at,
                            Duration::ZERO,
                            super::WorkerFaultDisposition::SpawnFailed,
                            Some(e.to_string()),
                        );
                        eprintln!("[plugged-in-session] {}", failed_worker.notice());
                        stats.record_abandoned_worker(&failed_worker);
                        if let Some(w) = workers_guard.ctrl.as_mut() {
                            w.teardown_started = Some(Instant::now());
                        }
                        stop_ctrl_and_release_input(
                            internal_shutdown_tx,
                            ctrl_task,
                            ctrl_spawned_at,
                            &stats,
                        )
                        .await;
                        workers_guard.ctrl = None;
                        stop_flag.store(true, Ordering::SeqCst);
                        media_session.close();
                        control_session.close();
                        media_rx_task.abort();
                        workers_guard.media_rx = None;
                        if let Some(task) = audio_tx_task {
                            task.abort();
                        }
                        workers_guard.audio_tx = None;
                        if let Some(grant) = audio.take() {
                            grant.revoke();
                        }
                        power.finish(None);
                        return Err(format!(
                            "failed to spawn plugged-in-screen-host thread: {e}"
                        ));
                    }
                };
                workers_guard.encoder = Some(TrackedHostWorker {
                    name: ENCODER_THREAD_NAME,
                    spawned_at: enc_spawned_at,
                    teardown_started: None,
                    abort_handle: None,
                });

                encoder = Some((enc_thread, enc_spawned_at));
            }
            // Platform-agnostic `PICR` cursor sender over the `VO` control session (single owner).
            let cursor_spawned_at = Instant::now();
            let cursor_task = {
                let cur_session = control_session.clone();
                let cur_stop = Arc::clone(&stop_flag);
                let cur_shutdown_rx = internal_shutdown_rx.clone();
                spawn_cursor_sender(
                    cursor.clone(),
                    Arc::clone(&active_display_id),
                    wire_gen,
                    move |pkt| cur_session.send_raw_datagram(pkt).is_ok(),
                    move || cur_stop.load(Ordering::Relaxed) || *cur_shutdown_rx.borrow(),
                )
            };
            workers_guard.cursor = Some(TrackedHostWorker {
                name: CURSOR_TASK_NAME,
                spawned_at: cursor_spawned_at,
                teardown_started: None,
                abort_handle: Some(cursor_task.abort_handle()),
            });

            // Concurrent low-priority bulk workload on `VO`, started only after viewer activity.
            let bulk_task = bulk_workload
                .zip(bulk_feed.clone())
                .map(|(workload, feed)| {
                    let spawned_at = Instant::now();
                    let handle = spawn_bulk_sender(
                        control_session.clone(),
                        Arc::clone(&relay_clamp),
                        workload,
                        feed,
                        Arc::clone(&stats),
                        internal_shutdown_rx.clone(),
                    );
                    workers_guard.bulk = Some(TrackedHostWorker {
                        name: BULK_TASK_NAME,
                        spawned_at,
                        teardown_started: None,
                        abort_handle: Some(handle.abort_handle()),
                    });
                    (handle, spawned_at)
                });
            // Optional `PIFS` v1 acceptor on `VO` (isolated task, zero impact on input/video).
            pifs_acceptor = stats
                .pifs_config()
                .zip(control_session.as_quinn().cloned())
                .map(|(pifs_cfg, quinn_ctrl)| {
                    let (pifs_shutdown_tx, pifs_shutdown_rx) = tokio::sync::watch::channel(false);
                    let handle = tokio::spawn(crate::pifs_service::run_host_pifs_acceptor(
                        quinn_ctrl,
                        allow_input,
                        Arc::clone(&relay_clamp),
                        pifs_cfg,
                        Arc::clone(&stats),
                        pifs_shutdown_rx,
                    ));
                    (pifs_shutdown_tx, handle)
                });
            // Bidirectional T2.2: publish host-to-viewer `PIFS` sender whenever `VO` is Quinn
            // and negotiated capabilities do not explicitly disable PIFS transfers.
            pifs_sender_shutdown = control_session.as_quinn().cloned().and_then(|quinn_ctrl| {
                let caps = stats.pifs_capabilities();
                if matches!(caps, Some(c) if c.is_empty()) {
                    return None;
                }
                let (sender_shutdown_tx, sender_shutdown_rx) = tokio::sync::watch::channel(false);
                let mut sender = crate::pifs_service::PinnedHostPifsSender::new(
                    quinn_ctrl,
                    allow_input,
                    Arc::clone(&relay_clamp),
                    sender_shutdown_rx,
                );
                if let Some(caps) = caps {
                    sender = sender.with_capabilities(caps);
                }
                stats.set_pifs_sender(sender);
                Some(sender_shutdown_tx)
            });
            let mut last_media_stats_publish: Option<Instant> = None;

            let mut last_media_network_path: NetworkPath = media_session.network_path();
            let mut last_vgeo: Option<plugged_in_protocol::DisplayGeometryData> = None;
            let mut recovery_suppressor = HostRecoverySuppressor::default();
            let mut stuck_viewer = crate::media_send::StuckViewer::default();
            let mut active_portal_tap = portal_tap.clone();
            let mut portal_suspended_by_relay = false;
            let mut in_flight_static_tile: Option<tokio::task::JoinHandle<()>> = None;
            host_media_log = crate::host_media_log::HostMediaLogger::default_for_session();
            host_media_log.log_lifecycle("session_start", "active", audio.is_some());
            // 10 Hz path/tier observation so relay clamping engages and lifts even on a static screen
            // (no frames flowing) and time-driven stress presets advance.
            let mut path_tick = tokio::time::interval(Duration::from_millis(100));
            path_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                // A route change (e.g. `DirectLan` 5 ms -> `TailscaleDirect` 30 ms) re-anchors ABR
                // `min_rtt` at once instead of reading the higher base RTT as a standing queue.
                if stress.is_armed() {
                    stress.tick(now_monotonic_us());
                }
                let current_path = media_session.network_path();
                let tier = media_session.carrier_tier();
                if relay_clamp.observe_legs(
                    tier,
                    &current_path,
                    control_session.carrier_tier(),
                    &control_session.network_path(),
                ) || tier != last_tier
                {
                    reanchor_abr_on_path_switch(&abr, &stats, true);
                    wake_encoder(&input_wake);
                } else if current_path != last_media_network_path {
                    reanchor_abr_on_path_switch(&abr, &stats, false);
                }
                last_tier = tier;
                last_media_network_path = current_path;
                stats
                    .carrier_tier
                    .store(relay_clamp.carrier_tier().to_code(), Ordering::Release);
                stats
                    .relayed_low_bandwidth
                    .store(relay_clamp.is_relayed_low_bandwidth(), Ordering::Release);
                let relay_blocks_side_lanes = relay_clamp.is_relayed()
                    || media_session.network_path().is_relayed()
                    || control_session.network_path().is_relayed();
                if relay_blocks_side_lanes {
                    portal_suspended_by_relay = true;
                    cancel_queued_static_tiles(
                        &mut static_tile_rx,
                        &mut in_flight_static_tile,
                        &static_tile_cancel_epoch,
                    );
                } else if portal_suspended_by_relay {
                    portal_suspended_by_relay = false;
                    if portal_visible.load(Ordering::Acquire)
                        && let Some(ref tap) = active_portal_tap
                    {
                        tap.request_upstream_keyframe();
                    }
                }
                if relay_clamp.video_paused() {
                    deferred_parity.clear();
                    commit_pending_frame_telemetry(
                        &mut pending_frame_tele,
                        telemetry.as_deref(),
                        host_tx_prod.as_mut(),
                        DeferredFlushReport::default(),
                    );
                }
                // The paired `VI` leg shares the physical link with `VO` bulk: feed its RTT/CE/loss.
                if let Some(ref feed) = bulk_feed
                    && last_media_stats_publish
                        .is_none_or(|t| t.elapsed() >= PAIRED_MEDIA_STATS_INTERVAL)
                {
                    feed.update_paired_media_stats_now(&media_session.stats());
                    last_media_stats_publish = Some(Instant::now());
                }
                tokio::select! {
                    biased;
                    changed = cfg.shutdown.changed() => {
                        if changed.is_err() || *cfg.shutdown.borrow() {
                            shutdown_requested = true;
                            break;
                        }
                    }
                    ack = power.next_will_sleep() => {
                        sleep_ack = Some(ack);
                        break;
                    }
                    () = &mut revocation => { revoked = true; break; }
                    () = stats.replacement_requested(pair_generation), if can_recover => {
                        superseded = true;
                        disconnected = true;
                        break;
                    }
                    () = control_session.closed() => { disconnected = true; break; }
                    () = media_session.closed() => { disconnected = true; break; }
                    ev = rebind.next_rebind() => {
                        // Tier 3: rebind the active `iroh` rig at once (Wi-Fi <-> cellular / wake).
                        #[cfg(feature = "iroh-wan")]
                        if let Some(rig) = cfg.iroh_rig.as_ref() {
                            let rig = Arc::clone(rig);
                            tokio::spawn(async move { rig.network_change().await });
                        }
                        rebind_host_endpoints(
                            cfg.control_peer.as_deref(),
                            cfg.media_peer.as_deref(),
                            &ev,
                            &abr,
                            &stats,
                            telemetry.as_deref(),
                            network_path_code(&last_media_network_path),
                        )
                        .await;
                        // The rebind already re-anchored ABR for whatever path is current now.
                        last_media_network_path = media_session.network_path();
                    }
                    () = carrier_changed(&carrier_signal) => continue,
                    dl = async {
                        if let Some(dl) = deferred_parity.next_deadline() {
                            tokio::time::sleep_until(dl).await;
                            dl
                        } else {
                            std::future::pending::<tokio::time::Instant>().await
                        }
                    }, if !deferred_parity.is_empty() && !relay_clamp.video_paused() => {
                        let vi_audio = if peer_supports_audio_vo.load(Ordering::Acquire) {
                            None
                        } else {
                            audio.as_ref()
                        };
                        let report = deferred_parity
                            .flush_due_with_audio(
                                &media_session,
                                tokio::time::Instant::now().max(dl),
                                vi_audio,
                            )
                            .await;
                        if report.is_repeat || deferred_parity.is_empty() {
                            commit_pending_frame_telemetry(
                                &mut pending_frame_tele,
                                telemetry.as_deref(),
                                host_tx_prod.as_mut(),
                                report,
                            );
                        }
                    }
                    _ = path_tick.tick() => {
                        if let Some(ledger) = blackout.as_ref() {
                            if abr.lock().is_ok_and(|gate| gate.is_first_picture_acknowledged()) {
                                blackout = None;
                            } else if ledger.remaining(now_monotonic_us()).is_zero() {
                                break;
                            }
                        }
                        // Drain the lock-free `rtrb` producer rings into the flight recorder every
                        // 100 ms so they never fill (256 KiB) on long sessions.
                        if let Some(ref tele) = telemetry {
                            tele.drain_producers();
                        }
                        if let Ok(gate) = abr.lock() {
                            let now_us = now_monotonic_us();
                            let v = gate.abr();
                            let video_snap = crate::host_media_log::HostVideoSnapshot {
                                abr_mbps: f64::from(v.current_kbps()) / 1000.0,
                                min_rtt_ms: v.min_rtt_ms(),
                                ema_rtt_ms: v.ema_rtt_ms(),
                                ema_jitter_ms: v.ema_jitter_ms(),
                                ema_queue_ms: v.ema_queue_ms(),
                                ema_loss_rate: v.ema_loss_rate(),
                                fec_pct: v.select_fec_pct(now_us),
                                is_stressed: v.is_stressed(now_us),
                                is_jittery: v.is_jittery(now_us),
                                keyframe_pending: v.is_keyframe_pending(),
                                manual_kf_pending: gate.has_manual_keyframe_pending(),
                                video_paused: relay_clamp.video_paused(),
                                path_relayed: last_media_network_path.is_relayed(),
                                frames_sent: stats.frames_sent.load(Ordering::Relaxed),
                                oversized_drops: stats
                                    .oversized_datagram_drops
                                    .load(Ordering::Relaxed),
                                rebinds: stats.rebinds.load(Ordering::Relaxed),
                                path_switches: stats.path_switches.load(Ordering::Relaxed),
                                control_rx: stats.control_packets_rx.load(Ordering::Relaxed),
                                frames_shed: stats.frames_shed.load(Ordering::Relaxed),
                                frames_held: stats.frames_held.load(Ordering::Relaxed),
                                link: crate::host_media_log::HostLinkSnapshot::read(&media_session),
                                viewer_rtel: stats.viewer_rtel(),
                            };
                            drop(gate);
                            let audio_snap = audio.as_ref().map(AudioGrant::snapshot);
                            host_media_log.maybe_log(Instant::now(), video_snap, audio_snap);
                        }
                    }
                    maybe_frame = frame_rx.recv() => {
                        match maybe_frame {
                            Some((mut ef, fec_group, enc_start_us)) => {
                                // Never label a pre-handoff encoder backlog as a new generation.
                                if enc_start_us < accept_frames_after { continue; }
                                // Yield static refinement immediately in O(1) on every video frame.
                                cancel_queued_static_tiles(
                                    &mut static_tile_rx,
                                    &mut in_flight_static_tile,
                                    &static_tile_cancel_epoch,
                                );
                                if require_idr && !ef.is_keyframe { continue; }
                                if recovery_suppressor.should_suppress(ef.is_keyframe, Instant::now()) {
                                    stats.frames_held.fetch_add(1, Ordering::Relaxed);
                                    if ef.frame_id > 0
                                        && let Some(ref tele) = telemetry
                                    {
                                        tele.record_drop(
                                            host_tx_prod.as_mut(),
                                            telemetry::TraceRole::Host,
                                            "host_backpressure",
                                            ef.capture_seq,
                                            Some(ef.frame_id),
                                            "Pinned host suppressed queued dependent P-frame awaiting recovery IDR",
                                        );
                                    }
                                    continue;
                                }
                                let keyframe_pending =
                                    abr.lock().is_ok_and(|g| g.abr().is_keyframe_pending());
                                match stuck_viewer.judge(
                                    keyframe_pending,
                                    ef.is_keyframe,
                                    Instant::now(),
                                ) {
                                    crate::media_send::StuckViewerVerdict::Send => {}
                                    crate::media_send::StuckViewerVerdict::Hold => {
                                        stats.frames_held.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    crate::media_send::StuckViewerVerdict::Resume => {
                                        stats.frames_held.fetch_add(1, Ordering::Relaxed);
                                        recovery_suppressor.arm(Instant::now());
                                        let _ = abr.lock().map(|mut g| g.request_manual_keyframe());
                                        wake_encoder(&input_wake);
                                        continue;
                                    }
                                }
                                if relay_clamp.video_paused() {
                                    // `DirectOnlyPause`: drop video while relayed; `VO` stays live.
                                    deferred_parity.clear();
                                    commit_pending_frame_telemetry(
                                        &mut pending_frame_tele,
                                        telemetry.as_deref(),
                                        host_tx_prod.as_mut(),
                                        DeferredFlushReport::default(),
                                    );
                                    continue;
                                }
                                let vi_audio = if peer_supports_audio_vo.load(Ordering::Acquire) {
                                    None
                                } else {
                                    audio.as_ref()
                                };
                                let pre_report = deferred_parity
                                    .flush_before_next_frame_with_audio(
                                        &media_session,
                                        tokio::time::Instant::now(),
                                        vi_audio,
                                    )
                                    .await;
                                commit_pending_frame_telemetry(
                                    &mut pending_frame_tele,
                                    telemetry.as_deref(),
                                    host_tx_prod.as_mut(),
                                    pre_report,
                                );
                                let send_us = now_monotonic_us();
                                ef.send_ts_us = send_us;
                                let (abr_kbps, need_vcfg_reannounce, current_wire_gen) = abr
                                    .lock()
                                    .map(|g| {
                                        (
                                            g.current_kbps(),
                                            ef.is_keyframe && !g.is_first_picture_acknowledged(),
                                            g.wire_stream_gen(),
                                        )
                                    })
                                    .unwrap_or((0, false, wire_gen));
                                if need_vcfg_reannounce {
                                    let negotiated_fps =
                                        plugged_in_media::clamp_negotiated_video_mode(
                                            plugged_in_media::VideoModeRequest {
                                                width: ef.width.max(16),
                                                height: ef.height.max(16),
                                                fps: receiver_video_capability
                                                    .max_fps
                                                    .clamp(30, 120),
                                            },
                                            receiver_video_capability,
                                        )
                                        .fps
                                        .min(u32::from(u16::MAX));
                                    if let Some(pkt) = encode_vcfg_datagram(
                                        current_wire_gen,
                                        ef.width,
                                        ef.height,
                                        negotiated_fps,
                                        source == HostSourceMode::Virtual,
                                        cursor.decision().is_some_and(|d| d.cursor_separated),
                                    ) {
                                        let _ = control_session.send_raw_datagram(pkt);
                                    }
                                    if let Some(pkt) = encode_ptxc_datagram(
                                        supports_utf8_text.load(Ordering::Acquire),
                                    ) {
                                        let _ = control_session.send_raw_datagram(pkt);
                                    }
                                }
                                let cap_geom = active_display_geometry
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .as_ref()
                                    .copied();
                                if let Some(cap_geom) = cap_geom {
                                    let geom = plugged_in_protocol::DisplayGeometryData {
                                        display_id: cap_geom.display_id,
                                        generation: current_wire_gen,
                                        logical_w: cap_geom.logical_w.min(u32::from(u16::MAX))
                                            as u16,
                                        logical_h: cap_geom.logical_h.min(u32::from(u16::MAX))
                                            as u16,
                                        scale_milli: cap_geom.scale_milli.min(u32::from(u16::MAX))
                                            as u16,
                                        encoded_w: ef.width.min(u32::from(u16::MAX)) as u16,
                                        encoded_h: ef.height.min(u32::from(u16::MAX)) as u16,
                                    };
                                    if (need_vcfg_reannounce || last_vgeo != Some(geom))
                                        && geom.is_valid()
                                    {
                                        if let Some(pkt) = encode_vgeo_datagram(&geom) {
                                            let _ = control_session.send_raw_datagram(pkt);
                                        }
                                        last_vgeo = Some(geom);
                                    }
                                } else if last_vgeo.is_some() {
                                    let clear_geom = plugged_in_protocol::DisplayGeometryData::clear(
                                        current_wire_gen,
                                    );
                                    if need_vcfg_reannounce || last_vgeo != Some(clear_geom) {
                                        if let Some(pkt) = encode_vgeo_datagram(&clear_geom) {
                                            let _ = control_session.send_raw_datagram(pkt);
                                        }
                                        last_vgeo = Some(clear_geom);
                                    }
                                }
                                // Query the live `VI` datagram ceiling per frame (never cached).
                                let max_dgram = effective_max_dgram(&media_session, remote_ip);
                                let strided_fec = peer_supports_strided_fec.load(Ordering::Acquire);
                                let use_retx = peer_supports_nack.load(Ordering::Acquire)
                                    && !media_session.network_path().is_relayed()
                                    && !control_session.network_path().is_relayed()
                                    && media_session.carrier_tier() == CarrierTier::DirectLan
                                    && max_dgram > crate::TAILSCALE_SAFE_MAX_DGRAM;
                                let retx_arg =
                                    use_retx.then_some((retx_cache.as_ref(), current_wire_gen));
                                let link_before =
                                    crate::host_media_log::HostLinkSnapshot::read(&media_session);
                                let slice_flags = if ef.is_keyframe {
                                    stats.clear_gdr_wave_for_test();
                                    0
                                } else if peer_supports_gdr.load(Ordering::Acquire)
                                    && host_gdr_loss_recovery_ready(
                                        gdr_loss_recovery,
                                        stats.gdr_test_verified_override(),
                                    )
                                {
                                    stats.take_gdr_wave_slice_flags()
                                } else {
                                    0
                                };
                                let (
                                    outcome,
                                    slice_count,
                                    wire_with_fec_bytes,
                                    frame_deferred,
                                    frame_deferred_repeat,
                                ) =
                                    send_encoded_frame_pinned_counted(
                                        &media_session,
                                        &ef,
                                        max_dgram,
                                        fec_group,
                                        strided_fec,
                                        (abr_kbps > 0).then_some(abr_kbps),
                                        vi_audio,
                                        retx_arg,
                                        slice_flags,
                                    )
                                    .await;
                                let took_ms =
                                    now_monotonic_us().saturating_sub(send_us) as f64 / 1_000.0;
                                let shed = matches!(
                                    outcome,
                                    PinnedSendOutcome::DroppedCongested | PinnedSendOutcome::Rejected
                                );
                                if shed {
                                    stats.frames_shed.fetch_add(1, Ordering::Relaxed);
                                }
                                if shed || took_ms >= SLOW_FRAME_MS {
                                    host_media_log.log_slow_frame(
                                        &crate::host_media_log::SlowFrame {
                                            outcome: if shed { "shed" } else { "slow" },
                                            frame_id: ef.frame_id,
                                            is_keyframe: ef.is_keyframe,
                                            bytes: ef.hvcc_payload.len(),
                                            waited_ms: send_us.saturating_sub(enc_start_us) as f64
                                                / 1_000.0,
                                            took_ms,
                                            before: link_before,
                                            after: crate::host_media_log::HostLinkSnapshot::read(
                                                &media_session,
                                            ),
                                        },
                                    );
                                }
                                match outcome {
                                    PinnedSendOutcome::Sent => {
                                        require_idr = false;
                                        if ef.is_keyframe {
                                            recovery_suppressor.on_keyframe_sent();
                                            stuck_viewer.on_keyframe_sent(Instant::now());
                                            if let Ok(mut throttle) = forced_idr_throttle.lock() {
                                                throttle.on_idr_sent(Instant::now(), ef.frame_id);
                                            }
                                        }
                                        let armed_repeat = frame_deferred_repeat
                                            && !frame_deferred.is_empty();
                                        if !frame_deferred.is_empty() {
                                            deferred_parity.schedule(
                                                tokio::time::Instant::now(),
                                                frame_deferred,
                                                frame_deferred_repeat,
                                            );
                                        }
                                        if ef.frame_id > 0 {
                                            stats.frames_sent.fetch_add(1, Ordering::Release);
                                            stats.width.store(ef.width, Ordering::Release);
                                            stats.height.store(ef.height, Ordering::Release);
                                            if let Some(ref tele) = telemetry {
                                                let entry = build_pinned_frame_host(
                                                    &ef,
                                                    HostSendTiming {
                                                        enc_start_us,
                                                        send_us,
                                                        tx_done_us: now_monotonic_us(),
                                                        slice_count,
                                                        wire_with_fec_bytes,
                                                        fec_group,
                                                        abr_kbps,
                                                    },
                                                );
                                                if armed_repeat {
                                                    commit_pending_frame_telemetry(
                                                        &mut pending_frame_tele,
                                                        Some(tele),
                                                        host_tx_prod.as_mut(),
                                                        DeferredFlushReport::default(),
                                                    );
                                                    pending_frame_tele = Some(entry);
                                                } else {
                                                    entry.emit(tele, host_tx_prod.as_mut(), 0, 0);
                                                }
                                            }
                                        }
                                    }
                                    PinnedSendOutcome::OversizedDatagram {
                                        attempted,
                                        max_allowed,
                                    } => {
                                        deferred_parity.clear();
                                        commit_pending_frame_telemetry(
                                            &mut pending_frame_tele,
                                            telemetry.as_deref(),
                                            host_tx_prod.as_mut(),
                                            DeferredFlushReport::default(),
                                        );
                                        recovery_suppressor.arm(Instant::now());
                                        handle_pinned_oversized_datagram(
                                            &stats,
                                            telemetry.as_deref(),
                                            &abr,
                                            &ef,
                                            attempted,
                                            max_allowed,
                                        );
                                    }
                                    PinnedSendOutcome::DroppedCongested | PinnedSendOutcome::Rejected => {
                                        if outcome == PinnedSendOutcome::DroppedCongested {
                                            deferred_parity.clear();
                                            commit_pending_frame_telemetry(
                                                &mut pending_frame_tele,
                                                telemetry.as_deref(),
                                                host_tx_prod.as_mut(),
                                                DeferredFlushReport::default(),
                                            );
                                            if recover_congested_frame_throttled(
                                                &abr,
                                                &input_wake,
                                                &forced_idr_throttle,
                                                media_session.rtt(),
                                            ) {
                                                recovery_suppressor.arm(Instant::now());
                                            }
                                        }
                                        if ef.frame_id > 0
                                            && let Some(ref tele) = telemetry
                                        {
                                            tele.record_drop(
                                                host_tx_prod.as_mut(),
                                                telemetry::TraceRole::Host,
                                                "host_backpressure",
                                                ef.capture_seq,
                                                Some(ef.frame_id),
                                                "Pinned media send backpressure; frame shed",
                                            );
                                        }
                                    }
                                    PinnedSendOutcome::Closed => {
                                        if ef.frame_id > 0
                                            && let Some(ref tele) = telemetry
                                        {
                                            tele.record_drop(
                                                host_tx_prod.as_mut(),
                                                telemetry::TraceRole::Host,
                                                "host_backpressure",
                                                ef.capture_seq,
                                                Some(ef.frame_id),
                                                "Pinned media connection closed during send",
                                            );
                                        }
                                        disconnected = true;
                                        break;
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                    maybe_portal_frame = async {
                        match active_portal_tap.as_ref() {
                            Some(t) => t.recv_next_with_generation().await,
                            None => std::future::pending().await,
                        }
                    }, if active_portal_tap.is_some() => {
                        match maybe_portal_frame {
                            Some((ef, queued_gen)) => {
                                if portal_chroma_retired.load(Ordering::Acquire)
                                    || active_portal_tap.as_ref().is_some_and(|t| {
                                        !portal_tap_chroma_compatible(t, portal_viewer_chroma)
                                    })
                                {
                                    portal_chroma_retired.store(true, Ordering::Release);
                                    portal_visible.store(false, Ordering::Release);
                                    portal_wire_gen.store(0, Ordering::Release);
                                    if let Some(ref tap_ref) = active_portal_tap {
                                        tap_ref.set_wire_generation(0);
                                    }
                                    active_portal_tap = None;
                                    continue;
                                }
                                let relay_blocks_portal = relay_clamp.is_relayed()
                                    || media_session.network_path().is_relayed()
                                    || control_session.network_path().is_relayed();
                                if peer_supports_portal.load(Ordering::Acquire)
                                    && portal_visible.load(Ordering::Acquire)
                                    && !relay_blocks_portal
                                {
                                    let active_portal_gen = portal_wire_gen.load(Ordering::Acquire);
                                    if active_portal_gen == 0 || queued_gen != active_portal_gen {
                                        if active_portal_gen != 0
                                            && let Some(tap_ref) = active_portal_tap.as_ref()
                                            && !tap_ref.is_closed()
                                            && portal_tap_chroma_compatible(
                                                tap_ref,
                                                portal_viewer_chroma,
                                            )
                                        {
                                            tap_ref.request_upstream_keyframe();
                                        }
                                        continue;
                                    }
                                    let portal_fec_group = if media_session.network_path()
                                        == NetworkPath::DirectLan
                                        && !abr
                                            .lock()
                                            .is_ok_and(|g| g.abr().is_stressed(now_monotonic_us()))
                                    {
                                        0
                                    } else {
                                        8
                                    };
                                    let mut abort = relay_clamp.clipboard_abort_signal();
                                    if active_portal_gen != 0
                                        && abort.rearm()
                                        && let Some(tap_ref) = active_portal_tap.as_ref()
                                    {
                                        let tap_for_check = Arc::clone(tap_ref);
                                        let tap_for_wait = Arc::clone(tap_ref);
                                        let relay_for_check = Arc::clone(&relay_clamp);
                                        let media_for_check = media_session.clone();
                                        let ctrl_for_check = control_session.clone();
                                        let visible_for_check = Arc::clone(&portal_visible);
                                        let gen_for_check = Arc::clone(&portal_wire_gen);
                                        let chroma_retired_for_check =
                                            Arc::clone(&portal_chroma_retired);
                                        let forward_res =
                                            crate::portal::forward_encoded_frame_with_generation_cancellable(
                                                portal_stream_id,
                                                &ef,
                                                &media_session,
                                                portal_fec_group,
                                                active_portal_gen,
                                                move || {
                                                    relay_for_check.is_relayed()
                                                        || media_for_check
                                                            .network_path()
                                                            .is_relayed()
                                                        || ctrl_for_check
                                                            .network_path()
                                                            .is_relayed()
                                                        || !visible_for_check
                                                            .load(Ordering::Acquire)
                                                        || gen_for_check.load(Ordering::Acquire)
                                                            != active_portal_gen
                                                        || tap_for_check.is_closed()
                                                        || chroma_retired_for_check
                                                            .load(Ordering::Acquire)
                                                        || !portal_tap_chroma_compatible(
                                                            &tap_for_check,
                                                            portal_viewer_chroma,
                                                        )
                                                },
                                                async move {
                                                    tokio::select! {
                                                        () = abort.aborted() => {}
                                                        () = tap_for_wait.wait_closed() => {}
                                                        () = tap_for_wait.wait_chroma_incompatible(portal_viewer_chroma) => {}
                                                    }
                                                },
                                            )
                                            .await;
                                        if portal_forward_should_request_keyframe(
                                            &forward_res,
                                            relay_clamp.is_relayed()
                                                || media_session.network_path().is_relayed()
                                                || control_session.network_path().is_relayed(),
                                            portal_visible.load(Ordering::Acquire),
                                            tap_ref.is_closed()
                                                || portal_chroma_retired.load(Ordering::Acquire)
                                                || !portal_tap_chroma_compatible(
                                                    tap_ref,
                                                    portal_viewer_chroma,
                                                ),
                                        ) {
                                            tap_ref.request_upstream_keyframe();
                                        }
                                    }
                                }
                            }
                            None => {
                                active_portal_tap = None;
                                portal_visible.store(false, Ordering::Release);
                                portal_wire_gen.store(0, Ordering::Release);
                                portal_tap_closed.store(true, Ordering::Release);
                            }
                        }
                    }
                    () = static_tile_cancel.notified(), if static_tile_rx.is_some() => {
                        cancel_queued_static_tiles(
                            &mut static_tile_rx,
                            &mut in_flight_static_tile,
                            &static_tile_cancel_epoch,
                        );
                    }
                    _ = async {
                        match in_flight_static_tile.as_mut() {
                            Some(task) => {
                                let _ = task.await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    }, if in_flight_static_tile.is_some() => {
                        in_flight_static_tile = None;
                    }
                    maybe_tile = async {
                        match static_tile_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    }, if static_tile_rx.is_some() && in_flight_static_tile.is_none() => {
                        match maybe_tile {
                            Some(wire) => {
                                let now_us = now_monotonic_us();
                                let last_input_us =
                                    static_tile_last_input_us.load(Ordering::Acquire);
                                let input_recent = last_input_us != 0
                                    && now_us.saturating_sub(last_input_us)
                                        < plugged_in_protocol::DEFAULT_TILE_SETTLE_US;
                                let abr_stressed = abr
                                    .lock()
                                    .is_ok_and(|g| g.abr().is_stressed(now_us));
                                let link_blocked = relay_clamp.is_relayed()
                                    || media_session.network_path().is_relayed()
                                    || control_session.network_path().is_relayed()
                                    || abr_stressed
                                    || input_recent;
                                if peer_supports_static_tiles.load(Ordering::Acquire)
                                    && !link_blocked
                                    && wire.len() >= plugged_in_protocol::STATIC_TILE_HEADER_LEN
                                    && wire[0..4] == plugged_in_protocol::MAGIC_RTIL
                                    && wire.len()
                                        <= plugged_in_protocol::STATIC_TILE_HEADER_LEN
                                            + plugged_in_protocol::MAX_TILE_ENCODED_BYTES
                                    && let Ok(fid_bytes) = <[u8; 4]>::try_from(&wire[4..8])
                                {
                                    let frame_id = u32::from_le_bytes(fid_bytes);
                                    let session = media_session.clone();
                                    let mut abort = relay_clamp.clipboard_abort_signal();
                                    let cancel_epoch = Arc::clone(&static_tile_cancel_epoch);
                                    in_flight_static_tile = Some(tokio::spawn(async move {
                                        if !abort.rearm() {
                                            cancel_epoch.fetch_add(1, Ordering::AcqRel);
                                            return;
                                        }
                                        let send = tokio::time::timeout(
                                            Duration::from_millis(250),
                                            session.send_clipboard_bulk(
                                                u64::from(frame_id),
                                                crate::tile_lane::STATIC_TILE_BULK_MIME,
                                                &wire,
                                            ),
                                        );
                                        tokio::select! {
                                            biased;
                                            () = abort.aborted() => {
                                                cancel_epoch.fetch_add(1, Ordering::AcqRel);
                                            }
                                            res = send => {
                                                if !matches!(res, Ok(Ok(()))) {
                                                    cancel_epoch.fetch_add(1, Ordering::AcqRel);
                                                }
                                            }
                                        }
                                    }));
                                } else {
                                    static_tile_cancel_epoch.fetch_add(1, Ordering::AcqRel);
                                }
                            }
                            None => {
                                static_tile_rx = None;
                            }
                        }
                    }
                }
            }
            if let Some(task) = in_flight_static_tile.take() {
                task.abort();
                static_tile_cancel_epoch.fetch_add(1, Ordering::AcqRel);
            }

            host_media_log.log_lifecycle(
                "session_end",
                if shutdown_requested {
                    "user_stop"
                } else if sleep_ack.is_some() {
                    "system_sleep"
                } else if revoked {
                    "revoked"
                } else if superseded {
                    "superseded"
                } else if disconnected {
                    "disconnected"
                } else {
                    "ended"
                },
                audio.is_some(),
            );
            cursor_worker = Some((cursor_task, cursor_spawned_at));
            bulk_worker = bulk_task;
        }
        // Step 0: revoke uplink camera synchronously BEFORE awaiting `ctrl_task` or input teardown.
        if let Some(revoke) = &outer_cam_revoke {
            revoke.finish(crate::camera::CameraState::Unavailable);
        }
        // Step 1: stop `PIIN` intake and release held input with zero delay (`ctrl_task` exits and
        // `InputInjectorGuard::drop` runs `release_all()`). F-13: this runs unconditionally
        // before any media wait (deferred parity flush, drain, encoder join).
        if let Some(w) = workers_guard.ctrl.as_mut() {
            w.teardown_started = Some(Instant::now());
        }
        stop_ctrl_and_release_input(internal_shutdown_tx, ctrl_task, ctrl_spawned_at, &stats).await;
        workers_guard.ctrl = None;

        let shutdown_report = if !disconnected
            && !deferred_parity.is_empty()
            && !relay_clamp.video_paused()
            && !media_session.is_closed()
        {
            deferred_parity.flush_for_shutdown(&media_session).await
        } else {
            deferred_parity.clear();
            DeferredFlushReport::default()
        };
        commit_pending_frame_telemetry(
            &mut pending_frame_tele,
            telemetry.as_deref(),
            host_tx_prod.as_mut(),
            shutdown_report,
        );
        let failure = disconnected
            .then(|| {
                if superseded {
                    return Some(LegFailureKind::PeerSuperseded);
                }
                LegFailureKind::classify(
                    control_session.close_disposition(),
                    media_session.close_disposition(),
                )
            })
            .flatten();
        let retry = recovery.as_ref().zip(failure);
        let close_code = if shutdown_requested {
            APP_CLOSE_USER_STOP
        } else if sleep_ack.is_some() {
            APP_CLOSE_SYSTEM_SLEEP
        } else if revoked {
            APP_CLOSE_REVOKED
        } else if retry.is_some() {
            APP_CLOSE_SUPERSEDED
        } else {
            APP_CLOSE_NORMAL
        };
        if retry.is_some() {
            close_pair(&control_session, &media_session, close_code);
        }
        if let Some(w) = workers_guard.bulk.as_mut() {
            w.teardown_started = Some(Instant::now());
        }
        stop_bulk_task(bulk_worker, &stats).await;
        workers_guard.bulk = None;
        if let Some(sender_tx) = pifs_sender_shutdown.take() {
            let _ = sender_tx.send(true);
        }
        stats.clear_pifs_sender();
        if let Some((pifs_shutdown_tx, pifs_task)) = pifs_acceptor.take() {
            let _ = pifs_shutdown_tx.send(true);
            drop(pifs_task);
        }
        // Only a graceful host-initiated shutdown with a JSONL trace writer gives in-flight
        // `FrameHost` slices a bounded drain window (covering wireless/AWDL jitter bursts up to
        // ~350 ms) before `CONNECTION_CLOSE`; exit immediately if the viewer already closed. Sleep,
        // disconnect, and untraced revocation close at once.
        let traced_drain = shutdown_requested
            && sleep_ack.is_none()
            && telemetry.as_ref().is_some_and(|t| t.has_writer());
        if traced_drain {
            tokio::select! {
                biased;
                () = control_session.closed() => {}
                () = media_session.closed() => {}
                () = tokio::time::sleep(Duration::from_millis(400)) => {}
            }
        }

        close_pair(&control_session, &media_session, close_code);
        media_rx_task.abort();
        workers_guard.media_rx = None;
        if let Some(task) = audio_tx_task {
            task.abort();
        }
        workers_guard.audio_tx = None;
        // Revoke and clear any active audio grant on pair loss, replacement, or shutdown
        // so a replacement pair can never inherit a live lease or queued audio.
        if let Some(grant) = audio.take() {
            grant.revoke();
        }
        drop(host_media_log);
        if let Some((cursor_task, cursor_spawned_at)) = cursor_worker {
            if let Some(w) = workers_guard.cursor.as_mut() {
                w.teardown_started = Some(Instant::now());
            }
            stop_cursor_task(cursor_task, cursor_spawned_at, &stats).await;
            workers_guard.cursor = None;
        }
        let Some((config, failure)) = retry else {
            break;
        };
        if stats.abandoned_workers() > 0 || release_failed.load(Ordering::Acquire) {
            break;
        }
        let ledger = blackout.get_or_insert_with(|| {
            SessionRecoverySupervisor::new(
                now_monotonic_us(),
                config.overall_budget,
                config.max_attempts,
            )
        });
        let replacement = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut cfg.shutdown) => { shutdown_requested = true; break; }
            ack = power.next_will_sleep() => { sleep_ack = Some(ack); break; }
            () = &mut revocation => break,
            result = replace_pair(config, pair_generation, failure, &mut rebind, ledger, |_| {}) => {
                let Ok(pair) = result else { break };
                pair
            }
        };
        pair_generation = replacement.pair_generation;
        cfg.control_peer = replacement.control_peer;
        cfg.media_peer = replacement.media_peer;
        cfg.iroh_rig = None;
        control_session = replacement.control.with_stress(Arc::clone(&stress));
        media_session = replacement.media.with_stress(Arc::clone(&stress));
        last_injected_input_seq.store(0, Ordering::Release);
        *input_wake
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = 0;
        accept_frames_after = now_monotonic_us();
        while frame_rx.try_recv().is_ok() {}
        if let Some(rx) = static_tile_rx.as_mut() {
            let mut drained = false;
            while rx.try_recv().is_ok() {
                drained = true;
            }
            if drained {
                static_tile_cancel_epoch.fetch_add(1, Ordering::AcqRel);
            }
        }
        let generation = next_stream_generation();
        wire_gen = wire_stream_gen(generation);
        {
            let mut gate = abr
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            gate.advance_generation(generation);
            gate.request_manual_keyframe();
        }
        wake_encoder(&input_wake);
    }

    // R47 M4: Pause any attached upstream portal tap on terminal host teardown so subsequent
    // upstream frames never trigger orphaned keyframe requests after disconnect.
    if let Some(ref tap) = portal_tap {
        tap.set_wire_generation(0);
    }
    drop(audio);
    if let Some(config) = recovery.as_ref() {
        config.provider.cancel();
    }
    // No rebind may race teardown; also unregisters its power/network listeners.
    drop(rebind);
    if let Some(prestarted) = prestarted_capture {
        prestarted.cancel_bounded().await;
    }
    // Step 2: stop capture, cancel the bulk workload, and drop every queued media slice.
    drop(frame_rx);
    stop_flag.store(true, Ordering::SeqCst);
    if let Ok(_guard) = input_wake.0.lock() {
        input_wake.1.notify_all();
    }
    if let Some((enc_thread, enc_spawned_at)) = encoder {
        // Join the dedicated OS capture/encode thread (bounded, F-13) so `MacVirtualDisplay` /
        // `MacScreenCapturer` / `LinuxVaapiHevcEncoder` drop cleanly. A wedged or panicked worker is
        // recorded as a fault with its actual spawn age; input was already released in step 1 and the
        // legs are closed.
        if let Some(w) = workers_guard.encoder.as_mut() {
            w.teardown_started = Some(Instant::now());
        }
        let _encoder_faulted = join_encoder_bounded(enc_thread, enc_spawned_at, &stats).await;
        workers_guard.encoder = None;
    }
    if let Some(ref tele) = telemetry {
        tele.drain_producers();
    }

    // Steps 3 + 4: release the display-sleep assertion, then acknowledge sleep strictly last.
    let sleep_triggered = sleep_ack.is_some();
    power.finish(sleep_ack);

    if let Ok(err) = err_rx.try_recv() {
        eprintln!(
            "[plugged-in-session] pinned host encoder error (shutdown_requested={shutdown_requested}, sleep={sleep_triggered}): {err}"
        );
        if !shutdown_requested && !sleep_triggered {
            return Err(err);
        }
    }
    let faults = stats.abandoned_worker_records();
    if !faults.is_empty() {
        // Never report a session that ended with an abandoned, aborted, or panicked worker as clean.
        let summary = faults
            .iter()
            .map(|(_, _, _, _, notice)| notice.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(summary);
    }
    Ok(())
}

#[inline]
fn portal_tap_chroma_compatible(
    tap: &crate::portal::PortalFrameTap,
    viewer_video_chroma: Option<plugged_in_protocol::VideoChromaCapabilities>,
) -> bool {
    crate::portal_chroma_compatible_with_viewer(tap.source_chroma(), viewer_video_chroma)
}

#[allow(clippy::too_many_arguments)]
fn retire_portal_stream(
    portal_retired: &mut bool,
    portal_stream_id: u8,
    ctrl_portal_tap: Option<&Arc<crate::portal::PortalFrameTap>>,
    ctrl_portal_visible: &AtomicBool,
    ctrl_portal_wire_gen: &AtomicU32,
    ctrl_peer_supports_portal: &AtomicBool,
    ctrl_next_portal_rect_gen: &AtomicU32,
    last_raw_portal_rect: &mut Option<plugged_in_protocol::PortalRect>,
    last_portal_rect: &mut Option<plugged_in_protocol::PortalRect>,
    acked_portal_generation: &mut Option<(u8, u32)>,
    pending_portal_rect: &mut Option<(plugged_in_protocol::PortalRect, u32)>,
    portal_rect_retries: &mut u32,
    input_processor: &mut PinnedHostInputProcessor,
    ctrl_session: &LegSession,
    emit_hidden: bool,
) {
    if *portal_retired {
        return;
    }
    *portal_retired = true;
    ctrl_portal_visible.store(false, Ordering::Release);
    ctrl_portal_wire_gen.store(0, Ordering::Release);
    if let Some(tap) = ctrl_portal_tap {
        tap.set_wire_generation(0);
    }
    let tx_seq = input_processor.last_transition_seq();
    if let Some(bridge) = input_processor.portal_bridge_mut() {
        bridge.note_transition_seq(tx_seq);
        bridge.unregister_stream(portal_stream_id);
    }
    *last_raw_portal_rect = None;
    *last_portal_rect = None;
    *acked_portal_generation = None;
    if emit_hidden {
        let hidden_gen = alloc_portal_rect_gen(ctrl_next_portal_rect_gen);
        let hidden = plugged_in_protocol::PortalRect {
            stream_id: portal_stream_id,
            norm_x: 0.0,
            norm_y: 0.0,
            norm_w: 0.0,
            norm_h: 0.0,
            z_order: 0,
            visible: false,
            generation: hidden_gen,
        };
        *pending_portal_rect = Some((hidden, hidden_gen));
        *portal_rect_retries = 0;
        if ctrl_peer_supports_portal.load(Ordering::Acquire)
            && let Some(pkt) = crate::portal::encode_portal_rect_datagram(&hidden)
        {
            let _ = ctrl_session.send_raw_datagram(pkt);
        }
    } else {
        *pending_portal_rect = None;
        *portal_rect_retries = 0;
    }
}

#[allow(clippy::too_many_arguments)]
fn retire_portal_if_chroma_incompatible(
    portal_retired: &mut bool,
    ctrl_portal_chroma_retired: &AtomicBool,
    portal_viewer_chroma: Option<plugged_in_protocol::VideoChromaCapabilities>,
    portal_stream_id: u8,
    ctrl_portal_tap: Option<&Arc<crate::portal::PortalFrameTap>>,
    ctrl_portal_visible: &AtomicBool,
    ctrl_portal_wire_gen: &AtomicU32,
    ctrl_peer_supports_portal: &AtomicBool,
    ctrl_next_portal_rect_gen: &AtomicU32,
    last_raw_portal_rect: &mut Option<plugged_in_protocol::PortalRect>,
    last_portal_rect: &mut Option<plugged_in_protocol::PortalRect>,
    acked_portal_generation: &mut Option<(u8, u32)>,
    pending_portal_rect: &mut Option<(plugged_in_protocol::PortalRect, u32)>,
    portal_rect_retries: &mut u32,
    input_processor: &mut PinnedHostInputProcessor,
    ctrl_session: &LegSession,
) -> bool {
    if *portal_retired {
        return false;
    }
    let incompatible = ctrl_portal_chroma_retired.load(Ordering::Acquire)
        || ctrl_portal_tap.is_some_and(|t| !portal_tap_chroma_compatible(t, portal_viewer_chroma));
    if !incompatible {
        return false;
    }
    ctrl_portal_chroma_retired.store(true, Ordering::Release);
    let emit_hidden = ctrl_peer_supports_portal.load(Ordering::Acquire);
    retire_portal_stream(
        portal_retired,
        portal_stream_id,
        ctrl_portal_tap,
        ctrl_portal_visible,
        ctrl_portal_wire_gen,
        ctrl_peer_supports_portal,
        ctrl_next_portal_rect_gen,
        last_raw_portal_rect,
        last_portal_rect,
        acked_portal_generation,
        pending_portal_rect,
        portal_rect_retries,
        input_processor,
        ctrl_session,
        emit_hidden,
    );
    true
}

fn portal_forward_should_request_keyframe(
    forward_res: &Result<usize, String>,
    relayed: bool,
    portal_visible: bool,
    tap_closed: bool,
) -> bool {
    forward_res.is_err() && !relayed && portal_visible && !tap_closed
}

#[allow(clippy::too_many_arguments)]
fn reconcile_ctrl_portal_relay(
    relay_now: bool,
    portal_suspended_for_relay: &mut bool,
    ctrl_relay_abort: &mut crate::relay_clamp::ClipboardAbortSignal,
    portal_retired: bool,
    portal_stream_id: u8,
    allow_input: bool,
    ctrl_portal_tap: Option<&Arc<crate::portal::PortalFrameTap>>,
    ctrl_portal_tap_closed: &AtomicBool,
    ctrl_portal_visible: &AtomicBool,
    ctrl_portal_wire_gen: &AtomicU32,
    ctrl_peer_supports_portal: &AtomicBool,
    ctrl_next_portal_rect_gen: &AtomicU32,
    last_raw_portal_rect: Option<plugged_in_protocol::PortalRect>,
    last_portal_rect: &mut Option<plugged_in_protocol::PortalRect>,
    acked_portal_generation: &mut Option<(u8, u32)>,
    pending_portal_rect: &mut Option<(plugged_in_protocol::PortalRect, u32)>,
    portal_rect_retries: &mut u32,
    input_processor: &mut PinnedHostInputProcessor,
    ctrl_session: &LegSession,
) {
    if relay_now && !*portal_suspended_for_relay {
        *portal_suspended_for_relay = true;
        let had_portal = ctrl_portal_visible.swap(false, Ordering::AcqRel)
            || acked_portal_generation.is_some()
            || pending_portal_rect.is_some_and(|(r, _)| r.visible)
            || last_portal_rect.is_some_and(|r| r.visible)
            || input_processor.portal_bridge().is_some_and(|b| {
                matches!(
                    b.active_target(),
                    plugged_in_protocol::InputTarget::Portal(_)
                )
            });
        ctrl_portal_wire_gen.store(0, Ordering::Release);
        if let Some(tap) = ctrl_portal_tap {
            tap.set_wire_generation(0);
        }
        let tx_seq = input_processor.last_transition_seq();
        if let Some(bridge) = input_processor.portal_bridge_mut() {
            bridge.set_relay_suspended(true);
            if allow_input {
                bridge.remove_rect_with_seq(portal_stream_id, tx_seq);
            } else {
                bridge.remove_rect_local(portal_stream_id);
            }
        }
        *acked_portal_generation = None;
        let existing_pending_hide = pending_portal_rect.filter(|(r, _)| !r.visible);
        if existing_pending_hide.is_none() {
            *pending_portal_rect = None;
            *portal_rect_retries = 0;
            if !portal_retired
                && ctrl_portal_tap.is_some()
                && had_portal
                && ctrl_peer_supports_portal.load(Ordering::Acquire)
            {
                let hidden_gen = alloc_portal_rect_gen(ctrl_next_portal_rect_gen);
                let hidden = plugged_in_protocol::PortalRect {
                    stream_id: portal_stream_id,
                    norm_x: 0.0,
                    norm_y: 0.0,
                    norm_w: 0.0,
                    norm_h: 0.0,
                    z_order: 0,
                    visible: false,
                    generation: hidden_gen,
                };
                *pending_portal_rect = Some((hidden, hidden_gen));
                if let Some(pkt) = crate::portal::encode_portal_rect_datagram(&hidden) {
                    let _ = ctrl_session.send_raw_datagram(pkt);
                }
            }
        }
    } else if !relay_now && *portal_suspended_for_relay {
        *portal_suspended_for_relay = false;
        let _ = ctrl_relay_abort.rearm();
        if let Some(bridge) = input_processor.portal_bridge_mut() {
            bridge.set_relay_suspended(false);
        }
        if !portal_retired
            && !ctrl_portal_tap_closed.load(Ordering::Acquire)
            && let Some(tap) = ctrl_portal_tap
            && !tap.is_closed()
            && let Some(raw_rect) = last_raw_portal_rect
            && raw_rect.visible
        {
            let wire_gen = alloc_portal_rect_gen(ctrl_next_portal_rect_gen);
            let wire_rect = plugged_in_protocol::PortalRect {
                generation: wire_gen,
                ..raw_rect
            };
            *last_portal_rect = Some(wire_rect);
            tap.set_wire_generation(wire_gen);
            ctrl_portal_wire_gen.store(wire_gen, Ordering::Release);
            ctrl_portal_visible.store(true, Ordering::Release);
            *acked_portal_generation = None;
            *pending_portal_rect = Some((wire_rect, wire_gen));
            *portal_rect_retries = 0;
            if ctrl_peer_supports_portal.load(Ordering::Acquire)
                && let Some(pkt) = crate::portal::encode_portal_rect_datagram(&wire_rect)
            {
                let _ = ctrl_session.send_raw_datagram(pkt);
            }
            tap.request_upstream_keyframe();
        }
    }
}

/// Conservative default when the receiver did not advertise an explicit video capability:
/// keep full codec-level/resolution headroom while capping frame rate at `60 fps` so unknown
/// production seat receivers are never pushed into `120 fps` unnegotiated.
pub(super) fn resolve_receiver_video_capability(
    capability: Option<ReceiverVideoCapability>,
) -> ReceiverVideoCapability {
    capability.unwrap_or_else(|| ReceiverVideoCapability {
        max_fps: 60,
        ..ReceiverVideoCapability::default()
    })
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use plugged_in_transport::{NetProfile, SimSession};

    #[test]
    fn media_handshake_protects_first_wan_idr_only() {
        let (media, _peer) = SimSession::pair(NetProfile::LAN_CLEAN, 2);
        for (rtt_us, group) in [(56_000, 16), (500, 0)] {
            media.set_rtt_override(Some(Duration::from_micros(rtt_us)));
            let mut gate = initial_abr_gate(1, 20_000, 35_000, &media);
            let action = gate.poll_action(now_monotonic_us(), false);
            assert!(action.force_keyframe);
            assert_eq!(action.fec_group_size, group);
        }
    }

    #[test]
    fn feedback_tracks_media_congestion_independently_of_control() {
        let (control, _vo) = SimSession::pair(NetProfile::LAN_CLEAN, 1);
        let (media, _vi) = SimSession::pair(NetProfile::LAN_CLEAN, 2);
        control.inject_congestion_events(42);
        media.inject_congestion_events(3);
        assert_eq!(media_congestion_events(&media), 3);
    }

    #[test]
    fn backpressure_requests_the_next_idr_without_input() {
        let gate = std::sync::Mutex::new(GenerationFencedAbrGate::new(
            1,
            20000,
            750,
            35000,
            FirstPictureRecoveryConfig::default(),
        ));
        let wake = (std::sync::Mutex::new(7), std::sync::Condvar::new());
        gate.lock().unwrap().note_frame_sent(1, 1, true);
        assert!(!gate.lock().unwrap().poll_action(2, false).force_keyframe);
        recover_congested_frame(&gate, &wake);
        assert!(gate.lock().unwrap().poll_action(3, false).force_keyframe);
        assert_eq!(*wake.0.lock().unwrap(), 7);
    }

    #[tokio::test]
    async fn carrier_wait_wakes_on_notify_and_bounded_fallback() {
        let signal = tokio::sync::Notify::new();
        signal.notify_one();
        tokio::time::timeout(Duration::from_millis(80), carrier_changed(&signal))
            .await
            .expect("stored directive signal must wake immediately");

        // Without a notification, carrier_changed does not busy-poll at < 10 ms.
        let early = tokio::time::timeout(Duration::from_millis(10), carrier_changed(&signal)).await;
        assert!(
            early.is_err(),
            "carrier_changed must not busy-poll immediately without notify"
        );

        // Without a notification, independent carrier changes are still detected within <= 80 ms.
        tokio::time::timeout(Duration::from_millis(80), carrier_changed(&signal))
            .await
            .expect("carrier_changed fallback poll must wake within 80 ms");
    }

    #[test]
    fn unknown_receiver_capability_defaults_to_60_fps_while_explicit_4k120_unlocks_120() {
        let fallback = resolve_receiver_video_capability(None);
        assert_eq!(fallback.max_fps, 60);
        let fallback_mode = plugged_in_media::clamp_negotiated_video_mode(
            plugged_in_media::VideoModeRequest {
                width: 1920,
                height: 1080,
                fps: fallback.max_fps.clamp(30, 120),
            },
            fallback,
        );
        assert_eq!(fallback_mode.fps, 60);

        let explicit =
            resolve_receiver_video_capability(Some(ReceiverVideoCapability::hevc_4k120()));
        assert_eq!(explicit.max_fps, 120);
        let explicit_mode = plugged_in_media::clamp_negotiated_video_mode(
            plugged_in_media::VideoModeRequest {
                width: 1920,
                height: 1080,
                fps: explicit.max_fps.clamp(30, 120),
            },
            explicit,
        );
        assert_eq!(explicit_mode.fps, 120);

        let vcfg_60 = encode_vcfg_datagram(1, 1920, 1080, fallback_mode.fps, false, false)
            .expect("valid 60 fps VCFG datagram");
        assert!(matches!(
            plugged_in_protocol::ControlMessage::from_bytes(&vcfg_60[4..]),
            Ok(plugged_in_protocol::ControlMessage::VideoStreamConfig { fps: 60, .. })
        ));

        let vcfg_120 = encode_vcfg_datagram(1, 1920, 1080, explicit_mode.fps, false, false)
            .expect("valid 120 fps VCFG datagram");
        assert!(matches!(
            plugged_in_protocol::ControlMessage::from_bytes(&vcfg_120[4..]),
            Ok(plugged_in_protocol::ControlMessage::VideoStreamConfig { fps: 120, .. })
        ));
    }

    #[tokio::test]
    async fn nack_snk1_loopback_recovers_drops_and_fails_closed_on_relay_and_deadman() {
        use plugged_in_media::FrameReassembler;
        use plugged_in_protocol::{InputEvent, InputKind, NetworkPath};
        use plugged_in_transport::TransportSession;

        struct RecordingInjector;
        impl plugged_in_platform::InputInjector for RecordingInjector {
            fn inject(
                &mut self,
                _ev: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
            fn warp_normalized(
                &mut self,
                _x: f64,
                _y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
            fn release_all(
                &mut self,
                state: &mut ReceiverKeyState,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                *state = ReceiverKeyState::default();
                Ok(())
            }
        }

        let (vo_host, vo_viewer) = SimSession::pair(NetProfile::LAN_CLEAN, 11);
        let (vi_host, vi_viewer) = SimSession::pair(NetProfile::LAN_CLEAN, 22);
        vi_host.set_rtt_override(Some(Duration::from_millis(2)));
        let max_dgram = vi_host.max_datagram_size().unwrap_or(1452);

        let peer_supports_nack = AtomicBool::new(false);
        let retx_cache = std::sync::Mutex::new(SliceRetxCache::new());
        let stream_gen = 7u32;

        // 1) Trailing-byte NACK is consumed without negotiating; exact 4-byte MAGIC_NACK negotiates.
        assert!(handle_nack_control_datagram(
            &vo_host,
            &vi_host,
            CarrierTier::DirectLan,
            b"NACK\x01",
            &peer_supports_nack,
            &retx_cache,
            stream_gen,
        ));
        assert!(!peer_supports_nack.load(Ordering::Acquire));

        assert!(handle_nack_control_datagram(
            &vo_host,
            &vi_host,
            CarrierTier::DirectLan,
            &crate::MAGIC_NACK,
            &peer_supports_nack,
            &retx_cache,
            stream_gen,
        ));
        assert!(peer_supports_nack.load(Ordering::Acquire));
        let echo = tokio::time::timeout(Duration::from_millis(50), vo_viewer.recv_raw_datagram())
            .await
            .expect("NACK echo arrives")
            .unwrap();
        assert_eq!(&echo[..], &crate::MAGIC_NACK);

        // 2) Send a multi-slice frame via production send_scheduled_with_retx, drop 1 interior +
        //    1 tail slice, and recover cleanly via SNK1 with 0 IDRs and 0 drops.
        let frame = EncodedFrame {
            frame_id: 1,
            capture_seq: 1,
            capture_ts_us: 10_000,
            source_pts_us: 0,
            encode_done_us: 10_500,
            last_injected_input_seq: 0,
            send_ts_us: 10_600,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width: 1920,
            height: 1080,
            codec: plugged_in_media::VideoCodec::Hevc,
            is_keyframe: false,
            param_sets: None,
            hvcc_payload: (0..7_000).map(|i| (i * 13) as u8).collect(),
        };
        let rep = crate::media_send::send_scheduled_with_retx(
            &vi_host,
            &frame,
            max_dgram,
            0,
            true,
            false,
            Some(30_000),
            None,
            Some((&retx_cache, stream_gen)),
        )
        .await
        .expect("send_scheduled_with_retx succeeds");
        assert!(rep.slice_count >= 5);

        let mut reasm = FrameReassembler::new(8);
        let mut received = Vec::new();
        for _ in 0..rep.slice_count {
            let pkt =
                tokio::time::timeout(Duration::from_millis(50), vi_viewer.recv_raw_datagram())
                    .await
                    .unwrap()
                    .unwrap();
            received.push(pkt);
        }
        let last = received.len() - 1;
        for (idx, pkt) in received.iter().enumerate() {
            if idx == 1 || idx == last {
                continue;
            }
            assert!(
                reasm
                    .push_datagram_bytes_at(pkt.clone(), 1_000)
                    .unwrap()
                    .is_none()
            );
        }
        let nacks = reasm.poll_nacks(1_760, 2_000, stream_gen, true);
        assert_eq!(nacks.len(), 1);
        assert_eq!(nacks[0].indices, vec![1, last as u16]);
        let snk1_bytes = nacks[0].encode().expect("encode SNK1");

        // Wrong stream_gen must NOT retransmit.
        let bad_gen = crate::SliceNackRequest::new(1, stream_gen + 1, vec![1])
            .unwrap()
            .encode()
            .unwrap();
        assert!(handle_nack_control_datagram(
            &vo_host,
            &vi_host,
            CarrierTier::DirectLan,
            &bad_gen,
            &peer_supports_nack,
            &retx_cache,
            stream_gen,
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), vi_viewer.recv_raw_datagram())
                .await
                .is_err()
        );

        // Matching stream_gen + Direct LAN + RTT < 15 ms retransmits exact missing slices.
        assert!(handle_nack_control_datagram(
            &vo_host,
            &vi_host,
            CarrierTier::DirectLan,
            &snk1_bytes,
            &peer_supports_nack,
            &retx_cache,
            stream_gen,
        ));
        let mut completed = None;
        for _ in 0..2 {
            let retx_pkt =
                tokio::time::timeout(Duration::from_millis(50), vi_viewer.recv_raw_datagram())
                    .await
                    .expect("retransmitted slice arrives")
                    .unwrap();
            if let Some(f) = reasm.push_datagram_bytes_at(retx_pkt, 3_000).unwrap() {
                completed = Some(f);
            }
        }
        let done = completed.expect("frame recovers cleanly via SNK1");
        assert_eq!(done.hvcc_payload, frame.hvcc_payload);
        assert!(!reasm.needs_keyframe());
        assert!(reasm.drain_drops().is_empty());

        // 3) RTT >= 15 ms gate refuses retransmits.
        vi_host.set_rtt_override(Some(Duration::from_millis(15)));
        assert!(handle_nack_control_datagram(
            &vo_host,
            &vi_host,
            CarrierTier::DirectLan,
            &snk1_bytes,
            &peer_supports_nack,
            &retx_cache,
            stream_gen,
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), vi_viewer.recv_raw_datagram())
                .await
                .is_err()
        );
        vi_host.set_rtt_override(Some(Duration::from_millis(2)));

        // 4) Relay fail-closed: neither MAGIC_NACK echo nor SNK1 retransmit fires.
        let relay = NetworkPath::TailscaleDerp {
            region: "fra".into(),
        };
        vi_host.set_network_path(relay.clone());
        let relay_nack = AtomicBool::new(false);
        assert!(handle_nack_control_datagram(
            &vo_host,
            &vi_host,
            CarrierTier::TailscaleRelay,
            &crate::MAGIC_NACK,
            &relay_nack,
            &retx_cache,
            stream_gen,
        ));
        assert!(!relay_nack.load(Ordering::Acquire));
        assert!(handle_nack_control_datagram(
            &vo_host,
            &vi_host,
            CarrierTier::TailscaleRelay,
            &snk1_bytes,
            &peer_supports_nack,
            &retx_cache,
            stream_gen,
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), vi_viewer.recv_raw_datagram())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(10), vo_viewer.recv_raw_datagram())
                .await
                .is_err()
        );
        vi_host.set_network_path(NetworkPath::DirectLan);

        // 5) NACK and SNK1 are intercepted before input_processor and never refresh deadman.
        let stats = Arc::new(PinnedHostStats::default());
        let mut proc = PinnedHostInputProcessor::new(
            true,
            Some(Box::new(RecordingInjector)),
            Arc::clone(&stats),
        );
        let key_down = InputEvent::new(1, 100, InputKind::KeyDown, 4, 1, 0);
        let mut ev_buf = [0u8; plugged_in_protocol::INPUT_EVENT_WIRE_LEN];
        key_down.encode(&mut ev_buf);
        let mut piin = Vec::with_capacity(crate::pinned::PINNED_INPUT_WIRE_LEN);
        piin.extend_from_slice(&crate::pinned::MAGIC_PIIN);
        piin.extend_from_slice(&ev_buf);
        let _ = proc.handle_control_datagram(&vo_host, &piin, 100);
        assert!(proc.key_state().unwrap().has_held_inputs());
        let rx_before = stats.control_packets_rx();
        // Both intercepted before input_processor -> control_packets_rx unchanged, deadman fires.
        assert!(handle_nack_control_datagram(
            &vo_host,
            &vi_host,
            CarrierTier::DirectLan,
            &crate::MAGIC_NACK,
            &peer_supports_nack,
            &retx_cache,
            stream_gen,
        ));
        assert!(handle_nack_control_datagram(
            &vo_host,
            &vi_host,
            CarrierTier::DirectLan,
            &snk1_bytes,
            &peer_supports_nack,
            &retx_cache,
            stream_gen,
        ));
        assert_eq!(stats.control_packets_rx(), rx_before);
        let released = proc.tick(100 + crate::pinned::PINNED_DEADMAN_TIMEOUT_US + 1);
        assert!(released > 0);
        assert!(!proc.key_state().unwrap().has_held_inputs());
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;
    use crate::binding::{
        BindLegRole, SingleUseBindSlot, send_bind_proof, verify_incoming_bind, with_viewer_ready,
    };
    use plugged_in_transport::{NetProfile, SimSession};

    #[test]
    fn cancelled_preparation_joins_without_running_encoder() {
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = EncoderStartup::start(move || tx.send(()).unwrap()).unwrap();
        rx.recv().unwrap();
        // Simulate the pre-bind owner dropping its handle on a failed proof.
        // Observe the actual worker return, independently of its Drop impl.
        let mut handle = PrestartedMonitorCapture {
            cancel: Arc::new(AtomicBool::new(false)),
            released: false,
            source: HostSourceMode::Synthetic,
            worker: Some(worker),
            prewarmed_encoder: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "macos")]
            mac_capturer: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "linux")]
            owner: CursorOwner::PicrOverlay,
            #[cfg(target_os = "linux")]
            external: false,
            #[cfg(target_os = "linux")]
            linux_prebuilt: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "linux")]
            linux_session: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "linux")]
            linux_prestart_error: Arc::new(std::sync::Mutex::new(None)),
        };
        let thread = handle.worker.as_mut().unwrap().thread.take().unwrap();
        drop(handle);
        thread.join().unwrap();
        #[cfg(target_os = "linux")]
        {
            assert!(prestarted_source_matches(
                HostSourceMode::Virtual,
                HostSourceMode::Virtual,
                false,
                false,
                true,
            ));
            assert!(!prestarted_source_matches(
                HostSourceMode::Virtual,
                HostSourceMode::Display,
                false,
                false,
                true,
            ));
            assert!(!prestarted_source_matches(
                HostSourceMode::Virtual,
                HostSourceMode::Virtual,
                false,
                true,
                true,
            ));
            assert!(!prestarted_source_matches(
                HostSourceMode::Virtual,
                HostSourceMode::Virtual,
                false,
                false,
                false,
            ));
            if !plugged_in_platform::linux::has_persisted_screencast_token_for(
                plugged_in_platform::linux::ScreenCastMode::Virtual,
            ) {
                assert!(
                    PrestartedMonitorCapture::try_start(HostSourceMode::Virtual, None).is_none()
                );
            }
        }
        #[cfg(not(target_os = "linux"))]
        assert!(PrestartedMonitorCapture::try_start(HostSourceMode::Virtual, None).is_none());
    }

    #[test]
    fn prestart_drop_cancels_before_join() {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = EncoderStartup::start(move || {
            let _ = tx.send(());
            while !cancel_bg.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        })
        .unwrap();
        rx.recv().unwrap();

        let handle = PrestartedMonitorCapture {
            cancel: Arc::clone(&cancel),
            released: false,
            source: HostSourceMode::Display,
            worker: Some(worker),
            prewarmed_encoder: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "macos")]
            mac_capturer: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "linux")]
            owner: CursorOwner::PicrOverlay,
            #[cfg(target_os = "linux")]
            external: false,
            #[cfg(target_os = "linux")]
            linux_prebuilt: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "linux")]
            linux_session: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "linux")]
            linux_prestart_error: Arc::new(std::sync::Mutex::new(None)),
        };
        let start = Instant::now();
        drop(handle);
        assert!(cancel.load(Ordering::Acquire));
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "PrestartedMonitorCapture::drop must cancel before joining worker (took {:?})",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn only_bound_ready_viewer_releases_encoder_without_clkp() {
        let (viewer, host) = SimSession::pair(NetProfile::LAN_CLEAN, 71);
        let (media_viewer, media_host) = SimSession::pair(NetProfile::LAN_CLEAN, 72);
        let token = "0123456789abcdef0123456789abcdef";
        let slot = SingleUseBindSlot::new("screen", token).unwrap();
        let timeout = Duration::from_secs(2);
        let worker = EncoderStartup::start(|| {}).unwrap();
        let (frames, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let activity = tokio::sync::Notify::new();
        let ((proof, _), verified) = tokio::join!(
            with_viewer_ready(send_bind_proof(
                &viewer,
                "screen",
                BindLegRole::Control,
                token,
                timeout
            )),
            verify_incoming_bind(&host, BindLegRole::Control, &slot, timeout),
        );
        proof.unwrap();
        verified.unwrap();
        assert!(!slot.is_consumed(BindLegRole::Media));
        assert!(rx.try_recv().is_err());
        let (proof, verified) = tokio::join!(
            send_bind_proof(&media_viewer, "screen", BindLegRole::Media, token, timeout),
            verify_incoming_bind(&media_host, BindLegRole::Media, &slot, timeout),
        );
        proof.unwrap();
        verified.unwrap();
        tokio::select! {
            biased;
            () = viewer_activity(Some(&host), &activity) => {}
            () = std::future::ready(()) => panic!("ready bind waited for CLKP"),
        }
        worker
            .release(Box::new(move || frames.send(1).unwrap()))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(rx.try_recv(), Ok(1));

        // A separate v2 peer never sends the readiness extension.
        let (legacy, host) = SimSession::pair(NetProfile::LAN_CLEAN, 73);
        let slot = SingleUseBindSlot::new("legacy", token).unwrap();
        let (proof, verified) = tokio::join!(
            send_bind_proof(&legacy, "legacy", BindLegRole::Control, token, timeout),
            verify_incoming_bind(&host, BindLegRole::Control, &slot, timeout),
        );
        proof.unwrap();
        verified.unwrap();
        tokio::select! {
            biased;
            () = viewer_activity(Some(&host), &activity) => panic!("legacy gate bypassed"),
            () = std::future::ready(()) => {}
        }
        // CLKP can arrive before the first poll of the activity waiter.
        activity.notify_one();
        viewer_activity(Some(&host), &activity).await;
    }

    #[test]
    fn bounds_tracking_injector_forwards_virtual_display_origin_updates() {
        use plugged_in_protocol::{InputEvent, InputKind};

        type BoundsLog = Arc<std::sync::Mutex<Vec<(f64, f64, f64, f64)>>>;

        #[derive(Default)]
        struct BoundsRecorder(BoundsLog);
        impl InputInjector for BoundsRecorder {
            fn inject(
                &mut self,
                _event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
            fn warp_normalized(
                &mut self,
                _x: f64,
                _y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
            fn set_display_bounds(&mut self, x: f64, y: f64, width: f64, height: f64) {
                self.0.lock().unwrap().push((x, y, width, height));
            }
        }

        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shared = Arc::new(ActiveDisplayBounds::default());
        let mut wrapper = BoundsTrackingInjector::new(
            Box::new(BoundsRecorder(Arc::clone(&log))),
            Arc::clone(&shared),
        );
        let ev = InputEvent::new(1, 0, InputKind::MouseAbs, 0, 0, 0);
        wrapper.inject(&ev).unwrap();
        assert!(log.lock().unwrap().is_empty());

        shared.update(plugged_in_platform::DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1080.0,
            height: 810.0,
        });
        wrapper.inject(&ev).unwrap();
        wrapper.inject(&ev).unwrap();
        assert_eq!(*log.lock().unwrap(), vec![(3440.0, 0.0, 1080.0, 810.0)]);

        shared.update(plugged_in_platform::DisplayBounds {
            x: 1920.0,
            y: -100.0,
            width: 810.0,
            height: 1080.0,
        });
        wrapper.warp_normalized(0.5, 0.5).unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                (3440.0, 0.0, 1080.0, 810.0),
                (1920.0, -100.0, 810.0, 1080.0),
            ]
        );
    }

    #[test]
    fn bounds_tracking_injector_forwards_explicit_bounds_and_invalidates_without_nesting() {
        use plugged_in_protocol::InputEvent;

        #[derive(Default)]
        struct ExplicitBoundsRecorder {
            require_calls: Arc<std::sync::Mutex<Vec<bool>>>,
            invalidate_calls: Arc<std::sync::Mutex<usize>>,
        }
        impl InputInjector for ExplicitBoundsRecorder {
            fn inject(
                &mut self,
                _event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
            fn warp_normalized(
                &mut self,
                _x: f64,
                _y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
            fn set_require_explicit_display_bounds(&mut self, require: bool) {
                self.require_calls.lock().unwrap().push(require);
            }
            fn invalidate_display_bounds(&mut self) {
                *self.invalidate_calls.lock().unwrap() += 1;
            }
        }

        let require_calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let invalidate_calls = Arc::new(std::sync::Mutex::new(0usize));
        let shared = Arc::new(ActiveDisplayBounds::default());
        let mut wrapper = BoundsTrackingInjector::new(
            Box::new(ExplicitBoundsRecorder {
                require_calls: Arc::clone(&require_calls),
                invalidate_calls: Arc::clone(&invalidate_calls),
            }),
            Arc::clone(&shared),
        );
        wrapper.set_require_explicit_display_bounds(true);
        wrapper.invalidate_display_bounds();
        wrapper.set_require_explicit_display_bounds(false);
        assert_eq!(*require_calls.lock().unwrap(), vec![true, false]);
        assert_eq!(*invalidate_calls.lock().unwrap(), 1);

        // Simulate recovery pair handoff: `bounds_wrapped = true` preserves the single wrapper.
        let released = ReleasedInjector {
            lease: None,
            backend: Box::new(wrapper),
            bounds_wrapped: true,
        };
        assert!(released.bounds_wrapped);
        let mut restored = released.backend;
        restored.invalidate_display_bounds();
        assert_eq!(*invalidate_calls.lock().unwrap(), 2);
    }

    #[test]
    fn reused_bounds_tracking_injector_rebinds_unchanged_valid_bounds_on_recovery() {
        use plugged_in_protocol::InputEvent;

        #[derive(Default)]
        struct RebindState {
            require_calls: Vec<bool>,
            invalidate_calls: usize,
            bound_updates: Vec<(f64, f64, f64, f64)>,
        }
        struct RebindRecorder(Arc<std::sync::Mutex<RebindState>>);
        impl InputInjector for RebindRecorder {
            fn inject(
                &mut self,
                _event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
            fn warp_normalized(
                &mut self,
                _x: f64,
                _y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
            fn set_display_bounds(&mut self, x: f64, y: f64, width: f64, height: f64) {
                self.0
                    .lock()
                    .unwrap()
                    .bound_updates
                    .push((x, y, width, height));
            }
            fn set_require_explicit_display_bounds(&mut self, require: bool) {
                self.0.lock().unwrap().require_calls.push(require);
            }
            fn invalidate_display_bounds(&mut self) {
                self.0.lock().unwrap().invalidate_calls += 1;
            }
        }

        let state = Arc::new(std::sync::Mutex::new(RebindState::default()));
        let shared = Arc::new(ActiveDisplayBounds::default());
        shared.update(plugged_in_platform::DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1280.0,
            height: 720.0,
        });
        let wrapper = BoundsTrackingInjector::new(
            Box::new(RebindRecorder(Arc::clone(&state))),
            Arc::clone(&shared),
        );
        // Simulate recovery where `seen_gen` already matches `shared` (unchanged geometry).
        state.lock().unwrap().bound_updates.clear();
        let mut recovered = prepare_reused_injector(
            ReleasedInjector {
                lease: None,
                backend: Box::new(wrapper),
                bounds_wrapped: true,
            },
            &shared,
            true,
        );
        {
            let st = state.lock().unwrap();
            assert_eq!(st.require_calls, vec![true]);
            assert_eq!(st.invalidate_calls, 1);
            assert_eq!(st.bound_updates, vec![(1920.0, 0.0, 1280.0, 720.0)]);
        }

        // Invalidated zero bounds MUST NOT be rebound after invalidation.
        shared.update(plugged_in_platform::DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 0.0,
            height: 0.0,
        });
        state.lock().unwrap().bound_updates.clear();
        recovered = prepare_reused_injector(
            ReleasedInjector {
                lease: None,
                backend: recovered,
                bounds_wrapped: true,
            },
            &shared,
            true,
        );
        let _ = recovered;
        let st = state.lock().unwrap();
        assert_eq!(st.invalidate_calls, 2);
        assert!(st.bound_updates.is_empty());
    }

    #[test]
    fn active_display_bounds_forwards_virtual_publication_generation() {
        use plugged_in_protocol::{InputEvent, InputKind};

        type GenBoundsLog = Arc<std::sync::Mutex<Vec<(f64, f64, f64, f64, Option<u64>)>>>;

        #[derive(Default)]
        struct GenRecorder(GenBoundsLog);
        impl InputInjector for GenRecorder {
            fn inject(
                &mut self,
                _event: &InputEvent,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
            fn warp_normalized(
                &mut self,
                _x: f64,
                _y: f64,
            ) -> Result<(), plugged_in_platform::PlatformError> {
                Ok(())
            }
            fn set_display_bounds_with_generation(
                &mut self,
                x: f64,
                y: f64,
                width: f64,
                height: f64,
                publication_gen: Option<u64>,
            ) {
                self.0
                    .lock()
                    .unwrap()
                    .push((x, y, width, height, publication_gen));
            }
        }

        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shared = Arc::new(ActiveDisplayBounds::default());
        let mut wrapper = BoundsTrackingInjector::new(
            Box::new(GenRecorder(Arc::clone(&log))),
            Arc::clone(&shared),
        );
        let ev = InputEvent::new(1, 0, InputKind::MouseAbs, 0, 0, 0);

        shared.update_virtual(
            plugged_in_platform::DisplayBounds {
                x: 3440.0,
                y: 0.0,
                width: 1920.0,
                height: 1080.0,
            },
            42,
        );
        wrapper.inject(&ev).unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            vec![(3440.0, 0.0, 1920.0, 1080.0, Some(42))]
        );

        // Recovery rebind preserves `Some(42)`.
        log.lock().unwrap().clear();
        let mut recovered = prepare_reused_injector(
            ReleasedInjector {
                lease: None,
                backend: Box::new(wrapper),
                bounds_wrapped: true,
            },
            &shared,
            true,
        );
        assert_eq!(
            *log.lock().unwrap(),
            vec![(3440.0, 0.0, 1920.0, 1080.0, Some(42))]
        );

        // Physical display updates carry `None`.
        log.lock().unwrap().clear();
        shared.update(plugged_in_platform::DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 2560.0,
            height: 1440.0,
        });
        recovered.inject(&ev).unwrap();
        assert_eq!(*log.lock().unwrap(), vec![(0.0, 0.0, 2560.0, 1440.0, None)]);
    }

    #[test]
    fn host_gdr_loss_recovery_defaults_closed_and_honors_override() {
        assert!(!host_gdr_loss_recovery_ready(false, false));
        assert!(!host_gdr_loss_recovery_ready(false, true));
        assert!(host_gdr_loss_recovery_ready(true, true));
        #[cfg(target_os = "linux")]
        {
            let expected = plugged_in_media::probe_vaapi_gdr_capabilities()
                .is_some_and(|c| c.is_loss_recovery_ready());
            assert_eq!(host_gdr_loss_recovery_ready(true, false), expected);
        }
        #[cfg(not(target_os = "linux"))]
        assert!(!host_gdr_loss_recovery_ready(true, false));
    }

    #[test]
    fn portal_backpressure_error_requests_keyframe_only_when_direct_and_visible() {
        let err = Err("portal send buffer exhausted".to_owned());
        assert!(portal_forward_should_request_keyframe(
            &err, false, true, false
        ));
        assert!(!portal_forward_should_request_keyframe(
            &Ok(8),
            false,
            true,
            false
        ));
        assert!(!portal_forward_should_request_keyframe(
            &err, true, true, false
        ));
        assert!(!portal_forward_should_request_keyframe(
            &err, false, false, false
        ));
        assert!(!portal_forward_should_request_keyframe(
            &err, false, true, true
        ));
    }
}
