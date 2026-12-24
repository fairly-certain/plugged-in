//! Shared per-frame dynamic-MTU video slicer + backpressured datagram sender (`W1-02`).
//!
//! Used by BOTH the legacy host streamer and the pinned dual-channel host so the exact same
//! production code (generic over [`TransportSession`]) is exercised by deterministic
//! [`SimSession`](plugged_in_transport::SimSession) tests.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use plugged_in_media::{
    EncodedFrame, SliceConfig, VIDEO_SLICE_HDR_LEN, VideoSliceHeader, uses_deferred_parity,
};
use plugged_in_transport::{PathKind, TransportError, TransportSession};

use crate::TAILSCALE_SAFE_MAX_DGRAM;

/// Floor for the per-frame datagram ceiling: header + minimum payload + slicer QUIC margin.
pub(crate) const MIN_EFFECTIVE_MAX_DGRAM: usize = VIDEO_SLICE_HDR_LEN + 64 + 16;

/// Shared whole-frame budget for normal P-frames so stale inter-frames shed promptly under
/// congestion while still spanning a full ~55 ms WAN RTT without false aborts.
const SLICE_BACKPRESSURE_WAIT: Duration = Duration::from_millis(75);
/// Extended P-frame budget on Near-3G links (`target_bitrate_kbps < 2_000`) to avoid false shedding.
const LOW_BITRATE_PFRAME_BACKPRESSURE_WAIT: Duration = Duration::from_millis(100);
/// Wire-size threshold above which a scene-cut P-frame receives an adaptive drain budget instead
/// of aborting at the normal P-frame cap and forcing an even larger recovery IDR.
const GIANT_PFRAME_THRESHOLD_BYTES: usize = 128 * 1024;
/// Upper bound for giant scene-cut P-frame (`>= 128 KiB`) whole-frame send budget on normal links.
const GIANT_PFRAME_BACKPRESSURE_MAX_WAIT: Duration = Duration::from_millis(150);
/// Upper bound for giant scene-cut P-frame (`>= 128 KiB`) whole-frame send budget on Near-3G links
/// (`target_bitrate_kbps < 2_000`).
const LOW_BITRATE_GIANT_PFRAME_BACKPRESSURE_MAX_WAIT: Duration = Duration::from_millis(200);
/// Upper bound for keyframe (IDR) whole-frame send budget so large 4K / high-entropy IDRs finish
/// draining over WAN instead of aborting prematurely and triggering an IDR death spiral.
const KEYFRAME_BACKPRESSURE_MAX_WAIT: Duration = Duration::from_millis(250);
/// Extended keyframe ceiling on Near-3G links (`target_bitrate_kbps < 2_000`).
const LOW_BITRATE_KEYFRAME_BACKPRESSURE_MAX_WAIT: Duration = Duration::from_millis(450);
/// Bitrate threshold below which Near-3G extended backpressure budgets and low-overhead FEC apply.
const LOW_BITRATE_THRESHOLD_KBPS: u32 = 2_000;
/// Bitrate threshold below which mid-tier 2-group FEC applies instead of 4-group WAN FEC.
const MID_BITRATE_THRESHOLD_KBPS: u32 = 4_000;
/// Bitrate threshold at or above which medium (`3..=15`-slice) WAN P-frames also receive
/// 4-group strided parity to survive 3–4 packet Wi-Fi A-MPDU fades.
const HIGH_BITRATE_BURST_FEC_THRESHOLD_KBPS: u32 = 8_000;
/// Bitrate threshold strictly above constrained 4G/LTE (`5–10 Mbps`) at or above which healthy
/// broadband/Wi-Fi WAN links enable:
/// - `25%` strided FEC (`fg <= 4`, `min_parity_groups = 6`) on keyframes and `16..=128`-slice
///   P-frames (surviving 6–23 packet fades without saturating an 8–10 Mbps 4G link), and
/// - two-stage staggered deferred parity (`0 ms / +4 ms / +8 ms`) on tiny `1–2` data-slice
///   P-frames (surviving `5–7 ms` Wi-Fi micro-fades).
const FAST_WAN_BURST_FEC_THRESHOLD_KBPS: u32 = 12_000;
/// Minimum assumed link rate (750 kbps) when computing adaptive keyframe send budgets.
const KEYFRAME_BUDGET_MIN_BPS: u128 = 750_000;
/// Sub-millisecond WAN TX burst pacing quantum in microseconds (`500 us`).
pub const TX_PACING_QUANTUM_US: u64 = 500;
/// Sub-millisecond WAN TX burst pacing quantum (off Tokio's 1 ms timer wheel via [`pace_sleep`]).
const TX_PACING_QUANTUM: Duration = Duration::from_micros(TX_PACING_QUANTUM_US);
/// Maximum frame slice count that bypasses WAN TX burst pacing (`<= 8` slices incur zero delay;
/// live 120 Hz WAN telemetry proved `0/1,068` drops on `1..=8` slices vs burst losses on `9..=12`).
const TX_PACING_BYPASS_SLICES: usize = 8;
/// Small Direct LAN frames (`<= 20` slices, ~28 KiB) stay completely inline with zero pacing delay.
const LAN_TX_PACING_BYPASS_SLICES: usize = 20;
/// Light burst pacing ceiling for large Direct LAN frames (e.g. 50-150+ slice IDRs), capped
/// tightly so interactive 60-120 fps latency is untouched while avoiding 0 us UDP floods.
const LAN_TX_PACING_MAX_FRAME: Duration = Duration::from_micros(2_500);
/// Minimum adaptive base slices per WAN TX burst before FEC matching and delay-cap clamping.
const TX_PACING_MIN_BURST_SLICES: usize = 8;
/// Maximum base slices per WAN TX burst at high fiber WAN rates (`>= 80 Mbps`) before large-frame
/// cap scaling.
const TX_PACING_MAX_BURST_SLICES: usize = 12;
/// Nominal TX pacing cap for `9..=12`-slice WAN frames (up to 2 gaps = `1.0 ms`, `4`-slice bursts).
const TX_PACING_MAX_SMALL_FRAME: Duration = Duration::from_millis(1);
/// Nominal TX pacing cap for `13..=35`-slice WAN frames (up to 4 gaps = `2.0 ms`).
const TX_PACING_MAX_MEDIUM_FRAME: Duration = Duration::from_millis(2);
/// Nominal TX pacing cap for `36..=64`-slice WAN frames (up to 5 gaps = `2.5 ms`).
const TX_PACING_MAX_HEAVY_FRAME: Duration = Duration::from_micros(2_500);
/// Nominal TX pacing cap for `65..=192`-slice WAN frames (up to 8 gaps = `4.0 ms`).
const TX_PACING_MAX_LARGE_FRAME: Duration = Duration::from_millis(4);
/// Nominal TX pacing cap for giant `> 192`-slice WAN frames (up to 20 gaps = `10.0 ms`).
const TX_PACING_MAX_GIANT_FRAME: Duration = Duration::from_millis(10);

const _: () = {
    assert!(TX_PACING_QUANTUM_US > 0);
    assert!(TX_PACING_BYPASS_SLICES <= TX_PACING_MIN_BURST_SLICES);
    assert!(TX_PACING_MIN_BURST_SLICES <= TX_PACING_MAX_BURST_SLICES);
    assert!(TX_PACING_MAX_SMALL_FRAME.as_micros() <= TX_PACING_MAX_MEDIUM_FRAME.as_micros());
    assert!(TX_PACING_MAX_MEDIUM_FRAME.as_micros() <= TX_PACING_MAX_HEAVY_FRAME.as_micros());
    assert!(TX_PACING_MAX_HEAVY_FRAME.as_micros() <= TX_PACING_MAX_LARGE_FRAME.as_micros());
    assert!(TX_PACING_MAX_LARGE_FRAME.as_micros() <= TX_PACING_MAX_GIANT_FRAME.as_micros());
};
/// Headroom kept free in the QUIC datagram send buffer before handing over another slice
/// (~1 MTU margin; avoids stalling tight buffers prematurely while slices actively drain).
pub(crate) const SEND_BUFFER_HEADROOM: usize = 1536;
/// Maximum number of recent frames retained in [`SliceRetxCache`] for Direct-LAN NACK resends.
pub const SLICE_RETX_MAX_FRAMES: usize = 3;
/// Maximum total payload bytes retained in [`SliceRetxCache`] (512 KiB).
pub const SLICE_RETX_MAX_BYTES: usize = 512 * 1024;
/// Maximum `SNK1` responses served per `(stream_gen, frame_id)` to bound amplification.
pub const SLICE_RETX_MAX_RESPONSES_PER_FRAME: u8 = 2;
/// Maximum slice datagrams retransmitted for a single `SNK1` request.
pub const SLICE_RETX_MAX_SLICES_PER_REQUEST: usize = plugged_in_media::SNK1_MAX_INDICES;
/// Maximum smoothed RTT (microseconds) at which the host serves `SNK1` retransmits.
pub const SLICE_RETX_MAX_RTT_US: u64 = 15_000;

struct SliceRetxEntry {
    stream_gen: u32,
    frame_id: u32,
    responses_sent: u8,
    total_bytes: usize,
    slices: Vec<Bytes>,
}

/// Bounded zero-copy host retransmit cache holding already-framed `PIVD` data slices (`Bytes`
/// clones, O(1) refcount bumps) for Direct-LAN selective slice NACK (`SNK1`) recovery.
#[derive(Default)]
pub struct SliceRetxCache {
    frames: VecDeque<SliceRetxEntry>,
    total_bytes: usize,
}

impl SliceRetxCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear all cached frames (called on pair replacement, stream-gen reset, or relay shift).
    pub fn clear(&mut self) {
        self.frames.clear();
        self.total_bytes = 0;
    }

    /// Number of frames currently retained.
    #[must_use]
    pub fn cached_frames(&self) -> usize {
        self.frames.len()
    }

    /// Total payload bytes currently retained across cached frames.
    #[must_use]
    pub fn cached_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Record the already-framed data slices (`slice_idx < data_count`) of one transmitted frame.
    ///
    /// Frames exceeding [`SLICE_RETX_MAX_BYTES`] (`512 KiB`) are skipped so giant IDRs never
    /// thrash or bloat RAM. Evicts oldest frames to stay within `<= 3` frames and `<= 512 KiB`.
    pub fn record_frame(
        &mut self,
        stream_gen: u32,
        frame_id: u32,
        data_count: u16,
        slices: Vec<Bytes>,
    ) {
        if stream_gen == 0 || data_count == 0 || slices.len() != usize::from(data_count) {
            return;
        }
        let frame_bytes = slices
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.len()));
        if frame_bytes == 0 || frame_bytes > SLICE_RETX_MAX_BYTES {
            return;
        }
        if self
            .frames
            .back()
            .is_some_and(|f| f.stream_gen != stream_gen)
        {
            self.clear();
        }
        while self.frames.len() >= SLICE_RETX_MAX_FRAMES
            || self.total_bytes.saturating_add(frame_bytes) > SLICE_RETX_MAX_BYTES
        {
            if let Some(old) = self.frames.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.total_bytes);
            } else {
                break;
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(frame_bytes);
        self.frames.push_back(SliceRetxEntry {
            stream_gen,
            frame_id,
            responses_sent: 0,
            total_bytes: frame_bytes,
            slices,
        });
    }

    /// Look up zero-copy `Bytes` clones of the requested data-slice indices for
    /// `(stream_gen, frame_id)`.
    ///
    /// Returns an empty vec when the frame is absent, `stream_gen` mismatches, or the per-frame
    /// cap ([`SLICE_RETX_MAX_RESPONSES_PER_FRAME`] = `2`) has been reached. Ignores out-of-range
    /// slice indices and never returns more than [`SLICE_RETX_MAX_SLICES_PER_REQUEST`] (`16`).
    pub fn lookup_slices(&mut self, stream_gen: u32, frame_id: u32, indices: &[u16]) -> Vec<Bytes> {
        let Some(entry) = self
            .frames
            .iter_mut()
            .rev()
            .find(|e| e.stream_gen == stream_gen && e.frame_id == frame_id)
        else {
            return Vec::new();
        };
        if entry.responses_sent >= SLICE_RETX_MAX_RESPONSES_PER_FRAME {
            return Vec::new();
        }
        entry.responses_sent = entry.responses_sent.saturating_add(1);
        let mut out = Vec::with_capacity(indices.len().min(SLICE_RETX_MAX_SLICES_PER_REQUEST));
        for &idx in indices.iter().take(SLICE_RETX_MAX_SLICES_PER_REQUEST) {
            if let Some(slice) = entry.slices.get(usize::from(idx)) {
                out.push(slice.clone());
            }
        }
        out
    }
}
/// Idle flush delay for deferred parity slices of 1- and 2-slice P-frames (4 ms sits cleanly
/// past a 0.5–2 ms Wi-Fi A-MPDU burst while landing mid-interval at 120 Hz / 8.33 ms before
/// the next frame starts).
pub const DEFERRED_PARITY_IDLE_FLUSH: Duration = Duration::from_millis(4);
/// Second-stage flush delay for tiny (`1–2` data-slice) fast-WAN P-frames (`>= 12 Mbps`),
/// providing a third transmission window (`0 ms / 4 ms / 8 ms` nominal) so a `5–7 ms` Wi-Fi
/// micro-fade does not wipe both the data slice and its sole parity copy.
pub const DEFERRED_PARITY_SECOND_FLUSH: Duration = Duration::from_millis(8);
/// Minimum spacing between stage-1 and stage-2 deferred parity flushes so OS timer jitter or an
/// early next frame never sends two identical parity copies back-to-back.
const DEFERRED_PARITY_MIN_REPEAT_SPACING: Duration = Duration::from_millis(2);
/// Best-effort flush budget for [`flush_deferred_parity`].
const DEFERRED_PARITY_FLUSH_BUDGET: Duration = Duration::from_millis(4);
/// Maximum window the host media sender suppresses already-queued dependent P-frames after a
/// backpressure or mid-frame MTU shed requests a recovery IDR, draining the QUIC send buffer
/// before the recovery IDR arrives while self-healing if no IDR is produced.
pub const HOST_RECOVERY_PFRAME_SUPPRESS_MAX: Duration = Duration::from_millis(250);

/// One scheduled batch popped from [`DeferredParityQueue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredStage {
    /// `true` for the second staggered copy (`+8 ms` / pre-next-frame), `false` for stage 1.
    pub is_repeat: bool,
    /// Parity datagrams to transmit.
    pub slices: Vec<Bytes>,
}

/// Exact datagram/byte count transmitted by [`flush_deferred_parity`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlushStats {
    pub slices_sent: u16,
    pub bytes_sent: u32,
}

/// Result of flushing one stage from [`DeferredParityQueue`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeferredFlushReport {
    pub slices_sent: u16,
    pub bytes_sent: u32,
    pub is_repeat: bool,
}

/// Two-stage scheduler for host-side deferred parity slices (`0 ms` data -> `+4 ms` stage 1 ->
/// optional `+8 ms` / pre-next-frame stage 2 for tiny `1–2` data-slice high-bitrate WAN frames).
///
/// Guarantees bounded memory (at most one frame's parity pending), measures the anti-clumping
/// gap from actual stage-1 flush completion (so backpressure never collapses stage 1 and stage 2
/// back-to-back), accounts for every actually transmitted stage-2 repeat byte, and flushes at
/// most one remaining stage during graceful shutdown.
#[derive(Debug, Default)]
pub struct DeferredParityQueue {
    stage1: Option<(tokio::time::Instant, Vec<Bytes>)>,
    stage2: Option<(tokio::time::Instant, Vec<Bytes>)>,
    stage1_completed_at: Option<tokio::time::Instant>,
}

impl DeferredParityQueue {
    /// True when no deferred parity stages are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stage1.is_none() && self.stage2.is_none()
    }

    /// Next scheduled flush deadline, if any stage is queued.
    #[must_use]
    pub fn next_deadline(&self) -> Option<tokio::time::Instant> {
        self.stage1
            .as_ref()
            .or(self.stage2.as_ref())
            .map(|(dl, _)| *dl)
    }

    /// Discard all pending deferred parity stages (e.g. on backpressure, MTU drop, or pause).
    pub fn clear(&mut self) {
        self.stage1 = None;
        self.stage2 = None;
        self.stage1_completed_at = None;
    }

    /// Schedule deferred parity `slices` for the frame just transmitted at `now`.
    /// When `repeat` is `true`, arms a second staggered copy at `now + DEFERRED_PARITY_SECOND_FLUSH`.
    pub fn schedule(&mut self, now: tokio::time::Instant, slices: Vec<Bytes>, repeat: bool) {
        self.clear();
        if slices.is_empty() {
            return;
        }
        if repeat {
            self.stage2 = Some((now + DEFERRED_PARITY_SECOND_FLUSH, slices.clone()));
        }
        self.stage1 = Some((now + DEFERRED_PARITY_IDLE_FLUSH, slices));
    }

    /// Pop the next stage whose deadline has arrived at `now`.
    /// Call [`Self::note_stage1_completed`] after flushing a stage-1 batch so stage 2's minimum
    /// spacing is measured from actual flush completion rather than flush start.
    pub fn take_due_stage(&mut self, now: tokio::time::Instant) -> Option<DeferredStage> {
        if let Some((dl, slices)) = self.stage1.take() {
            if now >= dl {
                return Some(DeferredStage {
                    is_repeat: false,
                    slices,
                });
            }
            self.stage1 = Some((dl, slices));
            return None;
        }
        if let Some((dl2, slices)) = self.stage2.take() {
            if now >= dl2 {
                self.stage1_completed_at = None;
                return Some(DeferredStage {
                    is_repeat: true,
                    slices,
                });
            }
            self.stage2 = Some((dl2, slices));
        }
        None
    }

    /// Record actual stage-1 flush completion at `completed_at` and rebase stage 2's deadline
    /// so backpressure during stage 1 can never cause stage 2 to fire less than
    /// [`DEFERRED_PARITY_MIN_REPEAT_SPACING`] after stage 1 finished.
    pub fn note_stage1_completed(&mut self, completed_at: tokio::time::Instant) {
        self.stage1_completed_at = Some(completed_at);
        if let Some((dl2, _)) = self.stage2.as_mut() {
            let min_dl2 = completed_at + DEFERRED_PARITY_MIN_REPEAT_SPACING;
            if *dl2 < min_dl2 {
                *dl2 = min_dl2;
            }
        }
    }

    /// Pop at most one pending parity stage immediately before sending the next frame at `now`.
    ///
    /// - If stage 1 has not fired yet (early next frame), returns stage 1 and drops stage 2 so
    ///   two identical copies are never emitted back-to-back.
    /// - If stage 1 already finished and at least [`DEFERRED_PARITY_MIN_REPEAT_SPACING`] elapsed
    ///   since completion, returns stage 2 right before the next frame's first slice.
    pub fn take_before_next_frame_stage(
        &mut self,
        now: tokio::time::Instant,
    ) -> Option<DeferredStage> {
        if let Some((_, slices)) = self.stage1.take() {
            self.stage2 = None;
            self.stage1_completed_at = None;
            return Some(DeferredStage {
                is_repeat: false,
                slices,
            });
        }
        let completed_at = self.stage1_completed_at.take();
        if let Some((_, slices)) = self.stage2.take() {
            let spaced = completed_at.is_none_or(|t| {
                now.saturating_duration_since(t) >= DEFERRED_PARITY_MIN_REPEAT_SPACING
            });
            if spaced {
                return Some(DeferredStage {
                    is_repeat: true,
                    slices,
                });
            }
        }
        None
    }

    /// Pop at most one pending parity stage during graceful shutdown at `now` and clear the queue.
    /// Applies the exact same completion-based [`DEFERRED_PARITY_MIN_REPEAT_SPACING`] guard as
    /// [`Self::take_before_next_frame_stage`] so shutting down immediately after stage 1 completes
    /// never emits a back-to-back duplicate stage 2.
    pub fn take_for_shutdown_stage(&mut self, now: tokio::time::Instant) -> Option<DeferredStage> {
        let stage = self.take_before_next_frame_stage(now);
        self.clear();
        stage
    }

    /// Flush the due stage at `now`, rebasing stage 2 from actual stage-1 completion time.
    pub async fn flush_due<S: TransportSession>(
        &mut self,
        session: &S,
        now: tokio::time::Instant,
    ) -> DeferredFlushReport {
        self.flush_due_with_audio(session, now, None).await
    }

    pub(crate) async fn flush_due_with_audio<S: TransportSession>(
        &mut self,
        session: &S,
        now: tokio::time::Instant,
        audio: Option<&crate::audio::AudioGrant>,
    ) -> DeferredFlushReport {
        let Some(stage) = self.take_due_stage(now) else {
            return DeferredFlushReport::default();
        };
        let stats = flush_deferred_parity_with_audio(session, stage.slices, audio).await;
        if !stage.is_repeat {
            self.note_stage1_completed(tokio::time::Instant::now());
        }
        DeferredFlushReport {
            slices_sent: stats.slices_sent,
            bytes_sent: stats.bytes_sent,
            is_repeat: stage.is_repeat,
        }
    }

    /// Flush at most one pending stage right before sending the next frame at `now`.
    pub async fn flush_before_next_frame<S: TransportSession>(
        &mut self,
        session: &S,
        now: tokio::time::Instant,
    ) -> DeferredFlushReport {
        self.flush_before_next_frame_with_audio(session, now, None)
            .await
    }

    pub(crate) async fn flush_before_next_frame_with_audio<S: TransportSession>(
        &mut self,
        session: &S,
        now: tokio::time::Instant,
        audio: Option<&crate::audio::AudioGrant>,
    ) -> DeferredFlushReport {
        let Some(stage) = self.take_before_next_frame_stage(now) else {
            return DeferredFlushReport::default();
        };
        let stats = flush_deferred_parity_with_audio(session, stage.slices, audio).await;
        DeferredFlushReport {
            slices_sent: stats.slices_sent,
            bytes_sent: stats.bytes_sent,
            is_repeat: stage.is_repeat,
        }
    }

    /// Flush at most one pending stage during graceful shutdown, honoring the 2 ms repeat spacing.
    pub async fn flush_for_shutdown<S: TransportSession>(
        &mut self,
        session: &S,
    ) -> DeferredFlushReport {
        let Some(stage) = self.take_for_shutdown_stage(tokio::time::Instant::now()) else {
            return DeferredFlushReport::default();
        };
        let stats = flush_deferred_parity(session, stage.slices).await;
        DeferredFlushReport {
            slices_sent: stats.slices_sent,
            bytes_sent: stats.bytes_sent,
            is_repeat: stage.is_repeat,
        }
    }
}

/// Pending `FrameHost` + `HostStages` telemetry held briefly (nominally `<= 8 ms`, or slightly
/// longer if stage-1 backpressure rebases stage 2) while stage-2 repeat deferred parity is armed
/// so repeat slices/bytes are attributed to the originating frame itself, including when the
/// stream goes idle, pauses, or shuts down.
#[derive(Debug)]
pub(crate) struct PendingHostFrameTelemetry {
    rec: crate::telemetry::FlightRecord,
    stages_rec: crate::telemetry::FlightRecord,
    pts_to_deq_us: u64,
    deq_to_enc_us: u64,
    encode_us: u64,
    ch_queue_us: u64,
    quic_tx_us: u64,
}

impl PendingHostFrameTelemetry {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        rec: crate::telemetry::FlightRecord,
        stages_rec: crate::telemetry::FlightRecord,
        pts_to_deq_us: u64,
        deq_to_enc_us: u64,
        encode_us: u64,
        ch_queue_us: u64,
        quic_tx_us: u64,
    ) -> Self {
        Self {
            rec,
            stages_rec,
            pts_to_deq_us,
            deq_to_enc_us,
            encode_us,
            ch_queue_us,
            quic_tx_us,
        }
    }

    pub(crate) fn emit(
        mut self,
        tele: &crate::TelemetryHub,
        mut prod: Option<&mut crate::telemetry::FlightRecorderProducer>,
        repeat_slices: u16,
        repeat_bytes: u32,
    ) {
        self.rec
            .add_repeat_wire_accounting(repeat_slices, repeat_bytes);
        for r in [self.rec, self.stages_rec] {
            if !prod.as_deref_mut().is_some_and(|p| p.record(r)) {
                tele.record_flight(r);
            }
        }
        if tele.has_writer()
            && let Some(tev) = self.rec.to_trace_event()
        {
            tele.emit_trace(
                tev.with_stage(
                    crate::telemetry::host_stages::SOURCE_PTS_TO_DEQUEUE,
                    self.pts_to_deq_us,
                )
                .with_stage(
                    crate::telemetry::host_stages::DEQUEUE_TO_ENC_IN,
                    self.deq_to_enc_us,
                )
                .with_stage(crate::telemetry::host_stages::COLOR_CONVERT, 0)
                .with_stage(crate::telemetry::host_stages::ENCODE, self.encode_us)
                .with_stage(crate::telemetry::host_stages::ENC_OUT_QUEUE, 0)
                .with_stage(
                    crate::telemetry::host_stages::CHANNEL_QUEUE,
                    self.ch_queue_us,
                )
                .with_stage(
                    crate::telemetry::host_stages::QUIC_SLICE_TX,
                    self.quic_tx_us,
                ),
            );
        }
    }
}

/// Commit a pending repeat-armed `FrameHost` record using a [`DeferredFlushReport`] (applying
/// repeat slices/bytes only when `report.is_repeat` is true).
pub(crate) fn commit_pending_frame_telemetry(
    slot: &mut Option<PendingHostFrameTelemetry>,
    tele: Option<&crate::TelemetryHub>,
    prod: Option<&mut crate::telemetry::FlightRecorderProducer>,
    report: DeferredFlushReport,
) {
    let Some(entry) = slot.take() else {
        return;
    };
    let Some(tele) = tele else {
        return;
    };
    let (repeat_slices, repeat_bytes) = if report.is_repeat {
        (report.slices_sent, report.bytes_sent)
    } else {
        (0, 0)
    };
    entry.emit(tele, prod, repeat_slices, repeat_bytes);
}

/// Local host media-sender guard that sheds queued dependent P-frames after a frame send abort
/// requested a recovery IDR, so dead P-frames never stuff a congested QUIC send buffer ahead of
/// the recovery keyframe.
#[derive(Debug, Default)]
pub(crate) struct HostRecoverySuppressor {
    waiting_since: Option<Instant>,
}

impl HostRecoverySuppressor {
    /// Arm P-frame suppression after shedding a frame and requesting a recovery IDR.
    pub(crate) fn arm(&mut self, now: Instant) {
        self.waiting_since.get_or_insert(now);
    }

    /// Clear suppression (e.g. on link reset or path handoff).
    pub(crate) fn clear(&mut self) {
        self.waiting_since = None;
    }

    /// Clear suppression once a recovery keyframe has actually been transmitted.
    pub(crate) fn on_keyframe_sent(&mut self) {
        self.waiting_since = None;
    }

    /// Returns `true` when `is_keyframe == false` and a recovery IDR is pending within
    /// [`HOST_RECOVERY_PFRAME_SUPPRESS_MAX`]. Keyframes always pass through without clearing
    /// suppression prematurely so a failed IDR send retains the original deadline until a
    /// keyframe succeeds via [`Self::on_keyframe_sent`].
    pub(crate) fn should_suppress(&mut self, is_keyframe: bool, now: Instant) -> bool {
        if is_keyframe {
            return false;
        }
        let Some(since) = self.waiting_since else {
            return false;
        };
        if now.saturating_duration_since(since) >= HOST_RECOVERY_PFRAME_SUPPRESS_MAX {
            self.waiting_since = None;
            return false;
        }
        true
    }
}

/// How long a viewer may go without taking up a recovery keyframe before it counts as stuck.
const STUCK_VIEWER_AFTER: Duration = Duration::from_secs(2);
/// How often a stuck viewer is offered a fresh keyframe, so it can resume within this time.
const STUCK_VIEWER_KEYFRAME_EVERY: Duration = Duration::from_secs(1);

/// Stops feeding a viewer that takes nothing up: one whose app is frozen, or suspended with its
/// connection still open. Such a viewer keeps asking for a keyframe and ignores each it is sent,
/// and every frame in between is airtime the other devices on the same Wi-Fi could use.
#[derive(Debug, Default)]
pub(crate) struct StuckViewer {
    asking_since: Option<Instant>,
    keyframes_sent: u32,
    last_keyframe: Option<Instant>,
}

/// What to do with a frame that is ready to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StuckViewerVerdict {
    Send,
    Hold,
    /// The viewer is back. The frames held meanwhile left a gap, so it needs a keyframe now.
    Resume,
}

impl StuckViewer {
    pub(crate) fn judge(
        &mut self,
        keyframe_pending: bool,
        is_keyframe: bool,
        now: Instant,
    ) -> StuckViewerVerdict {
        if !keyframe_pending {
            let resumed = self.is_stuck(now) && !is_keyframe;
            *self = Self::default();
            return if resumed {
                StuckViewerVerdict::Resume
            } else {
                StuckViewerVerdict::Send
            };
        }
        self.asking_since.get_or_insert(now);
        let due = is_keyframe
            && self
                .last_keyframe
                .is_none_or(|at| now.saturating_duration_since(at) >= STUCK_VIEWER_KEYFRAME_EVERY);
        if !self.is_stuck(now) || due {
            StuckViewerVerdict::Send
        } else {
            StuckViewerVerdict::Hold
        }
    }

    pub(crate) fn on_keyframe_sent(&mut self, now: Instant) {
        if self.asking_since.is_some() {
            self.keyframes_sent = self.keyframes_sent.saturating_add(1);
            self.last_keyframe = Some(now);
        }
    }

    /// One lost keyframe is ordinary loss. Two ignored over this long is not.
    fn is_stuck(&self, now: Instant) -> bool {
        self.keyframes_sent >= 2
            && self
                .asking_since
                .is_some_and(|at| now.saturating_duration_since(at) >= STUCK_VIEWER_AFTER)
    }
}

/// Compute the whole-frame send budget for `frame`.
///
/// - Normal P-frames (`< 128 KiB`) keep a tight 75 ms budget on normal links, or 100 ms on
///   Near-3G links (`target_bitrate_kbps < 2_000`).
/// - Giant scene-cut P-frames (`>= 128 KiB`) receive an adaptive budget
///   `clamp(2 * wire_bytes * 8 / max(target_bitrate_kbps * 1000, 750_000), base_wait, max_wait)`
///   where `base_wait` is `75 ms` (`100 ms` on Near-3G) and `max_wait` is `150 ms` (`200 ms` on
///   Near-3G), or `max_wait` when `target_bitrate_kbps` is `None`.
/// - Keyframes receive an adaptive extended budget
///   `clamp(2 * wire_bytes * 8 / max(target_bitrate_kbps * 1000, 750_000), 75 ms, max_wait)`
///   where `max_wait` is `250 ms` normally or `450 ms` when `target_bitrate_kbps < 2_000`
///   (or the `250 ms` ceiling when `target_bitrate_kbps` is `None`).
#[must_use]
pub fn frame_send_budget(frame: &EncodedFrame, target_bitrate_kbps: Option<u32>) -> Duration {
    let low_bitrate = target_bitrate_kbps.is_some_and(|kbps| kbps < LOW_BITRATE_THRESHOLD_KBPS);
    let param_bytes = frame
        .param_sets
        .as_ref()
        .map_or(0, |ps| ps.vps.len() + ps.sps.len() + ps.pps.len() + 6);
    let wire_bytes = frame.hvcc_payload.len() + param_bytes;

    if !frame.is_keyframe {
        let base_wait = if low_bitrate {
            LOW_BITRATE_PFRAME_BACKPRESSURE_WAIT
        } else {
            SLICE_BACKPRESSURE_WAIT
        };
        if wire_bytes < GIANT_PFRAME_THRESHOLD_BYTES {
            return base_wait;
        }
        let max_wait = if low_bitrate {
            LOW_BITRATE_GIANT_PFRAME_BACKPRESSURE_MAX_WAIT
        } else {
            GIANT_PFRAME_BACKPRESSURE_MAX_WAIT
        };
        let Some(kbps) = target_bitrate_kbps else {
            return max_wait;
        };
        let bps = (u128::from(kbps) * 1_000).max(KEYFRAME_BUDGET_MIN_BPS);
        let budget_us = (2 * (wire_bytes as u128) * 8 * 1_000_000) / bps;
        let budget = Duration::from_micros(u64::try_from(budget_us).unwrap_or(u64::MAX));
        return budget.clamp(base_wait, max_wait);
    }

    let Some(kbps) = target_bitrate_kbps else {
        return KEYFRAME_BACKPRESSURE_MAX_WAIT;
    };
    let max_wait = if low_bitrate {
        LOW_BITRATE_KEYFRAME_BACKPRESSURE_MAX_WAIT
    } else {
        KEYFRAME_BACKPRESSURE_MAX_WAIT
    };
    let bps = (u128::from(kbps) * 1_000).max(KEYFRAME_BUDGET_MIN_BPS);
    let budget_us = (2 * (wire_bytes as u128) * 8 * 1_000_000) / bps;
    let budget = Duration::from_micros(u64::try_from(budget_us).unwrap_or(u64::MAX));
    budget.clamp(SLICE_BACKPRESSURE_WAIT, max_wait)
}

/// Compute a budget-aware [`SliceConfig`] so proactive XOR FEC stays within Near-3G link
/// capacity while preserving 4-packet burst immunity on larger high-bitrate WAN frames.
#[must_use]
pub fn compute_slice_config(
    fec_group_size: usize,
    est_data_slices: usize,
    is_keyframe: bool,
    strided_fec: bool,
    target_bitrate_kbps: Option<u32>,
) -> SliceConfig {
    if fec_group_size == 0 {
        return SliceConfig {
            fec_group_size: 0,
            ..SliceConfig::default()
        };
    }
    let (eff_fec_group, min_parity_groups) =
        if target_bitrate_kbps.is_some_and(|k| k < LOW_BITRATE_THRESHOLD_KBPS) {
            let mut g = fec_group_size.max(4);
            if est_data_slices <= 6 {
                g = g.max(est_data_slices);
            }
            (g, 1)
        } else if target_bitrate_kbps.is_some_and(|k| k < MID_BITRATE_THRESHOLD_KBPS)
            || est_data_slices <= 2
            || (est_data_slices < 16
                && target_bitrate_kbps.is_some_and(|k| k < HIGH_BITRATE_BURST_FEC_THRESHOLD_KBPS))
        {
            (fec_group_size, 2)
        } else if target_bitrate_kbps.is_some_and(|k| k >= FAST_WAN_BURST_FEC_THRESHOLD_KBPS)
            && (is_keyframe || est_data_slices >= 16)
        {
            // Healthy fast WAN (>= 12 Mbps, strictly above constrained 4G/LTE): give keyframes and
            // 16..=128-slice scene-cut P-frames 25% strided FEC (fg <= 4, min 6 groups) to survive
            // 6–23 packet Wi-Fi fades without bloating giant >128-slice 4K IDRs past fg <= 8.
            let g = if est_data_slices <= 128 {
                fec_group_size.min(4)
            } else {
                fec_group_size.min(8)
            };
            (g, 6)
        } else {
            let g = if is_keyframe || est_data_slices > 32 {
                fec_group_size.min(8)
            } else {
                fec_group_size
            };
            (g, 4)
        };
    SliceConfig {
        fec_group_size: eff_fec_group,
        min_parity_groups,
        interleave: !strided_fec,
        strided_fec,
    }
}

/// Compute `(burst_slices, max_total_delay)` for burst-FEC-matched sub-millisecond TX pacing.
///
/// On Direct LAN (`max_dgram > TAILSCALE_SAFE_MAX_DGRAM`), small frames (`<= 20` slices, ~28 KiB)
/// stay completely inline (`None`), while large frames (e.g. 50-150+ slice IDRs) get light burst
/// pacing capped at `LAN_TX_PACING_MAX_FRAME` (`2.5 ms`) to prevent 0 us UDP buffer bursts and
/// Wi-Fi A-MPDU saturation without adding interactive latency to P-frames.
///
/// On WAN/Tailscale (`max_dgram <= TAILSCALE_SAFE_MAX_DGRAM`), frames `<= TX_PACING_BYPASS_SLICES`
/// (`8`) incur zero delay. Larger WAN frames select the nominal delay cap strictly by
/// `total_slices` for both P-frames and keyframes (`9..=12 -> 1.0 ms`, `13..=35 -> 2.0 ms`,
/// `36..=64 -> 2.5 ms`, `65..=192 -> 4.0 ms`, `> 192 -> 10.0 ms`). When FEC is active
/// (`fec_slices > 0`), clamps the adaptive burst size to `<= fec_slices` so losing an entire
/// `500 us` micro-burst stays 100% strided-FEC recoverable.
/// If `fec_slices` is smaller than the minimum burst required to stay within `max_total`
/// (`cap_floor = ceil(total_slices / (max_gaps + 1))`, e.g. low-FEC 4G frames with 2 parity
/// slices), `cap_floor` takes precedence so the frame never exceeds its pacing delay cap while
/// still shrinking bursts to the smallest size the delay cap allows.
#[must_use]
pub fn compute_tx_pacing_plan(
    max_dgram: usize,
    total_slices: usize,
    fec_slices: usize,
    target_bitrate_kbps: Option<u32>,
) -> Option<(usize, Duration)> {
    if max_dgram > TAILSCALE_SAFE_MAX_DGRAM {
        if total_slices <= LAN_TX_PACING_BYPASS_SLICES {
            return None;
        }
        let max_gaps = usize::try_from(
            LAN_TX_PACING_MAX_FRAME.as_micros() / TX_PACING_QUANTUM.as_micros().max(1),
        )
        .unwrap_or(5)
        .max(1);
        let cap_floor = total_slices.div_ceil(max_gaps + 1);
        let burst_slices = TX_PACING_MAX_BURST_SLICES.max(cap_floor);
        if total_slices <= burst_slices {
            return None;
        }
        return Some((burst_slices, LAN_TX_PACING_MAX_FRAME));
    }
    if total_slices <= TX_PACING_BYPASS_SLICES {
        return None;
    }
    let max_total = if total_slices > 192 {
        TX_PACING_MAX_GIANT_FRAME
    } else if total_slices > 64 {
        TX_PACING_MAX_LARGE_FRAME
    } else if total_slices > 35 {
        TX_PACING_MAX_HEAVY_FRAME
    } else if total_slices > 12 {
        TX_PACING_MAX_MEDIUM_FRAME
    } else {
        TX_PACING_MAX_SMALL_FRAME
    };
    let clamped_dgram = max_dgram.saturating_sub(16).max(VIDEO_SLICE_HDR_LEN + 64);
    let pacing_bps = u64::from(target_bitrate_kbps.unwrap_or(25_000)).max(25_000) * 1_500;
    let base_burst = usize::try_from((pacing_bps / 8) / (clamped_dgram as u64 * 1_000))
        .unwrap_or(TX_PACING_MAX_BURST_SLICES)
        .clamp(TX_PACING_MIN_BURST_SLICES, TX_PACING_MAX_BURST_SLICES);
    // Size bursts so nominal pacing gaps stay within `max_total` without needing a wall-clock
    // cutoff that would dump remaining slices back-to-back after an OS timer oversleep.
    let max_gaps = usize::try_from(max_total.as_micros() / TX_PACING_QUANTUM.as_micros().max(1))
        .unwrap_or(4)
        .max(1);
    let cap_floor = total_slices.div_ceil(max_gaps + 1);
    let desired_burst = if fec_slices > 0 {
        base_burst.min(fec_slices)
    } else {
        base_burst
    };
    let burst_slices = desired_burst.max(cap_floor);
    if total_slices <= burst_slices {
        return None;
    }
    Some((burst_slices, max_total))
}

/// Why a frame could not be fully sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameSendError {
    /// Transient rate limit or exhausted frame budget: frame shed, IDR should be requested.
    Backpressure,
    /// The live path datagram ceiling shrank below an in-flight slice (mid-session MTU drop).
    /// The remaining slices of this frame were aborted; the session is still healthy.
    OversizedDatagram {
        attempted: usize,
        max_allowed: Option<usize>,
    },
    /// Non-fatal datagram rejection on a still-open session (e.g. datagrams disabled).
    Rejected,
    /// Underlying connection closed.
    Disconnected,
}

/// Query the live per-frame datagram ceiling right before slicing.
///
/// Clamps to [`TAILSCALE_SAFE_MAX_DGRAM`] only on Tailscale paths (by remote IP class or the
/// session's canonical [`NetworkPath`](plugged_in_protocol::NetworkPath)) and never returns
/// less than [`MIN_EFFECTIVE_MAX_DGRAM`].
pub(crate) fn effective_max_dgram<S: TransportSession>(session: &S, remote_ip: IpAddr) -> usize {
    let mut max_dgram = session
        .max_datagram_size()
        .unwrap_or(TAILSCALE_SAFE_MAX_DGRAM);
    if PathKind::classify_ip(remote_ip) == PathKind::Tailscale
        || session.network_path().is_tailscale()
    {
        max_dgram = max_dgram.min(TAILSCALE_SAFE_MAX_DGRAM);
    }
    max_dgram.max(MIN_EFFECTIVE_MAX_DGRAM)
}

fn classify_send_error<S: TransportSession>(session: &S, err: &TransportError) -> FrameSendError {
    // Some transports expose the relay limiter only as an opaque send failure.
    let limited = |message: &str| {
        let message = message.to_ascii_lowercase();
        [
            "rate limit",
            "rate_limit",
            "rate-limit",
            "ratelimit",
            "backpressure",
            "would block",
            "wouldblock",
        ]
        .iter()
        .any(|marker| message.contains(*marker))
    };
    match *err {
        TransportError::OversizedDatagram {
            attempted,
            max_allowed,
        } => FrameSendError::OversizedDatagram {
            attempted,
            max_allowed,
        },
        _ if session.is_closed() => FrameSendError::Disconnected,
        TransportError::Io(ref e)
            if e.kind() == std::io::ErrorKind::WouldBlock || limited(&e.to_string()) =>
        {
            FrameSendError::Backpressure
        }
        TransportError::Datagram(ref e) if limited(e.message()) => FrameSendError::Backpressure,
        TransportError::Connection(ref e) if limited(e.message()) => FrameSendError::Backpressure,
        TransportError::Config(ref e) if limited(e) => FrameSendError::Backpressure,
        TransportError::Connection(_) => FrameSendError::Disconnected,
        _ => FrameSendError::Rejected,
    }
}

/// Packetizer output summary for one transmitted video frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlicedSendReport {
    /// Total datagrams produced for this frame (data slices + XOR FEC parity slices, including
    /// any parity slices returned in [`Self::deferred_parity`]).
    pub slice_count: u16,
    /// Total post-packetizer wire bytes produced for this frame (slice headers + ext meta +
    /// param sets + HVCC payload + XOR FEC parity slices).
    pub wire_with_fec_bytes: u32,
    /// Parity datagrams deferred for 1–2 slice non-keyframe frames (and 3-slice frames with full
    /// 3-slice parity on high-bitrate WAN) so they are transmitted separated in time (before the
    /// next frame or after [`DEFERRED_PARITY_IDLE_FLUSH`]) rather than adjacent to the data slices
    /// inside the same Wi-Fi A-MPDU burst.
    pub deferred_parity: Vec<Bytes>,
    /// True when [`Self::deferred_parity`] should be scheduled with a second staggered pass
    /// ([`DEFERRED_PARITY_SECOND_FLUSH`] / pre-next-frame) via [`DeferredParityQueue`]: enabled
    /// only for tiny `1–2` data-slice non-keyframe WAN frames at `>= 12 Mbps` so `5–7 ms` Wi-Fi
    /// micro-fades cannot drop both the data slice and its sole deferred parity copy.
    pub deferred_parity_repeat: bool,
    /// Planned byte count of the optional stage-2 repeat copy (`0` when `!deferred_parity_repeat`).
    /// Actual transmitted repeat slices and bytes are reported in [`DeferredFlushReport`].
    pub deferred_parity_repeat_bytes: u32,
}

/// Slice `frame` against `max_dgram` (+ interleaved XOR FEC when enabled) and send every
/// non-deferred slice over `session`.
///
/// Backward-compatible wrapper using the default 250 ms keyframe ceiling (and 75 ms normal /
/// 150 ms giant P-frame budget). Call [`send_encoded_frame_sliced_with_bitrate`] when the active
/// ABR target bitrate is known for adaptive keyframe and giant P-frame budgeting.
#[cfg(test)]
pub(crate) async fn send_encoded_frame_sliced<S: TransportSession>(
    session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
) -> Result<SlicedSendReport, FrameSendError> {
    send_encoded_frame_sliced_with_bitrate(
        session,
        frame,
        max_dgram,
        fec_group_size,
        include_ext_meta,
        None,
    )
    .await
}

/// Slice `frame` against `max_dgram` (+ interleaved XOR FEC when `fec_group_size > 0`) and send
/// every non-deferred slice over `session` with a keyframe-aware send budget.
///
/// - When `fec_group_size > 0`, chooses a budget-aware `min_parity_groups` (1 on Near-3G
///   `< 2 Mbps`, 2 on small frames `< 16` slices or `2–4 Mbps`, 4 on larger `>= 4 Mbps` frames
///   with `fec_group_size <= 8` on keyframes or `> 32` slices), using `strided_fec: true` for
///   `SFEC`-capable peers or `interleave: true` fallback for legacy peers.
/// - For `1–2`-slice non-keyframe frames with FEC enabled and `3–4`-slice non-keyframe frames with
///   full 1:1 parity (`uses_deferred_parity`), collects parity datagrams in
///   [`SlicedSendReport::deferred_parity`] for delayed transmission via [`flush_deferred_parity`].
/// - Any send error immediately aborts the remaining slices of this frame, both inside the
///   slicer callback and in the backpressured `pending` drain loop.
#[cfg(test)]
pub async fn send_encoded_frame_sliced_with_bitrate<S: TransportSession>(
    session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
    target_bitrate_kbps: Option<u32>,
) -> Result<SlicedSendReport, FrameSendError> {
    send_scheduled(
        session,
        frame,
        max_dgram,
        fec_group_size,
        include_ext_meta,
        false,
        target_bitrate_kbps,
        None,
    )
    .await
}

/// Keep the existing video headroom available to short audio packets.
/// Service the same bounded queue while slicing and waiting on QUIC.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_scheduled<S: TransportSession>(
    session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
    strided_fec: bool,
    target_bitrate_kbps: Option<u32>,
    audio: Option<&crate::audio::AudioGrant>,
) -> Result<SlicedSendReport, FrameSendError> {
    send_scheduled_with_retx(
        session,
        frame,
        max_dgram,
        fec_group_size,
        include_ext_meta,
        strided_fec,
        target_bitrate_kbps,
        audio,
        None,
    )
    .await
}

/// [`send_scheduled`] with optional Direct-LAN zero-copy [`SliceRetxCache`] population.
///
/// The cache mutex is locked strictly for nanoseconds after frame send completion — never held
/// across `.await`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_scheduled_with_retx<S: TransportSession>(
    session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
    strided_fec: bool,
    target_bitrate_kbps: Option<u32>,
    audio: Option<&crate::audio::AudioGrant>,
    retx: Option<(&std::sync::Mutex<SliceRetxCache>, u32)>,
) -> Result<SlicedSendReport, FrameSendError> {
    send_scheduled_with_retx_and_flags(
        session,
        frame,
        max_dgram,
        fec_group_size,
        include_ext_meta,
        strided_fec,
        target_bitrate_kbps,
        audio,
        retx,
        0,
    )
    .await
}

/// [`send_scheduled_with_retx`] with caller-supplied wire slice flags (e.g.
/// `FLAG_GDR_RECOVERY | FLAG_GDR_WAVE_START`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_scheduled_with_retx_and_flags<S: TransportSession>(
    session: &S,
    frame: &EncodedFrame,
    max_dgram: usize,
    fec_group_size: usize,
    include_ext_meta: bool,
    strided_fec: bool,
    target_bitrate_kbps: Option<u32>,
    audio: Option<&crate::audio::AudioGrant>,
    retx: Option<(&std::sync::Mutex<SliceRetxCache>, u32)>,
    slice_flags: u16,
) -> Result<SlicedSendReport, FrameSendError> {
    let frame_deadline = Instant::now() + frame_send_budget(frame, target_bitrate_kbps);
    let clamped_dgram = max_dgram.saturating_sub(16).max(VIDEO_SLICE_HDR_LEN + 64);
    let max_payload = clamped_dgram - VIDEO_SLICE_HDR_LEN;
    let param_bytes = frame
        .param_sets
        .as_ref()
        .map_or(0, |ps| ps.vps.len() + ps.sps.len() + ps.pps.len() + 6);
    let ext_bytes = if include_ext_meta && frame.has_ext_meta() {
        plugged_in_media::EXT_META_WIRE_LEN
    } else {
        0
    };
    let est_data_slices = (ext_bytes + param_bytes + frame.hvcc_payload.len())
        .div_ceil(max_payload)
        .max(1);
    let slice_cfg = compute_slice_config(
        fec_group_size,
        est_data_slices,
        frame.is_keyframe,
        strided_fec,
        target_bitrate_kbps,
    );
    let mut pending = Vec::new();
    let mut deferred_parity = Vec::new();
    let mut aborted: Option<FrameSendError> = None;
    let mut slice_count: u16 = 0;
    let mut wire_with_fec_bytes: u32 = 0;
    let mut sent_in_cb: usize = 0;
    let mut pacing_plan: Option<(usize, Duration)> = None;
    let mut checked_pacing = false;
    let mut retx_collect = retx.is_some() && max_dgram > TAILSCALE_SAFE_MAX_DGRAM;
    let mut retx_data_count: u16 = 0;
    let mut retx_bytes: usize = 0;
    let mut retx_slices: Vec<(u16, Bytes)> = Vec::new();
    plugged_in_media::slice_encoded_frame_cb_with_flags(
        frame,
        max_dgram,
        slice_cfg,
        include_ext_meta,
        slice_flags,
        |slice| {
            if aborted.is_some() {
                return;
            }
            if Instant::now() >= frame_deadline {
                aborted = Some(FrameSendError::Backpressure);
                return;
            }
            let decoded_hdr = if !checked_pacing || retx_collect || fec_group_size > 0 {
                VideoSliceHeader::decode(&slice)
            } else {
                None
            };
            if !checked_pacing {
                checked_pacing = true;
                if let Some(hdr) = decoded_hdr {
                    let fec_slices = usize::from(hdr.fec_slices);
                    let total_slices = usize::from(hdr.data_slices) + fec_slices;
                    pacing_plan = compute_tx_pacing_plan(
                        max_dgram,
                        total_slices,
                        fec_slices,
                        target_bitrate_kbps,
                    );
                }
            }
            slice_count = slice_count.saturating_add(1);
            wire_with_fec_bytes =
                wire_with_fec_bytes.saturating_add(slice.len().min(u32::MAX as usize) as u32);
            if retx_collect
                && let Some(hdr) = decoded_hdr
                && !hdr.is_parity()
            {
                retx_data_count = hdr.data_slices;
                retx_bytes = retx_bytes.saturating_add(slice.len());
                if retx_bytes > SLICE_RETX_MAX_BYTES {
                    retx_collect = false;
                    retx_slices.clear();
                } else {
                    retx_slices.push((hdr.slice_idx, slice.clone()));
                }
            }
            if fec_group_size > 0
                && let Some(hdr) = decoded_hdr
                && uses_deferred_parity(frame.is_keyframe, hdr.data_slices, hdr.fec_slices)
                && hdr.is_parity()
            {
                deferred_parity.push(slice);
                return;
            }
            if let Some(grant) = audio {
                grant.drain(session);
            }
            // When sub-millisecond WAN TX pacing is active, transmit at most the initial burst
            // inline and pace the remaining bursts in the async loop below.
            let allow_inline =
                pacing_plan.is_none_or(|(burst_slices, _)| sent_in_cb < burst_slices);
            if allow_inline
                && pending.is_empty()
                && session.datagram_send_buffer_space() >= slice.len() + SEND_BUFFER_HEADROOM
            {
                if let Err(e) = session.send_raw_datagram(slice) {
                    aborted = Some(classify_send_error(session, &e));
                } else {
                    sent_in_cb += 1;
                }
            } else {
                pending.push(slice);
            }
        },
    );
    if let Some(err) = aborted {
        return Err(err);
    }
    // Publish all data slices into the retransmit cache BEFORE the async pacing loop so
    // an immediate interior-hole `SNK1` arriving during a 2.5 ms LAN burst pace hits on
    // NACK #1 instead of missing until the last paced slice finishes transmitting.
    if retx_collect
        && retx_data_count > 0
        && retx_slices.len() == usize::from(retx_data_count)
        && let Some((cache, stream_gen)) = retx
    {
        let mut ordered = vec![Bytes::new(); usize::from(retx_data_count)];
        let mut valid = true;
        for (idx, bytes) in retx_slices {
            if let Some(slot) = ordered.get_mut(usize::from(idx)) {
                *slot = bytes;
            } else {
                valid = false;
                break;
            }
        }
        if valid && let Ok(mut guard) = cache.lock() {
            guard.record_frame(stream_gen, frame.frame_id, retx_data_count, ordered);
        }
    }
    for (sent_total, slice) in (sent_in_cb..).zip(pending) {
        if let Some((burst_slices, _)) = pacing_plan
            && sent_total > 0
            && sent_total.is_multiple_of(burst_slices)
        {
            if let Some(grant) = audio {
                grant.drain(session);
            }
            let now = Instant::now();
            if now < frame_deadline {
                let remaining = frame_deadline.saturating_duration_since(now);
                let sleep_dur = TX_PACING_QUANTUM.min(remaining);
                if !sleep_dur.is_zero() {
                    pace_sleep(sleep_dur, remaining).await;
                }
            }
        }
        wait_for_slice_space(session, slice.len(), frame_deadline, audio).await?;
        if let Err(e) = session.send_raw_datagram(slice) {
            return Err(classify_send_error(session, &e));
        }
    }
    let deferred_parity_repeat = !deferred_parity.is_empty()
        && deferred_parity.len() <= 2
        && max_dgram <= TAILSCALE_SAFE_MAX_DGRAM
        && target_bitrate_kbps.is_some_and(|k| k >= FAST_WAN_BURST_FEC_THRESHOLD_KBPS);
    let deferred_parity_repeat_bytes = if deferred_parity_repeat {
        deferred_parity.iter().fold(0u32, |acc, s| {
            acc.saturating_add(s.len().min(u32::MAX as usize) as u32)
        })
    } else {
        0
    };
    Ok(SlicedSendReport {
        slice_count,
        wire_with_fec_bytes,
        deferred_parity,
        deferred_parity_repeat,
        deferred_parity_repeat_bytes,
    })
}

/// Best-effort flush of deferred parity slices from the preceding 1- to 4-slice P-frame.
///
/// Intended to run right before the next frame's first slice or after
/// [`DEFERRED_PARITY_IDLE_FLUSH`] if the stream goes idle. Uses a short bounded wait and ignores
/// transient send failures so deferred parity never stalls live video. Returns the exact number
/// of datagrams and bytes handed to `session`.
pub async fn flush_deferred_parity<S: TransportSession>(
    session: &S,
    slices: Vec<Bytes>,
) -> FlushStats {
    flush_deferred_parity_with_audio(session, slices, None).await
}

pub(crate) async fn flush_deferred_parity_with_audio<S: TransportSession>(
    session: &S,
    slices: Vec<Bytes>,
    audio: Option<&crate::audio::AudioGrant>,
) -> FlushStats {
    let mut stats = FlushStats::default();
    if slices.is_empty() || session.is_closed() {
        return stats;
    }
    let deadline = Instant::now() + DEFERRED_PARITY_FLUSH_BUDGET;
    for slice in slices {
        let len = slice.len().min(u32::MAX as usize) as u32;
        if wait_for_slice_space(session, slice.len(), deadline, audio)
            .await
            .is_err()
        {
            break;
        }
        if session.send_raw_datagram(slice).is_err() {
            break;
        }
        stats.slices_sent = stats.slices_sent.saturating_add(1);
        stats.bytes_sent = stats.bytes_sent.saturating_add(len);
    }
    stats
}

struct PacerState {
    next_id: u64,
    waiters: std::collections::BTreeMap<(Instant, u64), tokio::sync::oneshot::Sender<()>>,
}

struct DedicatedPacer {
    state: std::sync::Mutex<PacerState>,
    cv: std::sync::Condvar,
}

impl DedicatedPacer {
    fn global() -> &'static std::sync::Arc<Self> {
        static PACER: std::sync::OnceLock<std::sync::Arc<DedicatedPacer>> =
            std::sync::OnceLock::new();
        PACER.get_or_init(|| {
            let pacer = std::sync::Arc::new(DedicatedPacer {
                state: std::sync::Mutex::new(PacerState {
                    next_id: 0,
                    waiters: std::collections::BTreeMap::new(),
                }),
                cv: std::sync::Condvar::new(),
            });
            let worker = std::sync::Arc::clone(&pacer);
            std::thread::Builder::new()
                .name("plugged-in-wan-pacer".into())
                .spawn(move || {
                    let mut due: Vec<tokio::sync::oneshot::Sender<()>> = Vec::new();
                    let mut guard = worker
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    loop {
                        let now = Instant::now();
                        while let Some((&(deadline, _), _)) = guard.waiters.first_key_value() {
                            if deadline <= now {
                                if let Some((_, tx)) = guard.waiters.pop_first() {
                                    due.push(tx);
                                }
                            } else {
                                break;
                            }
                        }
                        if !due.is_empty() {
                            drop(guard);
                            for tx in due.drain(..) {
                                let _ = tx.send(());
                            }
                            guard = worker
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            continue;
                        }
                        match guard.waiters.first_key_value() {
                            Some((&(deadline, _), _)) => {
                                let wait = deadline.saturating_duration_since(Instant::now());
                                if !wait.is_zero() {
                                    let (g, _) = worker
                                        .cv
                                        .wait_timeout(guard, wait)
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    guard = g;
                                }
                            }
                            None => {
                                guard = worker
                                    .cv
                                    .wait(guard)
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                            }
                        }
                    }
                })
                .expect("spawn plugged-in-wan-pacer thread");
            pacer
        })
    }

    async fn sleep(dur: Duration) {
        let pacer = Self::global();
        let deadline = Instant::now() + dur;
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut guard = pacer
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let id = guard.next_id;
            guard.next_id = id.wrapping_add(1);
            let notify = guard
                .waiters
                .first_key_value()
                .is_none_or(|(&(earliest, _), _)| deadline < earliest);
            guard.waiters.insert((deadline, id), tx);
            if notify {
                pacer.cv.notify_one();
            }
        }
        let _ = rx.await;
    }
}

async fn pace_sleep(dur: Duration, deadline_budget: Duration) {
    let wait = dur.min(deadline_budget);
    if wait.is_zero() {
        return;
    }
    // Single reusable dedicated pacing worker using OS `Condvar::wait_timeout` off Tokio's
    // 1 ms timer wheel with zero per-burst blocking-pool task allocations.
    DedicatedPacer::sleep(wait).await;
}

async fn wait_for_slice_space<S: TransportSession>(
    session: &S,
    len: usize,
    frame_deadline: Instant,
    audio: Option<&crate::audio::AudioGrant>,
) -> Result<(), FrameSendError> {
    let needed = len + SEND_BUFFER_HEADROOM;
    let mut yields = 0u8;
    let mut last_space = session.datagram_send_buffer_space();
    loop {
        if session.is_closed() {
            return Err(FrameSendError::Disconnected);
        }
        let now = Instant::now();
        if now >= frame_deadline {
            return Err(FrameSendError::Backpressure);
        }
        if let Some(grant) = audio {
            grant.drain(session);
        }
        let space = session.datagram_send_buffer_space();
        if space >= needed {
            return Ok(());
        }
        // When the QUIC driver task is actively draining the send buffer (available space grew),
        // yield immediately instead of hitting Tokio's 1 ms timer wheel on every slice.
        if space > last_space {
            last_space = space;
            yields = 0;
            tokio::task::yield_now().await;
            continue;
        }
        last_space = space;
        if yields < 4 {
            yields += 1;
            tokio::task::yield_now().await;
        } else {
            let remaining = frame_deadline.saturating_duration_since(now);
            tokio::time::sleep(Duration::from_millis(1).min(remaining)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::{FrameReassembler, VideoCodec};
    use plugged_in_transport::{ConnectionFailure, DatagramSendFailure, NetProfile, SimSession};

    fn test_frame(frame_id: u32, payload_len: usize, is_keyframe: bool) -> EncodedFrame {
        EncodedFrame {
            frame_id,
            capture_seq: u64::from(frame_id),
            capture_ts_us: 1_000 + u64::from(frame_id) * 16_666,
            source_pts_us: 0,
            encode_done_us: 0,
            last_injected_input_seq: 0,
            send_ts_us: 0,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width: 1920,
            height: 1080,
            codec: VideoCodec::Hevc,
            is_keyframe,
            param_sets: None,
            hvcc_payload: (0..payload_len)
                .map(|i| ((i.wrapping_mul(37)) ^ frame_id as usize) as u8)
                .collect(),
        }
    }

    #[tokio::test]
    async fn stalled_video_still_services_fresh_audio_in_reserved_space() {
        use crate::audio::{AudioPlayback, AudioSink, AudioSource};
        use plugged_in_media::audio::{Codec, Track};
        use std::{num::NonZeroU64, sync::Arc};
        struct Null;
        impl AudioSink for Null {
            fn packet(&self, _: &[u8]) {}
            fn mute(&self, _: bool) {}
            fn stop(&self) {}
        }
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 42);
        let track = Track {
            generation: NonZeroU64::MIN,
            codec: Codec::Opus,
        };
        let (source, grant) = AudioSource::grant(track);
        let mut viewer = AudioPlayback::new(track, Arc::new(Null));
        viewer.tick(&rx, Instant::now());
        let next = |session: SimSession| async move {
            tokio::time::timeout(Duration::from_secs(1), session.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap()
        };
        grant.reader()(&next(tx.clone()).await);
        tx.set_datagram_send_buffer_space(SEND_BUFFER_HEADROOM);
        let deadline = Instant::now() + Duration::from_secs(1);
        let audio = async {
            tokio::task::yield_now().await;
            let packet = track.packet(0, &[7]).unwrap();
            assert!(source.submit(packet.clone(), Instant::now()));
            assert_eq!(next(rx).await, packet);
            tx.set_datagram_send_buffer_space(8192);
        };
        let (result, ()) = tokio::join!(
            wait_for_slice_space(&tx, 1200, deadline, Some(&grant)),
            audio
        );
        assert!(result.is_ok());
        assert_eq!(source.stats().sent, 1);
    }

    #[tokio::test]
    async fn queued_slice_cannot_restart_an_expired_frame_budget() {
        let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 42);
        tx.set_datagram_send_buffer_space(8192);
        let deadline = Instant::now() + SLICE_BACKPRESSURE_WAIT;
        assert_eq!(
            wait_for_slice_space(&tx, 1200, deadline, None).await,
            Ok(())
        );
        // Even a ready buffer cannot rescue the next slice once the budget is spent.
        assert_eq!(
            wait_for_slice_space(&tx, 1200, deadline - SLICE_BACKPRESSURE_WAIT, None).await,
            Err(FrameSendError::Backpressure)
        );
    }

    #[tokio::test]
    async fn transient_limits_do_not_close_a_live_leg() {
        let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 43);
        let limit = TransportError::Connection(ConnectionFailure::new("relay rate-limited", false));
        for err in [
            &limit,
            &TransportError::Datagram(DatagramSendFailure::new("RateLimited")),
            &TransportError::Io(std::io::ErrorKind::WouldBlock.into()),
        ] {
            assert_eq!(classify_send_error(&tx, err), FrameSendError::Backpressure);
        }
        assert_eq!(
            classify_send_error(
                &tx,
                &TransportError::Connection(ConnectionFailure::new("lost", true))
            ),
            FrameSendError::Disconnected
        );
        tx.close();
        assert_eq!(
            classify_send_error(&tx, &limit),
            FrameSendError::Disconnected
        );
    }

    #[tokio::test]
    async fn deferred_parity_recovers_single_slice_frame() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 77);
        let mut reasm = FrameReassembler::default();

        // Anchor keyframe (frame 1): keyframes never defer parity.
        let f1 = test_frame(1, 400, true);
        let rep1 = send_encoded_frame_sliced(&tx, &f1, 1200, 16, false)
            .await
            .expect("anchor IDR sends");
        assert!(
            rep1.deferred_parity.is_empty(),
            "keyframes must emit parity immediately"
        );
        let mut got1 = None;
        while let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(10), rx.recv_raw_datagram()).await
        {
            if let Some(ef) = reasm.push_datagram_bytes(d).unwrap() {
                got1 = Some(ef);
            }
        }
        assert_eq!(got1.expect("anchor frame 1 completes").frame_id, 1);
        assert!(!reasm.needs_keyframe());

        // Frame 2: 1-slice P-frame with FEC enabled -> data sent now, 1 parity slice deferred.
        let f2 = test_frame(2, 700, false);
        let rep2 = send_encoded_frame_sliced(&tx, &f2, 1200, 16, false)
            .await
            .expect("1-slice P-frame sends");
        assert_eq!(rep2.deferred_parity.len(), 1);
        assert_eq!(rep2.slice_count, 2);

        // Drop the lone data slice of frame 2 (simulating a Wi-Fi burst loss) and confirm the
        // parity slice was NOT sent adjacent to it.
        let dropped_data = tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
            .await
            .expect("data slice arrived")
            .expect("recv ok");
        let dropped_hdr = VideoSliceHeader::decode(&dropped_data).unwrap();
        assert_eq!(dropped_hdr.frame_id, 2);
        assert!(!dropped_hdr.is_parity());
        assert!(
            tokio::time::timeout(Duration::from_millis(5), rx.recv_raw_datagram())
                .await
                .is_err(),
            "deferred parity must not arrive adjacent to data slice"
        );

        // Flush deferred parity right before frame 3's first slice.
        flush_deferred_parity(&tx, rep2.deferred_parity).await;
        let f3 = test_frame(3, 700, false);
        let rep3 = send_encoded_frame_sliced(&tx, &f3, 1200, 16, false)
            .await
            .expect("frame 3 sends");
        assert_eq!(rep3.deferred_parity.len(), 1);

        let mut decoded = Vec::new();
        while let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram()).await
        {
            if let Some(ef) = reasm.push_datagram_bytes(d).unwrap() {
                decoded.push(ef);
            }
        }
        assert_eq!(
            decoded.len(),
            2,
            "both frame 2 (recovered) and frame 3 decode"
        );
        assert_eq!(decoded[0].frame_id, 2);
        assert_eq!(decoded[0].hvcc_payload, f2.hvcc_payload);
        assert_eq!(decoded[1].frame_id, 3);
        assert_eq!(decoded[1].hvcc_payload, f3.hvcc_payload);
        assert_eq!(reasm.stats().frames_fec_recovered, 1);
        assert!(!reasm.needs_keyframe());

        // 2-slice P-frame defers both parity slices; clean LAN (group=0) defers nothing.
        let f4 = test_frame(4, 1500, false);
        let rep4 = send_encoded_frame_sliced(&tx, &f4, 1200, 16, false)
            .await
            .expect("2-slice P-frame sends");
        assert_eq!(rep4.deferred_parity.len(), 2);

        let rep_lan = send_encoded_frame_sliced(&tx, &f4, 1200, 0, false)
            .await
            .expect("LAN frame sends");
        assert!(rep_lan.deferred_parity.is_empty());
    }

    #[tokio::test]
    async fn keyframe_not_shed_inside_extended_budget() {
        let idr_250kb = test_frame(1, 250 * 1024, true);
        let p_frame = test_frame(2, 12 * 1024, false);

        // Verify adaptive keyframe budget formula vs 75 ms normal P-frame budget.
        assert_eq!(
            frame_send_budget(&p_frame, Some(20_000)),
            Duration::from_millis(75)
        );
        let idr_budget = frame_send_budget(&idr_250kb, Some(20_000));
        assert!(
            idr_budget >= Duration::from_millis(200) && idr_budget <= Duration::from_millis(250),
            "250 KB IDR at 20 Mbps should get ~204.8 ms budget, got {idr_budget:?}"
        );
        assert_eq!(
            frame_send_budget(&idr_250kb, None),
            Duration::from_millis(250)
        );
        assert_eq!(
            frame_send_budget(&test_frame(3, 500 * 1024, true), Some(10_000)),
            Duration::from_millis(250)
        );
        assert_eq!(
            frame_send_budget(&test_frame(4, 4 * 1024, true), Some(20_000)),
            Duration::from_millis(75)
        );

        let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 78);

        // 250 KB keyframe survives a 135 ms slow-drain stall (> 75 ms P-frame cap, < ~205 ms IDR cap).
        tx.set_datagram_send_buffer_space(0);
        let tx_unblock = tx.clone();
        let unblock_idr = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(135)).await;
            tx_unblock.set_datagram_send_buffer_space(512 * 1024);
        });
        let idr_report =
            send_encoded_frame_sliced_with_bitrate(&tx, &idr_250kb, 1200, 16, false, Some(20_000))
                .await
                .expect("250 KB keyframe must complete within extended budget");
        unblock_idr.await.unwrap();
        assert!(idr_report.slice_count > 200);
        assert!(idr_report.deferred_parity.is_empty());

        // Normal P-frame under a 140 ms stall still sheds promptly at 75 ms.
        tx.set_datagram_send_buffer_space(0);
        let tx_unblock_p = tx.clone();
        let unblock_p = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(140)).await;
            tx_unblock_p.set_datagram_send_buffer_space(512 * 1024);
        });
        let started = Instant::now();
        let err =
            send_encoded_frame_sliced_with_bitrate(&tx, &p_frame, 1200, 16, false, Some(20_000))
                .await
                .expect_err("P-frame must shed at 75 ms");
        assert_eq!(err, FrameSendError::Backpressure);
        assert!(
            started.elapsed() < Duration::from_millis(130),
            "P-frame should shed near 75 ms, elapsed {:?}",
            started.elapsed()
        );
        unblock_p.await.unwrap();
    }

    #[test]
    fn giant_pframe_budget_scales_adaptively_above_threshold() {
        let normal_p = test_frame(1, 12 * 1024, false);
        assert_eq!(
            frame_send_budget(&normal_p, Some(35_000)),
            Duration::from_millis(75)
        );
        assert_eq!(
            frame_send_budget(&normal_p, None),
            Duration::from_millis(75)
        );
        assert_eq!(
            frame_send_budget(&normal_p, Some(1_000)),
            Duration::from_millis(100)
        );

        // Threshold boundary: 128 KiB - 1 stays at the normal 75 ms P-frame budget, while 128 KiB
        // enters the adaptive giant scene-cut P-frame path.
        let below_threshold = test_frame(2, GIANT_PFRAME_THRESHOLD_BYTES - 1, false);
        let at_threshold = test_frame(3, GIANT_PFRAME_THRESHOLD_BYTES, false);
        assert_eq!(
            frame_send_budget(&below_threshold, Some(20_000)),
            Duration::from_millis(75)
        );
        assert_eq!(
            frame_send_budget(&below_threshold, None),
            Duration::from_millis(75)
        );
        let at_threshold_budget = frame_send_budget(&at_threshold, Some(20_000));
        assert!(
            (Duration::from_millis(100)..=Duration::from_millis(110))
                .contains(&at_threshold_budget),
            "128 KiB P-frame at 20 Mbps should get ~104.9 ms adaptive budget, got {at_threshold_budget:?}"
        );
        assert_eq!(
            frame_send_budget(&at_threshold, None),
            Duration::from_millis(150)
        );
        // At 35 Mbps, 128 KiB computes ~59.9 ms -> clamped up to the 75 ms floor.
        assert_eq!(
            frame_send_budget(&at_threshold, Some(35_000)),
            Duration::from_millis(75)
        );

        // Mid-range giant P-frame (300 KiB at 35 Mbps -> ~140.4 ms, strictly below 150 ms cap).
        let foliage_300kb = test_frame(4, 300 * 1024, false);
        let foliage_300_budget = frame_send_budget(&foliage_300kb, Some(35_000));
        assert!(
            (Duration::from_millis(138)..=Duration::from_millis(143)).contains(&foliage_300_budget),
            "300 KiB giant P-frame at 35 Mbps should get ~140.4 ms, got {foliage_300_budget:?}"
        );

        // Giant foliage shock P-frame (600 KiB): capped at 150 ms at 35 Mbps or None, and 200 ms
        // on Near-3G (< 2 Mbps).
        let foliage_600kb = test_frame(5, 600 * 1024, false);
        assert_eq!(
            frame_send_budget(&foliage_600kb, Some(35_000)),
            Duration::from_millis(150)
        );
        assert_eq!(
            frame_send_budget(&foliage_600kb, None),
            Duration::from_millis(150)
        );
        assert_eq!(
            frame_send_budget(&foliage_600kb, Some(1_000)),
            Duration::from_millis(200)
        );
    }

    #[test]
    fn near_3g_budgets_and_wan_micro_pacing_bounds() {
        let p_frame = test_frame(1, 12 * 1024, false);
        let idr_40kb = test_frame(2, 40 * 1024, true);

        // Near-3G (< 2 Mbps): P-frame gets 100 ms, normal >= 2 Mbps gets 75 ms, IDR scales down to
        // 750 kbps up to 450 ms.
        assert_eq!(
            frame_send_budget(&p_frame, Some(1_000)),
            Duration::from_millis(100)
        );
        assert_eq!(
            frame_send_budget(&p_frame, Some(2_000)),
            Duration::from_millis(75)
        );
        assert_eq!(
            frame_send_budget(&idr_40kb, Some(1_000)),
            Duration::from_millis(450)
        );
        let idr_20kb_750 = frame_send_budget(&test_frame(3, 20 * 1024, true), Some(750));
        assert!(
            idr_20kb_750 >= Duration::from_millis(430)
                && idr_20kb_750 <= Duration::from_millis(450),
            "20 KB IDR at 750 kbps should be ~437 ms, got {idr_20kb_750:?}"
        );

        // Small Direct LAN frames (<= 20 slices) stay inline with zero pacing delay, while
        // large Direct LAN frames (>= 21 slices) get bounded burst pacing (<= 2.5 ms).
        assert!(compute_tx_pacing_plan(1452, 12, 0, Some(35_000)).is_none());
        assert!(compute_tx_pacing_plan(1452, 20, 0, Some(35_000)).is_none());
        assert!(compute_tx_pacing_plan(1200, 20, 4, Some(10_000)).is_none());
        let (lan_burst_48, lan_cap_48) = compute_tx_pacing_plan(1452, 48, 0, Some(35_000))
            .expect("large LAN 48-slice frame gets light burst pacing");
        assert_eq!(lan_burst_48, 12);
        assert_eq!(lan_cap_48, Duration::from_micros(2_500));
        let (lan_burst_150, lan_cap_150) = compute_tx_pacing_plan(1452, 150, 0, Some(35_000))
            .expect("large LAN 150-slice IDR gets bounded burst pacing");
        assert_eq!(lan_burst_150, 25);
        assert_eq!(lan_cap_150, Duration::from_micros(2_500));
        assert!(150usize.div_ceil(lan_burst_150) - 1 <= 5);
        assert!(compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 6, 2, Some(10_000)).is_none());
        assert!(compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 8, 2, Some(10_000)).is_none());
        assert!(compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 8, 4, Some(100_000)).is_none());

        // Tier 0 (9..=12 slices -> 1.0 ms cap): 4-slice bursts matched to K=4 parity groups
        // even at 100 Mbps, while low-FEC 4G frames (2 parity) shrink to cap_floor (3..=4).
        for kbps in [10_000u32, 100_000] {
            for total in [9usize, 10, 12] {
                let (burst, cap) =
                    compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, total, 4, Some(kbps))
                        .expect("WAN 9..=12-slice frame paces");
                assert_eq!(burst, 4);
                assert_eq!(cap, Duration::from_millis(1));
            }
        }
        let (burst_4g_small, cap_4g_small) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 9, 2, Some(5_000))
                .expect("4G 7+2 slice frame paces under 1.0 ms cap");
        assert_eq!(burst_4g_small, 3);
        assert_eq!(cap_4g_small, Duration::from_millis(1));
        assert_eq!(9usize.div_ceil(burst_4g_small) - 1, 2);

        // Tier 1 (13..=35 slices -> 2.0 ms cap): actual parity count `fec_slices` clamps the
        // burst size even at 100 Mbps, while `cap_floor` wins when `fec_slices` is too small
        // to stay inside the 2.0 ms cap (e.g. 5 Mbps 4G frame with 11 data + 2 parity = 13).
        for kbps in [10_000u32, 100_000] {
            for total in [13usize, 16, 20] {
                let (burst, cap) =
                    compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, total, 4, Some(kbps))
                        .expect("WAN 13..=20-slice frame paces");
                assert_eq!(burst, 4);
                assert_eq!(cap, Duration::from_millis(2));
            }
        }
        let (burst_4g, cap_4g) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 13, 2, Some(5_000))
                .expect("4G 11+2 slice frame paces under cap precedence");
        assert_eq!(burst_4g, 3);
        assert_eq!(cap_4g, Duration::from_millis(2));
        assert_eq!(13usize.div_ceil(burst_4g) - 1, 4);

        let (burst_24, cap_24) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 24, 6, Some(100_000))
                .expect("WAN 24-slice frame matches fec=6 even at 100 Mbps");
        assert_eq!(burst_24, 6);
        assert_eq!(cap_24, Duration::from_millis(2));

        let (burst_32, cap_32) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 32, 7, Some(30_000))
                .expect("WAN 32-slice frame matches fec=7");
        assert_eq!(burst_32, 7);
        assert_eq!(cap_32, Duration::from_millis(2));

        // Tier 2 (36..=64 slices -> 2.5 ms cap for both P-frames and keyframes):
        // At 100 Mbps, 32 data + 8 parity = 40 total stays clamped to 8 <= fec_slices (8),
        // while without FEC (`fec_slices = 0`) 100 Mbps scales adaptively up to 12.
        let (burst_40_fec, cap_40_fec) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 40, 8, Some(100_000))
                .expect("WAN 40-slice 100 Mbps frame with fec=8 clamps burst to 8");
        assert_eq!(burst_40_fec, 8);
        assert_eq!(cap_40_fec, Duration::from_micros(2_500));

        let (burst_40_nofec_lo, cap_40_lo) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 40, 0, Some(10_000))
                .expect("WAN 40-slice 10 Mbps no-FEC frame paces");
        assert_eq!(burst_40_nofec_lo, 8);
        assert_eq!(cap_40_lo, Duration::from_micros(2_500));

        let (burst_40_nofec_mid, cap_40_mid) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 40, 0, Some(60_000))
                .expect("WAN 40-slice 60 Mbps no-FEC frame paces");
        assert!(
            burst_40_nofec_mid > 8 && burst_40_nofec_mid < 12,
            "60 Mbps without FEC should scale base burst smoothly between 8 and 12, got {burst_40_nofec_mid}"
        );
        assert_eq!(cap_40_mid, Duration::from_micros(2_500));

        let (burst_40_nofec_hi, cap_40_hi) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 40, 0, Some(100_000))
                .expect("WAN 40-slice 100 Mbps no-FEC frame paces");
        assert_eq!(burst_40_nofec_hi, 12);
        assert_eq!(40usize.div_ceil(burst_40_nofec_hi) - 1, 3);
        assert_eq!(cap_40_hi, Duration::from_micros(2_500));

        // 64-slice frame (including a 64-slice IDR at 30 Mbps) strictly honors the 2.5 ms cap
        // (5 gaps = 2.5 ms, burst = 11 <= 13 parity slices).
        let (burst_64, cap_64) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 64, 13, Some(30_000))
                .expect("WAN 64-slice 30 Mbps frame paces within 2.5 ms cap");
        assert_eq!(burst_64, 11);
        assert_eq!(cap_64, Duration::from_micros(2_500));
        assert_eq!(64usize.div_ceil(burst_64) - 1, 5);

        // Tier 3 (65..=192 slices -> 4.0 ms cap, up to 8 gaps).
        let (burst_72, cap_72) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 72, 15, Some(30_000))
                .expect("WAN 72-slice 30 Mbps frame paces");
        assert_eq!(burst_72, 8);
        assert_eq!(cap_72, Duration::from_millis(4));

        let (burst_100, cap_100) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 100, 20, Some(150_000))
                .expect("WAN 100-slice 150 Mbps frame paces");
        assert_eq!(burst_100, 12);
        assert_eq!(cap_100, Duration::from_millis(4));

        // Giant frame protection (> 192 slices, e.g. 747-slice scene-cut): 10 ms cap (20 gaps)
        // keeps bursts <= 40 slices instead of blasting 249 slices back-to-back.
        let (burst_giant, cap_giant) =
            compute_tx_pacing_plan(TAILSCALE_SAFE_MAX_DGRAM, 747, 83, Some(10_000))
                .expect("WAN 747-slice giant frame paces");
        assert_eq!(burst_giant, 36);
        assert!(burst_giant <= 40);
        assert_eq!(cap_giant, Duration::from_millis(10));
    }

    #[tokio::test]
    async fn near_3g_fec_stays_under_link_capacity_at_750kbps_20fps() {
        for strided_fec in [false, true] {
            let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 80);
            let mut total_wire_bytes: u64 = 0;
            for frame_id in 1..=20u32 {
                let frame = test_frame(frame_id, 4_688, false);
                let rep = send_scheduled(
                    &tx,
                    &frame,
                    TAILSCALE_SAFE_MAX_DGRAM,
                    4,
                    false,
                    strided_fec,
                    Some(750),
                    None,
                )
                .await
                .expect("Near-3G 750 kbps P-frame sends");
                assert_eq!(
                    rep.slice_count, 6,
                    "5-slice 3G frame must emit exactly 1 parity slice (strided={strided_fec})"
                );
                total_wire_bytes += u64::from(rep.wire_with_fec_bytes);
            }
            // 20 frames = 1 second at 20 fps; actual wire throughput must stay < 1.15 Mbps
            // (strictly below the 1.2 Mbps Near-3G link bottleneck).
            let wire_bps = total_wire_bytes * 8;
            assert!(
                wire_bps < 1_150_000,
                "Near-3G 750 kbps @ 20 fps wire rate with FEC must stay < 1.15 Mbps, got {wire_bps} bps (strided={strided_fec})"
            );
        }
    }

    #[tokio::test]
    async fn wan_timer_aligned_burst_pacing_spaces_24_slice_frame() {
        use plugged_in_protocol::{ControlMessage, InputEvent, NetworkPath};
        use plugged_in_transport::{BulkTransferStats, PerPathBulkYielder, TransportStats};
        use std::net::SocketAddr;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct RecordingSession {
            inner: SimSession,
            send_times: Arc<Mutex<Vec<Instant>>>,
            oversleep_on_slice: Option<(usize, Duration)>,
        }

        impl TransportSession for RecordingSession {
            fn remote_addr(&self) -> SocketAddr {
                self.inner.remote_addr()
            }
            fn rtt(&self) -> Duration {
                self.inner.rtt()
            }
            fn max_datagram_size(&self) -> Option<usize> {
                Some(TAILSCALE_SAFE_MAX_DGRAM)
            }
            fn datagram_send_buffer_space(&self) -> usize {
                self.inner.datagram_send_buffer_space()
            }
            fn stats(&self) -> TransportStats {
                self.inner.stats()
            }
            fn network_path(&self) -> NetworkPath {
                self.inner.network_path()
            }
            fn send_raw_datagram(&self, payload: Bytes) -> Result<(), TransportError> {
                let idx = {
                    let mut times = self.send_times.lock().unwrap();
                    let idx = times.len();
                    times.push(Instant::now());
                    idx
                };
                let res = self.inner.send_raw_datagram(payload);
                if let Some((target_idx, delay)) = self.oversleep_on_slice
                    && idx == target_idx
                {
                    std::thread::sleep(delay);
                }
                res
            }
            fn recv_raw_datagram(
                &self,
            ) -> impl std::future::Future<Output = Result<Bytes, TransportError>> + Send
            {
                self.inner.recv_raw_datagram()
            }
            fn send_input_datagram(&self, event: &InputEvent) -> Result<(), TransportError> {
                self.inner.send_input_datagram(event)
            }
            fn recv_input_datagram(
                &self,
            ) -> impl std::future::Future<Output = Result<InputEvent, TransportError>> + Send
            {
                self.inner.recv_input_datagram()
            }
            fn send_control<'a>(
                &'a self,
                msg: &'a ControlMessage,
            ) -> impl std::future::Future<Output = Result<(), TransportError>> + Send + 'a
            {
                self.inner.send_control(msg)
            }
            fn recv_control(
                &self,
            ) -> impl std::future::Future<Output = Result<ControlMessage, TransportError>> + Send
            {
                self.inner.recv_control()
            }
            fn send_clipboard_bulk<'a>(
                &'a self,
                offer_id: u64,
                mime_type: &'a str,
                data: &'a [u8],
            ) -> impl std::future::Future<Output = Result<(), TransportError>> + Send + 'a
            {
                self.inner.send_clipboard_bulk(offer_id, mime_type, data)
            }
            fn send_clipboard_bulk_paced<'a>(
                &'a self,
                offer_id: u64,
                mime_type: &'a str,
                data: &'a [u8],
                yielder: &'a mut PerPathBulkYielder,
            ) -> impl std::future::Future<Output = Result<BulkTransferStats, TransportError>> + Send + 'a
            {
                self.inner
                    .send_clipboard_bulk_paced(offer_id, mime_type, data, yielder)
            }
            fn recv_clipboard_bulk(
                &self,
            ) -> impl std::future::Future<Output = Result<(u64, String, Vec<u8>), TransportError>> + Send
            {
                self.inner.recv_clipboard_bulk()
            }
            fn close(&self) {
                self.inner.close();
            }
            fn closed(&self) -> impl std::future::Future<Output = ()> + Send {
                self.inner.closed()
            }
            fn is_closed(&self) -> bool {
                self.inner.is_closed()
            }
        }

        for (label, oversleep_on_slice) in [
            ("normal", None),
            (
                "with_5ms_oversleep",
                Some((3usize, Duration::from_millis(5))),
            ),
        ] {
            let (tx_inner, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 81);
            let send_times = Arc::new(Mutex::new(Vec::new()));
            let rec = RecordingSession {
                inner: tx_inner,
                send_times: Arc::clone(&send_times),
                oversleep_on_slice,
            };
            let max_payload = (TAILSCALE_SAFE_MAX_DGRAM - 16) - VIDEO_SLICE_HDR_LEN;
            let frame_24_slices = test_frame(1, 24 * max_payload, false);

            let started = Instant::now();
            let rep = send_scheduled(
                &rec,
                &frame_24_slices,
                TAILSCALE_SAFE_MAX_DGRAM,
                0,
                false,
                false,
                Some(10_000),
                None,
            )
            .await
            .expect("24-slice WAN P-frame sends");
            let total_elapsed = started.elapsed();

            let times = send_times.lock().unwrap();
            assert_eq!(rep.slice_count, 24);
            assert_eq!(times.len(), 24);

            // Both burst boundaries (8, 16) for a 24-slice no-FEC frame at 10 Mbps must enforce
            // >= 500 us spacing even after an earlier timer oversleep exceeds the nominal 1.0 ms spread.
            for boundary in [8usize, 16] {
                let gap = times[boundary].saturating_duration_since(times[boundary - 1]);
                assert!(
                    gap >= TX_PACING_QUANTUM,
                    "{label}: burst boundary {boundary} must space by >= 500 us without catch-up clumping, got {gap:?}"
                );
            }
            let max_elapsed = if oversleep_on_slice.is_none() {
                Duration::from_millis(20)
            } else {
                Duration::from_millis(45)
            };
            assert!(
                total_elapsed < max_elapsed,
                "{label}: 24-slice WAN P-frame must remain bounded (< {max_elapsed:?}), elapsed {total_elapsed:?}"
            );
        }

        // Also verify a 40-slice WAN P-frame at 100 Mbps spaces across 3 gaps (boundaries 12, 24, 36).
        let (tx_inner, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 82);
        let send_times = Arc::new(Mutex::new(Vec::new()));
        let rec = RecordingSession {
            inner: tx_inner,
            send_times: Arc::clone(&send_times),
            oversleep_on_slice: None,
        };
        let max_payload = (TAILSCALE_SAFE_MAX_DGRAM - 16) - VIDEO_SLICE_HDR_LEN;
        let frame_40_slices = test_frame(2, 40 * max_payload, false);
        let started = Instant::now();
        let rep = send_scheduled(
            &rec,
            &frame_40_slices,
            TAILSCALE_SAFE_MAX_DGRAM,
            0,
            false,
            false,
            Some(100_000),
            None,
        )
        .await
        .expect("40-slice WAN P-frame sends");
        let total_elapsed = started.elapsed();
        let times = send_times.lock().unwrap();
        assert_eq!(rep.slice_count, 40);
        assert_eq!(times.len(), 40);
        for boundary in [12usize, 24, 36] {
            let gap = times[boundary].saturating_duration_since(times[boundary - 1]);
            assert!(
                gap >= TX_PACING_QUANTUM,
                "40-slice WAN P-frame boundary {boundary} must space by >= 500 us, got {gap:?}"
            );
        }
        assert!(
            total_elapsed < Duration::from_millis(20),
            "40-slice WAN P-frame must finish promptly, elapsed {total_elapsed:?}"
        );
    }

    #[tokio::test]
    async fn strided_and_legacy_min_four_groups_and_large_frame_cap() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 79);
        // 40-slice frame (> 32 slices) with fec_group_size=16 must cap effective group <= 8.
        let big_p = test_frame(1, 45_000, false);
        let rep = send_scheduled(
            &tx,
            &big_p,
            TAILSCALE_SAFE_MAX_DGRAM,
            16,
            false,
            true,
            Some(20_000),
            None,
        )
        .await
        .expect("strided big frame sends");
        let first = tokio::time::timeout(Duration::from_millis(50), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let h = VideoSliceHeader::decode(&first).unwrap();
        assert_ne!(h.flags & plugged_in_media::FLAG_FEC_STRIDED, 0);
        assert!(h.data_slices > 32);
        assert!(
            usize::from(h.fec_slices) >= usize::from(h.data_slices).div_ceil(8),
            "large WAN frame (>32 slices) must cap fec_group_size <= 8: data={} fec={}",
            h.data_slices,
            h.fec_slices
        );
        assert_eq!(
            usize::from(rep.slice_count),
            usize::from(h.data_slices) + usize::from(h.fec_slices)
        );
    }

    #[test]
    fn pace_sleep_bounds_wait_when_blocking_pool_is_saturated() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .expect("single-blocking-thread runtime");
        rt.block_on(async {
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_millis(500));
            });
            entered_rx.await.expect("blocker acquired sole blocking thread");

            let started = Instant::now();
            pace_sleep(Duration::from_micros(500), Duration::from_millis(15)).await;
            let elapsed = started.elapsed();
            assert!(
                elapsed >= Duration::from_micros(400) && elapsed < Duration::from_millis(120),
                "pace_sleep must honour target duration and stay bounded when blocking pool is saturated, elapsed={elapsed:?}"
            );

            let _ = release_tx.send(());
            blocker.await.expect("blocker finishes cleanly");
        });
    }

    #[test]
    fn a_stuck_viewer_gets_only_a_keyframe_a_second_until_it_resumes() {
        use StuckViewerVerdict::{Resume, Send};
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut viewer = StuckViewer::default();
        assert_eq!(viewer.judge(false, false, at(0)), Send);

        // 60 fps to a viewer that keeps asking, with a keyframe every 300 ms, for 30 s.
        let mut sent = [0_u32; 31];
        let mut keyframes = 0;
        for frame in 0..1_800_u64 {
            let ms = frame * 1_000 / 60;
            let is_keyframe = frame.is_multiple_of(18);
            if viewer.judge(true, is_keyframe, at(ms)) == Send {
                sent[(ms / 1_000) as usize] += 1;
                if is_keyframe {
                    keyframes += 1;
                    viewer.on_keyframe_sent(at(ms));
                }
            }
        }
        assert_eq!(sent[0], 60, "ordinary loss changes nothing");
        assert!(sent[3..30].iter().all(|&n| n <= 1), "{sent:?}");
        assert!(
            keyframes >= 25,
            "it is still offered a way back: {keyframes}"
        );

        // It took one up: the next dependent frame would refer to frames it never got.
        assert_eq!(viewer.judge(false, false, at(30_050)), Resume);
        assert_eq!(viewer.judge(false, true, at(30_080)), Send);
        assert_eq!(viewer.judge(false, false, at(30_096)), Send);
    }

    #[test]
    fn a_lossy_link_that_recovers_is_never_taken_for_a_stuck_viewer() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut viewer = StuckViewer::default();
        // Loss every second, each repaired by one keyframe 400 ms later.
        for second in 0..20_u64 {
            for frame in 0..60_u64 {
                let ms = second * 1_000 + frame * 1_000 / 60;
                let pending = frame < 24;
                let is_keyframe = frame == 6;
                assert_eq!(
                    viewer.judge(pending, is_keyframe, at(ms)),
                    StuckViewerVerdict::Send
                );
                if is_keyframe {
                    viewer.on_keyframe_sent(at(ms));
                }
            }
        }
    }

    #[test]
    fn host_recovery_suppressor_sheds_pframes_until_idr_or_deadline() {
        let mut sup = HostRecoverySuppressor::default();
        let t0 = Instant::now();
        assert!(!sup.should_suppress(false, t0));
        sup.arm(t0);
        assert!(sup.should_suppress(false, t0 + Duration::from_millis(10)));
        assert!(sup.should_suppress(false, t0 + Duration::from_millis(249)));
        // Keyframe passes through without clearing suppression prematurely if its send fails.
        assert!(!sup.should_suppress(true, t0 + Duration::from_millis(25)));
        assert!(
            sup.should_suppress(false, t0 + Duration::from_millis(30)),
            "failed recovery IDR must keep P-frames suppressed under original deadline"
        );
        // Once a keyframe actually succeeds on the wire, suppression clears immediately.
        sup.on_keyframe_sent();
        assert!(!sup.should_suppress(false, t0 + Duration::from_millis(31)));

        // Re-arming without any successful IDR self-heals after HOST_RECOVERY_PFRAME_SUPPRESS_MAX
        // (preserving the original deadline even if an intermediate IDR failed to send).
        sup.arm(t0);
        assert!(!sup.should_suppress(true, t0 + Duration::from_millis(100)));
        assert!(sup.should_suppress(false, t0 + Duration::from_millis(150)));
        assert!(!sup.should_suppress(false, t0 + HOST_RECOVERY_PFRAME_SUPPRESS_MAX));
        assert!(!sup.should_suppress(
            false,
            t0 + HOST_RECOVERY_PFRAME_SUPPRESS_MAX + Duration::from_millis(1)
        ));
    }

    #[tokio::test]
    async fn fast_wan_medium_frames_get_four_parity_groups_and_3slice_defers_parity() {
        // Near-3G (< 2 Mbps) stays at 1 group; mid/4G (2–8 Mbps) stays at 2 groups for <16 slices;
        // healthy WAN (>= 8 Mbps) gives 3..=15-slice frames 4 parity groups for Wi-Fi burst survival.
        assert_eq!(
            compute_slice_config(4, 6, false, true, Some(750)).min_parity_groups,
            1
        );
        assert_eq!(
            compute_slice_config(4, 6, false, true, Some(3_000)).min_parity_groups,
            2
        );
        assert_eq!(
            compute_slice_config(4, 6, false, true, Some(6_000)).min_parity_groups,
            2
        );
        assert_eq!(
            compute_slice_config(4, 6, false, true, Some(8_000)).min_parity_groups,
            4
        );
        assert_eq!(
            compute_slice_config(4, 6, false, true, Some(35_000)).min_parity_groups,
            4
        );
        assert_eq!(
            compute_slice_config(4, 2, false, true, Some(35_000)).min_parity_groups,
            2
        );

        let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 83);
        let max_payload = (TAILSCALE_SAFE_MAX_DGRAM - 16) - VIDEO_SLICE_HDR_LEN;

        // 3-slice P-frame at 35 Mbps gets 3 parity slices and defers all 3.
        let f3 = test_frame(1, 3 * max_payload, false);
        let rep3_wan = send_scheduled(
            &tx,
            &f3,
            TAILSCALE_SAFE_MAX_DGRAM,
            4,
            false,
            true,
            Some(35_000),
            None,
        )
        .await
        .expect("3-slice fast WAN frame sends");
        assert_eq!(rep3_wan.slice_count, 6);
        assert_eq!(rep3_wan.deferred_parity.len(), 3);

        // Same 3-slice P-frame on Near-3G (750 kbps) gets 1 parity slice and does NOT defer it.
        let rep3_3g = send_scheduled(
            &tx,
            &f3,
            TAILSCALE_SAFE_MAX_DGRAM,
            4,
            false,
            true,
            Some(750),
            None,
        )
        .await
        .expect("3-slice Near-3G frame sends");
        assert_eq!(rep3_3g.slice_count, 4);
        assert!(rep3_3g.deferred_parity.is_empty());

        // 4-slice P-frame at 35 Mbps (fast WAN) gets 4 parity slices (`4+4 = 8`), defers all 4
        // to `+4 ms` stage 1 (eliminating the unpaced 8-slice blast), and does NOT arm stage-2
        // repeat (zero extra wire bytes).
        let f4 = test_frame(4, 4 * max_payload, false);
        let rep4_wan = send_scheduled(
            &tx,
            &f4,
            TAILSCALE_SAFE_MAX_DGRAM,
            4,
            false,
            true,
            Some(35_000),
            None,
        )
        .await
        .expect("4-slice fast WAN frame sends");
        assert_eq!(rep4_wan.slice_count, 8);
        assert_eq!(rep4_wan.deferred_parity.len(), 4);
        assert!(!rep4_wan.deferred_parity_repeat);
        assert_eq!(rep4_wan.deferred_parity_repeat_bytes, 0);

        // Same 4-slice P-frame on 4G (6 Mbps) gets 2 parity slices (`4+2`) sent inline, and on
        // Near-3G (750 kbps) gets 1 parity slice (`4+1`) sent inline.
        let rep4_4g = send_scheduled(
            &tx,
            &f4,
            TAILSCALE_SAFE_MAX_DGRAM,
            4,
            false,
            true,
            Some(6_000),
            None,
        )
        .await
        .expect("4-slice 4G frame sends");
        assert_eq!(rep4_4g.slice_count, 6);
        assert!(rep4_4g.deferred_parity.is_empty());

        let rep4_3g = send_scheduled(
            &tx,
            &f4,
            TAILSCALE_SAFE_MAX_DGRAM,
            4,
            false,
            true,
            Some(750),
            None,
        )
        .await
        .expect("4-slice Near-3G frame sends");
        assert_eq!(rep4_3g.slice_count, 5);
        assert!(rep4_3g.deferred_parity.is_empty());

        // 4-slice keyframe at 35 Mbps never defers parity.
        let f4_kf = test_frame(5, 4 * max_payload, true);
        let rep4_kf = send_scheduled(
            &tx,
            &f4_kf,
            TAILSCALE_SAFE_MAX_DGRAM,
            4,
            false,
            true,
            Some(35_000),
            None,
        )
        .await
        .expect("4-slice keyframe sends");
        assert_eq!(rep4_kf.deferred_parity.len(), 0);

        // 6-slice P-frame at 35 Mbps gets 4 strided parity slices (10 total) sent inline.
        let f6 = test_frame(2, 6 * max_payload, false);
        let rep6_wan = send_scheduled(
            &tx,
            &f6,
            TAILSCALE_SAFE_MAX_DGRAM,
            4,
            false,
            true,
            Some(35_000),
            None,
        )
        .await
        .expect("6-slice fast WAN frame sends");
        assert_eq!(rep6_wan.slice_count, 10);
        assert!(rep6_wan.deferred_parity.is_empty());
        assert!(!rep6_wan.deferred_parity_repeat);
    }

    #[tokio::test]
    async fn high_bitrate_wan_large_frames_get_six_groups_fg4_and_tiny_frames_arm_two_stage_parity()
    {
        // Large WAN frames (16..=128 slices) and keyframes at >= 12 Mbps cap fg <= 4 with 6+ parity
        // groups; giant >128-slice frames cap fg <= 8; 4G (<12 Mbps) and Near-3G (<2 Mbps) stay lean.
        let kf_33 = compute_slice_config(8, 33, true, true, Some(20_000));
        assert_eq!(kf_33.fec_group_size, 4);
        assert_eq!(kf_33.min_parity_groups, 6);

        let p_20 = compute_slice_config(8, 20, false, true, Some(35_000));
        assert_eq!(p_20.fec_group_size, 4);
        assert_eq!(p_20.min_parity_groups, 6);

        let giant_200 = compute_slice_config(16, 200, true, true, Some(35_000));
        assert_eq!(giant_200.fec_group_size, 8);
        assert_eq!(giant_200.min_parity_groups, 6);

        let lte_20 = compute_slice_config(8, 20, false, true, Some(9_000));
        assert_eq!(lte_20.fec_group_size, 8);
        assert_eq!(lte_20.min_parity_groups, 4);

        let near3g_20 = compute_slice_config(8, 20, false, true, Some(1_000));
        assert_eq!(near3g_20.fec_group_size, 8);
        assert_eq!(near3g_20.min_parity_groups, 1);

        let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 84);
        let max_payload = (TAILSCALE_SAFE_MAX_DGRAM - 16) - VIDEO_SLICE_HDR_LEN;

        // 1-slice and 2-slice P-frames on >= 12 Mbps WAN arm two-stage deferred parity repeat.
        let f1 = test_frame(1, 500, false);
        let rep1_wan = send_scheduled(
            &tx,
            &f1,
            TAILSCALE_SAFE_MAX_DGRAM,
            8,
            false,
            true,
            Some(35_000),
            None,
        )
        .await
        .expect("1-slice WAN frame sends");
        assert_eq!(rep1_wan.deferred_parity.len(), 1);
        assert!(rep1_wan.deferred_parity_repeat);

        let f2 = test_frame(2, 2 * max_payload, false);
        let rep2_wan = send_scheduled(
            &tx,
            &f2,
            TAILSCALE_SAFE_MAX_DGRAM,
            8,
            false,
            true,
            Some(35_000),
            None,
        )
        .await
        .expect("2-slice WAN frame sends");
        assert_eq!(rep2_wan.deferred_parity.len(), 2);
        assert!(rep2_wan.deferred_parity_repeat);

        // 3-slice WAN frame, 4G (<12 Mbps), Near-3G (<2 Mbps), and LAN (>1200 B MTU) do NOT repeat.
        let f3 = test_frame(3, 3 * max_payload, false);
        let rep3_wan = send_scheduled(
            &tx,
            &f3,
            TAILSCALE_SAFE_MAX_DGRAM,
            4,
            false,
            true,
            Some(35_000),
            None,
        )
        .await
        .expect("3-slice WAN frame sends");
        assert_eq!(rep3_wan.deferred_parity.len(), 3);
        assert!(!rep3_wan.deferred_parity_repeat);

        let rep1_4g = send_scheduled(
            &tx,
            &f1,
            TAILSCALE_SAFE_MAX_DGRAM,
            4,
            false,
            true,
            Some(9_000),
            None,
        )
        .await
        .expect("1-slice 4G frame sends");
        assert_eq!(rep1_4g.deferred_parity.len(), 1);
        assert!(!rep1_4g.deferred_parity_repeat);

        let rep1_lan = send_scheduled(&tx, &f1, 1_400, 4, false, true, Some(35_000), None)
            .await
            .expect("1-slice LAN-MTU frame sends");
        assert!(!rep1_lan.deferred_parity_repeat);
    }

    #[test]
    fn deferred_parity_queue_enforces_two_stage_spacing_and_never_double_flushes() {
        let t0 = tokio::time::Instant::now();
        let pkt = vec![Bytes::from_static(b"p0")];

        // Normal 120 Hz timeline: stage 1 fires at +4 ms, finishes at +4.1 ms, stage 2 fires
        // pre-next-frame at +8.33 ms.
        let mut q = DeferredParityQueue::default();
        q.schedule(t0, pkt.clone(), true);
        assert_eq!(q.next_deadline(), Some(t0 + DEFERRED_PARITY_IDLE_FLUSH));
        assert!(q.take_due_stage(t0 + Duration::from_millis(3)).is_none());
        let s1 = q
            .take_due_stage(t0 + Duration::from_millis(4))
            .expect("stage 1 due at +4 ms");
        assert!(!s1.is_repeat);
        assert_eq!(s1.slices, pkt);
        q.note_stage1_completed(t0 + Duration::from_micros(4_100));
        assert_eq!(q.next_deadline(), Some(t0 + DEFERRED_PARITY_SECOND_FLUSH));
        let s2 = q
            .take_before_next_frame_stage(t0 + Duration::from_micros(8_330))
            .expect("stage 2 spaced >= 2 ms after stage 1 completion");
        assert!(s2.is_repeat);
        assert_eq!(s2.slices, pkt);
        assert!(q.is_empty());

        // Backpressure during stage-1 flush: stage 1 starts at +4 ms and finishes at +7.9 ms ->
        // stage 2 rebases from +8.0 ms to +9.9 ms (`+7.9 ms + 2 ms`), NOT due at +8.0 ms, and is
        // suppressed if the next frame arrives at +8.5 ms (only 0.6 ms after stage 1 finished).
        q.schedule(t0, pkt.clone(), true);
        let s1_bp = q
            .take_due_stage(t0 + Duration::from_millis(4))
            .expect("stage 1 starts at +4 ms");
        assert!(!s1_bp.is_repeat);
        q.note_stage1_completed(t0 + Duration::from_micros(7_900));
        assert_eq!(
            q.next_deadline(),
            Some(t0 + Duration::from_micros(7_900) + DEFERRED_PARITY_MIN_REPEAT_SPACING)
        );
        assert!(
            q.take_due_stage(t0 + Duration::from_millis(8)).is_none(),
            "stage 2 must not fire at +8.0 ms when stage 1 finished under backpressure at +7.9 ms"
        );
        assert!(
            q.take_before_next_frame_stage(t0 + Duration::from_micros(8_500))
                .is_none(),
            "stage 2 must be suppressed when next frame arrives < 2 ms after stage 1 finished"
        );
        assert!(q.is_empty());

        // Early next frame (< 4 ms before stage 1 fires): emits stage 1 once and drops stage 2.
        q.schedule(t0, pkt.clone(), true);
        let early = q
            .take_before_next_frame_stage(t0 + Duration::from_millis(2))
            .expect("early next frame flushes stage 1");
        assert!(!early.is_repeat);
        assert_eq!(early.slices, pkt);
        assert!(q.is_empty());

        // Shutdown before stage 1 fires emits stage 1 once and drops stage 2.
        q.schedule(t0, pkt.clone(), true);
        let shut = q
            .take_for_shutdown_stage(t0 + Duration::from_millis(2))
            .expect("shutdown flushes stage 1");
        assert!(!shut.is_repeat);
        assert_eq!(shut.slices, pkt);
        assert!(q.is_empty());

        // Shutdown immediately (< 2 ms) after stage 1 completes suppresses stage 2 (no back-to-back).
        q.schedule(t0, pkt.clone(), true);
        let s1_shut = q
            .take_due_stage(t0 + Duration::from_millis(4))
            .expect("stage 1 due");
        assert!(!s1_shut.is_repeat);
        q.note_stage1_completed(t0 + Duration::from_micros(4_200));
        assert!(
            q.take_for_shutdown_stage(t0 + Duration::from_micros(5_000))
                .is_none(),
            "shutdown < 2 ms after stage-1 completion must suppress stage 2"
        );
        assert!(q.is_empty());

        // Shutdown >= 2 ms after stage 1 completes emits stage 2 cleanly.
        q.schedule(t0, pkt.clone(), true);
        assert!(q.take_due_stage(t0 + Duration::from_millis(4)).is_some());
        q.note_stage1_completed(t0 + Duration::from_micros(4_200));
        let s2_shut = q
            .take_for_shutdown_stage(t0 + Duration::from_micros(6_500))
            .expect("shutdown >= 2 ms after stage-1 completion emits stage 2");
        assert!(s2_shut.is_repeat);
        assert_eq!(s2_shut.slices, pkt);
        assert!(q.is_empty());
    }

    #[test]
    fn pending_frame_telemetry_attributes_final_idle_and_shutdown_repeat_bytes() {
        let tele = crate::TelemetryHub::in_memory();
        let mut prod = tele.create_producer();
        let rec = crate::telemetry::FlightRecord::frame_host(
            10_000, 1, 7, false, false, 700, 1_500, 2, 4, 35_000, 0, 5_000, 5_000,
        );
        let stages =
            crate::telemetry::FlightRecord::host_stages(10_000, 7, 0, 0, 0, 4_000, 0, 0, 1_000);

        // Case 1: Idle or shutdown stage-2 flush commits repeat slices/bytes onto frame 7 itself.
        let mut slot = Some(PendingHostFrameTelemetry::new(
            rec, stages, 0, 0, 4_000, 0, 1_000,
        ));
        commit_pending_frame_telemetry(
            &mut slot,
            Some(&tele),
            Some(&mut prod),
            DeferredFlushReport {
                slices_sent: 1,
                bytes_sent: 800,
                is_repeat: true,
            },
        );
        assert!(slot.is_none());

        // Case 2: Suppressed shutdown / pause commits frame 8 with zero repeat bytes (never lost).
        let rec8 = crate::telemetry::FlightRecord::frame_host(
            20_000, 2, 8, false, false, 700, 1_500, 2, 4, 35_000, 0, 15_000, 5_000,
        );
        let stages8 =
            crate::telemetry::FlightRecord::host_stages(20_000, 8, 0, 0, 0, 4_000, 0, 0, 1_000);
        let mut slot8 = Some(PendingHostFrameTelemetry::new(
            rec8, stages8, 0, 0, 4_000, 0, 1_000,
        ));
        commit_pending_frame_telemetry(
            &mut slot8,
            Some(&tele),
            Some(&mut prod),
            DeferredFlushReport::default(),
        );
        assert!(slot8.is_none());

        tele.drain_producers();
        let hosts: Vec<(u32, u16, u32)> = tele
            .flight_recorder()
            .snapshot()
            .into_iter()
            .filter_map(|r| r.to_trace_event())
            .filter_map(|e| match e.event {
                crate::telemetry::TraceEventKind::FrameHost {
                    frame_id,
                    slice_count,
                    wire_with_fec_bytes,
                    ..
                } => Some((frame_id, slice_count, wire_with_fec_bytes)),
                _ => None,
            })
            .collect();
        assert_eq!(hosts, vec![(7, 3, 2_300), (8, 2, 1_500)]);
    }

    #[tokio::test]
    async fn fast_wan_burst_size_stays_within_strided_fec_tolerance() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 85);
        let max_payload = (TAILSCALE_SAFE_MAX_DGRAM - 16) - VIDEO_SLICE_HDR_LEN;
        // 1. Exhaustive sweep across every `data_slices` in `5..=170` (covering `total >= 9`),
        //    both P-frames and IDRs, and every bitrate tier from 5 Mbps 4G through 150 Mbps WAN:
        //    - Every paced frame must strictly respect its `cap` (`gaps * 500 us <= cap`).
        //    - Whenever `fec_slices >= cap_floor` (including every fast-WAN rate `>= 12 Mbps`),
        //      `burst_slices <= fec_slices` holds so losing a full 500 us burst is recoverable.
        //    - When `fec_slices < cap_floor` (e.g. 5 Mbps 4G with 2 parity slices), `burst_slices`
        //      equals `cap_floor` so the delay cap is preserved with minimal burst exposure.
        for kbps in [5_000u32, 10_000, 12_000, 30_000, 60_000, 100_000, 150_000] {
            for is_keyframe in [false, true] {
                for data_slices in 5usize..=170 {
                    let cfg = compute_slice_config(8, data_slices, is_keyframe, true, Some(kbps));
                    let fec_slices = data_slices
                        .div_ceil(cfg.fec_group_size)
                        .max(usize::from(cfg.min_parity_groups))
                        .min(data_slices);
                    let total_slices = data_slices + fec_slices;
                    if let Some((burst_slices, cap)) = compute_tx_pacing_plan(
                        TAILSCALE_SAFE_MAX_DGRAM,
                        total_slices,
                        fec_slices,
                        Some(kbps),
                    ) {
                        let gaps = total_slices.div_ceil(burst_slices) - 1;
                        let nominal_spread = Duration::from_micros(
                            (gaps as u64) * (TX_PACING_QUANTUM.as_micros() as u64),
                        );
                        assert!(
                            nominal_spread <= cap,
                            "kbps={kbps}, data={data_slices}, fec={fec_slices}, kf={is_keyframe}: nominal spread {nominal_spread:?} exceeds cap {cap:?}"
                        );
                        let max_gaps =
                            usize::try_from(cap.as_micros() / TX_PACING_QUANTUM.as_micros())
                                .unwrap();
                        let cap_floor = total_slices.div_ceil(max_gaps + 1);
                        if kbps >= 12_000 || fec_slices >= cap_floor {
                            assert!(
                                burst_slices <= fec_slices,
                                "kbps={kbps}, data={data_slices}, fec={fec_slices}, kf={is_keyframe}: burst_slices={burst_slices} exceeds fec_slices={fec_slices}"
                            );
                        } else {
                            assert_eq!(
                                burst_slices, cap_floor,
                                "kbps={kbps}, data={data_slices}, fec={fec_slices}, kf={is_keyframe}: delay cap precedence should select cap_floor={cap_floor}"
                            );
                        }
                    }
                }
            }
        }
        // 2. End-to-end verification against actual emitted `VideoSliceHeader` counts across
        //    representative bitrates (5 Mbps, 30 Mbps, 100 Mbps) and frame sizes including
        //    32 data + 8 parity at 100 Mbps and a 64-slice IDR at 30 Mbps.
        for (fid, data_slices, is_keyframe, kbps) in [
            (1u32, 5usize, false, 30_000u32),
            (2, 8, false, 100_000),
            (3, 11, false, 5_000),
            (4, 11, false, 30_000),
            (5, 15, false, 30_000),
            (6, 16, false, 30_000),
            (7, 24, false, 30_000),
            (8, 25, false, 30_000),
            (9, 28, false, 30_000),
            (10, 32, false, 100_000),
            (11, 51, true, 30_000),
            (12, 56, true, 100_000),
        ] {
            let frame = test_frame(fid, data_slices * max_payload, is_keyframe);
            let rep = send_scheduled(
                &tx,
                &frame,
                TAILSCALE_SAFE_MAX_DGRAM,
                8,
                false,
                true,
                Some(kbps),
                None,
            )
            .await
            .expect("WAN frame sends");
            let first = tokio::time::timeout(Duration::from_millis(50), rx.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
            let hdr = VideoSliceHeader::decode(&first).unwrap();
            for _ in 1..rep.slice_count {
                let _ = tokio::time::timeout(Duration::from_millis(50), rx.recv_raw_datagram())
                    .await
                    .unwrap()
                    .unwrap();
            }
            let fec_slices = usize::from(hdr.fec_slices);
            let total_slices = usize::from(hdr.data_slices) + fec_slices;
            let (burst_slices, cap) = compute_tx_pacing_plan(
                TAILSCALE_SAFE_MAX_DGRAM,
                total_slices,
                fec_slices,
                Some(kbps),
            )
            .expect("paced WAN frame must have a pacing plan");
            let gaps = total_slices.div_ceil(burst_slices) - 1;
            assert!(
                Duration::from_micros((gaps as u64) * 500) <= cap,
                "frame {fid}: nominal spread exceeds cap {cap:?}"
            );
            if kbps >= 12_000 {
                assert!(
                    burst_slices <= fec_slices,
                    "frame {fid} (kbps={kbps}, data={}, fec={fec_slices}, kf={is_keyframe}): burst_slices={burst_slices} must stay <= fec_slices={fec_slices}",
                    hdr.data_slices,
                );
            }
        }
    }

    #[test]
    fn slice_retx_cache_bounds_isolation_and_response_cap() {
        let mut cache = SliceRetxCache::new();
        let mk = |n: usize, len: usize, tag: u8| -> Vec<Bytes> {
            (0..n)
                .map(|i| Bytes::from(vec![tag.wrapping_add(i as u8); len]))
                .collect()
        };

        // Retains at most 3 frames (4th evicts 1st).
        for fid in 1..=4u32 {
            cache.record_frame(1, fid, 2, mk(2, 100, fid as u8));
        }
        assert_eq!(cache.cached_frames(), SLICE_RETX_MAX_FRAMES);
        assert_eq!(cache.cached_bytes(), 600);
        assert!(cache.lookup_slices(1, 1, &[0]).is_empty());
        assert_eq!(cache.lookup_slices(1, 2, &[0, 1, 99]).len(), 2);

        // Per-frame max-2 response cap (3rd lookup returns empty).
        assert_eq!(cache.lookup_slices(1, 2, &[0]).len(), 1);
        assert!(cache.lookup_slices(1, 2, &[0]).is_empty());

        // stream_gen isolation: wrong gen rejected, new gen clears old entries.
        assert!(cache.lookup_slices(2, 4, &[0]).is_empty());
        cache.record_frame(2, 10, 1, mk(1, 200 * 1024, 0xA0));
        assert_eq!(cache.cached_frames(), 1);
        assert!(cache.lookup_slices(1, 4, &[0]).is_empty());

        // Byte cap (<= 512 KiB): evicts oldest frame when sum would exceed 512 KiB.
        cache.record_frame(2, 11, 1, mk(1, 200 * 1024, 0xB0));
        assert_eq!(cache.cached_frames(), 2);
        cache.record_frame(2, 12, 1, mk(1, 200 * 1024, 0xC0));
        assert_eq!(cache.cached_frames(), 2);
        assert!(cache.cached_bytes() <= SLICE_RETX_MAX_BYTES);
        assert!(cache.lookup_slices(2, 10, &[0]).is_empty());
        assert_eq!(cache.lookup_slices(2, 11, &[0]).len(), 1);

        // Giant frame (> 512 KiB) is skipped without thrashing existing entries.
        cache.record_frame(2, 13, 1, mk(1, SLICE_RETX_MAX_BYTES + 1, 0xD0));
        assert_eq!(cache.cached_frames(), 2);
        assert!(cache.lookup_slices(2, 13, &[0]).is_empty());
        assert_eq!(cache.lookup_slices(2, 12, &[0]).len(), 1);
    }
}
