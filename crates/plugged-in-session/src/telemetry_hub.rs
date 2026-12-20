//! Per-session flight recorder + trace writer hub.

use std::sync::atomic::{AtomicU64, Ordering};

use plugged_in_media::now_monotonic_us;
use plugged_in_protocol::InputKind;

use crate::config::ScreenShareHost;
use crate::telemetry;

/// Per-session always-on flight recorder (~1 MiB `rtrb` ring) plus optional JSONL trace writer.
///
/// Shared by the legacy session runtime and the pinned dual-channel host/viewer so structured
/// drop events (e.g. `host_oversized_datagram`) are never silent.
pub struct TelemetryHub {
    pub(crate) flight: telemetry::FlightRecorder,
    pub(crate) writer: Option<telemetry::TraceWriter>,
    pub(crate) clock_sync_seq: AtomicU64,
}

impl std::fmt::Debug for TelemetryHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetryHub")
            .field("has_writer", &self.writer.is_some())
            .finish_non_exhaustive()
    }
}

impl TelemetryHub {
    /// In-memory flight recorder only (no JSONL trace writer).
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            flight: telemetry::FlightRecorder::new(telemetry::TraceRole::Viewer),
            writer: None,
            clock_sync_seq: AtomicU64::new(0),
        }
    }

    /// Flight recorder plus a JSONL trace writer streaming every recorded event to `path`
    /// (e.g. `session-e2e --trace-out`), shareable by a pinned host and viewer.
    pub fn with_trace_out(path: &std::path::Path) -> Result<Self, String> {
        let writer = telemetry::TraceWriter::open(path)
            .map_err(|e| format!("telemetry trace open failed ({}): {e}", path.display()))?;
        Ok(Self {
            flight: telemetry::FlightRecorder::new(telemetry::TraceRole::Viewer),
            writer: Some(writer),
            clock_sync_seq: AtomicU64::new(0),
        })
    }

    /// Always-on flight recorder backing this hub (dump/snapshot for post-mortems and tests).
    #[must_use]
    pub fn flight_recorder(&self) -> &telemetry::FlightRecorder {
        &self.flight
    }

    /// Emit a caller-built trace event (e.g. `SessionMeta`, visual-quality tags) into the same
    /// JSONL stream. No-op without a trace writer.
    pub fn emit_trace_event(&self, ev: telemetry::TraceEvent) {
        self.emit_trace(ev);
    }

    /// Drain every producer, then dump the flight recorder ring to `path` as JSONL.
    /// Returns the number of events written.
    pub fn dump_flight_recorder(
        &self,
        path: &std::path::Path,
        reason: &str,
    ) -> Result<usize, String> {
        self.drain_producers();
        self.flight
            .dump_to_jsonl(path, reason)
            .map_err(|e| format!("flight recorder dump failed ({}): {e}", path.display()))
    }

    /// Drain all lock-free producers into the flight recorder ring.
    pub fn flush_and_drain(&self) {
        self.drain_producers();
    }

    /// Record an attributed frame drop from an external frontend (e.g., mobile compositor
    /// latest-frame-wins overwrite) into both the flight recorder and JSONL trace stream.
    pub fn record_drop_event(
        &self,
        role: telemetry::TraceRole,
        stage_name: &'static str,
        capture_seq: u64,
        frame_id: Option<u32>,
        detail: &str,
    ) {
        self.record_drop(None, role, stage_name, capture_seq, frame_id, detail);
    }

    pub(crate) fn new(trace_out: Option<&std::path::Path>, host: &dyn ScreenShareHost) -> Self {
        let writer = trace_out.and_then(|p| match telemetry::TraceWriter::open(p) {
            Ok(w) => Some(w),
            Err(e) => {
                host.on_notice(format!(
                    "telemetry trace open failed ({}): {e}",
                    p.display()
                ));
                None
            }
        });
        Self {
            flight: telemetry::FlightRecorder::new(telemetry::TraceRole::Viewer),
            writer,
            clock_sync_seq: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn has_writer(&self) -> bool {
        self.writer.is_some()
    }

    pub(crate) fn create_producer(&self) -> telemetry::FlightRecorderProducer {
        self.flight
            .create_producer(telemetry::DEFAULT_PRODUCER_STAGING_CAPACITY)
    }

    pub(crate) fn drain_producers(&self) {
        let _ = self.flight.drain_producers();
    }

    pub(crate) fn record_flight(&self, rec: telemetry::FlightRecord) {
        self.flight.record(rec);
    }

    pub(crate) fn emit_trace(&self, ev: telemetry::TraceEvent) {
        if let Some(ref w) = self.writer {
            let _ = w.emit(ev);
        }
    }

    pub(crate) fn emit_record_if_tracing(&self, rec: telemetry::FlightRecord) {
        if self.writer.is_some()
            && let Some(ev) = rec.to_trace_event()
        {
            self.emit_trace(ev);
        }
    }

    pub(crate) fn record_clock_sync(
        &self,
        prod: &mut telemetry::FlightRecorderProducer,
        role: telemetry::TraceRole,
        t1_tx_us: u64,
        t2_rx_us: u64,
        t3_tx_us: u64,
        t4_rx_us: u64,
    ) {
        let seq = self.clock_sync_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let rec = telemetry::FlightRecord::clock_sync(
            t4_rx_us, role, seq, t1_tx_us, t2_rx_us, t3_tx_us, t4_rx_us, false,
        );
        if !prod.record(rec) {
            self.flight.record(rec);
        }
        self.emit_record_if_tracing(rec);
    }

    pub(crate) fn record_drop(
        &self,
        prod: Option<&mut telemetry::FlightRecorderProducer>,
        role: telemetry::TraceRole,
        stage_name: &'static str,
        capture_seq: u64,
        frame_id: Option<u32>,
        detail: &str,
    ) {
        let stage = match stage_name {
            "host_capture_overwritten" => telemetry::DropStage::HostCaptureOverwritten,
            "host_enc_dropped_flag" => telemetry::DropStage::HostEncDroppedFlag,
            "host_enc_err" => telemetry::DropStage::HostEncErr,
            "host_enc_queue_shed" => telemetry::DropStage::HostEncQueueShed,
            "host_backpressure" => telemetry::DropStage::HostBackpressure,
            "host_oversized_datagram" => telemetry::DropStage::HostOversizedDatagram,
            "wire_reasm_incomplete" => telemetry::DropStage::WireReasmIncomplete,
            "wire_whole_frame_lost" => telemetry::DropStage::WireWholeFrameLost,
            "viewer_keyframe_wait_suppressed" => telemetry::DropStage::ViewerKeyframeWaitSuppressed,
            "viewer_decode_err" => telemetry::DropStage::ViewerDecodeErr,
            "viewer_surface_overwritten" => telemetry::DropStage::ViewerSurfaceOverwritten,
            _ => telemetry::DropStage::ViewerVsyncMissed,
        };
        let ts_us = now_monotonic_us();
        let rec = telemetry::FlightRecord::drop_event(ts_us, role, capture_seq, frame_id, stage, 0);
        if !prod.is_some_and(|p| p.record(rec)) {
            self.flight.record(rec);
        }
        if self.writer.is_some() {
            self.emit_trace(telemetry::TraceEvent::new(
                ts_us,
                role,
                telemetry::TraceEventKind::DropEvent {
                    capture_seq,
                    frame_id,
                    stage,
                    detail: detail.to_owned(),
                },
            ));
        }
    }
}

pub(crate) fn input_kind_code(kind: InputKind) -> telemetry::InputKindCode {
    match kind {
        InputKind::MouseAbs => telemetry::InputKindCode::MouseAbs,
        InputKind::KeyDown => telemetry::InputKindCode::KeyDown,
        InputKind::KeyUp => telemetry::InputKindCode::KeyUp,
        InputKind::MouseButton => telemetry::InputKindCode::MouseButton,
        InputKind::ScrollContinuous => telemetry::InputKindCode::ScrollContinuous,
        InputKind::ReleaseAll => telemetry::InputKindCode::ReleaseAll,
        InputKind::GesturePinch => telemetry::InputKindCode::GesturePinch,
        InputKind::GestureSwipe => telemetry::InputKindCode::GestureSwipe,
        _ => telemetry::InputKindCode::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_gesture_input_kinds_to_telemetry_codes() {
        assert_eq!(
            input_kind_code(InputKind::GesturePinch),
            telemetry::InputKindCode::GesturePinch
        );
        assert_eq!(
            input_kind_code(InputKind::GestureSwipe),
            telemetry::InputKindCode::GestureSwipe
        );
        assert_eq!(
            input_kind_code(InputKind::ReleaseAll),
            telemetry::InputKindCode::ReleaseAll
        );
    }
}
