//! Production telemetry, extensible `schema_version: 1` JSONL writer, and always-on
//! fixed-size `rtrb` flight-recorder ring buffer for `plugged-in-session`.
//!
//! Design invariants:
//! - `#![forbid(unsafe_code)]` and zero UI/GPU framework dependencies.
//! - Extensible `schema_version: 1` JSONL envelope with open `stages_us`, `counters`, and `tags` maps.
//! - Zero heap allocations on the hot flight-recorder path via 64-byte `Copy` [`FlightRecord`]s,
//!   wait-free `rtrb` SPSC staging rings, and a pre-allocated ~1 MiB overwrite-oldest archive ring.
//! - Automatic anomaly trigger detection (freeze > 250 ms, pacing error > 35 ms, > 3 IDRs in 5 s,
//!   ABR collapse > 60%) plus manual dump triggers.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread::{self, JoinHandle};

use rtrb::{Consumer, Producer, RingBuffer};
use serde::{Deserialize, Serialize};

/// Current JSONL telemetry schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Default flight-recorder ring capacity: 16,384 × 64 bytes = 1,048,576 bytes (1 MiB).
pub const DEFAULT_FLIGHT_RING_CAPACITY: usize = 16_384;

/// Default per-producer lock-free `rtrb` staging ring capacity (4,096 × 64 bytes = 256 KiB).
pub const DEFAULT_PRODUCER_STAGING_CAPACITY: usize = 4_096;

/// Canonical host-domain `stages_us` keys from harness §4 Component A.
pub mod host_stages {
    pub const SOURCE_PTS_TO_DEQUEUE: &str = "source_pts_to_dequeue";
    pub const DEQUEUE_TO_ENC_IN: &str = "dequeue_to_enc_in";
    pub const COLOR_CONVERT: &str = "color_convert";
    pub const ENCODE: &str = "encode";
    pub const ENC_OUT_QUEUE: &str = "enc_out_queue";
    pub const CHANNEL_QUEUE: &str = "channel_queue";
    pub const QUIC_SLICE_TX: &str = "quic_slice_tx";
}

/// Canonical viewer-domain `stages_us` keys from harness §4 Component A.
pub mod viewer_stages {
    pub const WIRE_FIRST_TO_LAST_SLICE: &str = "wire_first_to_last_slice";
    pub const REASM_TO_DEC_IN: &str = "reasm_to_dec_in";
    pub const DECODE: &str = "decode";
    pub const GPU_UPLOAD: &str = "gpu_upload";
    pub const TO_PRESENT_CALL: &str = "to_present_call";
}

/// Canonical input-trace `stages_us` keys from harness §4 Component A.
pub mod input_stages {
    pub const OS_EVENT_TO_UI: &str = "os_event_to_ui";
    pub const UI_TO_SESSION_TX: &str = "ui_to_session_tx";
    pub const HOST_RX_TO_INJECT: &str = "host_rx_to_inject";
}

/// Role emitting a telemetry event (identifies the monotonic clock domain).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceRole {
    Host,
    Viewer,
}

impl TraceRole {
    #[inline]
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Host => 0,
            Self::Viewer => 1,
        }
    }

    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Host,
            _ => Self::Viewer,
        }
    }
}

/// All attributed drop stages from harness §4 Component A (including whole-frame wire loss
/// and keyframe-wait P-frame suppression so no drop class is ever silent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropStage {
    HostCaptureOverwritten,
    HostEncDroppedFlag,
    HostEncErr,
    HostEncQueueShed,
    HostBackpressure,
    WireReasmIncomplete,
    WireWholeFrameLost,
    ViewerKeyframeWaitSuppressed,
    ViewerDecodeErr,
    ViewerSurfaceOverwritten,
    ViewerVsyncMissed,
    /// Live path MTU shrank below an in-flight slice (`TransportError::OversizedDatagram`):
    /// the remaining slices of that frame were aborted and a recovery IDR requested.
    HostOversizedDatagram,
}

impl DropStage {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostCaptureOverwritten => "host_capture_overwritten",
            Self::HostEncDroppedFlag => "host_enc_dropped_flag",
            Self::HostEncErr => "host_enc_err",
            Self::HostEncQueueShed => "host_enc_queue_shed",
            Self::HostBackpressure => "host_backpressure",
            Self::WireReasmIncomplete => "wire_reasm_incomplete",
            Self::WireWholeFrameLost => "wire_whole_frame_lost",
            Self::ViewerKeyframeWaitSuppressed => "viewer_keyframe_wait_suppressed",
            Self::ViewerDecodeErr => "viewer_decode_err",
            Self::ViewerSurfaceOverwritten => "viewer_surface_overwritten",
            Self::ViewerVsyncMissed => "viewer_vsync_missed",
            Self::HostOversizedDatagram => "host_oversized_datagram",
        }
    }

    #[inline]
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::HostCaptureOverwritten => 1,
            Self::HostEncDroppedFlag => 2,
            Self::HostEncErr => 3,
            Self::HostEncQueueShed => 4,
            Self::HostBackpressure => 5,
            Self::WireReasmIncomplete => 6,
            Self::ViewerDecodeErr => 7,
            Self::ViewerSurfaceOverwritten => 8,
            Self::ViewerVsyncMissed => 9,
            Self::WireWholeFrameLost => 10,
            Self::ViewerKeyframeWaitSuppressed => 11,
            Self::HostOversizedDatagram => 12,
        }
    }

    #[inline]
    #[must_use]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::HostCaptureOverwritten,
            2 => Self::HostEncDroppedFlag,
            3 => Self::HostEncErr,
            4 => Self::HostEncQueueShed,
            5 => Self::HostBackpressure,
            6 => Self::WireReasmIncomplete,
            7 => Self::ViewerDecodeErr,
            8 => Self::ViewerSurfaceOverwritten,
            9 => Self::ViewerVsyncMissed,
            10 => Self::WireWholeFrameLost,
            11 => Self::ViewerKeyframeWaitSuppressed,
            12 => Self::HostOversizedDatagram,
            _ => Self::ViewerVsyncMissed,
        }
    }
}

/// Extensible `schema_version: 1` telemetry event envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceEvent {
    pub schema_version: u32,
    pub ts_us: u64,
    pub role: TraceRole,
    pub event: TraceEventKind,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stages_us: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub counters: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
}

impl TraceEvent {
    /// Construct a new `schema_version: 1` event with empty open maps.
    #[must_use]
    pub fn new(ts_us: u64, role: TraceRole, event: TraceEventKind) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            ts_us,
            role,
            event,
            stages_us: BTreeMap::new(),
            counters: BTreeMap::new(),
            tags: BTreeMap::new(),
        }
    }

    /// Builder helper to attach a per-stage microsecond duration.
    #[must_use]
    pub fn with_stage(mut self, name: impl Into<String>, us: u64) -> Self {
        self.stages_us.insert(name.into(), us);
        self
    }

    /// Builder helper to attach an open numeric counter.
    #[must_use]
    pub fn with_counter(mut self, name: impl Into<String>, val: u64) -> Self {
        self.counters.insert(name.into(), val);
        self
    }

    /// Builder helper to attach an open string tag.
    #[must_use]
    pub fn with_tag(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.tags.insert(key.into(), val.into());
        self
    }
}

/// All 10 structured event payloads from harness §4 Component A.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TraceEventKind {
    SessionMeta {
        git_sha: String,
        os: String,
        codec: String,
        source: String,
        width: u32,
        height: u32,
        target_fps: u32,
        path_kind: String,
        hybrid_pq: bool,
        protocol: String,
        sndbuf_bytes: u64,
        rcvbuf_bytes: u64,
        handshake_ms: f64,
        time_to_first_frame_ms: f64,
    },
    ClockSync {
        seq: u64,
        t1_tx_us: u64,
        t2_rx_us: u64,
        t3_tx_us: u64,
        t4_rx_us: u64,
        usb_side_channel: bool,
    },
    FrameHost {
        capture_seq: u64,
        frame_id: u32,
        is_keyframe: bool,
        is_idle_keepalive: bool,
        /// Raw encoded bitstream bytes (`hvcc_payload.len()` before slicing/FEC).
        wire_bytes: u32,
        /// Total wire bytes handed to QUIC after packetizer framing + XOR FEC parity slices
        /// (`0` in legacy pre-`WX-02b` traces).
        #[serde(default)]
        wire_with_fec_bytes: u32,
        slice_count: u16,
        fec_group: u32,
        abr_kbps: u32,
        last_injected_input_seq: u64,
        source_pts_us: u64,
        host_total_us: u64,
    },
    FrameViewer {
        frame_id: u32,
        last_injected_input_seq: u64,
        zero_copy: bool,
        fec_recovered: bool,
        fec_wasted_bytes: u32,
        inter_frame_gap_us: u64,
        pacing_error_us: i64,
        viewer_total_us: u64,
        host_capture_ts_us: u64,
        viewer_first_slice_us: u64,
        viewer_present_call_us: u64,
    },
    FramePresent {
        frame_id: u32,
        present_call_us: u64,
        present_ts_us: u64,
        present_call_to_vsync_us: u64,
        vsync_missed: bool,
    },
    InputTrace {
        seq: u64,
        kind: String,
        #[serde(default)]
        key_code: u16,
        os_event_ts_us: u64,
        ui_rx_us: u64,
        tx_us: u64,
        host_rx_us: u64,
        host_inject_us: u64,
    },
    CursorTrace {
        seq: u64,
        host_poll_us: u64,
        viewer_rx_us: u64,
        viewer_ui_apply_us: u64,
        viewer_vsync_us: u64,
    },
    DropEvent {
        capture_seq: u64,
        frame_id: Option<u32>,
        stage: DropStage,
        detail: String,
    },
    NetWindow {
        path_kind: String,
        hybrid_pq: bool,
        mtu: u16,
        rtt_p50_ms: f64,
        rtt_p99_ms: f64,
        congestion_events: u64,
        packet_loss_pct: f64,
        abr_target_kbps: u32,
        abr_switches: u32,
        idr_count: u32,
        freeze_ms: u64,
        active_mbps: f64,
    },
    DeviceWindow {
        thermal_state: String,
        temp_c: f32,
        cpu_pct: f32,
        wifi_rssi_dbm: i32,
        cellular_rat: String,
        battery_pct: u8,
        rss_mb: f32,
        open_fds: u32,
        threads: u32,
    },
}

// ---------------------------------------------------------------------------
// Compact 64-byte zero-allocation Flight Recorder
// ---------------------------------------------------------------------------

/// Discriminant tag stored in [`FlightRecord::kind`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightRecordKind {
    Empty = 0,
    FrameHost = 1,
    FrameViewer = 2,
    FramePresent = 3,
    ClockSync = 4,
    InputTrace = 5,
    CursorTrace = 6,
    DropEvent = 7,
    NetWindow = 8,
    DeviceWindow = 9,
    HostStages = 10,
    ViewerStages = 11,
}

impl FlightRecordKind {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::FrameHost,
            2 => Self::FrameViewer,
            3 => Self::FramePresent,
            4 => Self::ClockSync,
            5 => Self::InputTrace,
            6 => Self::CursorTrace,
            7 => Self::DropEvent,
            8 => Self::NetWindow,
            9 => Self::DeviceWindow,
            10 => Self::HostStages,
            11 => Self::ViewerStages,
            _ => Self::Empty,
        }
    }
}

/// Bitflag masks for [`FlightRecord::flags`].
pub mod flight_flags {
    pub const KEYFRAME: u16 = 1 << 0;
    pub const IDLE_KEEPALIVE: u16 = 1 << 1;
    pub const ZERO_COPY: u16 = 1 << 2;
    pub const FEC_RECOVERED: u16 = 1 << 3;
    pub const VSYNC_MISSED: u16 = 1 << 4;
    pub const USB_SIDE_CHANNEL: u16 = 1 << 5;
    pub const HYBRID_PQ: u16 = 1 << 6;
    pub const HAS_FRAME_ID: u16 = 1 << 7;
}

/// Fixed-size 64-byte `Copy` binary entry stored in the always-on flight recorder.
///
/// Zero heap allocations are performed when constructing or recording a `FlightRecord`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlightRecord {
    pub ts_us: u64,
    pub seq_or_id: u64,
    pub aux0: u64,
    pub aux1: u64,
    pub aux2: u64,
    pub aux3: i64,
    pub field_a: u32,
    pub field_b: u32,
    pub field_c: u16,
    pub field_d: u16,
    pub kind: u8,
    pub role: u8,
    pub flags: u16,
}

// Compile-time guarantee: exactly 64 bytes (1 cache line; 16,384 slots == 1 MiB).
const _: () = assert!(std::mem::size_of::<FlightRecord>() == 64);

/// Input event kind code for zero-alloc [`FlightRecord::input_trace`].
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKindCode {
    MouseAbs = 1,
    KeyDown = 2,
    KeyUp = 3,
    MouseButton = 4,
    ScrollContinuous = 5,
    Touch = 6,
    ReleaseAll = 7,
    GesturePinch = 8,
    GestureSwipe = 9,
    Other = 0,
}

impl InputKindCode {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MouseAbs => "MouseAbs",
            Self::KeyDown => "KeyDown",
            Self::KeyUp => "KeyUp",
            Self::MouseButton => "MouseButton",
            Self::ScrollContinuous => "ScrollContinuous",
            Self::Touch => "Touch",
            Self::ReleaseAll => "ReleaseAll",
            Self::GesturePinch => "GesturePinch",
            Self::GestureSwipe => "GestureSwipe",
            Self::Other => "Other",
        }
    }

    #[inline]
    #[must_use]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::MouseAbs,
            2 => Self::KeyDown,
            3 => Self::KeyUp,
            4 => Self::MouseButton,
            5 => Self::ScrollContinuous,
            6 => Self::Touch,
            7 => Self::ReleaseAll,
            8 => Self::GesturePinch,
            9 => Self::GestureSwipe,
            _ => Self::Other,
        }
    }
}

/// Path kind code for zero-alloc [`FlightRecord::net_window`].
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKindCode {
    DirectLan = 0,
    TailscaleDirect = 1,
    DerpRelay = 2,
    Cellular = 3,
    TailscalePeerRelay = 4,
    Idle = 5,
    Unavailable = 6,
    IrohDirect = 7,
    IrohRelay = 8,
}

impl PathKindCode {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectLan => "DirectLan",
            Self::TailscaleDirect => "TailscaleDirect",
            Self::DerpRelay => "DerpRelay",
            Self::Cellular => "Cellular",
            // Preserve existing labels and use the canonical route slugs for new paths.
            Self::TailscalePeerRelay => "tailscale_peer_relay",
            Self::Idle => "idle",
            Self::Unavailable => "unavailable",
            Self::IrohDirect => "iroh_direct",
            Self::IrohRelay => "iroh_relay",
        }
    }

    #[inline]
    #[must_use]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            0 => Self::DirectLan,
            1 => Self::TailscaleDirect,
            2 => Self::DerpRelay,
            3 => Self::Cellular,
            4 => Self::TailscalePeerRelay,
            5 => Self::Idle,
            7 => Self::IrohDirect,
            8 => Self::IrohRelay,
            _ => Self::Unavailable,
        }
    }
}

/// Thermal state code for zero-alloc [`FlightRecord::device_window`].
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermalStateCode {
    Nominal = 0,
    Fair = 1,
    Serious = 2,
    Critical = 3,
}

impl ThermalStateCode {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::Fair => "fair",
            Self::Serious => "serious",
            Self::Critical => "critical",
        }
    }

    #[inline]
    #[must_use]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::Fair,
            2 => Self::Serious,
            3 => Self::Critical,
            _ => Self::Nominal,
        }
    }
}

impl FlightRecord {
    /// Construct a host-side encoded/transmitted frame record.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub const fn frame_host(
        ts_us: u64,
        capture_seq: u64,
        frame_id: u32,
        is_keyframe: bool,
        is_idle_keepalive: bool,
        wire_bytes: u32,
        wire_with_fec_bytes: u32,
        slice_count: u16,
        fec_group: u32,
        abr_kbps: u32,
        last_injected_input_seq: u64,
        source_pts_us: u64,
        host_total_us: u64,
    ) -> Self {
        let mut flags = 0u16;
        if is_keyframe {
            flags |= flight_flags::KEYFRAME;
        }
        if is_idle_keepalive {
            flags |= flight_flags::IDLE_KEEPALIVE;
        }
        // Pack `fec_group` (low 32) and `wire_with_fec_bytes` (high 32) in `aux3`,
        // `abr_kbps` in `field_b`, raw encoded `wire_bytes` in `field_a`.
        // Pack `frame_id` (high 32) and `host_total_us` (low 32) into `aux2`.
        let aux2 = ((frame_id as u64) << 32) | (host_total_us & 0xFFFF_FFFF);
        let aux3 =
            (((wire_with_fec_bytes as u64) << 32) | ((fec_group as u64) & 0xFFFF_FFFF)) as i64;
        Self {
            ts_us,
            seq_or_id: capture_seq,
            aux0: last_injected_input_seq,
            aux1: source_pts_us,
            aux2,
            aux3,
            field_a: wire_bytes,
            field_b: abr_kbps,
            field_c: slice_count,
            field_d: (fec_group & 0xFFFF) as u16,
            kind: FlightRecordKind::FrameHost as u8,
            role: TraceRole::Host.to_u8(),
            flags,
        }
    }

    /// Add actually-transmitted stage-2 deferred parity slices and bytes onto a `FrameHost`
    /// record before emitting it to the flight recorder or JSONL trace writer.
    #[inline]
    pub fn add_repeat_wire_accounting(&mut self, repeat_slices: u16, repeat_bytes: u32) {
        if self.kind != FlightRecordKind::FrameHost as u8
            || (repeat_slices == 0 && repeat_bytes == 0)
        {
            return;
        }
        self.field_c = self.field_c.saturating_add(repeat_slices);
        let raw_aux3 = self.aux3 as u64;
        let fec_group = raw_aux3 & 0xFFFF_FFFF;
        let wire_with_fec = ((raw_aux3 >> 32) as u32).saturating_add(repeat_bytes);
        self.aux3 = ((u64::from(wire_with_fec) << 32) | fec_group) as i64;
    }

    /// Construct a host-domain stage-timings companion record for `frame_id`.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub const fn host_stages(
        ts_us: u64,
        frame_id: u32,
        source_pts_to_dequeue_us: u32,
        dequeue_to_enc_in_us: u32,
        color_convert_us: u32,
        encode_us: u32,
        enc_out_queue_us: u32,
        channel_queue_us: u32,
        quic_slice_tx_us: u32,
    ) -> Self {
        Self {
            ts_us,
            seq_or_id: frame_id as u64,
            aux0: ((source_pts_to_dequeue_us as u64) << 32) | (dequeue_to_enc_in_us as u64),
            aux1: ((color_convert_us as u64) << 32) | (encode_us as u64),
            aux2: ((enc_out_queue_us as u64) << 32) | (channel_queue_us as u64),
            aux3: quic_slice_tx_us as i64,
            field_a: frame_id,
            field_b: 0,
            field_c: 0,
            field_d: 0,
            kind: FlightRecordKind::HostStages as u8,
            role: TraceRole::Host.to_u8(),
            flags: 0,
        }
    }

    /// Construct a viewer-side decoded/presented frame record.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub const fn frame_viewer(
        ts_us: u64,
        frame_id: u32,
        last_injected_input_seq: u64,
        zero_copy: bool,
        fec_recovered: bool,
        fec_wasted_bytes: u32,
        inter_frame_gap_us: u64,
        pacing_error_us: i64,
        viewer_total_us: u64,
        host_capture_ts_us: u64,
        viewer_first_slice_us: u64,
        viewer_present_call_us: u64,
    ) -> Self {
        let mut flags = 0u16;
        if zero_copy {
            flags |= flight_flags::ZERO_COPY;
        }
        if fec_recovered {
            flags |= flight_flags::FEC_RECOVERED;
        }
        // Pack `viewer_first_slice_us` as delta from `viewer_present_call_us` in `field_b`
        // so full 64-bit `host_capture_ts_us` and `viewer_present_call_us` are lossless.
        let slice_to_present = viewer_present_call_us.saturating_sub(viewer_first_slice_us);
        let slice_to_present_u32 = if slice_to_present > u32::MAX as u64 {
            u32::MAX
        } else {
            slice_to_present as u32
        };
        let total_u32 = if viewer_total_us > u32::MAX as u64 {
            u32::MAX
        } else {
            viewer_total_us as u32
        };
        let gap_low = if inter_frame_gap_us > u32::MAX as u64 {
            u32::MAX
        } else {
            inter_frame_gap_us as u32
        };
        Self {
            ts_us,
            seq_or_id: ((frame_id as u64) << 32) | (gap_low as u64),
            aux0: last_injected_input_seq,
            aux1: host_capture_ts_us,
            aux2: viewer_present_call_us,
            aux3: pacing_error_us,
            field_a: total_u32,
            field_b: slice_to_present_u32,
            field_c: (fec_wasted_bytes & 0xFFFF) as u16,
            field_d: ((fec_wasted_bytes >> 16) & 0xFFFF) as u16,
            kind: FlightRecordKind::FrameViewer as u8,
            role: TraceRole::Viewer.to_u8(),
            flags,
        }
    }

    /// Construct a viewer-domain stage-timings companion record for `frame_id`.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub const fn viewer_stages(
        ts_us: u64,
        frame_id: u32,
        wire_first_to_last_slice_us: u32,
        reasm_to_dec_in_us: u32,
        decode_us: u32,
        gpu_upload_us: u32,
        to_present_call_us: u32,
    ) -> Self {
        Self {
            ts_us,
            seq_or_id: frame_id as u64,
            aux0: ((wire_first_to_last_slice_us as u64) << 32) | (reasm_to_dec_in_us as u64),
            aux1: ((decode_us as u64) << 32) | (gpu_upload_us as u64),
            aux2: to_present_call_us as u64,
            aux3: 0,
            field_a: frame_id,
            field_b: 0,
            field_c: 0,
            field_d: 0,
            kind: FlightRecordKind::ViewerStages as u8,
            role: TraceRole::Viewer.to_u8(),
            flags: 0,
        }
    }

    /// Construct an async compositor/vsync presentation record.
    #[inline]
    #[must_use]
    pub const fn frame_present(
        ts_us: u64,
        frame_id: u32,
        present_call_us: u64,
        present_ts_us: u64,
        present_call_to_vsync_us: u64,
        vsync_missed: bool,
    ) -> Self {
        Self {
            ts_us,
            seq_or_id: frame_id as u64,
            aux0: present_call_us,
            aux1: present_ts_us,
            aux2: present_call_to_vsync_us,
            aux3: 0,
            field_a: frame_id,
            field_b: 0,
            field_c: 0,
            field_d: 0,
            kind: FlightRecordKind::FramePresent as u8,
            role: TraceRole::Viewer.to_u8(),
            flags: if vsync_missed {
                flight_flags::VSYNC_MISSED
            } else {
                0
            },
        }
    }

    /// Construct an NTP-style 4-timestamp clock sync record.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub const fn clock_sync(
        ts_us: u64,
        role: TraceRole,
        seq: u64,
        t1_tx_us: u64,
        t2_rx_us: u64,
        t3_tx_us: u64,
        t4_rx_us: u64,
        usb_side_channel: bool,
    ) -> Self {
        Self {
            ts_us,
            seq_or_id: seq,
            aux0: t1_tx_us,
            aux1: t2_rx_us,
            aux2: t3_tx_us,
            aux3: t4_rx_us as i64,
            field_a: 0,
            field_b: 0,
            field_c: 0,
            field_d: 0,
            kind: FlightRecordKind::ClockSync as u8,
            role: role.to_u8(),
            flags: if usb_side_channel {
                flight_flags::USB_SIDE_CHANNEL
            } else {
                0
            },
        }
    }

    /// Construct a zero-alloc input trace record (packs physical HID `key_code` in `field_d`).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub const fn input_trace(
        ts_us: u64,
        role: TraceRole,
        seq: u64,
        kind_code: InputKindCode,
        key_code: u16,
        os_event_ts_us: u64,
        ui_rx_us: u64,
        tx_us: u64,
        host_rx_us: u64,
        host_inject_us: u64,
    ) -> Self {
        let host_rx_to_inject = host_inject_us.saturating_sub(host_rx_us);
        let host_rx_to_inject_u32 = if host_rx_to_inject > u32::MAX as u64 {
            u32::MAX
        } else {
            host_rx_to_inject as u32
        };
        Self {
            ts_us,
            seq_or_id: seq,
            aux0: os_event_ts_us,
            aux1: ui_rx_us,
            aux2: tx_us,
            aux3: host_rx_us as i64,
            field_a: host_rx_to_inject_u32,
            field_b: 0,
            field_c: kind_code as u16,
            field_d: key_code,
            kind: FlightRecordKind::InputTrace as u8,
            role: role.to_u8(),
            flags: 0,
        }
    }

    /// Construct a `PICR` cursor-plane trace record.
    #[inline]
    #[must_use]
    pub const fn cursor_trace(
        ts_us: u64,
        role: TraceRole,
        seq: u64,
        host_poll_us: u64,
        viewer_rx_us: u64,
        viewer_ui_apply_us: u64,
        viewer_vsync_us: u64,
    ) -> Self {
        Self {
            ts_us,
            seq_or_id: seq,
            aux0: host_poll_us,
            aux1: viewer_rx_us,
            aux2: viewer_ui_apply_us,
            aux3: viewer_vsync_us as i64,
            field_a: 0,
            field_b: 0,
            field_c: 0,
            field_d: 0,
            kind: FlightRecordKind::CursorTrace as u8,
            role: role.to_u8(),
            flags: 0,
        }
    }

    /// Construct an attributed drop-event record.
    #[inline]
    #[must_use]
    pub const fn drop_event(
        ts_us: u64,
        role: TraceRole,
        capture_seq: u64,
        frame_id: Option<u32>,
        stage: DropStage,
        detail_code: u32,
    ) -> Self {
        let (fid, flags) = match frame_id {
            Some(id) => (id, flight_flags::HAS_FRAME_ID),
            None => (0, 0),
        };
        Self {
            ts_us,
            seq_or_id: capture_seq,
            aux0: 0,
            aux1: 0,
            aux2: 0,
            aux3: 0,
            field_a: fid,
            field_b: detail_code,
            field_c: 0,
            field_d: stage.to_u16(),
            kind: FlightRecordKind::DropEvent as u8,
            role: role.to_u8(),
            flags,
        }
    }

    /// Construct a 1-second network-window summary record (fixed-point 0.01 precision for floats).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub fn net_window(
        ts_us: u64,
        role: TraceRole,
        path_kind: PathKindCode,
        hybrid_pq: bool,
        mtu: u16,
        rtt_p50_ms: f64,
        rtt_p99_ms: f64,
        congestion_events: u64,
        packet_loss_pct: f64,
        abr_target_kbps: u32,
        abr_switches: u32,
        idr_count: u32,
        freeze_ms: u64,
        active_mbps: f64,
    ) -> Self {
        let rtt_p50_scaled = (rtt_p50_ms.max(0.0) * 100.0).round().min(u32::MAX as f64) as u32;
        let rtt_p99_scaled = (rtt_p99_ms.max(0.0) * 100.0).round().min(u32::MAX as f64) as u32;
        let loss_scaled = (packet_loss_pct.max(0.0) * 100.0)
            .round()
            .min(u32::MAX as f64) as u32;
        let mbps_scaled = (active_mbps.max(0.0) * 1000.0).round().min(u32::MAX as f64) as u32;
        Self {
            ts_us,
            seq_or_id: congestion_events,
            aux0: ((rtt_p50_scaled as u64) << 32) | (rtt_p99_scaled as u64),
            aux1: ((loss_scaled as u64) << 32) | (mbps_scaled as u64),
            aux2: freeze_ms,
            aux3: ((abr_switches as i64) << 32) | (idr_count as i64),
            field_a: abr_target_kbps,
            field_b: 0,
            field_c: mtu,
            field_d: path_kind as u16,
            kind: FlightRecordKind::NetWindow as u8,
            role: role.to_u8(),
            flags: if hybrid_pq {
                flight_flags::HYBRID_PQ
            } else {
                0
            },
        }
    }

    /// Construct a 1-second device-window summary record.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub fn device_window(
        ts_us: u64,
        role: TraceRole,
        thermal_state: ThermalStateCode,
        temp_c: f32,
        cpu_pct: f32,
        wifi_rssi_dbm: i32,
        battery_pct: u8,
        rss_mb: f32,
        open_fds: u32,
        threads: u32,
    ) -> Self {
        let temp_scaled = (temp_c * 10.0)
            .round()
            .clamp(i16::MIN as f32, i16::MAX as f32) as i16 as u16;
        let cpu_scaled = (cpu_pct.max(0.0) * 10.0).round().min(u16::MAX as f32) as u16;
        let rss_scaled = (rss_mb.max(0.0) * 10.0).round().min(u32::MAX as f32) as u32;
        Self {
            ts_us,
            seq_or_id: ((open_fds as u64) << 32) | (threads as u64),
            aux0: rss_scaled as u64,
            aux1: ((temp_scaled as u64) << 16) | (cpu_scaled as u64),
            aux2: battery_pct as u64,
            aux3: wifi_rssi_dbm as i64,
            field_a: 0,
            field_b: 0,
            field_c: 0,
            field_d: thermal_state as u16,
            kind: FlightRecordKind::DeviceWindow as u8,
            role: role.to_u8(),
            flags: 0,
        }
    }

    /// Convert this binary flight record into a structured `schema_version: 1` [`TraceEvent`].
    /// Returns `None` for empty or companion stage-only records (merged during dump).
    #[must_use]
    pub fn to_trace_event(self) -> Option<TraceEvent> {
        let role = TraceRole::from_u8(self.role);
        match FlightRecordKind::from_u8(self.kind) {
            FlightRecordKind::Empty
            | FlightRecordKind::HostStages
            | FlightRecordKind::ViewerStages => None,
            FlightRecordKind::FrameHost => {
                let frame_id = (self.aux2 >> 32) as u32;
                let host_total_us = self.aux2 & 0xFFFF_FFFF;
                let raw_aux3 = self.aux3 as u64;
                let fec_group = (raw_aux3 & 0xFFFF_FFFF) as u32;
                let wire_with_fec_bytes = (raw_aux3 >> 32) as u32;
                Some(TraceEvent::new(
                    self.ts_us,
                    role,
                    TraceEventKind::FrameHost {
                        capture_seq: self.seq_or_id,
                        frame_id,
                        is_keyframe: (self.flags & flight_flags::KEYFRAME) != 0,
                        is_idle_keepalive: (self.flags & flight_flags::IDLE_KEEPALIVE) != 0,
                        wire_bytes: self.field_a,
                        wire_with_fec_bytes,
                        slice_count: self.field_c,
                        fec_group,
                        abr_kbps: self.field_b,
                        last_injected_input_seq: self.aux0,
                        source_pts_us: self.aux1,
                        host_total_us,
                    },
                ))
            }
            FlightRecordKind::FrameViewer => {
                let frame_id = (self.seq_or_id >> 32) as u32;
                let inter_frame_gap_us = self.seq_or_id & 0xFFFF_FFFF;
                let viewer_present_call_us = self.aux2;
                let viewer_first_slice_us =
                    viewer_present_call_us.saturating_sub(self.field_b as u64);
                let fec_wasted_bytes = ((self.field_d as u32) << 16) | (self.field_c as u32);
                Some(TraceEvent::new(
                    self.ts_us,
                    role,
                    TraceEventKind::FrameViewer {
                        frame_id,
                        last_injected_input_seq: self.aux0,
                        zero_copy: (self.flags & flight_flags::ZERO_COPY) != 0,
                        fec_recovered: (self.flags & flight_flags::FEC_RECOVERED) != 0,
                        fec_wasted_bytes,
                        inter_frame_gap_us,
                        pacing_error_us: self.aux3,
                        viewer_total_us: self.field_a as u64,
                        host_capture_ts_us: self.aux1,
                        viewer_first_slice_us,
                        viewer_present_call_us,
                    },
                ))
            }
            FlightRecordKind::FramePresent => Some(TraceEvent::new(
                self.ts_us,
                role,
                TraceEventKind::FramePresent {
                    frame_id: self.field_a,
                    present_call_us: self.aux0,
                    present_ts_us: self.aux1,
                    present_call_to_vsync_us: self.aux2,
                    vsync_missed: (self.flags & flight_flags::VSYNC_MISSED) != 0,
                },
            )),
            FlightRecordKind::ClockSync => Some(TraceEvent::new(
                self.ts_us,
                role,
                TraceEventKind::ClockSync {
                    seq: self.seq_or_id,
                    t1_tx_us: self.aux0,
                    t2_rx_us: self.aux1,
                    t3_tx_us: self.aux2,
                    t4_rx_us: self.aux3 as u64,
                    usb_side_channel: (self.flags & flight_flags::USB_SIDE_CHANNEL) != 0,
                },
            )),
            FlightRecordKind::InputTrace => {
                let host_rx_us = self.aux3 as u64;
                let host_inject_us = host_rx_us.saturating_add(self.field_a as u64);
                Some(TraceEvent::new(
                    self.ts_us,
                    role,
                    TraceEventKind::InputTrace {
                        seq: self.seq_or_id,
                        kind: InputKindCode::from_u16(self.field_c).as_str().to_owned(),
                        key_code: self.field_d,
                        os_event_ts_us: self.aux0,
                        ui_rx_us: self.aux1,
                        tx_us: self.aux2,
                        host_rx_us,
                        host_inject_us,
                    },
                ))
            }
            FlightRecordKind::CursorTrace => Some(TraceEvent::new(
                self.ts_us,
                role,
                TraceEventKind::CursorTrace {
                    seq: self.seq_or_id,
                    host_poll_us: self.aux0,
                    viewer_rx_us: self.aux1,
                    viewer_ui_apply_us: self.aux2,
                    viewer_vsync_us: self.aux3 as u64,
                },
            )),
            FlightRecordKind::DropEvent => {
                let stage = DropStage::from_u16(self.field_d);
                let frame_id = if (self.flags & flight_flags::HAS_FRAME_ID) != 0 {
                    Some(self.field_a)
                } else {
                    None
                };
                let detail = if self.field_b == 0 {
                    stage.as_str().to_owned()
                } else {
                    format!("{}:code={}", stage.as_str(), self.field_b)
                };
                Some(TraceEvent::new(
                    self.ts_us,
                    role,
                    TraceEventKind::DropEvent {
                        capture_seq: self.seq_or_id,
                        frame_id,
                        stage,
                        detail,
                    },
                ))
            }
            FlightRecordKind::NetWindow => {
                let rtt_p50_ms = ((self.aux0 >> 32) as u32) as f64 / 100.0;
                let rtt_p99_ms = (self.aux0 as u32) as f64 / 100.0;
                let packet_loss_pct = ((self.aux1 >> 32) as u32) as f64 / 100.0;
                let active_mbps = (self.aux1 as u32) as f64 / 1000.0;
                let abr_switches = ((self.aux3 as u64) >> 32) as u32;
                let idr_count = (self.aux3 as u64 & 0xFFFF_FFFF) as u32;
                Some(TraceEvent::new(
                    self.ts_us,
                    role,
                    TraceEventKind::NetWindow {
                        path_kind: PathKindCode::from_u16(self.field_d).as_str().to_owned(),
                        hybrid_pq: (self.flags & flight_flags::HYBRID_PQ) != 0,
                        mtu: self.field_c,
                        rtt_p50_ms,
                        rtt_p99_ms,
                        congestion_events: self.seq_or_id,
                        packet_loss_pct,
                        abr_target_kbps: self.field_a,
                        abr_switches,
                        idr_count,
                        freeze_ms: self.aux2,
                        active_mbps,
                    },
                ))
            }
            FlightRecordKind::DeviceWindow => {
                let open_fds = (self.seq_or_id >> 32) as u32;
                let threads = (self.seq_or_id & 0xFFFF_FFFF) as u32;
                let rss_mb = self.aux0 as f32 / 10.0;
                let temp_raw = ((self.aux1 >> 16) & 0xFFFF) as u16 as i16;
                let temp_c = temp_raw as f32 / 10.0;
                let cpu_pct = (self.aux1 & 0xFFFF) as f32 / 10.0;
                Some(TraceEvent::new(
                    self.ts_us,
                    role,
                    TraceEventKind::DeviceWindow {
                        thermal_state: ThermalStateCode::from_u16(self.field_d).as_str().to_owned(),
                        temp_c,
                        cpu_pct,
                        wifi_rssi_dbm: self.aux3 as i32,
                        cellular_rat: String::new(),
                        battery_pct: (self.aux2 & 0xFF) as u8,
                        rss_mb,
                        open_fds,
                        threads,
                    },
                ))
            }
        }
    }
}

/// Wait-free, lock-free SPSC producer handle backed by `rtrb::Producer<FlightRecord>`.
///
/// Hot-path threads (capture, encode, decode, input) can each hold a dedicated
/// [`FlightRecorderProducer`] to push 64-byte [`FlightRecord`]s with zero locks and
/// zero heap allocations.
pub struct FlightRecorderProducer {
    prod: Producer<FlightRecord>,
    dropped: u64,
}

impl FlightRecorderProducer {
    /// Push a [`FlightRecord`] into the lock-free `rtrb` staging ring (zero heap allocs).
    /// Returns `false` if the staging ring was full (caller should ensure periodic draining).
    #[inline]
    pub fn record(&mut self, rec: FlightRecord) -> bool {
        match self.prod.push(rec) {
            Ok(()) => true,
            Err(_) => {
                self.dropped = self.dropped.saturating_add(1);
                false
            }
        }
    }

    /// Number of records dropped because the `rtrb` staging ring was full.
    #[inline]
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Number of free slots remaining in the `rtrb` staging ring.
    #[inline]
    #[must_use]
    pub fn slots_free(&self) -> usize {
        self.prod.slots()
    }
}

/// Pre-allocated fixed-size overwrite-oldest circular buffer (zero heap allocs after init).
struct FixedOverwriteRing {
    buf: Box<[FlightRecord]>,
    write_idx: usize,
    len: usize,
    total_written: u64,
    overwritten: u64,
    consumers: Vec<Consumer<FlightRecord>>,
}

impl FixedOverwriteRing {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            buf: vec![FlightRecord::default(); cap].into_boxed_slice(),
            write_idx: 0,
            len: 0,
            total_written: 0,
            overwritten: 0,
            consumers: Vec::new(),
        }
    }

    #[inline]
    fn push_overwrite(&mut self, rec: FlightRecord) {
        let cap = self.buf.len();
        if self.len == cap {
            self.overwritten = self.overwritten.saturating_add(1);
        } else {
            self.len += 1;
        }
        self.buf[self.write_idx] = rec;
        self.write_idx = (self.write_idx + 1) % cap;
        self.total_written = self.total_written.saturating_add(1);
    }

    fn drain_consumers(&mut self) -> usize {
        let mut drained = 0usize;
        let cap = self.buf.len();
        for cons in &mut self.consumers {
            while let Ok(rec) = cons.pop() {
                if self.len == cap {
                    self.overwritten = self.overwritten.saturating_add(1);
                } else {
                    self.len += 1;
                }
                self.buf[self.write_idx] = rec;
                self.write_idx = (self.write_idx + 1) % cap;
                self.total_written = self.total_written.saturating_add(1);
                drained += 1;
            }
        }
        drained
    }

    fn snapshot_chronological(&self) -> Vec<FlightRecord> {
        let cap = self.buf.len();
        let mut out = Vec::with_capacity(self.len);
        if self.len == 0 {
            return out;
        }
        let start = if self.len == cap { self.write_idx } else { 0 };
        for i in 0..self.len {
            out.push(self.buf[(start + i) % cap]);
        }
        out
    }
}

/// Statistics snapshot for [`FlightRecorder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlightRecorderStats {
    pub capacity: usize,
    pub buffered: usize,
    pub total_written: u64,
    pub overwritten: u64,
    pub bytes_allocated: usize,
}

/// Always-on, fixed-size (~1 MiB) zero-allocation flight recorder backed by `rtrb` SPSC
/// staging rings and a pre-allocated overwrite-oldest binary ring buffer.
pub struct FlightRecorder {
    role: TraceRole,
    inner: Mutex<FixedOverwriteRing>,
}

impl FlightRecorder {
    /// Create a new flight recorder with the default ~1 MiB (16,384 × 64 B) ring buffer.
    #[must_use]
    pub fn new(role: TraceRole) -> Self {
        Self::with_capacity(role, DEFAULT_FLIGHT_RING_CAPACITY)
    }

    /// Create a new flight recorder with an explicit record capacity.
    #[must_use]
    pub fn with_capacity(role: TraceRole, capacity: usize) -> Self {
        Self {
            role,
            inner: Mutex::new(FixedOverwriteRing::new(capacity)),
        }
    }

    /// Create a lock-free `rtrb` SPSC [`FlightRecorderProducer`] wired into this recorder.
    ///
    /// Hot-path producers push directly to the `rtrb` ring without acquiring any lock or
    /// allocating on the heap.
    #[must_use]
    pub fn create_producer(&self, staging_capacity: usize) -> FlightRecorderProducer {
        let (prod, cons) = RingBuffer::<FlightRecord>::new(staging_capacity.max(16));
        if let Ok(mut guard) = self.inner.lock() {
            guard.consumers.push(cons);
        }
        FlightRecorderProducer { prod, dropped: 0 }
    }

    /// Directly record a [`FlightRecord`] into the overwrite-oldest ring (zero heap allocs).
    pub fn record(&self, rec: FlightRecord) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.push_overwrite(rec);
        }
    }

    /// Drain all registered `rtrb` SPSC producers into the overwrite-oldest archive ring
    /// (zero heap allocations). Returns the number of records drained.
    pub fn drain_producers(&self) -> usize {
        match self.inner.lock() {
            Ok(mut guard) => guard.drain_consumers(),
            Err(_) => 0,
        }
    }

    /// Return current ring occupancy and overwrite counters.
    #[must_use]
    pub fn stats(&self) -> FlightRecorderStats {
        match self.inner.lock() {
            Ok(mut guard) => {
                guard.drain_consumers();
                FlightRecorderStats {
                    capacity: guard.buf.len(),
                    buffered: guard.len,
                    total_written: guard.total_written,
                    overwritten: guard.overwritten,
                    bytes_allocated: guard.buf.len() * std::mem::size_of::<FlightRecord>(),
                }
            }
            Err(_) => FlightRecorderStats {
                capacity: 0,
                buffered: 0,
                total_written: 0,
                overwritten: 0,
                bytes_allocated: 0,
            },
        }
    }

    /// Take a chronological snapshot (oldest → newest) of all buffered [`FlightRecord`]s.
    #[must_use]
    pub fn snapshot(&self) -> Vec<FlightRecord> {
        match self.inner.lock() {
            Ok(mut guard) => {
                guard.drain_consumers();
                guard.snapshot_chronological()
            }
            Err(_) => Vec::new(),
        }
    }

    /// Convert all buffered [`FlightRecord`]s into valid `schema_version: 1` [`TraceEvent`]s,
    /// merging companion stage-timing records into their corresponding frame events.
    #[must_use]
    pub fn to_trace_events(&self, reason: &str) -> Vec<TraceEvent> {
        let records = self.snapshot();
        convert_flight_records_to_events(&records, self.role, reason)
    }

    /// Freeze and dump the buffered flight-recorder ring into a `schema_version: 1` JSONL file.
    ///
    /// Returns the number of JSONL [`TraceEvent`] lines written.
    pub fn dump_to_jsonl(&self, path: &Path, reason: &str) -> std::io::Result<usize> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let events = self.to_trace_events(reason);
        let file = File::create(path)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        for ev in &events {
            serde_json::to_writer(&mut writer, ev)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            writer.write_all(b"\n")?;
        }
        writer.flush()?;
        Ok(events.len())
    }
}

fn convert_flight_records_to_events(
    records: &[FlightRecord],
    default_role: TraceRole,
    reason: &str,
) -> Vec<TraceEvent> {
    // First index any companion HostStages / ViewerStages records by frame_id so they
    // attach cleanly to the corresponding FrameHost / FrameViewer `stages_us` map.
    let mut host_stage_map: BTreeMap<u32, BTreeMap<String, u64>> = BTreeMap::new();
    let mut viewer_stage_map: BTreeMap<u32, BTreeMap<String, u64>> = BTreeMap::new();

    for rec in records {
        match FlightRecordKind::from_u8(rec.kind) {
            FlightRecordKind::HostStages => {
                let mut m = BTreeMap::new();
                let s0 = (rec.aux0 >> 32) as u32;
                let s1 = (rec.aux0 & 0xFFFF_FFFF) as u32;
                let s2 = (rec.aux1 >> 32) as u32;
                let s3 = (rec.aux1 & 0xFFFF_FFFF) as u32;
                let s4 = (rec.aux2 >> 32) as u32;
                let s5 = (rec.aux2 & 0xFFFF_FFFF) as u32;
                let s6 = (rec.aux3 as u64 & 0xFFFF_FFFF) as u32;
                m.insert(host_stages::SOURCE_PTS_TO_DEQUEUE.to_owned(), s0 as u64);
                m.insert(host_stages::DEQUEUE_TO_ENC_IN.to_owned(), s1 as u64);
                m.insert(host_stages::COLOR_CONVERT.to_owned(), s2 as u64);
                m.insert(host_stages::ENCODE.to_owned(), s3 as u64);
                m.insert(host_stages::ENC_OUT_QUEUE.to_owned(), s4 as u64);
                m.insert(host_stages::CHANNEL_QUEUE.to_owned(), s5 as u64);
                m.insert(host_stages::QUIC_SLICE_TX.to_owned(), s6 as u64);
                host_stage_map.insert(rec.field_a, m);
            }
            FlightRecordKind::ViewerStages => {
                let mut m = BTreeMap::new();
                let s0 = (rec.aux0 >> 32) as u32;
                let s1 = (rec.aux0 & 0xFFFF_FFFF) as u32;
                let s2 = (rec.aux1 >> 32) as u32;
                let s3 = (rec.aux1 & 0xFFFF_FFFF) as u32;
                let s4 = (rec.aux2 & 0xFFFF_FFFF) as u32;
                m.insert(
                    viewer_stages::WIRE_FIRST_TO_LAST_SLICE.to_owned(),
                    s0 as u64,
                );
                m.insert(viewer_stages::REASM_TO_DEC_IN.to_owned(), s1 as u64);
                m.insert(viewer_stages::DECODE.to_owned(), s2 as u64);
                m.insert(viewer_stages::GPU_UPLOAD.to_owned(), s3 as u64);
                m.insert(viewer_stages::TO_PRESENT_CALL.to_owned(), s4 as u64);
                viewer_stage_map.insert(rec.field_a, m);
            }
            _ => {}
        }
    }

    let mut out = Vec::with_capacity(records.len());
    for rec in records {
        if let Some(mut ev) = rec.to_trace_event() {
            match &ev.event {
                TraceEventKind::FrameHost { frame_id, .. } => {
                    if let Some(stages) = host_stage_map.remove(frame_id) {
                        ev.stages_us = stages;
                    }
                }
                TraceEventKind::FrameViewer { frame_id, .. } => {
                    if let Some(stages) = viewer_stage_map.remove(frame_id) {
                        ev.stages_us = stages;
                    }
                }
                _ => {}
            }
            out.push(ev);
        }
    }

    // Tag the last event (or emit a lightweight SessionMeta marker if empty) with dump_reason.
    if !reason.is_empty() {
        if let Some(last) = out.last_mut() {
            last.tags
                .insert("flight_dump_reason".to_owned(), reason.to_owned());
        } else {
            out.push(
                TraceEvent::new(
                    0,
                    default_role,
                    TraceEventKind::SessionMeta {
                        git_sha: String::new(),
                        os: std::env::consts::OS.to_owned(),
                        codec: String::new(),
                        source: "flight_recorder_empty".to_owned(),
                        width: 0,
                        height: 0,
                        target_fps: 0,
                        path_kind: String::new(),
                        hybrid_pq: false,
                        protocol: String::new(),
                        sndbuf_bytes: 0,
                        rcvbuf_bytes: 0,
                        handshake_ms: 0.0,
                        time_to_first_frame_ms: 0.0,
                    },
                )
                .with_tag("flight_dump_reason", reason),
            );
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Automatic + Manual Anomaly Trigger Detector (§4 Component A)
// ---------------------------------------------------------------------------

/// Anomaly condition detected by [`AnomalyDetector`] that should trigger a paired
/// flight-recorder dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnomalyTrigger {
    Freeze {
        freeze_ms: u64,
    },
    PacingHitch {
        pacing_error_us: i64,
    },
    IdrStorm {
        idrs_in_window: usize,
        window_ms: u64,
    },
    AbrCollapse {
        peak_kbps: u32,
        current_kbps: u32,
        drop_pct: u32,
    },
    Manual {
        reason: String,
    },
}

impl AnomalyTrigger {
    /// Concise machine-readable reason label suitable for `dump_to_jsonl`.
    #[must_use]
    pub fn reason_label(&self) -> String {
        match self {
            Self::Freeze { freeze_ms } => format!("auto_freeze_{freeze_ms}ms"),
            Self::PacingHitch { pacing_error_us } => {
                format!("auto_pacing_hitch_{}us", pacing_error_us.unsigned_abs())
            }
            Self::IdrStorm { idrs_in_window, .. } => format!("auto_idr_storm_{idrs_in_window}"),
            Self::AbrCollapse { drop_pct, .. } => format!("auto_abr_collapse_{drop_pct}pct"),
            Self::Manual { reason } => format!("manual_{reason}"),
        }
    }
}

/// Zero-allocation anomaly trigger evaluator enforcing harness §4 automatic rules:
/// - Freeze `> 250 ms`
/// - Pacing error `|pacing_error_us| > 35_000`
/// - `> 3` IDRs within a `5 s` rolling window
/// - ABR collapse `> 60%` relative to recent peak
pub struct AnomalyDetector {
    freeze_threshold_ms: u64,
    pacing_threshold_us: u64,
    idr_window_us: u64,
    idr_max_count: usize,
    abr_collapse_pct: u32,
    cooldown_us: u64,
    last_trigger_ts_us: Option<u64>,
    /// Fixed circular ring of recent IDR timestamps (zero heap allocs).
    idr_ring: [u64; 16],
    idr_write: usize,
    idr_len: usize,
    /// Recent ABR peak & timestamp for collapse detection.
    abr_peak_kbps: u32,
    abr_peak_ts_us: u64,
    abr_peak_window_us: u64,
}

impl Default for AnomalyDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl AnomalyDetector {
    /// Create a detector initialized with the §4 production thresholds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            freeze_threshold_ms: 250,
            pacing_threshold_us: 35_000,
            idr_window_us: 5_000_000,
            idr_max_count: 3,
            abr_collapse_pct: 60,
            cooldown_us: 5_000_000,
            last_trigger_ts_us: None,
            idr_ring: [0; 16],
            idr_write: 0,
            idr_len: 0,
            abr_peak_kbps: 0,
            abr_peak_ts_us: 0,
            abr_peak_window_us: 10_000_000,
        }
    }

    /// Override cooldown duration between automatic triggers (in microseconds).
    #[must_use]
    pub const fn with_cooldown_us(mut self, cooldown_us: u64) -> Self {
        self.cooldown_us = cooldown_us;
        self
    }

    fn allow_auto(&mut self, ts_us: u64) -> bool {
        if let Some(last) = self.last_trigger_ts_us
            && ts_us.saturating_sub(last) < self.cooldown_us
        {
            return false;
        }
        self.last_trigger_ts_us = Some(ts_us);
        true
    }

    /// Evaluate a viewer frame's pacing error and freeze gap.
    pub fn observe_viewer_frame(
        &mut self,
        ts_us: u64,
        pacing_error_us: i64,
        freeze_ms: u64,
    ) -> Option<AnomalyTrigger> {
        if freeze_ms > self.freeze_threshold_ms && self.allow_auto(ts_us) {
            return Some(AnomalyTrigger::Freeze { freeze_ms });
        }
        if pacing_error_us.unsigned_abs() > self.pacing_threshold_us && self.allow_auto(ts_us) {
            return Some(AnomalyTrigger::PacingHitch { pacing_error_us });
        }
        None
    }

    /// Record a keyframe / IDR event at `ts_us`; triggers if `> 3` IDRs occur within `5 s`.
    pub fn observe_idr(&mut self, ts_us: u64) -> Option<AnomalyTrigger> {
        self.idr_ring[self.idr_write] = ts_us;
        self.idr_write = (self.idr_write + 1) % self.idr_ring.len();
        if self.idr_len < self.idr_ring.len() {
            self.idr_len += 1;
        }

        let mut in_window = 0usize;
        for i in 0..self.idr_len {
            let t = self.idr_ring[i];
            if ts_us.saturating_sub(t) <= self.idr_window_us {
                in_window += 1;
            }
        }

        if in_window > self.idr_max_count && self.allow_auto(ts_us) {
            return Some(AnomalyTrigger::IdrStorm {
                idrs_in_window: in_window,
                window_ms: self.idr_window_us / 1_000,
            });
        }
        None
    }

    /// Record an ABR bitrate sample (kbps); triggers on collapse `> 60%` below recent peak.
    pub fn observe_abr_kbps(&mut self, ts_us: u64, current_kbps: u32) -> Option<AnomalyTrigger> {
        if current_kbps == 0 {
            return None;
        }
        if ts_us.saturating_sub(self.abr_peak_ts_us) > self.abr_peak_window_us
            || current_kbps >= self.abr_peak_kbps
        {
            self.abr_peak_kbps = current_kbps;
            self.abr_peak_ts_us = ts_us;
            return None;
        }
        let peak = self.abr_peak_kbps;
        if peak > 0 && current_kbps < peak {
            let drop_pct = (((peak - current_kbps) as u64 * 100) / peak as u64) as u32;
            if drop_pct > self.abr_collapse_pct && self.allow_auto(ts_us) {
                let trigger = AnomalyTrigger::AbrCollapse {
                    peak_kbps: peak,
                    current_kbps,
                    drop_pct,
                };
                // Reset peak to current after triggering so recovery starts fresh.
                self.abr_peak_kbps = current_kbps;
                self.abr_peak_ts_us = ts_us;
                return Some(trigger);
            }
        }
        None
    }

    /// Construct an explicit manual dump trigger (ignores automatic cooldown).
    pub fn trigger_manual(&mut self, ts_us: u64, reason: &str) -> AnomalyTrigger {
        self.last_trigger_ts_us = Some(ts_us);
        AnomalyTrigger::Manual {
            reason: reason.to_owned(),
        }
    }
}

// ---------------------------------------------------------------------------
// Optional Non-Blocking Streaming JSONL TraceWriter
// ---------------------------------------------------------------------------

enum TraceWriterCmd {
    Event(Box<TraceEvent>),
    Flush(mpsc::SyncSender<std::io::Result<()>>),
    Shutdown,
}

/// Optional non-blocking buffered JSONL streaming writer for benchmark/capture runs.
///
/// Hot-path callers invoke [`TraceWriter::emit`], which performs a bounded non-blocking
/// channel send; a dedicated OS writer thread serializes and writes lines via `BufWriter`.
pub struct TraceWriter {
    path: PathBuf,
    tx: Option<mpsc::SyncSender<TraceWriterCmd>>,
    dropped: AtomicU64,
    handle: Option<JoinHandle<()>>,
}

impl TraceWriter {
    /// Open or create `path` and spawn a background buffered JSONL writer thread.
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        Self::open_with_capacity(path, 8_192)
    }

    /// Open `path` with an explicit bounded channel capacity.
    pub fn open_with_capacity(path: impl AsRef<Path>, channel_cap: usize) -> std::io::Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = File::create(&path_buf)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        let (tx, rx) = mpsc::sync_channel::<TraceWriterCmd>(channel_cap.max(16));

        let handle = thread::Builder::new()
            .name("plugged-in-trace-writer".to_owned())
            .spawn(move || {
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        TraceWriterCmd::Event(ev) => {
                            if serde_json::to_writer(&mut writer, &*ev).is_ok() {
                                let _ = writer.write_all(b"\n");
                            }
                        }
                        TraceWriterCmd::Flush(ack) => {
                            let res = writer.flush();
                            let _ = ack.send(res);
                        }
                        TraceWriterCmd::Shutdown => {
                            let _ = writer.flush();
                            break;
                        }
                    }
                }
                let _ = writer.flush();
            })?;

        Ok(Self {
            path: path_buf,
            tx: Some(tx),
            dropped: AtomicU64::new(0),
            handle: Some(handle),
        })
    }

    /// Queue a [`TraceEvent`] without blocking the caller. Returns `false` if the bounded
    /// channel was full and the event was dropped.
    pub fn emit(&self, event: TraceEvent) -> bool {
        let Some(tx) = &self.tx else {
            return false;
        };
        match tx.try_send(TraceWriterCmd::Event(Box::new(event))) {
            Ok(()) => true,
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Wait until all previously queued events have been serialized and flushed to disk.
    pub fn flush(&self) -> std::io::Result<()> {
        let Some(tx) = &self.tx else {
            return Ok(());
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        tx.send(TraceWriterCmd::Flush(ack_tx))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "writer closed"))?;
        ack_rx
            .recv()
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "writer exited"))?
    }

    /// Number of events dropped due to writer backpressure.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Output JSONL file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TraceWriter {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(TraceWriterCmd::Shutdown);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;

    fn temp_path(name: &str) -> PathBuf {
        let pid = std::process::id();
        std::env::temp_dir().join(format!("plugged_in_telemetry_{pid}_{name}.jsonl"))
    }

    #[test]
    fn jsonl_round_trip_all_ten_event_kinds() {
        let events = vec![
            TraceEvent::new(
                100,
                TraceRole::Host,
                TraceEventKind::SessionMeta {
                    git_sha: "abc1234".to_owned(),
                    os: "macos".to_owned(),
                    codec: "hevc".to_owned(),
                    source: "display".to_owned(),
                    width: 1920,
                    height: 1080,
                    target_fps: 60,
                    path_kind: "DirectLan".to_owned(),
                    hybrid_pq: true,
                    protocol: "quic".to_owned(),
                    sndbuf_bytes: 49_152,
                    rcvbuf_bytes: 4_194_304,
                    handshake_ms: 14.5,
                    time_to_first_frame_ms: 42.2,
                },
            )
            .with_tag("gpu", "Apple M3"),
            TraceEvent::new(
                200,
                TraceRole::Viewer,
                TraceEventKind::ClockSync {
                    seq: 1,
                    t1_tx_us: 10_000,
                    t2_rx_us: 5_400,
                    t3_tx_us: 5_420,
                    t4_rx_us: 10_820,
                    usb_side_channel: false,
                },
            ),
            TraceEvent::new(
                300,
                TraceRole::Host,
                TraceEventKind::FrameHost {
                    capture_seq: 1,
                    frame_id: 1,
                    is_keyframe: true,
                    is_idle_keepalive: false,
                    wire_bytes: 18_400,
                    wire_with_fec_bytes: 21_200,
                    slice_count: 16,
                    fec_group: 1,
                    abr_kbps: 15_000,
                    last_injected_input_seq: 42,
                    source_pts_us: 1_000,
                    host_total_us: 3_500,
                },
            )
            .with_stage(host_stages::ENCODE, 2_800)
            .with_counter("slices_fec", 2),
            TraceEvent::new(
                400,
                TraceRole::Viewer,
                TraceEventKind::FrameViewer {
                    frame_id: 1,
                    last_injected_input_seq: 42,
                    zero_copy: true,
                    fec_recovered: false,
                    fec_wasted_bytes: 0,
                    inter_frame_gap_us: 16_667,
                    pacing_error_us: -120,
                    viewer_total_us: 2_100,
                    host_capture_ts_us: 1_000,
                    viewer_first_slice_us: 8_000,
                    viewer_present_call_us: 10_100,
                },
            )
            .with_stage(viewer_stages::DECODE, 1_400),
            TraceEvent::new(
                500,
                TraceRole::Viewer,
                TraceEventKind::FramePresent {
                    frame_id: 1,
                    present_call_us: 10_100,
                    present_ts_us: 14_200,
                    present_call_to_vsync_us: 4_100,
                    vsync_missed: false,
                },
            ),
            TraceEvent::new(
                600,
                TraceRole::Viewer,
                TraceEventKind::InputTrace {
                    seq: 42,
                    kind: "MouseAbs".to_owned(),
                    key_code: 0,
                    os_event_ts_us: 500,
                    ui_rx_us: 650,
                    tx_us: 700,
                    host_rx_us: 1_500,
                    host_inject_us: 1_650,
                },
            ),
            TraceEvent::new(
                700,
                TraceRole::Viewer,
                TraceEventKind::CursorTrace {
                    seq: 7,
                    host_poll_us: 1_000,
                    viewer_rx_us: 7_000,
                    viewer_ui_apply_us: 7_200,
                    viewer_vsync_us: 10_500,
                },
            ),
            TraceEvent::new(
                800,
                TraceRole::Host,
                TraceEventKind::DropEvent {
                    capture_seq: 2,
                    frame_id: None,
                    stage: DropStage::HostEncDroppedFlag,
                    detail: "vt_dropped".to_owned(),
                },
            ),
            TraceEvent::new(
                900,
                TraceRole::Host,
                TraceEventKind::NetWindow {
                    path_kind: "TailscaleDirect".to_owned(),
                    hybrid_pq: true,
                    mtu: 1232,
                    rtt_p50_ms: 8.4,
                    rtt_p99_ms: 14.2,
                    congestion_events: 1,
                    packet_loss_pct: 0.12,
                    abr_target_kbps: 12_000,
                    abr_switches: 2,
                    idr_count: 1,
                    freeze_ms: 0,
                    active_mbps: 11.4,
                },
            ),
            TraceEvent::new(
                1_000,
                TraceRole::Viewer,
                TraceEventKind::DeviceWindow {
                    thermal_state: "nominal".to_owned(),
                    temp_c: 38.5,
                    cpu_pct: 12.3,
                    wifi_rssi_dbm: -54,
                    cellular_rat: "5G-NR".to_owned(),
                    battery_pct: 84,
                    rss_mb: 142.5,
                    open_fds: 64,
                    threads: 18,
                },
            ),
        ];

        let path = temp_path("roundtrip");
        {
            let writer = TraceWriter::open(&path).expect("open trace writer");
            for ev in &events {
                assert!(writer.emit(ev.clone()));
            }
            writer.flush().expect("flush trace writer");
            assert_eq!(writer.dropped_count(), 0);
        }

        let file = File::open(&path).expect("reopen trace file");
        let parsed: Vec<TraceEvent> = std::io::BufReader::new(file)
            .lines()
            .map(|l| serde_json::from_str(&l.expect("line")).expect("parse TraceEvent"))
            .collect();
        let _ = fs::remove_file(&path);

        assert_eq!(parsed.len(), 10);
        assert_eq!(parsed, events);
    }

    #[test]
    fn flight_recorder_rtrb_wraparound_and_dump_to_jsonl() {
        assert_eq!(std::mem::size_of::<FlightRecord>(), 64);

        let recorder = FlightRecorder::with_capacity(TraceRole::Viewer, 16);
        let mut prod = recorder.create_producer(64);

        // Push 25 viewer frame records + companion stage records through lock-free rtrb.
        for i in 1..=25u32 {
            let ts = i as u64 * 16_667;
            let rec = FlightRecord::frame_viewer(
                ts,
                i,
                i as u64,
                true,
                false,
                0,
                16_667,
                if i == 20 { 42_000 } else { 150 },
                2_000,
                ts.saturating_sub(5_000),
                ts.saturating_sub(2_000),
                ts,
            );
            assert!(prod.record(rec));
        }
        assert_eq!(prod.dropped(), 0);

        let drained = recorder.drain_producers();
        assert_eq!(drained, 25);

        let st = recorder.stats();
        assert_eq!(st.capacity, 16);
        assert_eq!(st.buffered, 16);
        assert_eq!(st.total_written, 25);
        assert_eq!(st.overwritten, 9);
        assert_eq!(st.bytes_allocated, 16 * 64);

        // Oldest remaining must be frame_id 10, newest must be frame_id 25.
        let snap = recorder.snapshot();
        assert_eq!(snap.len(), 16);
        let first_id = (snap[0].seq_or_id >> 32) as u32;
        let last_id = (snap[15].seq_or_id >> 32) as u32;
        assert_eq!(first_id, 10);
        assert_eq!(last_id, 25);

        // Also verify companion stage merging and dump_to_jsonl.
        recorder.record(FlightRecord::viewer_stages(
            25 * 16_667,
            25,
            300,
            100,
            1_200,
            200,
            200,
        ));
        let dump_path = temp_path("flight_dump");
        let written = recorder
            .dump_to_jsonl(&dump_path, "user_felt_lag")
            .expect("dump flight recorder");
        assert_eq!(written, 15); // 16 capacity - 1 companion ViewerStages merged into frame 25

        let file = File::open(&dump_path).expect("open dump");
        let parsed: Vec<TraceEvent> = std::io::BufReader::new(file)
            .lines()
            .map(|l| serde_json::from_str(&l.expect("line")).expect("parse dumped event"))
            .collect();
        let _ = fs::remove_file(&dump_path);

        assert_eq!(parsed.len(), 15);
        assert!(parsed.iter().all(|e| e.schema_version == SCHEMA_VERSION));
        let last = parsed.last().expect("last event");
        assert_eq!(
            last.tags.get("flight_dump_reason").map(String::as_str),
            Some("user_felt_lag")
        );
        assert_eq!(last.stages_us.get(viewer_stages::DECODE), Some(&1_200));
        assert_eq!(
            last.stages_us.get(viewer_stages::TO_PRESENT_CALL),
            Some(&200)
        );
    }

    #[test]
    fn anomaly_detector_triggers_all_rules() {
        let mut det = AnomalyDetector::new().with_cooldown_us(0);

        // Normal frame -> no trigger.
        assert_eq!(det.observe_viewer_frame(1_000_000, 2_000, 0), None);

        // 1. Freeze > 250 ms.
        assert_eq!(
            det.observe_viewer_frame(2_000_000, 1_000, 260),
            Some(AnomalyTrigger::Freeze { freeze_ms: 260 })
        );

        // 2. Pacing error > 35_000 us (negative or positive).
        assert_eq!(
            det.observe_viewer_frame(3_000_000, -36_500, 0),
            Some(AnomalyTrigger::PacingHitch {
                pacing_error_us: -36_500
            })
        );

        // 3. > 3 IDRs in 5 s (4th triggers).
        assert_eq!(det.observe_idr(10_000_000), None);
        assert_eq!(det.observe_idr(11_000_000), None);
        assert_eq!(det.observe_idr(12_000_000), None);
        assert_eq!(
            det.observe_idr(13_500_000),
            Some(AnomalyTrigger::IdrStorm {
                idrs_in_window: 4,
                window_ms: 5_000
            })
        );

        // 4. ABR collapse > 60%.
        assert_eq!(det.observe_abr_kbps(20_000_000, 20_000), None);
        assert_eq!(det.observe_abr_kbps(21_000_000, 10_000), None); // 50% drop -> ok
        assert_eq!(
            det.observe_abr_kbps(22_000_000, 7_000), // 65% drop -> triggers!
            Some(AnomalyTrigger::AbrCollapse {
                peak_kbps: 20_000,
                current_kbps: 7_000,
                drop_pct: 65
            })
        );

        // 5. Manual trigger.
        let manual = det.trigger_manual(23_000_000, "hotkey");
        assert_eq!(manual.reason_label(), "manual_hotkey");
    }

    #[test]
    fn default_flight_recorder_is_one_megabyte() {
        let rec = FlightRecorder::new(TraceRole::Host);
        let st = rec.stats();
        assert_eq!(st.capacity, 16_384);
        assert_eq!(st.bytes_allocated, 1_048_576);
    }

    #[test]
    fn frame_host_add_repeat_wire_accounting_preserves_fec_group() {
        let mut rec = FlightRecord::frame_host(
            300, 1, 7, false, false, 700, 1_500, 2, 4, 35_000, 0, 100, 200,
        );
        rec.add_repeat_wire_accounting(1, 800);
        match rec.to_trace_event().expect("frame_host converts").event {
            TraceEventKind::FrameHost {
                wire_bytes,
                wire_with_fec_bytes,
                slice_count,
                fec_group,
                ..
            } => {
                assert_eq!(wire_bytes, 700);
                assert_eq!(wire_with_fec_bytes, 2_300);
                assert_eq!(slice_count, 3);
                assert_eq!(fec_group, 4);
            }
            other => panic!("unexpected event kind: {other:?}"),
        }
    }

    #[test]
    fn gesture_input_kind_codes_preserve_existing_discriminants() {
        assert_eq!(InputKindCode::Other as u16, 0);
        assert_eq!(InputKindCode::MouseAbs as u16, 1);
        assert_eq!(InputKindCode::KeyDown as u16, 2);
        assert_eq!(InputKindCode::KeyUp as u16, 3);
        assert_eq!(InputKindCode::MouseButton as u16, 4);
        assert_eq!(InputKindCode::ScrollContinuous as u16, 5);
        assert_eq!(InputKindCode::Touch as u16, 6);
        assert_eq!(InputKindCode::ReleaseAll as u16, 7);
        assert_eq!(InputKindCode::GesturePinch as u16, 8);
        assert_eq!(InputKindCode::GestureSwipe as u16, 9);
        assert_eq!(InputKindCode::from_u16(8), InputKindCode::GesturePinch);
        assert_eq!(InputKindCode::from_u16(9), InputKindCode::GestureSwipe);
        assert_eq!(InputKindCode::GesturePinch.as_str(), "GesturePinch");
        assert_eq!(InputKindCode::GestureSwipe.as_str(), "GestureSwipe");
    }
}
