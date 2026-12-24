// SPDX-License-Identifier: Apache-2.0
//! Phase 0C deterministic end-to-end chain benchmark (`plugged-in-bench chain-e2e`).
//!
//! Provenance: clean-room implementation.
//!
//! Combines two fast, sleep-free, deterministic analyses:
//! 1. **2-Hop vs Shift-Left Portal Latency & Input-to-Photon Simulator:** drives
//!    [`InMemoryLink`] / [`NetProfile`], [`InputEvent`] / [`ReceiverKeyState`], and
//!    `plugged_in_media` framing (`EncodedFrame`, `slice_encoded_frame`, `FrameReassembler`)
//!    over a chronological virtual microsecond event clock (`push_datagram_bytes_at`) with
//!    physical display refresh coalescing (at most one frame per Mac/iPad vsync timestamp)
//!    across 372 frames and 600 input events for:
//!    - `current_2hop_wifi_usbc`
//!    - `fixed_2hop_eth_usbc`
//!    - `shift_left_portal_eth_usbc`
//! 2. **Synthetic 1920x1080 IDE / Fine-Text Visual Quality Oracle:** generates a dark-mode
//!    IDE frame with 1px-stroke red/green/blue/cyan syntax-highlighted glyph bars, thin UI
//!    borders, and panel text blocks, then evaluates BT.709 RGB/YUV round-trips, Mac
//!    `3440x1440 -> 1920x804` vertical aspect squash with true Gen-2 4:2:0 encoding at the
//!    squashed resolution, 4:4:4 chroma preservation, and the production `MAGIC_RTIL`
//!    lossless QOI-RGBX dirty-tile wire codec composited over the decoded Gen-1 4:2:0 base frame across:
//!    - `current_2hop_squashed`
//!    - `fixed_res_2hop_420`
//!    - `shift_left_portal_gen1_420`
//!    - `shift_left_444`
//!    - `hybrid_lossless_tile`

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::time::Instant;

use plugged_in_media::{
    DEFAULT_REORDER_GRACE_US, EncodedFrame, FrameReassembler, HevcParamSets, SliceConfig,
    VideoCodec, rgb_to_yuv_bt709_full, slice_encoded_frame, yuv_to_rgb_bt709_full,
};
use plugged_in_protocol::tile::{
    MAGIC_RTIL, StaticTileWireFrame, decode_qoi_rgbx, encode_qoi_rgbx,
};
use plugged_in_protocol::{INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, ReceiverKeyState};
use plugged_in_transport::{InMemoryLink, NetProfile};
use serde::Serialize;

const FRAME_WIDTH: usize = 1920;
const FRAME_HEIGHT: usize = 1080;
const SQUASH_HEIGHT: usize = 804; // 1920 * (1440 / 3440) = 803.72 -> 804
const TILE_SIZE: usize = 64;

const SIM_FRAMES: usize = 372; // 6.2 s at 60 Hz (covers all 600 inputs + tail frames)
const SIM_INPUTS: usize = 600; // 6.0 s at 100 Hz
const LINUX_CAPTURE_PERIOD_US: u64 = 16_678; // 59.96 Hz HDMI-1 (real asynchronous crystal drift vs iPad 60 Hz)
const MAC_DISPLAY_PERIOD_US: u64 = 10_000; // 100 Hz Mac main display
const IPAD_DISPLAY_PERIOD_US: u64 = 16_667; // 60.00 Hz iPad 9th Gen LCD
const INPUT_PERIOD_US: u64 = 10_000; // 100 Hz cadence
const SLICE_PACING_US: u64 = 45;
const SIM_P_FRAME_PAYLOAD_BYTES: usize = 18 * 1024;
const SIM_IDR_FRAME_PAYLOAD_BYTES: usize = 160 * 1024;
const SIM_MAX_DATAGRAM_BYTES: usize = 1180;
const PORTAL_VIDEO_PREFIX_BYTES: usize = 9; // "PVID" (4) + (stream_id | 0x80) (1) + stream_gen (4)
const MAC_COMPOSITOR_PHASE_US: u64 = 4_100;
const IPAD_DISPLAY_PHASE_US: u64 = 9_300;
const KEYFRAME_ENCODE_PENALTY_US: u64 = 4_000;
const LINK_CAPACITY: usize = 8192;
const CLEAN_LINK_SEED: u64 = 0x0C01_0002;

const MIN_CLEAN_PRESENTED_PCT: usize = 95;
// Under WIFI_NOISY (3% burst loss, 1.5% reorder with +9 ms delay, 4.5 ms jitter), ~97% of frames
// survive reassembly while ~28% genuinely coalesce on 100 Hz Mac / 60 Hz iPad vsyncs.
const MIN_WIFI_PRESENTED_PCT: usize = 65;
const MIN_WIFI_DELIVERED_PCT: usize = 90;
const MIN_CLEAN_I2P_PCT: usize = 95;
const PORTAL_VS_FIXED_MIN_REDUCTION_PCT: f64 = 35.0;
const PORTAL_VS_CURRENT_MIN_REDUCTION_PCT: f64 = 50.0;

const ETH_CLEAN_PROFILE: NetProfile = NetProfile {
    name: "eth_clean",
    base_latency_us: 550,
    jitter_us: 100,
    loss_prob: 0.0,
    burst_stay_prob: 0.0,
    reorder_prob: 0.0,
};

const USBC_CLEAN_PROFILE: NetProfile = NetProfile {
    name: "usbc_clean",
    base_latency_us: 1_000,
    jitter_us: 150,
    loss_prob: 0.0,
    burst_stay_prob: 0.0,
    reorder_prob: 0.0,
};

const KEY_POOL: [u16; 12] = [
    0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];

const TOPOLOGY_CURRENT: &str = "current_2hop_wifi_usbc";
const TOPOLOGY_FIXED: &str = "fixed_2hop_eth_usbc";
const TOPOLOGY_PORTAL: &str = "shift_left_portal_eth_usbc";

const VARIANT_SQUASHED: &str = "current_2hop_squashed";
const VARIANT_FIXED_420: &str = "fixed_res_2hop_420";
const VARIANT_PORTAL_GEN1_420: &str = "shift_left_portal_gen1_420";
const VARIANT_SHIFT_LEFT_444: &str = "shift_left_444";
const VARIANT_HYBRID_LOSSLESS: &str = "hybrid_lossless_tile";

/// Mac intermediate processing mode for the forward video path.
#[derive(Clone, Copy, Debug)]
enum MacVideoMode {
    /// Current 2-hop: VT decode + Rune compositor vsync wait + SCK capture + VT re-encode.
    DecodePresentSckReencode {
        decode_us: u64,
        sck_capture_us: u64,
        reencode_us: u64,
        compositor_extra_buffers: u64,
    },
    /// Fixed 2-hop: low-latency decode + Mac display refresh present + fast SCK + VT re-encode.
    LowLatencyPresentSckReencode {
        decode_us: u64,
        sck_capture_us: u64,
        reencode_us: u64,
        compositor_extra_buffers: u64,
    },
    /// Shift-Left Portal: zero-reencode access-unit slice forwarding directly from Hop-1 to Hop-2.
    ZeroReencodeForward { forward_us: u64 },
}

#[derive(Clone, Copy, Debug)]
struct TopologySpec {
    name: &'static str,
    hop1_profile: NetProfile,
    hop2_profile: NetProfile,
    linux_encode_us: u64,
    mac_video: MacVideoMode,
    ipad_decode_us: u64,
    /// Extra 60 Hz swap buffers (`0` = double-buffered, `1` = triple-buffered).
    ipad_extra_buffers: u64,
    ipad_input_capture_us: u64,
    /// Mac reverse-path input delay (`0.2 ms` for Direct Input Bypass straight onto Linux `VO`).
    mac_input_relay_us: u64,
    linux_input_inject_us: u64,
    seed: u64,
}

const TOPOLOGIES: [TopologySpec; 3] = [
    TopologySpec {
        name: TOPOLOGY_CURRENT,
        hop1_profile: NetProfile::WIFI_NOISY,
        hop2_profile: USBC_CLEAN_PROFILE,
        linux_encode_us: 5_500,
        mac_video: MacVideoMode::DecodePresentSckReencode {
            decode_us: 3_500,
            sck_capture_us: 4_000,
            reencode_us: 6_500,
            compositor_extra_buffers: 0,
        },
        ipad_decode_us: 4_500,
        ipad_extra_buffers: 1,
        ipad_input_capture_us: 1_500,
        mac_input_relay_us: 4_500,
        linux_input_inject_us: 500,
        seed: 0x0C01_0001,
    },
    TopologySpec {
        name: TOPOLOGY_FIXED,
        hop1_profile: ETH_CLEAN_PROFILE,
        hop2_profile: USBC_CLEAN_PROFILE,
        linux_encode_us: 5_500,
        mac_video: MacVideoMode::LowLatencyPresentSckReencode {
            decode_us: 3_000,
            sck_capture_us: 2_500,
            reencode_us: 5_000,
            compositor_extra_buffers: 0,
        },
        ipad_decode_us: 4_500,
        ipad_extra_buffers: 0,
        ipad_input_capture_us: 1_500,
        mac_input_relay_us: 1_500,
        linux_input_inject_us: 500,
        seed: CLEAN_LINK_SEED,
    },
    TopologySpec {
        name: TOPOLOGY_PORTAL,
        hop1_profile: ETH_CLEAN_PROFILE,
        hop2_profile: USBC_CLEAN_PROFILE,
        linux_encode_us: 5_500,
        mac_video: MacVideoMode::ZeroReencodeForward { forward_us: 300 },
        ipad_decode_us: 4_500,
        ipad_extra_buffers: 0,
        ipad_input_capture_us: 1_500,
        mac_input_relay_us: 200,
        linux_input_inject_us: 300,
        seed: CLEAN_LINK_SEED,
    },
];

/// Latency and input reliability metrics for one simulated topology.
#[derive(Clone, Debug, Serialize)]
pub struct TopologyReport {
    pub name: &'static str,
    pub frames_sent: usize,
    pub frames_presented: usize,
    pub frames_superseded: usize,
    pub frames_dropped: usize,
    pub distinct_refresh_timestamps: usize,
    pub mac_frames_presented: usize,
    pub mac_distinct_refresh_timestamps: usize,
    pub g2g_p50_ms: Option<f64>,
    pub g2g_p95_ms: Option<f64>,
    pub g2g_p99_ms: Option<f64>,
    pub inputs_sent: usize,
    pub inputs_delivered: usize,
    pub i2p_samples: usize,
    pub input_to_photon_p50_ms: Option<f64>,
    pub input_to_photon_p95_ms: Option<f64>,
    pub discrete_inputs_sent: usize,
    pub discrete_input_drops: usize,
    pub stuck_keys: u32,
}

/// Visual quality metrics for one synthetic IDE frame pipeline variant.
#[derive(Clone, Debug, Serialize)]
pub struct VisualVariantReport {
    pub name: &'static str,
    pub rgb_psnr_db: f64,
    pub luma_ssim: f64,
    pub coloured_text_psnr_db: f64,
    pub coloured_text_mae: f64,
    pub max_abs_diff: u8,
    pub exact_rgb_match: bool,
    pub estimated_payload_bytes: usize,
    pub dirty_tiles: usize,
    pub text_dirty_tiles: usize,
    pub text_dirty_payload_bytes: Option<usize>,
}

/// Complete Phase 0C `chain-e2e` report emitted in text or JSON mode.
#[derive(Clone, Debug, Serialize)]
pub struct ChainE2eReport {
    pub elapsed_ms: f64,
    pub sim_elapsed_ms: f64,
    pub frame_count: usize,
    pub input_count: usize,
    pub width: usize,
    pub height: usize,
    pub coloured_text_pixels: usize,
    pub total_tiles: usize,
    pub topologies: Vec<TopologyReport>,
    pub portal_vs_fixed_2hop_g2g_p50_reduction_pct: Option<f64>,
    pub portal_vs_current_2hop_g2g_p50_reduction_pct: Option<f64>,
    pub visual_variants: Vec<VisualVariantReport>,
    pub gate_passed: bool,
    pub gate_failures: Vec<String>,
}

/// Parsed CLI flags for `plugged-in-bench chain-e2e`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ChainE2eArgs {
    gate: bool,
    json: bool,
}

#[derive(Clone, Copy, Debug)]
struct PresentedFrame {
    capture_ts_us: u64,
    present_at_us: u64,
}

const USAGE: &str = "Usage: plugged-in-bench chain-e2e [--gate] [--json]";

fn parse_args(args: &[String]) -> Result<ChainE2eArgs, String> {
    let mut parsed = ChainE2eArgs::default();
    for arg in args {
        match arg.as_str() {
            "--gate" => parsed.gate = true,
            "--json" => parsed.json = true,
            "--help" | "-h" => return Err(USAGE.to_string()),
            other => return Err(format!("unknown flag '{other}'\n{USAGE}")),
        }
    }
    Ok(parsed)
}

#[inline]
fn next_vsync_us(t_us: u64, phase_us: u64, period_us: u64, extra_buffers: u64) -> u64 {
    let shifted = t_us.saturating_add(phase_us);
    let rem = shifted % period_us;
    let wait = if rem == 0 { 0 } else { period_us - rem };
    t_us + wait + extra_buffers * period_us
}

fn percentile_ms(sorted_us: &[u64], pct: usize) -> Option<f64> {
    if sorted_us.is_empty() {
        return None;
    }
    let idx = (sorted_us.len() * pct)
        .div_ceil(100)
        .saturating_sub(1)
        .min(sorted_us.len() - 1);
    Some(sorted_us[idx] as f64 / 1000.0)
}

fn reduction_pct(candidate_ms: Option<f64>, baseline_ms: Option<f64>) -> Option<f64> {
    let candidate = candidate_ms?;
    let baseline = baseline_ms?;
    if baseline <= 0.0 || !baseline.is_finite() || !candidate.is_finite() {
        return None;
    }
    Some((1.0 - candidate / baseline) * 100.0)
}

fn format_opt_ms(val: Option<f64>) -> String {
    match val {
        Some(v) => format!("{v:>6.2}ms"),
        None => "     N/A".to_string(),
    }
}

fn make_sim_frame(frame_id: u32, capture_ts_us: u64, is_keyframe: bool) -> EncodedFrame {
    let payload_len = if is_keyframe {
        SIM_IDR_FRAME_PAYLOAD_BYTES
    } else {
        SIM_P_FRAME_PAYLOAD_BYTES
    };
    let param_sets = is_keyframe.then(|| HevcParamSets {
        vps: vec![0x40, 0x01, 0x0C, 0x01],
        sps: vec![0x42, 0x01, 0x01, 0x01, 0x60],
        pps: vec![0x44, 0x01, 0xC1, 0x72],
    });
    let mut hvcc_payload = vec![(frame_id & 0xFF) as u8; payload_len];
    if hvcc_payload.len() >= 4 {
        hvcc_payload[0..4].copy_from_slice(&frame_id.to_le_bytes());
    }
    EncodedFrame {
        frame_id,
        capture_seq: u64::from(frame_id),
        capture_ts_us,
        source_pts_us: capture_ts_us,
        encode_done_us: capture_ts_us,
        last_injected_input_seq: 0,
        send_ts_us: capture_ts_us,
        first_slice_rx_us: 0,
        fec_recovered: false,
        width: FRAME_WIDTH as u32,
        height: FRAME_HEIGHT as u32,
        codec: VideoCodec::Hevc,
        is_keyframe,
        param_sets,
        hvcc_payload,
    }
}

fn slice_cfg_for_payload(payload_len: usize) -> SliceConfig {
    // Match production `compute_slice_config` in `plugged-in-session/src/media_send.rs`:
    // 25% strided FEC (fg=4, min 6 groups) for <= 128 data slices, capped at fg=8 for larger IDRs.
    let est_data_slices = payload_len.div_ceil(SIM_MAX_DATAGRAM_BYTES.saturating_sub(48));
    let fec_group_size = if est_data_slices <= 128 { 4 } else { 8 };
    SliceConfig {
        fec_group_size,
        min_parity_groups: 6,
        interleave: false,
        strided_fec: true,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameOutcome {
    Dropped,
    Superseded,
    Presented,
}

#[derive(Clone, Copy, Debug)]
enum SimEventKind {
    CaptureFrame {
        frame_idx: usize,
        capture_ts_us: u64,
    },
    SendHop1Slice {
        frame_id: u32,
        slice_idx: usize,
    },
    Hop1Deliver {
        payload: [u8; INPUT_EVENT_WIRE_LEN],
    },
    MacVsyncPresent {
        refresh_ts_us: u64,
    },
    MacGracePoll,
    MacNackPoll,
    Hop1NackDeliver {
        frame_id: u32,
        slice_idx: usize,
    },
    SendHop2Slice {
        frame_id: u32,
        slice_idx: usize,
    },
    Hop2Deliver {
        payload: [u8; INPUT_EVENT_WIRE_LEN],
    },
    IpadVsyncPresent {
        refresh_ts_us: u64,
    },
    IpadGracePoll,
}

#[derive(Clone, Copy, Debug)]
struct SimEvent {
    at_us: u64,
    seq: u64,
    kind: SimEventKind,
}

impl PartialEq for SimEvent {
    fn eq(&self, other: &Self) -> bool {
        self.at_us == other.at_us && self.seq == other.seq
    }
}

impl Eq for SimEvent {}

impl PartialOrd for SimEvent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SimEvent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.at_us
            .cmp(&other.at_us)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

struct EventScheduler {
    heap: BinaryHeap<Reverse<SimEvent>>,
    next_seq: u64,
}

impl EventScheduler {
    fn new() -> Self {
        Self {
            heap: BinaryHeap::new(),
            next_seq: 0,
        }
    }

    fn push(&mut self, at_us: u64, kind: SimEventKind) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.heap.push(Reverse(SimEvent { at_us, seq, kind }));
    }

    fn pop(&mut self) -> Option<SimEvent> {
        self.heap.pop().map(|Reverse(ev)| ev)
    }
}

fn send_slice_token(
    link: &mut InMemoryLink,
    at_us: u64,
    frame_id: u32,
    slice_idx: usize,
    scheduler: &mut EventScheduler,
    is_hop1: bool,
) {
    let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
    let token = InputEvent::new(
        u64::from(frame_id),
        at_us,
        InputKind::Ping,
        slice_idx as u16,
        frame_id as i32,
        0,
    );
    token.encode(&mut wire);
    link.send(at_us, wire);
    while let Some(pkt) = link.poll_next() {
        let kind = if is_hop1 {
            SimEventKind::Hop1Deliver {
                payload: pkt.payload,
            }
        } else {
            SimEventKind::Hop2Deliver {
                payload: pkt.payload,
            }
        };
        scheduler.push(pkt.deliver_at_us, kind);
    }
}

fn simulate_topology(spec: &TopologySpec) -> TopologyReport {
    simulate_topology_inner(spec, false)
}

fn portal_hop2_slice_config(hop2_profile: NetProfile) -> SliceConfig {
    // Match production `host.rs` / `portal::forward_encoded_frame`:
    // healthy direct LAN disables Hop-2 FEC (`fec_group_size = 0`, `min_parity_groups = 0`,
    // `interleave = false`); stressed or lossy links enable `fec_group_size = 8`.
    let is_healthy_direct = hop2_profile.loss_prob == 0.0 && hop2_profile.reorder_prob == 0.0;
    let fec_group_size = if is_healthy_direct { 0 } else { 8 };
    SliceConfig {
        fec_group_size,
        min_parity_groups: 0,
        interleave: false,
        strided_fec: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn on_mac_reassembled(
    mf: EncodedFrame,
    mac_video: MacVideoMode,
    hop2_profile: NetProfile,
    sim_now_us: u64,
    hop2_slices: &mut BTreeMap<u32, Vec<bytes::Bytes>>,
    hop1_reasm_complete_us: &mut BTreeMap<u32, u64>,
    mac_pending_present: &mut BTreeMap<u64, EncodedFrame>,
    outcomes: &mut [FrameOutcome],
    scheduler: &mut EventScheduler,
) -> bool {
    match mac_video {
        MacVideoMode::ZeroReencodeForward { forward_us } => {
            // Production `PortalFrameTap` + `portal::forward_encoded_frame` forwards ONLY after
            // Hop-1 `FrameReassembler` finishes reassembling the full `EncodedFrame`, then adds
            // copy/reslice overhead, re-slices (accounting for the 9-byte `PVID` +
            // `(stream_id | 0x80)` + `stream_gen` prefix) with
            // `fec_group_size = 0` on healthy direct LAN (`8` when stressed/lossy), and sends
            // Hop-2 slices in an unpaced burst (`0 us` inter-slice pacing).
            hop1_reasm_complete_us
                .entry(mf.frame_id)
                .or_insert(sim_now_us);
            let slice_cfg = portal_hop2_slice_config(hop2_profile);
            let inner_max_dgram = SIM_MAX_DATAGRAM_BYTES.saturating_sub(PORTAL_VIDEO_PREFIX_BYTES);
            let slices = slice_encoded_frame(&mf, inner_max_dgram, slice_cfg);
            let slice_count = slices.len();
            let frame_id = mf.frame_id;
            hop2_slices.insert(frame_id, slices);
            for slice_idx in 0..slice_count {
                scheduler.push(
                    sim_now_us + forward_us,
                    SimEventKind::SendHop2Slice {
                        frame_id,
                        slice_idx,
                    },
                );
            }
            false
        }
        MacVideoMode::DecodePresentSckReencode {
            decode_us,
            compositor_extra_buffers,
            ..
        }
        | MacVideoMode::LowLatencyPresentSckReencode {
            decode_us,
            compositor_extra_buffers,
            ..
        } => schedule_mac_ready(
            mf,
            sim_now_us,
            decode_us,
            compositor_extra_buffers,
            mac_pending_present,
            outcomes,
            scheduler,
        ),
    }
}

fn simulate_topology_inner(spec: &TopologySpec, blackhole_video: bool) -> TopologyReport {
    simulate_topology_detailed(spec, blackhole_video).0
}

fn schedule_mac_ready(
    mf: EncodedFrame,
    sim_now_us: u64,
    decode_us: u64,
    compositor_extra_buffers: u64,
    mac_pending_present: &mut BTreeMap<u64, EncodedFrame>,
    outcomes: &mut [FrameOutcome],
    scheduler: &mut EventScheduler,
) -> bool {
    let decoded_us = sim_now_us + decode_us;
    let refresh_ts_us = next_vsync_us(
        decoded_us,
        MAC_COMPOSITOR_PHASE_US,
        MAC_DISPLAY_PERIOD_US,
        compositor_extra_buffers,
    );
    if let Some(old_mf) = mac_pending_present.insert(refresh_ts_us, mf) {
        outcomes[(old_mf.frame_id as usize) - 1] = FrameOutcome::Superseded;
        return old_mf.is_keyframe;
    }
    scheduler.push(
        refresh_ts_us,
        SimEventKind::MacVsyncPresent { refresh_ts_us },
    );
    false
}

fn schedule_ipad_ready(
    orig_frame_id: u32,
    capture_ts_us: u64,
    sim_now_us: u64,
    spec: &TopologySpec,
    ipad_pending_present: &mut BTreeMap<u64, (u32, u64)>,
    outcomes: &mut [FrameOutcome],
    scheduler: &mut EventScheduler,
) {
    let decoded_us = sim_now_us + spec.ipad_decode_us;
    let refresh_ts_us = next_vsync_us(
        decoded_us,
        IPAD_DISPLAY_PHASE_US,
        IPAD_DISPLAY_PERIOD_US,
        spec.ipad_extra_buffers,
    );
    if let Some((old_id, _)) =
        ipad_pending_present.insert(refresh_ts_us, (orig_frame_id, capture_ts_us))
    {
        outcomes[(old_id as usize) - 1] = FrameOutcome::Superseded;
    } else {
        scheduler.push(
            refresh_ts_us,
            SimEventKind::IpadVsyncPresent { refresh_ts_us },
        );
    }
}

fn maybe_schedule_grace_poll(
    reasm: &FrameReassembler,
    scheduled_deadline: &mut Option<u64>,
    scheduler: &mut EventScheduler,
    kind: SimEventKind,
) {
    if let Some(dl) = reasm.next_grace_deadline_us()
        && *scheduled_deadline != Some(dl)
    {
        *scheduled_deadline = Some(dl);
        scheduler.push(dl, kind);
    }
}

fn maybe_schedule_nack_poll(
    reasm: &FrameReassembler,
    sim_now_us: u64,
    rtt_us: u64,
    nack_enabled: bool,
    scheduled_deadline: &mut Option<u64>,
    scheduler: &mut EventScheduler,
) {
    if let Some(dl) = reasm.next_nack_check_us(sim_now_us, rtt_us, 1, nack_enabled)
        && *scheduled_deadline != Some(dl)
    {
        *scheduled_deadline = Some(dl);
        scheduler.push(dl, SimEventKind::MacNackPoll);
    }
}

fn dispatch_mac_nacks(
    reasm: &mut FrameReassembler,
    nack_link: &mut InMemoryLink,
    sim_now_us: u64,
    rtt_us: u64,
    nack_enabled: bool,
    scheduler: &mut EventScheduler,
) {
    let reqs = reasm.poll_nacks(sim_now_us, rtt_us, 1, nack_enabled);
    let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
    for req in reqs {
        for slice_idx in req.indices {
            let tok = InputEvent::new(
                u64::from(req.frame_id),
                sim_now_us,
                InputKind::Ping,
                slice_idx,
                req.frame_id as i32,
                0,
            );
            tok.encode(&mut wire);
            nack_link.send(sim_now_us, wire);
        }
    }
    while let Some(pkt) = nack_link.poll_next() {
        if let Some(tok) = InputEvent::decode(&pkt.payload) {
            scheduler.push(
                pkt.deliver_at_us,
                SimEventKind::Hop1NackDeliver {
                    frame_id: tok.seq as u32,
                    slice_idx: usize::from(tok.code),
                },
            );
        }
    }
}

fn simulate_topology_detailed(
    spec: &TopologySpec,
    blackhole_video: bool,
) -> (TopologyReport, BTreeMap<u32, u64>, BTreeMap<u32, u64>) {
    let mut hop1_video =
        InMemoryLink::with_capacity(spec.hop1_profile, spec.seed ^ 0x1111, LINK_CAPACITY);
    let mut hop2_video =
        InMemoryLink::with_capacity(spec.hop2_profile, spec.seed ^ 0x2222, LINK_CAPACITY);
    let mut hop2_input =
        InMemoryLink::with_capacity(spec.hop2_profile, spec.seed ^ 0x3333, LINK_CAPACITY);
    let mut hop1_input =
        InMemoryLink::with_capacity(spec.hop1_profile, spec.seed ^ 0x4444, LINK_CAPACITY);
    let mut hop1_nack =
        InMemoryLink::with_capacity(spec.hop1_profile, spec.seed ^ 0x5555, LINK_CAPACITY);

    if blackhole_video {
        hop1_video.set_blackhole_until(u64::MAX);
    }

    let is_portal = matches!(spec.mac_video, MacVideoMode::ZeroReencodeForward { .. });
    let hop1_rtt_us = spec
        .hop1_profile
        .base_latency_us
        .saturating_mul(2)
        .saturating_add(spec.hop1_profile.jitter_us);
    let hop1_nack_enabled = !is_portal && spec.hop1_profile.loss_prob > 0.0;
    let mut mac_reasm = FrameReassembler::new(8).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
    let mut ipad_reasm = FrameReassembler::new(8).with_reorder_grace_us(DEFAULT_REORDER_GRACE_US);
    let mut mac_grace_scheduled: Option<u64> = None;
    let mut mac_nack_scheduled: Option<u64> = None;
    let mut ipad_grace_scheduled: Option<u64> = None;
    let mut next_hop2_frame_id = 0u32;
    let mut hop2_needs_idr = false;
    let mut hop2_to_orig_id: BTreeMap<u32, u32> = BTreeMap::new();
    let mut hop1_slices: BTreeMap<u32, Vec<bytes::Bytes>> = BTreeMap::new();
    let mut hop2_slices: BTreeMap<u32, Vec<bytes::Bytes>> = BTreeMap::new();
    let mut mac_pending_present: BTreeMap<u64, EncodedFrame> = BTreeMap::new();
    let mut ipad_pending_present: BTreeMap<u64, (u32, u64)> = BTreeMap::new();
    let mut mac_refresh_seen: BTreeSet<u64> = BTreeSet::new();
    let mut ipad_refresh_seen: BTreeSet<u64> = BTreeSet::new();
    let mut mac_frames_presented = 0usize;
    let mut hop1_reasm_complete_us: BTreeMap<u32, u64> = BTreeMap::new();
    let mut hop2_first_tx_us: BTreeMap<u32, u64> = BTreeMap::new();
    let mut outcomes = vec![FrameOutcome::Dropped; SIM_FRAMES];
    let mut presented = Vec::with_capacity(SIM_FRAMES);
    let mut g2g_us = Vec::with_capacity(SIM_FRAMES);
    let mut scheduler = EventScheduler::new();

    for idx in 0..SIM_FRAMES {
        let capture_ts_us = (idx as u64) * LINUX_CAPTURE_PERIOD_US;
        scheduler.push(
            capture_ts_us,
            SimEventKind::CaptureFrame {
                frame_idx: idx,
                capture_ts_us,
            },
        );
    }

    while let Some(ev) = scheduler.pop() {
        let sim_now_us = ev.at_us;
        match ev.kind {
            SimEventKind::CaptureFrame {
                frame_idx,
                capture_ts_us,
            } => {
                let frame_id = (frame_idx + 1) as u32;
                let force_idr = mac_reasm.needs_keyframe() || ipad_reasm.needs_keyframe();
                let is_keyframe = frame_idx == 0 || frame_idx.is_multiple_of(60) || force_idr;
                // Model realistic P-frame jitter and heavier IDR keyframe encode cost.
                let enc_jitter_us = ((frame_idx as u64) * 7_919) % 1_200;
                let idr_penalty_us = if is_keyframe {
                    KEYFRAME_ENCODE_PENALTY_US
                } else {
                    0
                };
                let send_start_us =
                    capture_ts_us + spec.linux_encode_us + enc_jitter_us + idr_penalty_us;
                let frame = make_sim_frame(frame_id, capture_ts_us, is_keyframe);
                let slice_cfg = slice_cfg_for_payload(frame.hvcc_payload.len());
                let slices = slice_encoded_frame(&frame, SIM_MAX_DATAGRAM_BYTES, slice_cfg);
                let slice_count = slices.len();
                hop1_slices.insert(frame_id, slices);
                for slice_idx in 0..slice_count {
                    scheduler.push(
                        send_start_us + (slice_idx as u64) * SLICE_PACING_US,
                        SimEventKind::SendHop1Slice {
                            frame_id,
                            slice_idx,
                        },
                    );
                }
            }
            SimEventKind::SendHop1Slice {
                frame_id,
                slice_idx,
            } => {
                send_slice_token(
                    &mut hop1_video,
                    sim_now_us,
                    frame_id,
                    slice_idx,
                    &mut scheduler,
                    true,
                );
            }
            SimEventKind::Hop1Deliver { payload } => {
                let Some(tok) = InputEvent::decode(&payload) else {
                    continue;
                };
                let frame_id = tok.seq as u32;
                let slice_idx = usize::from(tok.code);
                let Some(slice_bytes) = hop1_slices
                    .get(&frame_id)
                    .and_then(|s| s.get(slice_idx))
                    .cloned()
                else {
                    continue;
                };
                if let Ok(Some(mf)) = mac_reasm.push_datagram_bytes_at(slice_bytes, sim_now_us) {
                    hop2_needs_idr |= on_mac_reassembled(
                        mf,
                        spec.mac_video,
                        spec.hop2_profile,
                        sim_now_us,
                        &mut hop2_slices,
                        &mut hop1_reasm_complete_us,
                        &mut mac_pending_present,
                        &mut outcomes,
                        &mut scheduler,
                    );
                    while let Ok(Some(mf_next)) = mac_reasm.poll_ready_at(sim_now_us) {
                        hop2_needs_idr |= on_mac_reassembled(
                            mf_next,
                            spec.mac_video,
                            spec.hop2_profile,
                            sim_now_us,
                            &mut hop2_slices,
                            &mut hop1_reasm_complete_us,
                            &mut mac_pending_present,
                            &mut outcomes,
                            &mut scheduler,
                        );
                    }
                }
                dispatch_mac_nacks(
                    &mut mac_reasm,
                    &mut hop1_nack,
                    sim_now_us,
                    hop1_rtt_us,
                    hop1_nack_enabled,
                    &mut scheduler,
                );
                maybe_schedule_nack_poll(
                    &mac_reasm,
                    sim_now_us,
                    hop1_rtt_us,
                    hop1_nack_enabled,
                    &mut mac_nack_scheduled,
                    &mut scheduler,
                );
                maybe_schedule_grace_poll(
                    &mac_reasm,
                    &mut mac_grace_scheduled,
                    &mut scheduler,
                    SimEventKind::MacGracePoll,
                );
            }
            SimEventKind::MacNackPoll => {
                mac_nack_scheduled = None;
                dispatch_mac_nacks(
                    &mut mac_reasm,
                    &mut hop1_nack,
                    sim_now_us,
                    hop1_rtt_us,
                    hop1_nack_enabled,
                    &mut scheduler,
                );
                maybe_schedule_nack_poll(
                    &mac_reasm,
                    sim_now_us,
                    hop1_rtt_us,
                    hop1_nack_enabled,
                    &mut mac_nack_scheduled,
                    &mut scheduler,
                );
                maybe_schedule_grace_poll(
                    &mac_reasm,
                    &mut mac_grace_scheduled,
                    &mut scheduler,
                    SimEventKind::MacGracePoll,
                );
            }
            SimEventKind::Hop1NackDeliver {
                frame_id,
                slice_idx,
            } => {
                if hop1_slices
                    .get(&frame_id)
                    .and_then(|s| s.get(slice_idx))
                    .is_some()
                {
                    scheduler.push(
                        sim_now_us,
                        SimEventKind::SendHop1Slice {
                            frame_id,
                            slice_idx,
                        },
                    );
                }
            }
            SimEventKind::MacGracePoll => {
                mac_grace_scheduled = None;
                while let Ok(Some(mf)) = mac_reasm.poll_ready_at(sim_now_us) {
                    hop2_needs_idr |= on_mac_reassembled(
                        mf,
                        spec.mac_video,
                        spec.hop2_profile,
                        sim_now_us,
                        &mut hop2_slices,
                        &mut hop1_reasm_complete_us,
                        &mut mac_pending_present,
                        &mut outcomes,
                        &mut scheduler,
                    );
                }
                dispatch_mac_nacks(
                    &mut mac_reasm,
                    &mut hop1_nack,
                    sim_now_us,
                    hop1_rtt_us,
                    hop1_nack_enabled,
                    &mut scheduler,
                );
                maybe_schedule_nack_poll(
                    &mac_reasm,
                    sim_now_us,
                    hop1_rtt_us,
                    hop1_nack_enabled,
                    &mut mac_nack_scheduled,
                    &mut scheduler,
                );
                maybe_schedule_grace_poll(
                    &mac_reasm,
                    &mut mac_grace_scheduled,
                    &mut scheduler,
                    SimEventKind::MacGracePoll,
                );
            }
            SimEventKind::MacVsyncPresent { refresh_ts_us } => {
                let Some(mf) = mac_pending_present.remove(&refresh_ts_us) else {
                    continue;
                };
                mac_refresh_seen.insert(refresh_ts_us);
                mac_frames_presented += 1;

                let (sck_capture_us, reencode_us, vt_jitter_mod) = match spec.mac_video {
                    MacVideoMode::DecodePresentSckReencode {
                        sck_capture_us,
                        reencode_us,
                        ..
                    } => (sck_capture_us, reencode_us, 2_000u64),
                    MacVideoMode::LowLatencyPresentSckReencode {
                        sck_capture_us,
                        reencode_us,
                        ..
                    } => (sck_capture_us, reencode_us, 800u64),
                    MacVideoMode::ZeroReencodeForward { .. } => continue,
                };
                let frame_idx = (mf.frame_id as usize) - 1;
                let vt_jitter_us = ((frame_idx as u64) * 6_271) % vt_jitter_mod;
                // Hop-2 is an independent SCK -> VT encode stream with contiguous frame IDs so
                // frames coalesced on the Mac compositor never trigger false Hop-2 wire-gap drops.
                next_hop2_frame_id += 1;
                let hop2_frame_id = next_hop2_frame_id;
                hop2_to_orig_id.insert(hop2_frame_id, mf.frame_id);
                let hop2_is_kf = mf.is_keyframe || hop2_needs_idr || ipad_reasm.needs_keyframe();
                if hop2_is_kf {
                    hop2_needs_idr = false;
                }
                let reencoded = make_sim_frame(hop2_frame_id, mf.capture_ts_us, hop2_is_kf);
                let slice_cfg = slice_cfg_for_payload(reencoded.hvcc_payload.len());
                let slices = slice_encoded_frame(&reencoded, SIM_MAX_DATAGRAM_BYTES, slice_cfg);
                let slice_count = slices.len();
                let hop2_send_us = refresh_ts_us + sck_capture_us + reencode_us + vt_jitter_us;
                hop2_slices.insert(hop2_frame_id, slices);
                for slice_idx in 0..slice_count {
                    scheduler.push(
                        hop2_send_us + (slice_idx as u64) * SLICE_PACING_US,
                        SimEventKind::SendHop2Slice {
                            frame_id: hop2_frame_id,
                            slice_idx,
                        },
                    );
                }
            }
            SimEventKind::SendHop2Slice {
                frame_id,
                slice_idx,
            } => {
                if slice_idx == 0 {
                    hop2_first_tx_us.entry(frame_id).or_insert(sim_now_us);
                }
                send_slice_token(
                    &mut hop2_video,
                    sim_now_us,
                    frame_id,
                    slice_idx,
                    &mut scheduler,
                    false,
                );
            }
            SimEventKind::Hop2Deliver { payload } => {
                let Some(tok) = InputEvent::decode(&payload) else {
                    continue;
                };
                let frame_id = tok.seq as u32;
                let slice_idx = usize::from(tok.code);
                let Some(slice_bytes) = hop2_slices
                    .get(&frame_id)
                    .and_then(|s| s.get(slice_idx))
                    .cloned()
                else {
                    continue;
                };
                if let Ok(Some(done)) = ipad_reasm.push_datagram_bytes_at(slice_bytes, sim_now_us) {
                    let orig_id = if is_portal {
                        done.frame_id
                    } else {
                        hop2_to_orig_id
                            .get(&done.frame_id)
                            .copied()
                            .unwrap_or(done.frame_id)
                    };
                    schedule_ipad_ready(
                        orig_id,
                        done.capture_ts_us,
                        sim_now_us,
                        spec,
                        &mut ipad_pending_present,
                        &mut outcomes,
                        &mut scheduler,
                    );
                    while let Ok(Some(done_next)) = ipad_reasm.poll_ready_at(sim_now_us) {
                        let next_orig_id = if is_portal {
                            done_next.frame_id
                        } else {
                            hop2_to_orig_id
                                .get(&done_next.frame_id)
                                .copied()
                                .unwrap_or(done_next.frame_id)
                        };
                        schedule_ipad_ready(
                            next_orig_id,
                            done_next.capture_ts_us,
                            sim_now_us,
                            spec,
                            &mut ipad_pending_present,
                            &mut outcomes,
                            &mut scheduler,
                        );
                    }
                }
                maybe_schedule_grace_poll(
                    &ipad_reasm,
                    &mut ipad_grace_scheduled,
                    &mut scheduler,
                    SimEventKind::IpadGracePoll,
                );
            }
            SimEventKind::IpadGracePoll => {
                ipad_grace_scheduled = None;
                while let Ok(Some(done)) = ipad_reasm.poll_ready_at(sim_now_us) {
                    let orig_id = if is_portal {
                        done.frame_id
                    } else {
                        hop2_to_orig_id
                            .get(&done.frame_id)
                            .copied()
                            .unwrap_or(done.frame_id)
                    };
                    schedule_ipad_ready(
                        orig_id,
                        done.capture_ts_us,
                        sim_now_us,
                        spec,
                        &mut ipad_pending_present,
                        &mut outcomes,
                        &mut scheduler,
                    );
                }
                maybe_schedule_grace_poll(
                    &ipad_reasm,
                    &mut ipad_grace_scheduled,
                    &mut scheduler,
                    SimEventKind::IpadGracePoll,
                );
            }
            SimEventKind::IpadVsyncPresent { refresh_ts_us } => {
                let Some((frame_id, capture_ts_us)) = ipad_pending_present.remove(&refresh_ts_us)
                else {
                    continue;
                };
                ipad_refresh_seen.insert(refresh_ts_us);
                outcomes[(frame_id as usize) - 1] = FrameOutcome::Presented;
                presented.push(PresentedFrame {
                    capture_ts_us,
                    present_at_us: refresh_ts_us,
                });
                g2g_us.push(refresh_ts_us.saturating_sub(capture_ts_us));
            }
        }
    }

    let mut frames_presented = 0usize;
    let mut frames_superseded = 0usize;
    let mut frames_dropped = 0usize;
    for outcome in outcomes {
        match outcome {
            FrameOutcome::Presented => frames_presented += 1,
            FrameOutcome::Superseded => frames_superseded += 1,
            FrameOutcome::Dropped => frames_dropped += 1,
        }
    }

    // Reverse input path: 600 balanced events (KeyDown/KeyUp pairs, MouseButton pairs, MouseAccum).
    let mut discrete_inputs_sent = 0usize;
    let mut wire = [0u8; INPUT_EVENT_WIRE_LEN];
    for i in 0..SIM_INPUTS {
        let seq = (i + 1) as u64;
        let ts_us = (i as u64) * INPUT_PERIOD_US;
        let slot = i % 10;
        let key_idx = (i / 10) % KEY_POOL.len();
        let ev = match slot {
            0 => {
                discrete_inputs_sent += 1;
                InputEvent::new_in_epoch(seq, ts_us, 1, InputKind::KeyDown, KEY_POOL[key_idx], 1, 0)
            }
            2 => {
                discrete_inputs_sent += 1;
                InputEvent::new_in_epoch(seq, ts_us, 1, InputKind::KeyUp, KEY_POOL[key_idx], 0, 0)
            }
            4 => {
                discrete_inputs_sent += 1;
                InputEvent::new_in_epoch(seq, ts_us, 1, InputKind::MouseButton, 0, 1, 0)
            }
            6 => {
                discrete_inputs_sent += 1;
                InputEvent::new_in_epoch(seq, ts_us, 1, InputKind::MouseButton, 0, 0, 0)
            }
            _ => InputEvent::new_in_epoch(
                seq,
                ts_us,
                1,
                InputKind::MouseAccum,
                0,
                ((i % 7) as i32) - 3,
                ((i % 5) as i32) - 2,
            ),
        };
        ev.encode(&mut wire);
        hop2_input.send(ts_us + spec.ipad_input_capture_us, wire);
    }

    while let Some(pkt) = hop2_input.poll_next() {
        hop1_input.send(pkt.deliver_at_us + spec.mac_input_relay_us, pkt.payload);
    }

    let mut key_state = ReceiverKeyState::new();
    let mut discrete_delivered = 0usize;
    let mut inputs_delivered = 0usize;
    let mut i2p_us = Vec::with_capacity(SIM_INPUTS);

    while let Some(pkt) = hop1_input.poll_next() {
        if let Some(ev) = InputEvent::decode(&pkt.payload) {
            inputs_delivered += 1;
            let linux_inject_us = pkt.deliver_at_us + spec.linux_input_inject_us;
            match ev.kind {
                InputKind::KeyDown => {
                    discrete_delivered += 1;
                    let _ = key_state.on_key_down(ev.code as u8, linux_inject_us);
                }
                InputKind::KeyUp => {
                    discrete_delivered += 1;
                    let _ = key_state.on_key_up(ev.code as u8, linux_inject_us);
                }
                InputKind::MouseButton => {
                    discrete_delivered += 1;
                    let _ = key_state.on_button(ev.code as u8, ev.val_a != 0, linux_inject_us);
                }
                _ => {}
            }
            let next_frame_idx = presented.partition_point(|f| f.capture_ts_us < linux_inject_us);
            if let Some(frame) = presented.get(next_frame_idx) {
                i2p_us.push(frame.present_at_us.saturating_sub(ev.ts_us));
            }
        }
    }

    g2g_us.sort_unstable();
    i2p_us.sort_unstable();

    let stuck_keys = key_state.pressed_keys().count() + key_state.pressed_buttons().count_ones();
    let discrete_input_drops = discrete_inputs_sent.saturating_sub(discrete_delivered);

    (
        TopologyReport {
            name: spec.name,
            frames_sent: SIM_FRAMES,
            frames_presented,
            frames_superseded,
            frames_dropped,
            distinct_refresh_timestamps: ipad_refresh_seen.len(),
            mac_frames_presented,
            mac_distinct_refresh_timestamps: mac_refresh_seen.len(),
            g2g_p50_ms: percentile_ms(&g2g_us, 50),
            g2g_p95_ms: percentile_ms(&g2g_us, 95),
            g2g_p99_ms: percentile_ms(&g2g_us, 99),
            inputs_sent: SIM_INPUTS,
            inputs_delivered,
            i2p_samples: i2p_us.len(),
            input_to_photon_p50_ms: percentile_ms(&i2p_us, 50),
            input_to_photon_p95_ms: percentile_ms(&i2p_us, 95),
            discrete_inputs_sent,
            discrete_input_drops,
            stuck_keys,
        },
        hop1_reasm_complete_us,
        hop2_first_tx_us,
    )
}

// ---------------------------------------------------------------------------
// Synthetic 1920x1080 IDE / Fine-Text Visual Quality Oracle
// ---------------------------------------------------------------------------

struct SyntheticIdeFrame {
    source_rgb: Vec<u8>,
    coloured_text_indices: Vec<usize>,
}

/// 5x7 1px-stroke glyph bitmaps representing crisp IDE syntax tokens (letters, braces, bars).
const GLYPHS_5X7: [[u8; 7]; 12] = [
    // 'F'
    [
        0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
    ],
    // 'N'
    [
        0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
    ],
    // 'L'
    [
        0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
    ],
    // 'E'
    [
        0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
    ],
    // 'T'
    [
        0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
    ],
    // 'H'
    [
        0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
    ],
    // 'I'
    [
        0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b11111,
    ],
    // '='
    [
        0b00000, 0b11111, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000,
    ],
    // '{'
    [
        0b00110, 0b01000, 0b01000, 0b10000, 0b01000, 0b01000, 0b00110,
    ],
    // '}'
    [
        0b01100, 0b00010, 0b00010, 0b00001, 0b00010, 0b00010, 0b01100,
    ],
    // ':'
    [
        0b00000, 0b00100, 0b00100, 0b00000, 0b00100, 0b00100, 0b00000,
    ],
    // '|'
    [
        0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
    ],
];

const SYNTAX_PALETTE: [[u8; 3]; 4] = [
    [235, 64, 64],  // red
    [80, 220, 100], // green
    [75, 145, 250], // blue
    [50, 220, 235], // cyan
];

#[inline]
fn set_rgb(buf: &mut [u8], x: usize, y: usize, rgb: [u8; 3]) {
    if x < FRAME_WIDTH && y < FRAME_HEIGHT {
        let off = (y * FRAME_WIDTH + x) * 3;
        buf[off] = rgb[0];
        buf[off + 1] = rgb[1];
        buf[off + 2] = rgb[2];
    }
}

fn fill_rect(buf: &mut [u8], x0: usize, y0: usize, x1: usize, y1: usize, rgb: [u8; 3]) {
    let x_end = x1.min(FRAME_WIDTH);
    let y_end = y1.min(FRAME_HEIGHT);
    for y in y0..y_end {
        let row_start = y * FRAME_WIDTH * 3;
        for x in x0..x_end {
            let off = row_start + x * 3;
            buf[off] = rgb[0];
            buf[off + 1] = rgb[1];
            buf[off + 2] = rgb[2];
        }
    }
}

fn draw_glyph_5x7(
    buf: &mut [u8],
    x0: usize,
    y0: usize,
    glyph_idx: usize,
    rgb: [u8; 3],
    text_indices: Option<&mut Vec<usize>>,
) {
    let rows = &GLYPHS_5X7[glyph_idx % GLYPHS_5X7.len()];
    let mut out_indices = text_indices;
    for (dy, &bits) in rows.iter().enumerate() {
        let y = y0 + dy;
        if y >= FRAME_HEIGHT {
            continue;
        }
        for dx in 0..5usize {
            if (bits & (1 << (4 - dx))) != 0 {
                let x = x0 + dx;
                if x < FRAME_WIDTH {
                    let px_idx = y * FRAME_WIDTH + x;
                    let off = px_idx * 3;
                    buf[off] = rgb[0];
                    buf[off + 1] = rgb[1];
                    buf[off + 2] = rgb[2];
                    if let Some(ref mut v) = out_indices {
                        v.push(px_idx);
                    }
                }
            }
        }
    }
}

fn generate_synthetic_ide_frame() -> SyntheticIdeFrame {
    let mut base_chrome = vec![0u8; FRAME_WIDTH * FRAME_HEIGHT * 3];

    // Static dark IDE panels (shared reference for lossless dirty-tile diffing).
    fill_rect(
        &mut base_chrome,
        0,
        0,
        FRAME_WIDTH,
        FRAME_HEIGHT,
        [24, 26, 32],
    ); // editor
    fill_rect(&mut base_chrome, 0, 0, 280, FRAME_HEIGHT, [30, 34, 42]); // sidebar
    fill_rect(&mut base_chrome, 0, 0, FRAME_WIDTH, 42, [33, 37, 43]); // tab bar
    fill_rect(
        &mut base_chrome,
        0,
        1044,
        FRAME_WIDTH,
        FRAME_HEIGHT,
        [27, 31, 39],
    ); // status bar
    fill_rect(&mut base_chrome, 1640, 42, FRAME_WIDTH, 1044, [28, 31, 38]); // minimap
    fill_rect(&mut base_chrome, 280, 692, 1640, 1044, [20, 22, 27]); // terminal pane

    let mut source_rgb = base_chrome.clone();
    let mut coloured_text_indices = Vec::with_capacity(120_000);

    // 1px crisp UI borders.
    let border = [62, 68, 81];
    fill_rect(&mut source_rgb, 280, 0, 281, FRAME_HEIGHT, border);
    fill_rect(&mut source_rgb, 1640, 42, 1641, 1044, border);
    fill_rect(&mut source_rgb, 0, 42, FRAME_WIDTH, 43, border);
    fill_rect(&mut source_rgb, 280, 692, 1640, 693, border);
    fill_rect(&mut source_rgb, 0, 1044, FRAME_WIDTH, 1045, border);
    // Active tab 2px cyan highlight bar.
    fill_rect(&mut source_rgb, 281, 40, 480, 42, [50, 220, 235]);

    // Sidebar file-tree text blocks & thin panel lines.
    for row in 0..22usize {
        let y = 64 + row * 36;
        let indent = if row % 4 == 0 { 24 } else { 42 };
        let bar_w = 72 + ((row * 37) % 110);
        let color = if row % 5 == 0 {
            SYNTAX_PALETTE[3]
        } else {
            [171, 178, 191]
        };
        for x in indent..(indent + bar_w).min(264) {
            // Alternating 1px horizontal bar pattern mimicking fine UI filenames.
            if x % 6 != 5 {
                set_rgb(&mut source_rgb, x, y, color);
                set_rgb(&mut source_rgb, x, y + 2, color);
            }
        }
    }

    // Active editor syntax-highlighted 1px-stroke red/green/blue/cyan glyph bars.
    for line in 0..34usize {
        let y = 64 + line * 18;
        let indent = ((line % 5) * 16) + ((line / 12) * 12);
        // Line-number gutter (muted grey, excluded from coloured_text_indices).
        let gutter_col = [92, 99, 112];
        for g in 0..3usize {
            draw_glyph_5x7(
                &mut source_rgb,
                294 + g * 7,
                y,
                (line + g) % 12,
                gutter_col,
                None,
            );
        }
        // Coloured 1px syntax tokens across the editor width.
        let mut x = 336 + indent;
        let mut token = 0usize;
        while x + 56 < 1618 {
            let color = SYNTAX_PALETTE[(line + token) % SYNTAX_PALETTE.len()];
            let token_chars = 3 + ((line * 3 + token * 5) % 6);
            for c in 0..token_chars {
                if x + 6 >= 1618 {
                    break;
                }
                let glyph_idx = (line * 7 + token * 5 + c * 3) % GLYPHS_5X7.len();
                draw_glyph_5x7(
                    &mut source_rgb,
                    x,
                    y,
                    glyph_idx,
                    color,
                    Some(&mut coloured_text_indices),
                );
                // Crisp 1px underline accent on every 4th token to stress vertical squash.
                if token.is_multiple_of(4) {
                    for ux in x..(x + 5) {
                        let px_idx = (y + 8) * FRAME_WIDTH + ux;
                        set_rgb(&mut source_rgb, ux, y + 8, color);
                        coloured_text_indices.push(px_idx);
                    }
                }
                x += 7;
            }
            x += 9 + ((token * 3) % 7);
            token += 1;
        }
    }

    // Bottom terminal pane: dense 1px syntax-highlighted log rows.
    for line in 0..16usize {
        let y = 716 + line * 19;
        let mut x = 304;
        for c in 0..88usize {
            let color = SYNTAX_PALETTE[(line + c / 8) % SYNTAX_PALETTE.len()];
            if x + 6 >= 1620 {
                break;
            }
            draw_glyph_5x7(
                &mut source_rgb,
                x,
                y,
                (line + c) % GLYPHS_5X7.len(),
                color,
                Some(&mut coloured_text_indices),
            );
            x += 8 + if c.is_multiple_of(9) { 10 } else { 0 };
        }
    }

    // Minimap 1px coloured syntax preview bars.
    for row in 0..64usize {
        let y = 60 + row * 12;
        let color = SYNTAX_PALETTE[row % SYNTAX_PALETTE.len()];
        let len = 40 + ((row * 29) % 180);
        fill_rect(&mut source_rgb, 1660, y, 1660 + len, y + 2, color);
    }

    // Top tab text bars and bottom status-bar segments.
    for tab in 0..5usize {
        let tx = 304 + tab * 196;
        let color = if tab == 0 {
            SYNTAX_PALETTE[3]
        } else {
            [171, 178, 191]
        };
        for c in 0..10usize {
            draw_glyph_5x7(
                &mut source_rgb,
                tx + c * 7,
                16,
                (tab * 3 + c) % GLYPHS_5X7.len(),
                color,
                if tab == 0 {
                    Some(&mut coloured_text_indices)
                } else {
                    None
                },
            );
        }
    }
    for s in 0..6usize {
        let sx = 24 + s * 220;
        let color = SYNTAX_PALETTE[s % SYNTAX_PALETTE.len()];
        for c in 0..8usize {
            draw_glyph_5x7(
                &mut source_rgb,
                sx + c * 7,
                1058,
                (s + c) % GLYPHS_5X7.len(),
                color,
                Some(&mut coloured_text_indices),
            );
        }
    }

    SyntheticIdeFrame {
        source_rgb,
        coloured_text_indices,
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust BT.709 YUV420 / YUV444, Aspect Squash, and Lossless QOI Dirty Tiles
// ---------------------------------------------------------------------------

struct Yuv420Frame {
    width: usize,
    height: usize,
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
}

#[inline]
fn quantize_luma(val: u8, step: u8) -> u8 {
    if step <= 1 {
        return val;
    }
    let s = i32::from(step);
    (((i32::from(val) + s / 2) / s) * s).clamp(0, 255) as u8
}

#[inline]
fn quantize_chroma(val: u8, step: u8) -> u8 {
    if step <= 1 {
        return val;
    }
    let s = i32::from(step);
    let centered = i32::from(val) - 128;
    let q = if centered >= 0 {
        ((centered + s / 2) / s) * s
    } else {
        -(((-centered) + s / 2) / s) * s
    };
    (q + 128).clamp(0, 255) as u8
}

/// Convert RGB8 to BT.709 full-range YUV 4:2:0 using 2x2 box-filter chroma subsampling
/// and optional symmetric quantization (models Gen-1 vs Gen-2 HEVC 4:2:0).
fn encode_yuv420(rgb: &[u8], width: usize, height: usize, q_y: u8, q_c: u8) -> Yuv420Frame {
    let cw = width / 2;
    let ch = height / 2;
    let mut y = vec![0u8; width * height];
    let mut u = vec![0u8; cw * ch];
    let mut v = vec![0u8; cw * ch];

    for cy in 0..ch {
        let y0 = cy * 2;
        let y1 = y0 + 1;
        for cx in 0..cw {
            let x0 = cx * 2;
            let x1 = x0 + 1;
            let mut u_sum = 0u32;
            let mut v_sum = 0u32;

            for (px, py) in [(x0, y0), (x1, y0), (x0, y1), (x1, y1)] {
                let p_idx = py * width + px;
                let off = p_idx * 3;
                let (yy, uu, vv) = rgb_to_yuv_bt709_full(rgb[off], rgb[off + 1], rgb[off + 2]);
                y[p_idx] = quantize_luma(yy, q_y);
                u_sum += u32::from(uu);
                v_sum += u32::from(vv);
            }

            let c_idx = cy * cw + cx;
            u[c_idx] = quantize_chroma(((u_sum + 2) / 4) as u8, q_c);
            v[c_idx] = quantize_chroma(((v_sum + 2) / 4) as u8, q_c);
        }
    }

    Yuv420Frame {
        width,
        height,
        y,
        u,
        v,
    }
}

/// Decode BT.709 full-range YUV 4:2:0 back to RGB8 using separable 2D bilinear chroma
/// upsampling (`3:1` half-pixel centered weights).
fn decode_yuv420(yuv: &Yuv420Frame) -> Vec<u8> {
    let w = yuv.width;
    let h = yuv.height;
    let cw = w / 2;
    let ch = h / 2;
    let mut out = vec![0u8; w * h * 3];

    for py in 0..h {
        let cy0 = py / 2;
        let cy1 = if py & 1 == 0 {
            cy0.saturating_sub(1)
        } else {
            (cy0 + 1).min(ch - 1)
        };
        let row0 = cy0 * cw;
        let row1 = cy1 * cw;
        let y_row = py * w;

        for px in 0..w {
            let cx0 = px / 2;
            let cx1 = if px & 1 == 0 {
                cx0.saturating_sub(1)
            } else {
                (cx0 + 1).min(cw - 1)
            };

            let u00 = u32::from(yuv.u[row0 + cx0]);
            let u10 = u32::from(yuv.u[row0 + cx1]);
            let u01 = u32::from(yuv.u[row1 + cx0]);
            let u11 = u32::from(yuv.u[row1 + cx1]);
            let u_val = ((9 * u00 + 3 * u10 + 3 * u01 + u11 + 8) >> 4) as u8;

            let v00 = u32::from(yuv.v[row0 + cx0]);
            let v10 = u32::from(yuv.v[row0 + cx1]);
            let v01 = u32::from(yuv.v[row1 + cx0]);
            let v11 = u32::from(yuv.v[row1 + cx1]);
            let v_val = ((9 * v00 + 3 * v10 + 3 * v01 + v11 + 8) >> 4) as u8;

            let p_idx = y_row + px;
            let (r, g, b) = yuv_to_rgb_bt709_full(yuv.y[p_idx], u_val, v_val);
            let off = p_idx * 3;
            out[off] = r;
            out[off + 1] = g;
            out[off + 2] = b;
        }
    }

    out
}

/// Bilinear vertical resample preserving width (`src_h -> dst_h`).
fn resample_vertical_bilinear(src: &[u8], width: usize, src_h: usize, dst_h: usize) -> Vec<u8> {
    let mut dst = vec![0u8; width * dst_h * 3];
    let scale = (src_h as f64) / (dst_h as f64);

    for dy in 0..dst_h {
        let sy_f = ((dy as f64 + 0.5) * scale - 0.5).clamp(0.0, (src_h - 1) as f64);
        let y0 = sy_f.floor() as usize;
        let y1 = (y0 + 1).min(src_h - 1);
        let t = sy_f - (y0 as f64);
        let inv_t = 1.0 - t;
        let row0 = y0 * width * 3;
        let row1 = y1 * width * 3;
        let dst_row = dy * width * 3;

        for i in 0..(width * 3) {
            let v = f64::from(src[row0 + i]) * inv_t + f64::from(src[row1 + i]) * t;
            dst[dst_row + i] = v.round().clamp(0.0, 255.0) as u8;
        }
    }

    dst
}

/// Estimate compressed HEVC-like plane payload bytes from quantized horizontal/vertical deltas
/// across Y/U/V planes (deterministic, derived directly from the encoded planes).
fn estimate_plane_payload_bytes(plane: &[u8], width: usize, height: usize) -> usize {
    let mut nonzero_deltas = 0usize;
    let mut run_transitions = 0usize;
    for y in 0..height {
        let row = y * width;
        let mut prev = 0u8;
        let mut in_flat_run = true;
        for x in 0..width {
            let cur = plane[row + x];
            let d = cur.abs_diff(prev);
            if d > 0 {
                nonzero_deltas += 1;
                if in_flat_run {
                    run_transitions += 1;
                    in_flat_run = false;
                }
            } else {
                in_flat_run = true;
            }
            prev = cur;
        }
    }
    // Proxy for CABAC-coded quantized coefficients (~0.40 B/transition + 0.14 B/residual).
    (run_transitions * 2) / 5 + (nonzero_deltas * 7) / 50
}

fn estimate_yuv420_payload_bytes(yuv: &Yuv420Frame) -> usize {
    let cw = yuv.width / 2;
    let ch = yuv.height / 2;
    32 + estimate_plane_payload_bytes(&yuv.y, yuv.width, yuv.height)
        + estimate_plane_payload_bytes(&yuv.u, cw, ch)
        + estimate_plane_payload_bytes(&yuv.v, cw, ch)
}

fn roundtrip_yuv444(rgb: &[u8], width: usize, height: usize) -> (Vec<u8>, usize) {
    let n = width * height;
    let mut y_plane = vec![0u8; n];
    let mut u_plane = vec![0u8; n];
    let mut v_plane = vec![0u8; n];
    let mut out = vec![0u8; n * 3];

    for i in 0..n {
        let off = i * 3;
        let (yy, uu, vv) = rgb_to_yuv_bt709_full(rgb[off], rgb[off + 1], rgb[off + 2]);
        y_plane[i] = yy;
        u_plane[i] = uu;
        v_plane[i] = vv;
        let (r, g, b) = yuv_to_rgb_bt709_full(yy, uu, vv);
        out[off] = r;
        out[off + 1] = g;
        out[off + 2] = b;
    }

    let est_bytes = 32
        + estimate_plane_payload_bytes(&y_plane, width, height)
        + estimate_plane_payload_bytes(&u_plane, width, height)
        + estimate_plane_payload_bytes(&v_plane, width, height);
    (out, est_bytes)
}

// ---------------------------------------------------------------------------
// Production `MAGIC_RTIL` lossless QOI-RGBX dirty-tile wire round-trip
// ---------------------------------------------------------------------------

fn encode_tile_wire_rgb(
    src_rgb: &[u8],
    frame_w: usize,
    tx: usize,
    ty: usize,
    tw: usize,
    th: usize,
) -> Result<Vec<u8>, String> {
    let mut tile_rgba = Vec::with_capacity(tw * th * 4);
    for ly in 0..th {
        let row_start = ((ty + ly) * frame_w + tx) * 3;
        let row_end = row_start + tw * 3;
        for px in src_rgb[row_start..row_end].as_chunks::<3>().0 {
            tile_rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
        }
    }
    let qoi_bytes = encode_qoi_rgbx(&tile_rgba, tw as u16, th as u16)
        .map_err(|e| format!("encode_qoi_rgbx failed for ({tx},{ty}) {tw}x{th}: {e}"))?;
    let frame = StaticTileWireFrame {
        frame_id: 1,
        stream_gen: 1,
        tile_x: tx as u16,
        tile_y: ty as u16,
        tile_w: tw as u16,
        tile_h: th as u16,
        qoi_bytes,
    };
    frame
        .encode_wire()
        .map_err(|e| format!("StaticTileWireFrame::encode_wire failed: {e}"))
}

fn decode_tile_wire_rgb(
    wire: &[u8],
    dst_rgb: &mut [u8],
    frame_w: usize,
    frame_h: usize,
) -> Result<(usize, usize, usize, usize), String> {
    let parsed = StaticTileWireFrame::decode_wire(wire, frame_w as u16, frame_h as u16)
        .map_err(|e| format!("StaticTileWireFrame::decode_wire failed: {e}"))?;
    if wire.get(0..4) != Some(&MAGIC_RTIL) {
        return Err("decoded tile wire frame did not start with MAGIC_RTIL".to_string());
    }
    let rgba = decode_qoi_rgbx(&parsed.qoi_bytes, parsed.tile_w, parsed.tile_h)
        .map_err(|e| format!("decode_qoi_rgbx failed: {e}"))?;
    let tx = usize::from(parsed.tile_x);
    let ty = usize::from(parsed.tile_y);
    let tw = usize::from(parsed.tile_w);
    let th = usize::from(parsed.tile_h);
    for ly in 0..th {
        let dst_start = ((ty + ly) * frame_w + tx) * 3;
        let src_start = ly * tw * 4;
        for lx in 0..tw {
            let s = src_start + lx * 4;
            let d = dst_start + lx * 3;
            dst_rgb[d] = rgba[s];
            dst_rgb[d + 1] = rgba[s + 1];
            dst_rgb[d + 2] = rgba[s + 2];
        }
    }
    Ok((tx, ty, tw, th))
}

fn tile_max_abs_diff(
    a: &[u8],
    b: &[u8],
    frame_w: usize,
    tx: usize,
    ty: usize,
    tw: usize,
    th: usize,
) -> u8 {
    let mut max_diff = 0u8;
    for ly in 0..th {
        let start = ((ty + ly) * frame_w + tx) * 3;
        let end = start + tw * 3;
        for (&av, &bv) in a[start..end].iter().zip(&b[start..end]) {
            max_diff = max_diff.max(av.abs_diff(bv));
        }
    }
    max_diff
}

fn roundtrip_hybrid_lossless_tiles(
    decoded_base_rgb: &[u8],
    source_rgb: &[u8],
    width: usize,
    height: usize,
    tile_filter: Option<&[bool]>,
) -> Result<(Vec<u8>, usize, usize, u8), String> {
    let tiles_x = width.div_ceil(TILE_SIZE);
    let tiles_y = height.div_ceil(TILE_SIZE);
    if let Some(mask) = tile_filter
        && mask.len() != tiles_x * tiles_y
    {
        return Err("tile filter length does not match tile grid".to_string());
    }
    let mut wire_frames = Vec::new();
    let mut total_payload_bytes = 0usize;
    let mut dirty_tiles = 0usize;

    for ty_idx in 0..tiles_y {
        let ty = ty_idx * TILE_SIZE;
        let th = TILE_SIZE.min(height - ty);
        for tx_idx in 0..tiles_x {
            if let Some(mask) = tile_filter
                && !mask[ty_idx * tiles_x + tx_idx]
            {
                continue;
            }
            let tx = tx_idx * TILE_SIZE;
            let tw = TILE_SIZE.min(width - tx);

            if tile_max_abs_diff(source_rgb, decoded_base_rgb, width, tx, ty, tw, th) == 0 {
                continue;
            }

            let wire = encode_tile_wire_rgb(source_rgb, width, tx, ty, tw, th)?;
            total_payload_bytes += wire.len();
            wire_frames.push(wire);
            dirty_tiles += 1;
        }
    }

    // Decode every `MAGIC_RTIL` wire frame back onto a fresh copy of the decoded 4:2:0 base frame.
    let mut decoded = decoded_base_rgb.to_vec();
    let mut max_refined_diff = 0u8;
    for wire in &wire_frames {
        let (tx, ty, tw, th) = decode_tile_wire_rgb(wire, &mut decoded, width, height)?;
        max_refined_diff = max_refined_diff.max(tile_max_abs_diff(
            source_rgb, &decoded, width, tx, ty, tw, th,
        ));
    }

    Ok((decoded, total_payload_bytes, dirty_tiles, max_refined_diff))
}

// ---------------------------------------------------------------------------
// Visual Metrics (Overall RGB PSNR, 8x8 Luma SSIM, Coloured-Text PSNR & MAE)
// ---------------------------------------------------------------------------

#[inline]
fn bt709_luma_f64(r: u8, g: u8, b: u8) -> f64 {
    0.2126 * f64::from(r) + 0.7152 * f64::from(g) + 0.0722 * f64::from(b)
}

#[inline]
fn mse_to_psnr_db(mse: f64) -> f64 {
    if mse <= 1e-12 {
        99.99
    } else {
        (10.0 * ((255.0 * 255.0) / mse).log10()).min(99.99)
    }
}

struct VisualRef<'a> {
    rgb: &'a [u8],
    luma: &'a [f64],
    coloured_text_indices: &'a [usize],
    width: usize,
    height: usize,
}

fn evaluate_visual_variant(
    name: &'static str,
    reference: &VisualRef<'_>,
    test_rgb: &[u8],
    estimated_payload_bytes: usize,
    dirty_tiles: usize,
    text_dirty_tiles: usize,
    text_dirty_payload_bytes: Option<usize>,
) -> VisualVariantReport {
    let width = reference.width;
    let height = reference.height;
    let ref_rgb = reference.rgb;
    let ref_luma = reference.luma;
    let coloured_text_indices = reference.coloured_text_indices;
    let pixels = width * height;
    let mut rgb_sq_err: u64 = 0;
    let mut max_abs_diff = 0u8;

    for i in 0..(pixels * 3) {
        let diff = ref_rgb[i].abs_diff(test_rgb[i]);
        max_abs_diff = max_abs_diff.max(diff);
        let d = u64::from(diff);
        rgb_sq_err += d * d;
    }
    let exact_rgb_match = ref_rgb == test_rgb && max_abs_diff == 0;
    let rgb_psnr_db = mse_to_psnr_db(rgb_sq_err as f64 / (pixels * 3) as f64);

    let mut text_sq_err: u64 = 0;
    let mut text_abs_err: u64 = 0;
    for &px_idx in coloured_text_indices {
        let off = px_idx * 3;
        for c in 0..3 {
            let d = u64::from(ref_rgb[off + c].abs_diff(test_rgb[off + c]));
            text_abs_err += d;
            text_sq_err += d * d;
        }
    }
    let text_channels = (coloured_text_indices.len() * 3).max(1) as f64;
    let coloured_text_psnr_db = mse_to_psnr_db(text_sq_err as f64 / text_channels);
    let coloured_text_mae = text_abs_err as f64 / text_channels;

    // 8x8 non-overlapping windowed luminance SSIM (Wang et al. 2004, matching oracles.rs).
    const C1: f64 = (0.01 * 255.0) * (0.01 * 255.0);
    const C2: f64 = (0.03 * 255.0) * (0.03 * 255.0);

    let blocks_x = width / 8;
    let blocks_y = height / 8;
    let mut ssim_sum = 0.0f64;
    let mut block_count = 0usize;

    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let mut sum_x = 0.0f64;
            let mut sum_y = 0.0f64;
            let mut y_vals = [0.0f64; 64];
            let mut k = 0usize;
            for dy in 0..8 {
                let row = (by * 8 + dy) * width + bx * 8;
                for dx in 0..8 {
                    let p = row + dx;
                    let off = p * 3;
                    let yv = bt709_luma_f64(test_rgb[off], test_rgb[off + 1], test_rgb[off + 2]);
                    y_vals[k] = yv;
                    sum_x += ref_luma[p];
                    sum_y += yv;
                    k += 1;
                }
            }
            let mu_x = sum_x / 64.0;
            let mu_y = sum_y / 64.0;

            let mut var_x = 0.0f64;
            let mut var_y = 0.0f64;
            let mut cov_xy = 0.0f64;
            k = 0;
            for dy in 0..8 {
                let row = (by * 8 + dy) * width + bx * 8;
                for dx in 0..8 {
                    let dx_val = ref_luma[row + dx] - mu_x;
                    let dy_val = y_vals[k] - mu_y;
                    var_x += dx_val * dx_val;
                    var_y += dy_val * dy_val;
                    cov_xy += dx_val * dy_val;
                    k += 1;
                }
            }
            var_x /= 63.0;
            var_y /= 63.0;
            cov_xy /= 63.0;

            let num = (2.0 * mu_x * mu_y + C1) * (2.0 * cov_xy + C2);
            let den = (mu_x * mu_x + mu_y * mu_y + C1) * (var_x + var_y + C2);
            ssim_sum += (num / den).clamp(-1.0, 1.0);
            block_count += 1;
        }
    }
    let luma_ssim = if block_count > 0 {
        ssim_sum / block_count as f64
    } else {
        0.0
    };

    VisualVariantReport {
        name,
        rgb_psnr_db,
        luma_ssim,
        coloured_text_psnr_db,
        coloured_text_mae,
        max_abs_diff,
        exact_rgb_match,
        estimated_payload_bytes,
        dirty_tiles,
        text_dirty_tiles,
        text_dirty_payload_bytes,
    }
}

// ---------------------------------------------------------------------------
// Gate Assertions, Runner, Formatter, and CLI Entry Point
// ---------------------------------------------------------------------------

fn find_topology<'a>(topologies: &'a [TopologyReport], name: &str) -> &'a TopologyReport {
    topologies
        .iter()
        .find(|t| t.name == name)
        .unwrap_or_else(|| panic!("missing topology '{name}'"))
}

fn find_visual<'a>(visuals: &'a [VisualVariantReport], name: &str) -> &'a VisualVariantReport {
    visuals
        .iter()
        .find(|v| v.name == name)
        .unwrap_or_else(|| panic!("missing visual variant '{name}'"))
}

fn evaluate_gates(topologies: &[TopologyReport], visuals: &[VisualVariantReport]) -> Vec<String> {
    let mut failures = Vec::new();
    let current = find_topology(topologies, TOPOLOGY_CURRENT);
    let fixed = find_topology(topologies, TOPOLOGY_FIXED);
    let portal = find_topology(topologies, TOPOLOGY_PORTAL);

    // Reject empty distributions, impossible refresh collisions, conservation violations, and low coverage.
    for topo in [current, fixed, portal] {
        if topo.frames_presented == 0 {
            failures.push(format!(
                "topology '{}' presented 0 frames (empty g2g distribution)",
                topo.name
            ));
        }
        if topo.i2p_samples == 0 {
            failures.push(format!(
                "topology '{}' recorded 0 input-to-photon samples (empty i2p distribution)",
                topo.name
            ));
        }
        if topo.g2g_p50_ms.is_none_or(|v| !v.is_finite() || v <= 0.0)
            || topo.g2g_p95_ms.is_none_or(|v| !v.is_finite() || v <= 0.0)
            || topo.g2g_p99_ms.is_none_or(|v| !v.is_finite() || v <= 0.0)
        {
            failures.push(format!(
                "topology '{}' has missing or non-positive g2g latency percentiles",
                topo.name
            ));
        }
        if topo
            .input_to_photon_p50_ms
            .is_none_or(|v| !v.is_finite() || v <= 0.0)
            || topo
                .input_to_photon_p95_ms
                .is_none_or(|v| !v.is_finite() || v <= 0.0)
        {
            failures.push(format!(
                "topology '{}' has missing or non-positive input-to-photon latency percentiles",
                topo.name
            ));
        }
        if topo.distinct_refresh_timestamps != topo.frames_presented {
            failures.push(format!(
                "topology '{}' presented {} frames across {} distinct iPad refresh timestamps",
                topo.name, topo.frames_presented, topo.distinct_refresh_timestamps
            ));
        }
        if topo.mac_distinct_refresh_timestamps != topo.mac_frames_presented {
            failures.push(format!(
                "topology '{}' presented {} frames across {} distinct Mac refresh timestamps",
                topo.name, topo.mac_frames_presented, topo.mac_distinct_refresh_timestamps
            ));
        }
        let accounted = topo.frames_presented + topo.frames_superseded + topo.frames_dropped;
        if accounted != topo.frames_sent {
            failures.push(format!(
                "topology '{}' failed frame conservation: presented({}) + superseded({}) + dropped({}) != sent({})",
                topo.name,
                topo.frames_presented,
                topo.frames_superseded,
                topo.frames_dropped,
                topo.frames_sent
            ));
        }
    }

    let min_wifi_frames = (current.frames_sent * MIN_WIFI_PRESENTED_PCT).div_ceil(100);
    if current.frames_presented < min_wifi_frames {
        failures.push(format!(
            "topology '{}' presented {}/{} frames (gate >= {MIN_WIFI_PRESENTED_PCT}%)",
            current.name, current.frames_presented, current.frames_sent
        ));
    }
    let current_delivered = current.frames_presented + current.frames_superseded;
    let min_wifi_delivered = (current.frames_sent * MIN_WIFI_DELIVERED_PCT).div_ceil(100);
    if current_delivered < min_wifi_delivered {
        failures.push(format!(
            "topology '{}' delivered {}/{} frames (gate >= {MIN_WIFI_DELIVERED_PCT}%)",
            current.name, current_delivered, current.frames_sent
        ));
    }

    for clean in [fixed, portal] {
        let min_clean_frames = (clean.frames_sent * MIN_CLEAN_PRESENTED_PCT).div_ceil(100);
        if clean.frames_presented < min_clean_frames {
            failures.push(format!(
                "clean topology '{}' presented {}/{} frames (gate >= {MIN_CLEAN_PRESENTED_PCT}%)",
                clean.name, clean.frames_presented, clean.frames_sent
            ));
        }
        if clean.frames_dropped != 0 {
            failures.push(format!(
                "clean topology '{}' dropped {} frames (expected 0)",
                clean.name, clean.frames_dropped
            ));
        }
        let min_clean_i2p = (clean.inputs_sent * MIN_CLEAN_I2P_PCT).div_ceil(100);
        if clean.i2p_samples < min_clean_i2p {
            failures.push(format!(
                "clean topology '{}' recorded {}/{} i2p samples (gate >= {MIN_CLEAN_I2P_PCT}%)",
                clean.name, clean.i2p_samples, clean.inputs_sent
            ));
        }
        if clean.stuck_keys != 0 {
            failures.push(format!(
                "clean topology '{}' had {} stuck keys (expected 0)",
                clean.name, clean.stuck_keys
            ));
        }
        if clean.discrete_input_drops != 0 {
            failures.push(format!(
                "clean topology '{}' had {} discrete input drops (expected 0)",
                clean.name, clean.discrete_input_drops
            ));
        }
    }

    match (portal.g2g_p50_ms, fixed.g2g_p50_ms, current.g2g_p50_ms) {
        (Some(p), Some(f), Some(c)) if p < f && f < c => {}
        (p, f, c) => {
            failures.push(format!(
                "video g2g P50 ordering failed: portal={} fixed={} current={}",
                format_opt_ms(p),
                format_opt_ms(f),
                format_opt_ms(c)
            ));
        }
    }
    match reduction_pct(portal.g2g_p50_ms, fixed.g2g_p50_ms) {
        Some(pct) if pct >= PORTAL_VS_FIXED_MIN_REDUCTION_PCT => {}
        Some(pct) => failures.push(format!(
            "portal g2g P50 reduction vs fixed 2-hop ({pct:.1}%) must be >= {PORTAL_VS_FIXED_MIN_REDUCTION_PCT:.1}%"
        )),
        None => failures.push(
            "portal g2g P50 reduction vs fixed 2-hop unavailable (empty distribution)".to_string(),
        ),
    }
    match reduction_pct(portal.g2g_p50_ms, current.g2g_p50_ms) {
        Some(pct) if pct >= PORTAL_VS_CURRENT_MIN_REDUCTION_PCT => {}
        Some(pct) => failures.push(format!(
            "portal g2g P50 reduction vs current 2-hop ({pct:.1}%) must be >= {PORTAL_VS_CURRENT_MIN_REDUCTION_PCT:.1}%"
        )),
        None => failures.push(
            "portal g2g P50 reduction vs current 2-hop unavailable (empty distribution)"
                .to_string(),
        ),
    }
    match (
        portal.input_to_photon_p50_ms,
        current.input_to_photon_p50_ms,
    ) {
        (Some(p), Some(c)) if p < c => {}
        (p, c) => {
            failures.push(format!(
                "portal input-to-photon P50 ({}) must be < current ({})",
                format_opt_ms(p),
                format_opt_ms(c)
            ));
        }
    }

    let squashed = find_visual(visuals, VARIANT_SQUASHED);
    let fixed_420 = find_visual(visuals, VARIANT_FIXED_420);
    let portal_420 = find_visual(visuals, VARIANT_PORTAL_GEN1_420);
    let shift_444 = find_visual(visuals, VARIANT_SHIFT_LEFT_444);
    let hybrid = find_visual(visuals, VARIANT_HYBRID_LOSSLESS);

    if !hybrid.exact_rgb_match
        || hybrid.max_abs_diff != 0
        || hybrid.coloured_text_mae != 0.0
        || hybrid.rgb_psnr_db < 99.0
        || hybrid.coloured_text_psnr_db < 99.0
        || (hybrid.luma_ssim - 1.0).abs() > 1e-9
    {
        failures.push(format!(
            "hybrid_lossless_tile must be byte-exact: exact_rgb_match={} max_abs_diff={} mae={:.6} rgb_psnr={:.2} text_psnr={:.2} ssim={:.6}",
            hybrid.exact_rgb_match,
            hybrid.max_abs_diff,
            hybrid.coloured_text_mae,
            hybrid.rgb_psnr_db,
            hybrid.coloured_text_psnr_db,
            hybrid.luma_ssim
        ));
    }
    if !(hybrid.coloured_text_psnr_db > shift_444.coloured_text_psnr_db
        && shift_444.coloured_text_psnr_db > portal_420.coloured_text_psnr_db
        && portal_420.coloured_text_psnr_db > fixed_420.coloured_text_psnr_db
        && fixed_420.coloured_text_psnr_db > squashed.coloured_text_psnr_db)
    {
        failures.push(format!(
            "Coloured-Text PSNR ordering failed: hybrid={:.2} > 444={:.2} > gen1_420={:.2} > fixed_420={:.2} > squashed={:.2}",
            hybrid.coloured_text_psnr_db,
            shift_444.coloured_text_psnr_db,
            portal_420.coloured_text_psnr_db,
            fixed_420.coloured_text_psnr_db,
            squashed.coloured_text_psnr_db
        ));
    }
    if !(hybrid.coloured_text_mae < shift_444.coloured_text_mae
        && shift_444.coloured_text_mae < portal_420.coloured_text_mae
        && portal_420.coloured_text_mae < fixed_420.coloured_text_mae
        && fixed_420.coloured_text_mae < squashed.coloured_text_mae)
    {
        failures.push(format!(
            "Coloured-Text MAE ordering failed: hybrid={:.4} < 444={:.4} < gen1_420={:.4} < fixed_420={:.4} < squashed={:.4}",
            hybrid.coloured_text_mae,
            shift_444.coloured_text_mae,
            portal_420.coloured_text_mae,
            fixed_420.coloured_text_mae,
            squashed.coloured_text_mae
        ));
    }
    if !(hybrid.rgb_psnr_db > shift_444.rgb_psnr_db
        && shift_444.rgb_psnr_db > portal_420.rgb_psnr_db
        && portal_420.rgb_psnr_db > fixed_420.rgb_psnr_db
        && fixed_420.rgb_psnr_db > squashed.rgb_psnr_db)
    {
        failures.push(format!(
            "RGB PSNR ordering failed: hybrid={:.2} > 444={:.2} > gen1_420={:.2} > fixed_420={:.2} > squashed={:.2}",
            hybrid.rgb_psnr_db,
            shift_444.rgb_psnr_db,
            portal_420.rgb_psnr_db,
            fixed_420.rgb_psnr_db,
            squashed.rgb_psnr_db
        ));
    }
    if !(hybrid.luma_ssim > shift_444.luma_ssim
        && shift_444.luma_ssim > portal_420.luma_ssim
        && portal_420.luma_ssim > fixed_420.luma_ssim
        && fixed_420.luma_ssim > squashed.luma_ssim)
    {
        failures.push(format!(
            "Luma SSIM ordering failed: hybrid={:.4} > 444={:.4} > gen1_420={:.4} > fixed_420={:.4} > squashed={:.4}",
            hybrid.luma_ssim,
            shift_444.luma_ssim,
            portal_420.luma_ssim,
            fixed_420.luma_ssim,
            squashed.luma_ssim
        ));
    }

    failures
}

/// Run the full Phase 0C deterministic latency + visual quality suite.
pub fn run_chain_e2e() -> Result<ChainE2eReport, String> {
    let started = Instant::now();

    let sim_started = Instant::now();
    let topologies: Vec<TopologyReport> = TOPOLOGIES.iter().map(simulate_topology).collect();
    let sim_elapsed_ms = sim_started.elapsed().as_secs_f64() * 1000.0;

    let ide = generate_synthetic_ide_frame();
    let total_tiles = FRAME_WIDTH.div_ceil(TILE_SIZE) * FRAME_HEIGHT.div_ceil(TILE_SIZE);
    let mut ref_luma = Vec::with_capacity(FRAME_WIDTH * FRAME_HEIGHT);
    for px in ide.source_rgb.as_chunks::<3>().0 {
        ref_luma.push(bt709_luma_f64(px[0], px[1], px[2]));
    }

    // Gen-1 4:2:0 encode/decode (shared starting point for Portal Gen-1 and both 2-hop pipelines).
    let gen1_yuv = encode_yuv420(&ide.source_rgb, FRAME_WIDTH, FRAME_HEIGHT, 2, 4);
    let gen1_bytes = estimate_yuv420_payload_bytes(&gen1_yuv);
    let gen1_rgb = decode_yuv420(&gen1_yuv);

    // Fixed-res 2-hop 4:2:0: Gen-1 decode -> Mac VT Gen-2 re-encode/decode.
    let fixed_gen2_yuv = encode_yuv420(&gen1_rgb, FRAME_WIDTH, FRAME_HEIGHT, 4, 6);
    let fixed_gen2_bytes = estimate_yuv420_payload_bytes(&fixed_gen2_yuv);
    let fixed_gen2_rgb = decode_yuv420(&fixed_gen2_yuv);

    // Current 2-hop squashed: Gen-1 decode -> Mac 3440x1440->1920x804 squash -> Gen-2 4:2:0
    // encoded and decoded at the real squashed resolution -> upscale back to 1920x1080.
    let squashed_input =
        resample_vertical_bilinear(&gen1_rgb, FRAME_WIDTH, FRAME_HEIGHT, SQUASH_HEIGHT);
    let squashed_yuv = encode_yuv420(&squashed_input, FRAME_WIDTH, SQUASH_HEIGHT, 4, 6);
    let squashed_bytes = estimate_yuv420_payload_bytes(&squashed_yuv);
    let squashed_decoded = decode_yuv420(&squashed_yuv);
    let squashed_rgb =
        resample_vertical_bilinear(&squashed_decoded, FRAME_WIDTH, SQUASH_HEIGHT, FRAME_HEIGHT);

    // Shift-Left 4:4:4 (full chroma BT.709 round-trip).
    let (p444_rgb, p444_bytes) = roundtrip_yuv444(&ide.source_rgb, FRAME_WIDTH, FRAME_HEIGHT);

    // Hybrid Lossless RGB Dirty Tile: composite QOI-decoded dirty tiles OVER the actual decoded
    // Gen-1 4:2:0 base frame (never the pristine synthetic reference).
    let tiles_x = FRAME_WIDTH.div_ceil(TILE_SIZE);
    let mut text_tile_mask = vec![false; total_tiles];
    for &px_idx in &ide.coloured_text_indices {
        let tx_idx = (px_idx % FRAME_WIDTH) / TILE_SIZE;
        let ty_idx = (px_idx / FRAME_WIDTH) / TILE_SIZE;
        text_tile_mask[ty_idx * tiles_x + tx_idx] = true;
    }
    let text_tile_count = text_tile_mask.iter().filter(|&&b| b).count();
    let (_hybrid_text_rgb, text_dirty_qoi_bytes, text_dirty_tiles, text_max_refined_diff) =
        roundtrip_hybrid_lossless_tiles(
            &gen1_rgb,
            &ide.source_rgb,
            FRAME_WIDTH,
            FRAME_HEIGHT,
            Some(&text_tile_mask),
        )?;
    if text_max_refined_diff != 0 {
        return Err(format!(
            "hybrid text-only dirty tiles were not byte-exact (max_abs_diff={text_max_refined_diff})"
        ));
    }

    let (hybrid_rgb, hybrid_qoi_bytes, hybrid_dirty_tiles, hybrid_max_refined_diff) =
        roundtrip_hybrid_lossless_tiles(
            &gen1_rgb,
            &ide.source_rgb,
            FRAME_WIDTH,
            FRAME_HEIGHT,
            None,
        )?;
    if hybrid_max_refined_diff != 0 {
        return Err(format!(
            "hybrid full dirty tiles were not byte-exact (max_abs_diff={hybrid_max_refined_diff})"
        ));
    }
    let hybrid_bytes = gen1_bytes + hybrid_qoi_bytes;

    let visual_ref = VisualRef {
        rgb: &ide.source_rgb,
        luma: &ref_luma,
        coloured_text_indices: &ide.coloured_text_indices,
        width: FRAME_WIDTH,
        height: FRAME_HEIGHT,
    };

    let visual_variants = vec![
        evaluate_visual_variant(
            VARIANT_SQUASHED,
            &visual_ref,
            &squashed_rgb,
            squashed_bytes,
            total_tiles,
            text_tile_count,
            None,
        ),
        evaluate_visual_variant(
            VARIANT_FIXED_420,
            &visual_ref,
            &fixed_gen2_rgb,
            fixed_gen2_bytes,
            total_tiles,
            text_tile_count,
            None,
        ),
        evaluate_visual_variant(
            VARIANT_PORTAL_GEN1_420,
            &visual_ref,
            &gen1_rgb,
            gen1_bytes,
            total_tiles,
            text_tile_count,
            None,
        ),
        evaluate_visual_variant(
            VARIANT_SHIFT_LEFT_444,
            &visual_ref,
            &p444_rgb,
            p444_bytes,
            total_tiles,
            text_tile_count,
            None,
        ),
        evaluate_visual_variant(
            VARIANT_HYBRID_LOSSLESS,
            &visual_ref,
            &hybrid_rgb,
            hybrid_bytes,
            hybrid_dirty_tiles,
            text_dirty_tiles,
            Some(gen1_bytes + text_dirty_qoi_bytes),
        ),
    ];

    let current = find_topology(&topologies, TOPOLOGY_CURRENT);
    let fixed = find_topology(&topologies, TOPOLOGY_FIXED);
    let portal = find_topology(&topologies, TOPOLOGY_PORTAL);
    let portal_vs_fixed_2hop_g2g_p50_reduction_pct =
        reduction_pct(portal.g2g_p50_ms, fixed.g2g_p50_ms);
    let portal_vs_current_2hop_g2g_p50_reduction_pct =
        reduction_pct(portal.g2g_p50_ms, current.g2g_p50_ms);

    let gate_failures = evaluate_gates(&topologies, &visual_variants);
    let gate_passed = gate_failures.is_empty();
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    Ok(ChainE2eReport {
        elapsed_ms,
        sim_elapsed_ms,
        frame_count: SIM_FRAMES,
        input_count: SIM_INPUTS,
        width: FRAME_WIDTH,
        height: FRAME_HEIGHT,
        coloured_text_pixels: ide.coloured_text_indices.len(),
        total_tiles,
        topologies,
        portal_vs_fixed_2hop_g2g_p50_reduction_pct,
        portal_vs_current_2hop_g2g_p50_reduction_pct,
        visual_variants,
        gate_passed,
        gate_failures,
    })
}

fn format_text_report(report: &ChainE2eReport) -> String {
    let mut out = String::new();
    out.push_str("=== plugged-in Phase 0C Chain E2E Benchmark ===\n");
    out.push_str(&format!(
        "Runtime: {:.2} ms (sim: {:.2} ms) | Frames: {} @ 60 Hz | Inputs: {} @ 100 Hz | Oracle: {}x{} ({} coloured-text px, {} tiles of {}x{})\n\n",
        report.elapsed_ms,
        report.sim_elapsed_ms,
        report.frame_count,
        report.input_count,
        report.width,
        report.height,
        report.coloured_text_pixels,
        report.total_tiles,
        TILE_SIZE,
        TILE_SIZE
    ));

    out.push_str("[1] Video Glass-to-Glass & Input-to-Photon Latency (virtual monotonic clock)\n");
    out.push_str(&format!(
        "  {:<28} {:>9} {:>5} {:>5} {:>8} {:>8} {:>8} {:>8} {:>8} {:>6} {:>7}\n",
        "topology",
        "presented",
        "coal",
        "fdrop",
        "g2g_P50",
        "g2g_P95",
        "g2g_P99",
        "i2p_P50",
        "i2p_P95",
        "stuck",
        "idrops"
    ));
    for t in &report.topologies {
        out.push_str(&format!(
            "  {:<28} {:>4}/{:<4} {:>5} {:>5} {} {} {} {} {} {:>6} {:>7}\n",
            t.name,
            t.frames_presented,
            t.frames_sent,
            t.frames_superseded,
            t.frames_dropped,
            format_opt_ms(t.g2g_p50_ms),
            format_opt_ms(t.g2g_p95_ms),
            format_opt_ms(t.g2g_p99_ms),
            format_opt_ms(t.input_to_photon_p50_ms),
            format_opt_ms(t.input_to_photon_p95_ms),
            t.stuck_keys,
            t.discrete_input_drops,
        ));
    }

    let vs_fixed = report
        .portal_vs_fixed_2hop_g2g_p50_reduction_pct
        .map_or_else(|| "N/A".to_string(), |v| format!("{v:.1}%"));
    let vs_current = report
        .portal_vs_current_2hop_g2g_p50_reduction_pct
        .map_or_else(|| "N/A".to_string(), |v| format!("{v:.1}%"));
    out.push_str(&format!(
        "  Portal g2g P50 reduction vs fixed 2-hop (identical links/seed): {vs_fixed} (gate >= {PORTAL_VS_FIXED_MIN_REDUCTION_PCT:.1}%)\n"
    ));
    out.push_str(&format!(
        "  Portal g2g P50 reduction vs current 2-hop (end-to-end): {vs_current} (gate >= {PORTAL_VS_CURRENT_MIN_REDUCTION_PCT:.1}%)\n\n"
    ));

    out.push_str("[2] Visual Quality Oracle (synthetic 1920x1080 dark IDE frame)\n");
    out.push_str(&format!(
        "  {:<28} {:>9} {:>9} {:>11} {:>11} {:>7} {:>6} {:>11} {:>11} {:>11}\n",
        "variant",
        "RGB_PSNR",
        "Luma_SSIM",
        "Text_PSNR",
        "Text_MAE",
        "maxDiff",
        "exact",
        "est_bytes",
        "dirty_tiles",
        "text_dirty"
    ));
    for v in &report.visual_variants {
        let text_info = match v.text_dirty_payload_bytes {
            Some(bytes) => format!("{} ({}B)", v.text_dirty_tiles, bytes),
            None => format!("{}", v.text_dirty_tiles),
        };
        out.push_str(&format!(
            "  {:<28} {:>7.2}dB {:>9.6} {:>9.2}dB {:>7.2}/255 {:>7} {:>6} {:>10}B {:>6}/{:<4} {:>11}\n",
            v.name,
            v.rgb_psnr_db,
            v.luma_ssim,
            v.coloured_text_psnr_db,
            v.coloured_text_mae,
            v.max_abs_diff,
            v.exact_rgb_match,
            v.estimated_payload_bytes,
            v.dirty_tiles,
            report.total_tiles,
            text_info,
        ));
    }

    if report.gate_passed {
        out.push_str("\nGATE: PASSED\n");
    } else {
        out.push_str("\nGATE: FAILED\n");
        for f in &report.gate_failures {
            out.push_str(&format!("  - {f}\n"));
        }
    }
    out
}

/// CLI handler for `plugged-in-bench chain-e2e [--gate] [--json]`.
pub fn run_chain_e2e_cli(args: &[String]) -> Result<i32, String> {
    let opts = parse_args(args)?;
    let report = run_chain_e2e()?;
    if opts.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize chain-e2e report: {e}"))?;
        println!("{json}");
    } else {
        print!("{}", format_text_report(&report));
    }

    if opts.gate && !report.gate_passed {
        Ok(1)
    } else {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_flag_parser_handles_gate_json_and_rejects_unknown() {
        assert_eq!(
            parse_args(&[]),
            Ok(ChainE2eArgs {
                gate: false,
                json: false,
            })
        );
        let both = vec!["--gate".to_string(), "--json".to_string()];
        assert_eq!(
            parse_args(&both),
            Ok(ChainE2eArgs {
                gate: true,
                json: true,
            })
        );
        assert!(parse_args(&["--bogus".to_string()]).is_err());
    }

    #[test]
    fn qoi_tile_codec_roundtrips_arbitrary_rgb_tile_exactly() {
        let w = 128usize;
        let h = 64usize;
        let mut src = vec![0u8; w * h * 3];
        for y in 0..h {
            for x in 0..w {
                let off = (y * w + x) * 3;
                if (x + y) % 13 == 0 {
                    src[off] = 235;
                    src[off + 1] = 64;
                    src[off + 2] = 64;
                } else if x % 5 == 0 {
                    src[off] = (x * 2) as u8;
                    src[off + 1] = (y * 3) as u8;
                    src[off + 2] = ((x ^ y) * 5) as u8;
                } else {
                    src[off] = 24;
                    src[off + 1] = 26;
                    src[off + 2] = 32;
                }
            }
        }
        let wire = encode_tile_wire_rgb(&src, w, 16, 8, 64, 48).expect("encode MAGIC_RTIL tile");
        assert_eq!(&wire[0..4], &MAGIC_RTIL);
        let mut dst = vec![99u8; w * h * 3];
        assert_eq!(
            decode_tile_wire_rgb(&wire, &mut dst, w, h).expect("decode MAGIC_RTIL tile"),
            (16, 8, 64, 48)
        );
        for ly in 0..48usize {
            let start = ((8 + ly) * w + 16) * 3;
            let end = start + 64 * 3;
            assert_eq!(&dst[start..end], &src[start..end]);
        }
    }

    #[test]
    fn qoi_tile_decoder_rejects_malformed_inputs_and_bad_bounds() {
        let mut dst_4x4 = vec![0u8; 4 * 4 * 3];
        // Truncated, bad magic, trailing byte, and out-of-bounds wire frames must all fail.
        assert!(decode_tile_wire_rgb(&[], &mut dst_4x4, 4, 4).is_err());
        let valid = StaticTileWireFrame {
            frame_id: 1,
            stream_gen: 1,
            tile_x: 0,
            tile_y: 0,
            tile_w: 1,
            tile_h: 1,
            qoi_bytes: vec![0xFE, 10, 20, 30],
        }
        .encode_wire()
        .expect("encode 1x1 wire frame");
        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 0xFF;
        assert!(decode_tile_wire_rgb(&bad_magic, &mut dst_4x4, 4, 4).is_err());
        let mut trailing = valid;
        trailing.push(0x00);
        assert!(decode_tile_wire_rgb(&trailing, &mut dst_4x4, 4, 4).is_err());
        let oob = StaticTileWireFrame {
            frame_id: 1,
            stream_gen: 1,
            tile_x: 4,
            tile_y: 0,
            tile_w: 1,
            tile_h: 1,
            qoi_bytes: vec![0xFE, 10, 20, 30],
        }
        .encode_wire()
        .expect("encode oob wire frame");
        assert!(decode_tile_wire_rgb(&oob, &mut dst_4x4, 4, 4).is_err());
        assert!(decode_qoi_rgbx(&[0xFF], 1, 1).is_err());
        assert!(decode_qoi_rgbx(&[0xFE, 1, 2], 1, 1).is_err());
    }

    #[test]
    fn portal_hop2_forwarding_matches_production_fec_and_unpaced_burst() {
        let clean_cfg = portal_hop2_slice_config(USBC_CLEAN_PROFILE);
        assert_eq!(clean_cfg.fec_group_size, 0);
        assert_eq!(clean_cfg.min_parity_groups, 0);
        assert!(!clean_cfg.interleave);
        assert!(!clean_cfg.strided_fec);

        let lossy_cfg = portal_hop2_slice_config(NetProfile::WIFI_NOISY);
        assert_eq!(lossy_cfg.fec_group_size, 8);
        assert_eq!(lossy_cfg.min_parity_groups, 0);
        assert!(!lossy_cfg.interleave);

        let frame = make_sim_frame(7, 100_000, false);
        let mut hop2_slices = BTreeMap::new();
        let mut hop1_done = BTreeMap::new();
        let mut mac_pending = BTreeMap::new();
        let mut outcomes = vec![FrameOutcome::Dropped; SIM_FRAMES];
        let mut scheduler = EventScheduler::new();
        let forward_us = 300;
        let reasm_done_us = 105_000;
        assert!(!on_mac_reassembled(
            frame,
            MacVideoMode::ZeroReencodeForward { forward_us },
            USBC_CLEAN_PROFILE,
            reasm_done_us,
            &mut hop2_slices,
            &mut hop1_done,
            &mut mac_pending,
            &mut outcomes,
            &mut scheduler,
        ));
        let slices = hop2_slices.get(&7).expect("hop2 slices created");
        assert!(slices.len() > 1);
        let mut tx_times = Vec::new();
        while let Some(ev) = scheduler.pop() {
            if matches!(ev.kind, SimEventKind::SendHop2Slice { frame_id: 7, .. }) {
                tx_times.push(ev.at_us);
            }
        }
        assert_eq!(tx_times.len(), slices.len());
        assert!(
            tx_times.iter().all(|&t| t == reasm_done_us + forward_us),
            "expected unpaced Hop-2 burst at {}, got {tx_times:?}",
            reasm_done_us + forward_us
        );
    }

    #[test]
    fn latency_simulation_is_deterministic_and_satisfies_invariants() {
        let fixed_spec = &TOPOLOGIES[1];
        let portal_spec = &TOPOLOGIES[2];
        assert_eq!(fixed_spec.name, TOPOLOGY_FIXED);
        assert_eq!(portal_spec.name, TOPOLOGY_PORTAL);
        assert_eq!(fixed_spec.seed, portal_spec.seed);
        assert_eq!(
            fixed_spec.ipad_extra_buffers,
            portal_spec.ipad_extra_buffers
        );
        assert_eq!(
            fixed_spec.hop1_profile.base_latency_us,
            portal_spec.hop1_profile.base_latency_us
        );
        assert_eq!(
            fixed_spec.hop1_profile.jitter_us,
            portal_spec.hop1_profile.jitter_us
        );
        assert_eq!(
            fixed_spec.hop2_profile.base_latency_us,
            portal_spec.hop2_profile.base_latency_us
        );
        assert_eq!(
            fixed_spec.hop2_profile.jitter_us,
            portal_spec.hop2_profile.jitter_us
        );

        let run1: Vec<TopologyReport> = TOPOLOGIES.iter().map(simulate_topology).collect();
        let run2: Vec<TopologyReport> = TOPOLOGIES.iter().map(simulate_topology).collect();

        for (a, b) in run1.iter().zip(run2.iter()) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.frames_presented, b.frames_presented);
            assert_eq!(a.frames_superseded, b.frames_superseded);
            assert_eq!(a.frames_dropped, b.frames_dropped);
            assert_eq!(a.distinct_refresh_timestamps, b.distinct_refresh_timestamps);
            assert_eq!(a.mac_frames_presented, b.mac_frames_presented);
            assert_eq!(
                a.mac_distinct_refresh_timestamps,
                b.mac_distinct_refresh_timestamps
            );
            assert_eq!(a.frames_presented, a.distinct_refresh_timestamps);
            assert_eq!(a.mac_frames_presented, a.mac_distinct_refresh_timestamps);
            assert_eq!(
                a.frames_presented + a.frames_superseded + a.frames_dropped,
                a.frames_sent
            );
            assert_eq!(a.g2g_p50_ms, b.g2g_p50_ms);
            assert_eq!(a.g2g_p95_ms, b.g2g_p95_ms);
            assert_eq!(a.g2g_p99_ms, b.g2g_p99_ms);
            assert_eq!(a.i2p_samples, b.i2p_samples);
            assert_eq!(a.input_to_photon_p50_ms, b.input_to_photon_p50_ms);
            assert_eq!(a.input_to_photon_p95_ms, b.input_to_photon_p95_ms);
            assert_eq!(a.stuck_keys, b.stuck_keys);
            assert_eq!(a.discrete_input_drops, b.discrete_input_drops);
        }

        let current = find_topology(&run1, TOPOLOGY_CURRENT);
        let fixed = find_topology(&run1, TOPOLOGY_FIXED);
        let portal = find_topology(&run1, TOPOLOGY_PORTAL);
        let p = portal.g2g_p50_ms.expect("portal g2g p50");
        let f = fixed.g2g_p50_ms.expect("fixed g2g p50");
        let c = current.g2g_p50_ms.expect("current g2g p50");
        assert!(p < f);
        assert!(f < c);
        assert!(
            reduction_pct(Some(p), Some(f)).expect("vs fixed") >= PORTAL_VS_FIXED_MIN_REDUCTION_PCT
        );
        assert!(
            reduction_pct(Some(p), Some(c)).expect("vs current")
                >= PORTAL_VS_CURRENT_MIN_REDUCTION_PCT
        );
        assert!(
            portal.input_to_photon_p50_ms.expect("portal i2p")
                < current.input_to_photon_p50_ms.expect("current i2p")
        );
        assert_eq!(fixed.frames_dropped, 0);
        assert_eq!(portal.frames_dropped, 0);
        assert_eq!(fixed.stuck_keys, 0);
        assert_eq!(fixed.discrete_input_drops, 0);
        assert_eq!(portal.stuck_keys, 0);
        assert_eq!(portal.discrete_input_drops, 0);
    }

    #[test]
    fn portal_hop2_first_slice_waits_for_hop1_reassembly() {
        let portal_spec = &TOPOLOGIES[2];
        assert_eq!(portal_spec.name, TOPOLOGY_PORTAL);
        let forward_us = match portal_spec.mac_video {
            MacVideoMode::ZeroReencodeForward { forward_us } => forward_us,
            other => panic!("expected ZeroReencodeForward for Portal, got {other:?}"),
        };
        let (report, hop1_reasm_complete_us, hop2_first_tx_us) =
            simulate_topology_detailed(portal_spec, false);
        assert_eq!(report.frames_dropped, 0);
        assert_eq!(hop1_reasm_complete_us.len(), SIM_FRAMES);
        assert_eq!(hop2_first_tx_us.len(), SIM_FRAMES);
        for (&frame_id, &reasm_done_us) in &hop1_reasm_complete_us {
            let tx_us = *hop2_first_tx_us
                .get(&frame_id)
                .expect("every reassembled Portal frame must send Hop-2 slice 0");
            assert!(
                tx_us >= reasm_done_us + forward_us,
                "frame {frame_id}: hop2_tx_us ({tx_us}) must wait for hop1_reasm_complete_us ({reasm_done_us}) + forward_us ({forward_us})"
            );
        }
    }

    #[test]
    fn blackholed_portal_video_fails_gate() {
        let base_report = run_chain_e2e().expect("run baseline chain-e2e");
        let mut topologies = base_report.topologies;
        let blackholed = simulate_topology_inner(&TOPOLOGIES[2], true);
        assert_eq!(blackholed.frames_presented, 0);
        assert_eq!(blackholed.frames_superseded, 0);
        assert_eq!(blackholed.frames_dropped, SIM_FRAMES);
        assert_eq!(blackholed.i2p_samples, 0);
        assert_eq!(blackholed.g2g_p50_ms, None);
        assert_eq!(blackholed.input_to_photon_p50_ms, None);
        if let Some(slot) = topologies.iter_mut().find(|t| t.name == TOPOLOGY_PORTAL) {
            *slot = blackholed;
        }
        let gate_failures = evaluate_gates(&topologies, &base_report.visual_variants);
        let gate_passed = gate_failures.is_empty();
        assert!(!gate_passed);
        assert!(!gate_failures.is_empty());
        assert!(
            gate_failures
                .iter()
                .any(|msg| msg.contains("presented 0 frames"))
        );
        assert!(
            gate_failures
                .iter()
                .any(|msg| msg.contains("0 input-to-photon samples"))
        );
    }

    #[test]
    fn one_bit_flip_in_hybrid_tile_fails_visual_exactness_gate() {
        let base_report = run_chain_e2e().expect("run baseline chain-e2e");
        let ide = generate_synthetic_ide_frame();
        let gen1_yuv = encode_yuv420(&ide.source_rgb, FRAME_WIDTH, FRAME_HEIGHT, 2, 4);
        let gen1_rgb = decode_yuv420(&gen1_yuv);
        let (mut hybrid_rgb, hybrid_qoi_bytes, hybrid_dirty_tiles, _) =
            roundtrip_hybrid_lossless_tiles(
                &gen1_rgb,
                &ide.source_rgb,
                FRAME_WIDTH,
                FRAME_HEIGHT,
                None,
            )
            .expect("roundtrip hybrid tiles");

        // Flip exactly 1 bit inside a coloured-text pixel of a refined hybrid tile.
        let px_idx = ide.coloured_text_indices[0];
        hybrid_rgb[px_idx * 3] ^= 0x01;

        let mut ref_luma = Vec::with_capacity(FRAME_WIDTH * FRAME_HEIGHT);
        for px in ide.source_rgb.as_chunks::<3>().0 {
            ref_luma.push(bt709_luma_f64(px[0], px[1], px[2]));
        }
        let visual_ref = VisualRef {
            rgb: &ide.source_rgb,
            luma: &ref_luma,
            coloured_text_indices: &ide.coloured_text_indices,
            width: FRAME_WIDTH,
            height: FRAME_HEIGHT,
        };
        let mut visuals = base_report.visual_variants;
        if let Some(slot) = visuals
            .iter_mut()
            .find(|v| v.name == VARIANT_HYBRID_LOSSLESS)
        {
            *slot = evaluate_visual_variant(
                VARIANT_HYBRID_LOSSLESS,
                &visual_ref,
                &hybrid_rgb,
                estimate_yuv420_payload_bytes(&gen1_yuv) + hybrid_qoi_bytes,
                hybrid_dirty_tiles,
                slot.text_dirty_tiles,
                slot.text_dirty_payload_bytes,
            );
            assert!(!slot.exact_rgb_match);
            assert_eq!(slot.max_abs_diff, 1);
        }

        let gate_failures = evaluate_gates(&base_report.topologies, &visuals);
        let gate_passed = gate_failures.is_empty();
        assert!(!gate_passed);
        assert!(
            gate_failures
                .iter()
                .any(|msg| msg.contains("hybrid_lossless_tile must be byte-exact"))
        );
    }

    #[test]
    fn full_chain_e2e_gate_and_visual_monotonicity_pass() {
        let report = run_chain_e2e().expect("run chain-e2e");
        assert!(
            report.gate_passed,
            "chain-e2e gate failed: {:?}",
            report.gate_failures
        );

        let hybrid = find_visual(&report.visual_variants, VARIANT_HYBRID_LOSSLESS);
        assert!(hybrid.exact_rgb_match);
        assert_eq!(hybrid.max_abs_diff, 0);
        assert_eq!(hybrid.coloured_text_mae, 0.0);
        assert!(hybrid.rgb_psnr_db >= 99.0);
        assert!((hybrid.luma_ssim - 1.0).abs() < 1e-9);
    }
}
