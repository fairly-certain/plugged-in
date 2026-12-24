//! Linux hardware-accelerated HEVC encoder backend (AMD/Intel VA-API `vah265enc` on
//! `/dev/dri/renderD128`) using in-process `GstApi` (`dlopen`), supporting both live Wayland
//! `ScreenCast` PipeWire (`pipewiresrc`) and headless NV12 `appsrc` test-card injection.

use std::collections::VecDeque;
use std::ffi::{c_int, c_ulong, c_void};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::linux::gst_ffi::{
    GST_CLOCK_TIME_NONE, GST_FLOW_OK, GST_MAP_READ, GST_MAP_WRITE, GST_PAD_PROBE_OK,
    GST_PAD_PROBE_REMOVE, GST_PAD_PROBE_TYPE_BUFFER, GST_PAD_PROBE_TYPE_IDLE,
    GST_STATE_CHANGE_FAILURE, GST_STATE_CHANGE_NO_PREROLL, GST_STATE_CHANGE_SUCCESS,
    GST_STATE_NULL, GST_STATE_PLAYING, GST_STATE_READY, GstApi, GstBufferHeader, GstMapInfo,
    GstPadProbeInfo,
};
use crate::linux::{OwnedPipeline, PipelineTeardown, activate_and_spawn_pipeline};
use crate::now_monotonic_us;
use crate::types::{EncodedFrame, EncoderConfig, MediaError, Nv12PlanesRef, PixelFormat};

/// Input source for [`LinuxVaapiHevcEncoder`].
pub enum LinuxEncoderSource {
    /// Headless NV12 frames pushed directly into `appsrc` (ideal for SSH barcode/PSNR benchmarks).
    AppSrcNv12,
    /// Live Wayland physical monitor capture via `ashpd` `ScreenCast` PipeWire fd + stream node ID.
    PipeWire { fd: OwnedFd, node_id: u32 },
    /// Live Wayland virtual monitor (`ScreenCastMode::Virtual` / Sidecar) capture via `ashpd`
    /// PipeWire fd + stream node ID. Unlike physical monitors, virtual monitors derive their CRTC
    /// refresh rate from `max-framerate`, so negotiation never requests `max-framerate=0/1`.
    PipeWireVirtual { fd: OwnedFd, node_id: u32 },
    #[cfg(test)]
    TestPattern,
    #[cfg(test)]
    FinitePattern,
}

/// Classification of an encoded frame emitted by [`LinuxVaapiHevcEncoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodedFrameKind {
    /// Real desktop or synthetic content frame whose pixels may have changed.
    Content,
    /// Repeated PipeWire `keepalive-time` frame reusing the previous buffer's `GstMemory` handle.
    Keepalive,
    /// Re-injected `VAMemory` frame emitted by [`LinuxVaapiHevcEncoder::trigger_pipewire_refine`].
    StaticRefine,
}

/// Encoded frame paired with its [`EncodedFrameKind`] provenance.
pub struct LinuxEncodedOutput {
    pub frame: EncodedFrame,
    pub kind: EncodedFrameKind,
}

struct SubmittedEncMeta {
    frame_id: u32,
    capture_seq: u64,
    capture_ts_us: u64,
    source_pts_us: u64,
    last_injected_input_seq: u64,
    kind: EncodedFrameKind,
}

#[derive(Clone, Copy)]
struct PipeWireCaptureMeta {
    capture_seq: u64,
    capture_ts_us: u64,
    source_pts_us: u64,
    last_injected_input_seq: u64,
    kind: EncodedFrameKind,
}

const CAPTURE_HISTORY: usize = 64;
const ENCODED_BACKLOG: usize = 2;
/// Synthetic PTS namespace (`>= 2^62`, strictly `< GST_CLOCK_TIME_NONE`) tagging frames
/// re-injected by `PipeWireRefineTap` so `appsink` matches them against `refine_pending`
/// without ever consuming real PipeWire capture metadata or fabricating a regressing sequence.
const REFINE_PTS_BASE: u64 = 1u64 << 62;
/// GStreamer 1.x `GstPadProbeReturn::GST_PAD_PROBE_DROP` (`0`), dropping a raw buffer
/// upstream before `vapostproc` + `vah265enc` without disturbing the HEVC reference chain.
const GST_PAD_PROBE_DROP: c_int = 0;
/// Scheduling slack for the pre-encode pacing gate.
///
/// At 60/30/20 fps pacing (`min_interval_ns >= 15 ms`), allow `2.5 ms` slack so normal
/// Mutter/PipeWire frame jitter (e.g. a `14.5 ms` interval following a `19 ms` frame) never
/// halves 60 Hz cadence to 33.3 ms. At high-refresh ceilings (`< 15 ms`, e.g. 120 fps =
/// `8.33 ms`), keep `1.0 ms` slack so double-triggers (`< 7.33 ms`) are still rejected.
fn pre_encode_pacing_slack_ns(min_interval_ns: u64) -> u64 {
    if min_interval_ns >= 15_000_000 {
        2_500_000
    } else {
        1_000_000
    }
}

/// Lock-free pre-encode admission gate applied on `pipewiresrc`'s `src` pad before
/// `vapostproc ! vah265enc`.
///
/// - `min_interval_ns == 0`: unclamped direct pass-through (single atomic load, zero drops).
/// - `min_interval_ns == u64::MAX`: paused (`DirectOnlyPause`), dropping raw buffers before encode.
/// - `0 < min_interval_ns < u64::MAX`: slot-paced admission (e.g. `<= 30 fps` under relay).
/// - Pending recovery keyframes (`force_keyframe`) and relay lifts immediately reset the gate.
#[derive(Debug, Default)]
struct PreEncodeAdmissionGate {
    min_interval_ns: AtomicU64,
    next_admit_ns: AtomicU64,
    force_next_pass: AtomicBool,
    dropped_count: AtomicU64,
}

impl PreEncodeAdmissionGate {
    fn new() -> Self {
        Self::default()
    }

    fn min_interval_ns(&self) -> u64 {
        self.min_interval_ns.load(Ordering::Acquire)
    }

    fn dropped_count(&self) -> u64 {
        self.dropped_count.load(Ordering::Relaxed)
    }

    fn set_min_interval_ns(&self, min_interval_ns: u64) {
        if self.min_interval_ns.load(Ordering::Acquire) == min_interval_ns {
            return;
        }
        if min_interval_ns == 0 {
            // Lift clamp immediately: publish unclamped pass-through first, then clear state.
            self.min_interval_ns.store(0, Ordering::Release);
            self.next_admit_ns.store(0, Ordering::Release);
            self.force_next_pass.store(false, Ordering::Release);
        } else {
            // Engage or update clamp: clear any stale slot before publishing the new interval so
            // the first frame after transition passes immediately and subsequent frames pace cleanly.
            self.next_admit_ns.store(0, Ordering::Release);
            self.min_interval_ns
                .store(min_interval_ns, Ordering::Release);
        }
    }

    fn reset_for_keyframe(&self) {
        let interval = self.min_interval_ns.load(Ordering::Acquire);
        if interval > 0 && interval != u64::MAX {
            self.force_next_pass.store(true, Ordering::Release);
            self.next_admit_ns.store(0, Ordering::Release);
        }
    }

    /// Decide whether a raw buffer arriving at `now_ns` enters `vapostproc ! vah265enc`.
    fn admit_at_ns(&self, now_ns: u64) -> bool {
        let min_interval_ns = self.min_interval_ns.load(Ordering::Acquire);
        if min_interval_ns == 0 {
            return true;
        }
        if min_interval_ns == u64::MAX {
            self.dropped_count.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if self.force_next_pass.swap(false, Ordering::AcqRel) {
            self.next_admit_ns
                .store(now_ns.saturating_add(min_interval_ns), Ordering::Release);
            return true;
        }
        let slack_ns = pre_encode_pacing_slack_ns(min_interval_ns).min(min_interval_ns / 4);
        let next = self.next_admit_ns.load(Ordering::Acquire);
        if next != 0 && now_ns.saturating_add(slack_ns) < next {
            self.dropped_count.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let new_next = if next == 0 || now_ns > next.saturating_add(min_interval_ns) {
            now_ns.saturating_add(min_interval_ns)
        } else {
            next.saturating_add(min_interval_ns)
        };
        self.next_admit_ns.store(new_next, Ordering::Release);
        true
    }
}

/// Metadata for a waiting raw image. GStreamer's leaky queue owns the actual
/// buffer; matching prefers monotonic PTS when valid (surviving
/// `gst_buffer_make_writable()` copies on `DISCONT` after leakage) and falls
/// back to the buffer address only when PTS is unset (`GST_CLOCK_TIME_NONE`).
struct WaitingImage {
    buffer: usize,
    pts: u64,
    ingress_us: u64,
    input_seq: u64,
    mem0: usize,
}

#[derive(Default)]
struct RawSlot {
    /// Offered raw buffers in arrival order. Tracking a small FIFO instead of a single
    /// `Option` prevents a race where `raw_latest`'s worker thread has already popped buffer `N`
    /// for encode right as `pipewiresrc` offers `N+1`: under unpressured, unclamped streaming
    /// `N` is still admitted with its own ingress metadata rather than being spuriously dropped.
    queued: VecDeque<WaitingImage>,
    pressured: bool,
    recovery: bool,
    stopping: bool,
    next_us: u64,
    replaced: u64,
}

struct RawQueue {
    slot_us: u64,
    slot: Mutex<RawSlot>,
    changed: std::sync::Condvar,
}

impl Default for RawQueue {
    fn default() -> Self {
        Self::new(60)
    }
}

impl RawQueue {
    /// Allow a little over two source frame periods (`2 * frame_period + 1_200 us`) so a
    /// fresher image can supersede the waiting one during congestion without collapsing
    /// 120 Hz streams down to 30 fps.
    fn slot_us_for_fps(fps: u32) -> u64 {
        let frame_period_us = 1_000_000 / u64::from(fps.max(1));
        frame_period_us.saturating_mul(2).saturating_add(1_200)
    }

    fn new(fps: u32) -> Self {
        Self {
            slot_us: Self::slot_us_for_fps(fps),
            slot: Mutex::new(RawSlot::default()),
            changed: std::sync::Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RawSlot> {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn offer(&self, image: WaitingImage) {
        let mut slot = self.lock();
        let had_waiting = !slot.queued.is_empty();
        while slot.queued.len() >= CAPTURE_HISTORY {
            slot.queued.pop_front();
            slot.replaced += 1;
        }
        slot.queued.push_back(image);
        if had_waiting {
            // Wake any pacing wait immediately so a superseded DMA-BUF is released.
            self.changed.notify_one();
        }
    }

    fn set_pressure(&self, active: bool) {
        let mut slot = self.lock();
        if slot.pressured != active {
            slot.pressured = active;
            self.changed.notify_one();
        }
    }

    fn stop(&self) {
        self.lock().stopping = true;
        self.changed.notify_one();
    }

    // Only the queue worker can wait. No GstBuffer reference leaves its probe.
    fn admit_latest(&self, state: &PipeWireIngressState, buffer: usize, pts: u64) -> bool {
        let mut slot = self.lock();
        loop {
            if slot.stopping {
                return false;
            }
            let pos = if pts != GST_CLOCK_TIME_NONE {
                slot.queued
                    .iter()
                    .rposition(|i| i.pts == pts && i.buffer == buffer)
                    .or_else(|| slot.queued.iter().rposition(|i| i.pts == pts))
            } else {
                slot.queued.iter().rposition(|i| i.buffer == buffer)
            };
            let Some(pos) = pos else {
                return false;
            };
            // Any entries older than `pos` were leaked by GStreamer's `raw_latest` queue
            // before this buffer was popped. Retire and account for them once.
            if pos > 0 {
                slot.queued.drain(..pos);
                slot.replaced += pos as u64;
            }
            let has_newer = slot.queued.len() > 1;
            let now = now_monotonic_us();
            let gate = &state.pre_encode_gate;
            let interval = gate.min_interval_ns();
            let pacing_active = slot.pressured || (interval != 0 && interval != u64::MAX);
            let mut deadline = if slot.pressured { slot.next_us } else { 0 };
            // A pre-existing relay/refresh cap must not discard the final update.
            // A hard pause still wins, even during recovery.
            if interval != 0 && interval != u64::MAX {
                let cap = gate.next_admit_ns.load(Ordering::Acquire).div_ceil(1_000);
                // If this is an early image, allow a fresh 59.94/119.88 Hz
                // tick to supersede it. On-time images pass immediately.
                if now < cap {
                    deadline = deadline
                        .max(cap.saturating_add(pre_encode_pacing_slack_ns(interval) / 1_000));
                }
            }
            // Under active pacing/pressure, a fresher buffer already queued supersedes this
            // one immediately (releasing its DMA-BUF). Without pacing/pressure, a buffer
            // already popped for encode is NOT dropped just because `N+1` arrived concurrently
            // on `pipewiresrc`'s thread.
            if has_newer && pacing_active {
                slot.queued.pop_front();
                slot.replaced += 1;
                return false;
            }
            if !slot.recovery && interval != u64::MAX && now < deadline {
                (slot, _) = self
                    .changed
                    .wait_timeout(slot, Duration::from_micros(deadline - now))
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                continue;
            }
            let Some(image) = slot.queued.pop_front() else {
                return false;
            };
            if !state.admit_with_mem0(
                now,
                image.ingress_us,
                pts,
                Some(image.input_seq),
                image.mem0,
            ) {
                return false;
            }
            slot.recovery = false;
            slot.next_us = image.ingress_us.saturating_add(self.slot_us);
            return true;
        }
    }
}

/// Bounded VA-API VBV / CPB buffer size in kilobits.
///
/// GStreamer's `vah265enc` (`_h265_calculate_bitrate_hrd`) silently rejects any
/// `cpb-size < max_bitrate / 2` (with `target-percentage=90`, `max_bitrate = bitrate / 0.9`)
/// and falls back to `2 * max_bitrate` (2 s VBV = 77.8 Mb at 35 Mbps, causing >800 KB spikes).
/// Using the exact accepted 0.5 s floor (`ceil(bitrate * 100 / 90 / 2) + 1`) shrinks VBV by 4x
/// at every bitrate (`418` kb at 750 kbps -> `1_681` kb at 3,024 kbps -> `11_113` kb at 20 Mbps
/// -> `19_446` kb at 35 Mbps) so low-bitrate congestion cuts scale CPB down cleanly and
/// post-750 kbps recovery IDRs stay crisp without triggering GStreamer's 2 s fallback.
fn vaapi_cpb_size_kb(bitrate_kbps: u32) -> u32 {
    let max_bitrate_kbps = bitrate_kbps.saturating_mul(100).div_ceil(90);
    max_bitrate_kbps.div_ceil(2).saturating_add(1)
}

/// Decide whether `vah265enc`'s `cpb-size` property must be updated alongside a `bitrate` change.
///
/// - Always returns `true` on upward changes (`desired_cpb_kb > current_cpb_kb`) so `cpb-size` is
///   raised before `bitrate` and VA-API's `cpb >= max_bitrate / 2` floor is never violated.
/// - Returns `true` on major downward cuts (`>= 33%`, `desired * 3 <= current * 2`) so real
///   congestion drops tighten VBV immediately.
/// - Returns `false` for minor downward ripples (`< 33%`), avoiding a redundant second
///   `g_object_set_property` reconfiguration stall on small WAN ABR adjustments.
fn should_update_vaapi_cpb(current_cpb_kb: u32, desired_cpb_kb: u32) -> bool {
    if desired_cpb_kb > current_cpb_kb {
        return true;
    }
    u64::from(desired_cpb_kb) * 3 <= u64::from(current_cpb_kb) * 2
}

/// Configuration knobs for GStreamer's VA-API `vah265enc` element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VaHevcConfig {
    target_usage: u32,
    target_percentage: u32,
    b_frames: u32,
    min_qp: u32,
    bitrate_kbps: u32,
    cpb_kb: u32,
    key_int_max: u32,
    ref_frames: u32,
    num_slices: u32,
    aud: bool,
}

impl VaHevcConfig {
    /// Production default settings shared across live PipeWire, `AppSrcNv12`, and tests.
    fn new(bitrate_kbps: u32) -> Self {
        let clamped = bitrate_kbps.clamp(750, 120_000);
        Self {
            target_usage: 6,
            target_percentage: 90,
            b_frames: 0,
            // Measured on AMD Radeon 780M: `vah265enc_hardware_ab_bench` showed `min-qp=15` gains
            // +1.48 dB luma PSNR on 35 Mbps 1080p desktop text/UI (50.57 vs 49.09 dB) at flat
            // 4.37 ms P50 latency and identical IDR/20 Mbps sizes; an out-of-band `gst-launch-1.0`
            // `pattern=snow` 35 Mbps probe also produced equal total bytes vs `min-qp=18` (5,415,361 B).
            min_qp: 15,
            bitrate_kbps: clamped,
            cpb_kb: vaapi_cpb_size_kb(clamped),
            // Max allowed by `vah265enc`'s `GParamSpecUInt` (`1024`); avoids unforced periodic
            // 2-second 235 KB IDRs while on-demand `force_keyframe()` still handles instant recovery.
            key_int_max: 1024,
            ref_frames: 1,
            num_slices: 1,
            aud: true,
        }
    }

    /// Format the `vah265enc` pipeline element fragment so live PipeWire, `AppSrcNv12`, tests,
    /// and A/B benchmarks cannot drift.
    fn vah265enc_pipeline_fragment(&self) -> String {
        use std::fmt::Write as _;

        let mut frag = format!(
            "vah265enc name=vaenc b-frames={} target-usage={} rate-control=vbr target-percentage={} min-qp={} bitrate={} cpb-size={} key-int-max={} ref-frames={} aud={}",
            self.b_frames,
            self.target_usage,
            self.target_percentage,
            self.min_qp,
            self.bitrate_kbps,
            self.cpb_kb,
            self.key_int_max,
            self.ref_frames,
            self.aud,
        );
        if self.num_slices > 1 {
            let _ = write!(frag, " num-slices={}", self.num_slices);
        }
        frag
    }
}

/// PLAYING-safe `vah265enc` `target-usage` mapping for [`plugged_in_protocol::QualityPreset`].
///
/// Verified via `gst-inspect-1.0 vah265enc`: `target-usage` is mutable in `NULL`, `READY`,
/// `PAUSED`, and `PLAYING` (`min-qp`/`max-qp` are NOT mutable while `PLAYING`).
const fn vaapi_target_usage_for_preset(preset: plugged_in_protocol::QualityPreset) -> u32 {
    match preset {
        plugged_in_protocol::QualityPreset::CrispText => 4,
        plugged_in_protocol::QualityPreset::Auto => 6,
        plugged_in_protocol::QualityPreset::LowLatencyMotion => 7,
    }
}

/// Return GStreamer raw format name and optional HEVC src profile caps for `pixel_format`.
fn vaapi_caps_for_format(
    pixel_format: PixelFormat,
) -> Result<(&'static str, &'static str), MediaError> {
    match pixel_format {
        PixelFormat::Nv12 => Ok(("NV12", "")),
        PixelFormat::P010 => Ok(("P010_10LE", "profile=main-10,")),
        other => Err(MediaError::Unavailable(format!(
            "Linux VA-API HEVC encoder does not support pixel format {other:?}; expected Nv12 or P010"
        ))),
    }
}

struct PipeWireIngressState {
    api: Option<&'static GstApi>,
    raw: Option<RawQueue>,
    capture_seq: AtomicU64,
    negotiated_source_size: AtomicU64,
    last_mem0: AtomicUsize,
    pre_encode_gate: PreEncodeAdmissionGate,
    hold_after_first: AtomicBool,
    hold_admitted_first: AtomicBool,
    hold_dropped_count: AtomicU64,
    input_seq_source: OnceLock<Arc<AtomicU64>>,
    pending: Mutex<VecDeque<(u64, PipeWireCaptureMeta)>>,
    refine_seq: AtomicU64,
    refine_pending: Mutex<VecDeque<(u64, PipeWireCaptureMeta)>>,
    last_refine_meta: Mutex<Option<PipeWireCaptureMeta>>,
}

impl PipeWireIngressState {
    #[cfg(test)]
    fn new() -> Self {
        Self::new_with_hold(false)
    }

    fn new_with_hold(hold_after_first: bool) -> Self {
        Self {
            api: None,
            raw: None,
            capture_seq: AtomicU64::new(0),
            negotiated_source_size: AtomicU64::new(0),
            last_mem0: AtomicUsize::new(0),
            pre_encode_gate: PreEncodeAdmissionGate::new(),
            hold_after_first: AtomicBool::new(hold_after_first),
            hold_admitted_first: AtomicBool::new(false),
            hold_dropped_count: AtomicU64::new(0),
            input_seq_source: OnceLock::new(),
            pending: Mutex::new(VecDeque::with_capacity(CAPTURE_HISTORY)),
            refine_seq: AtomicU64::new(0),
            refine_pending: Mutex::new(VecDeque::with_capacity(CAPTURE_HISTORY)),
            last_refine_meta: Mutex::new(None),
        }
    }

    fn set_hold_after_first(&self, hold: bool) {
        if hold {
            self.hold_admitted_first.store(false, Ordering::Release);
            self.hold_after_first.store(true, Ordering::Release);
        } else {
            self.hold_after_first.store(false, Ordering::Release);
            self.hold_admitted_first.store(false, Ordering::Release);
        }
    }

    fn release_hold(&self) {
        self.set_hold_after_first(false);
    }

    fn hold_dropped_count(&self) -> u64 {
        self.hold_dropped_count.load(Ordering::Relaxed)
    }

    fn set_pre_encode_min_interval_ns(&self, min_interval_ns: u64) {
        if let Some(raw) = &self.raw {
            if self.pre_encode_gate.min_interval_ns() != min_interval_ns {
                let _guard = raw.lock();
                self.pre_encode_gate.set_min_interval_ns(min_interval_ns);
                raw.changed.notify_one();
            }
        } else {
            self.pre_encode_gate.set_min_interval_ns(min_interval_ns);
        }
    }

    fn pre_encode_min_interval_ns(&self) -> u64 {
        self.pre_encode_gate.min_interval_ns()
    }

    fn pre_encode_dropped_count(&self) -> u64 {
        self.pre_encode_gate.dropped_count()
    }

    fn reset_admission_for_keyframe(&self) {
        if let Some(raw) = &self.raw {
            let mut slot = raw.lock();
            self.pre_encode_gate.reset_for_keyframe();
            slot.recovery = true;
            raw.changed.notify_one();
        } else {
            self.pre_encode_gate.reset_for_keyframe();
        }
    }

    /// Evaluate pre-encode admission for one raw PipeWire buffer arriving at `ingress_us`
    /// with GStreamer buffer PTS `buf_pts`.
    ///
    /// Dropped buffers (either from the post-frame-1 prestart hold gate or from pre-encode
    /// relay pacing) are rejected BEFORE incrementing `capture_seq` or recording into the
    /// bounded timestamp history so they never cause sequence gaps or pollute PTS matching.
    #[cfg(test)]
    fn on_raw_buffer(&self, ingress_us: u64, buf_pts: u64) -> bool {
        self.admit_with_mem0(ingress_us, ingress_us, buf_pts, None, 0)
    }

    fn on_raw_buffer_with_mem0(&self, ingress_us: u64, buf_pts: u64, mem0: usize) -> bool {
        self.admit_with_mem0(ingress_us, ingress_us, buf_pts, None, mem0)
    }

    fn admit_with_mem0(
        &self,
        admit_us: u64,
        ingress_us: u64,
        buf_pts: u64,
        input_seq: Option<u64>,
        mem0: usize,
    ) -> bool {
        if self.hold_after_first.load(Ordering::Acquire)
            && self.hold_admitted_first.load(Ordering::Acquire)
        {
            self.hold_dropped_count.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if !self
            .pre_encode_gate
            .admit_at_ns(admit_us.saturating_mul(1_000))
        {
            return false;
        }
        if self.hold_after_first.load(Ordering::Acquire)
            && self.hold_admitted_first.swap(true, Ordering::AcqRel)
        {
            self.hold_dropped_count.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        // `pipewiresrc` keepalive re-emits shallow copies (`gst_mini_object_copy(last_buffer)`)
        // that share the exact same first `GstMemory*` pointer, whereas fresh compositor frames
        // cycle across distinct PipeWire pool buffers. Checking `last_mem0` only on admitted frames
        // ensures a buffer previously dropped by pacing is still treated as fresh content if its
        // keepalive is the first copy to enter the encoder.
        let kind = if mem0 != 0 && self.last_mem0.swap(mem0, Ordering::AcqRel) == mem0 {
            EncodedFrameKind::Keepalive
        } else {
            EncodedFrameKind::Content
        };
        let seq = self.capture_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let meta = PipeWireCaptureMeta {
            capture_seq: seq,
            capture_ts_us: admit_us,
            source_pts_us: ingress_us,
            last_injected_input_seq: input_seq.unwrap_or_else(|| self.current_input_seq()),
            kind,
        };
        self.record(buf_pts, meta);
        true
    }

    /// Non-destructively look up the capture metadata matching `pts` for a buffer passing
    /// `va_refine_tap:src` (strictly upstream of `vah265enc` / `appsink`, so its entry is still
    /// live in `pending`). Never falls back to a newer capture at the back of `pending`.
    fn peek_for_pts(&self, pts: u64) -> Option<PipeWireCaptureMeta> {
        let pending = self.pending.lock().ok()?;
        if pts != GST_CLOCK_TIME_NONE {
            pending
                .iter()
                .find(|(stamp, _)| *stamp == pts)
                .map(|(_, meta)| *meta)
        } else {
            pending.front().map(|(_, meta)| *meta)
        }
    }

    /// Record dedicated capture metadata snapshotted alongside the retained `VAMemory` buffer
    /// for a `PipeWireRefineTap` re-injection without touching `pending` or advancing
    /// `capture_seq`.
    fn record_refine_for_meta(&self, base: PipeWireCaptureMeta, trigger_us: u64) -> u64 {
        let seq = self.refine_seq.fetch_add(1, Ordering::Relaxed);
        let refine_pts = REFINE_PTS_BASE.wrapping_add(seq & ((1u64 << 61) - 1));
        let meta = PipeWireCaptureMeta {
            capture_seq: base.capture_seq,
            capture_ts_us: trigger_us,
            source_pts_us: base.source_pts_us,
            last_injected_input_seq: base.last_injected_input_seq,
            kind: EncodedFrameKind::StaticRefine,
        };
        if let Ok(mut last) = self.last_refine_meta.lock() {
            *last = Some(meta);
        }
        if let Ok(mut pending) = self.refine_pending.lock() {
            if pending.len() == CAPTURE_HISTORY {
                pending.pop_front();
            }
            pending.push_back((refine_pts, meta));
        }
        refine_pts
    }

    fn cancel_refine(&self, refine_pts: u64) {
        if let Ok(mut pending) = self.refine_pending.lock()
            && let Some(pos) = pending.iter().rposition(|(stamp, _)| *stamp == refine_pts)
        {
            pending.remove(pos);
        }
    }

    fn take_refine_for_pts(&self, pts: u64, fallback_ts_us: u64) -> Option<PipeWireCaptureMeta> {
        if let Ok(mut pending) = self.refine_pending.lock() {
            if pts != GST_CLOCK_TIME_NONE
                && let Some(index) = pending.iter().position(|(stamp, _)| *stamp == pts)
            {
                pending.drain(..index);
            }
            if let Some((_, meta)) = pending.pop_front() {
                return Some(meta);
            }
        }
        self.last_refine_meta
            .lock()
            .ok()
            .and_then(|g| *g)
            .map(|base| PipeWireCaptureMeta {
                capture_seq: base.capture_seq,
                capture_ts_us: fallback_ts_us,
                source_pts_us: base.source_pts_us,
                last_injected_input_seq: base.last_injected_input_seq,
                kind: EncodedFrameKind::StaticRefine,
            })
    }

    fn set_input_seq_source(&self, src: Arc<AtomicU64>) {
        if self.input_seq_source.set(src).is_err() {
            debug_assert!(
                false,
                "input_seq_source set more than once on PipeWireIngressState"
            );
        }
    }

    fn current_input_seq(&self) -> u64 {
        self.input_seq_source
            .get()
            .map_or(0, |a| a.load(Ordering::Acquire))
    }

    fn record(&self, pts: u64, meta: PipeWireCaptureMeta) {
        if let Ok(mut pending) = self.pending.lock() {
            if pending.len() == CAPTURE_HISTORY {
                pending.pop_front();
            }
            pending.push_back((pts, meta));
        }
    }

    fn take_for_pts(&self, pts: u64) -> Option<PipeWireCaptureMeta> {
        // The encoder has no B-frames. A later match retires skipped raw frames,
        // and duplicate timestamps are consumed in capture order. A single
        // small queue keeps the FIFO fallback and exact matches consistent.
        let mut pending = self.pending.lock().ok()?;
        if pts != GST_CLOCK_TIME_NONE
            && let Some(index) = pending.iter().position(|(stamp, _)| *stamp == pts)
        {
            pending.drain(..index);
        }
        pending.pop_front().map(|(_, meta)| meta)
    }
}

unsafe extern "C" fn pipewire_ingress_probe(
    pad: *mut c_void,
    info: *mut GstPadProbeInfo,
    user_data: *mut c_void,
) -> c_int {
    if user_data.is_null() {
        return GST_PAD_PROBE_OK;
    }
    let ingress_us = now_monotonic_us();
    // SAFETY: `user_data` is an `Arc::into_raw` pointer to `PipeWireIngressState` kept alive
    // until GStreamer invokes `pipewire_ingress_destroy`.
    let state = unsafe { &*(user_data as *const PipeWireIngressState) };

    if let Some(api) = state.api {
        // SAFETY: `pad` is the live `GstPad` invoking this probe callback.
        if let Some((w, h)) = unsafe { api.pad_current_video_size(pad) } {
            let packed = (u64::from(w) << 32) | u64::from(h);
            if state.negotiated_source_size.load(Ordering::Relaxed) != packed {
                state
                    .negotiated_source_size
                    .store(packed, Ordering::Release);
            }
        }
    }

    if info.is_null() {
        return GST_PAD_PROBE_DROP;
    }
    // SAFETY: this is a BUFFER probe. The pad owns the buffer until return.
    let data = unsafe { (*info).data.cast::<GstBufferHeader>() };
    if data.is_null() {
        return GST_PAD_PROBE_DROP;
    }
    // SAFETY: non-null buffer owned by this pad for this callback.
    let buf_pts = unsafe { (*data).pts };
    let mem0 = state.api.map_or(0, |api| {
        // SAFETY: `data` is a live `GstBuffer` owned by this pad for the duration of the probe.
        unsafe {
            let raw_buf = data.cast::<c_void>();
            if (api.gst_buffer_n_memory)(raw_buf) > 0 {
                (api.gst_buffer_peek_memory)(raw_buf, 0) as usize
            } else {
                0
            }
        }
    });
    if let Some(raw) = &state.raw {
        let buffer = data as usize;
        raw.offer(WaitingImage {
            buffer,
            pts: buf_pts,
            ingress_us,
            input_seq: state.current_input_seq(),
            mem0,
        });
        return GST_PAD_PROBE_OK;
    }
    if state.on_raw_buffer_with_mem0(ingress_us, buf_pts, mem0) {
        GST_PAD_PROBE_OK
    } else {
        GST_PAD_PROBE_DROP
    }
}

// Only the queue worker can wait. PipeWire continues replacing the pending
// image, and a final update still passes if the producer goes idle.
unsafe extern "C" fn queued_image_probe(
    _pad: *mut c_void,
    info: *mut GstPadProbeInfo,
    user_data: *mut c_void,
) -> c_int {
    if user_data.is_null() || info.is_null() {
        return GST_PAD_PROBE_DROP;
    }
    // SAFETY: installed only as a BUFFER probe with its own Arc reference.
    let state = unsafe { &*user_data.cast::<PipeWireIngressState>() };
    let Some(raw) = &state.raw else {
        return GST_PAD_PROBE_DROP;
    };
    // SAFETY: the pad holds a reference to this buffer throughout the callback.
    let buffer = unsafe { (*info).data.cast::<GstBufferHeader>() };
    if buffer.is_null() {
        return GST_PAD_PROBE_DROP;
    }
    // SAFETY: non-null buffer owned by this pad for this callback.
    let pts = unsafe { (*buffer).pts };
    if raw.admit_latest(state, buffer as usize, pts) {
        GST_PAD_PROBE_OK
    } else {
        GST_PAD_PROBE_DROP
    }
}

unsafe extern "C" fn pipewire_ingress_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        // SAFETY: Reclaims the `Arc<PipeWireIngressState>` reference transferred via `Arc::into_raw`
        // when registering `pipewire_ingress_probe`.
        unsafe { drop(Arc::from_raw(user_data as *const PipeWireIngressState)) };
    }
}

/// Retained `VAMemory` buffer paired atomically with the capture metadata of that exact buffer
/// so a newer capture admitted upstream into `vapostproc` can never stamp its sequence or input
/// acknowledgement onto an older retained frame's pixels.
#[derive(Clone, Copy)]
struct RetainedRefineBuffer {
    buf_addr: usize,
    meta: PipeWireCaptureMeta,
}

/// Shared state for the live PipeWire `va_refine_tap:src` buffer probe that retains a single
/// `memory:VAMemory` buffer from `vapostproc`'s pool (after Mutter's DMA-BUF has returned) for
/// re-injection into `vah265enc:sink` during Crisp Still Paint-Over.
struct PipeWireRefineState {
    api: &'static GstApi,
    ingress: Arc<PipeWireIngressState>,
    last_buf: Mutex<Option<RetainedRefineBuffer>>,
    closing: AtomicBool,
}

impl Drop for PipeWireRefineState {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.last_buf.lock()
            && let Some(retained) = guard.take()
        {
            // SAFETY: Last owner of `PipeWireRefineState`; release any remaining retained buffer.
            unsafe { (self.api.gst_mini_object_unref)(retained.buf_addr as *mut c_void) };
        }
    }
}

struct PipeWireRefineTap {
    pad: *mut c_void,
    buf_probe_id: c_ulong,
    state: Arc<PipeWireRefineState>,
}

// SAFETY: `pad` is owned exclusively by `PipeWireRefineTap` and only accessed during
// `trigger_pipewire_refine(&mut self)` and `teardown(&mut self)` prior to `STATE_NULL`.
unsafe impl Send for PipeWireRefineTap {}

impl PipeWireRefineTap {
    fn install(
        api: &'static GstApi,
        pipeline: *mut c_void,
        ingress: Arc<PipeWireIngressState>,
    ) -> Option<Self> {
        // SAFETY: `pipeline` is a live `GstPipeline` containing `capssetter name=va_refine_tap`.
        let tap = unsafe { api.bin_get_by_name(pipeline, "va_refine_tap") }.ok()?;
        // SAFETY: `tap` is a live `GstElement`; `"src"` is a valid NUL-terminated pad name.
        let pad = unsafe { (api.gst_element_get_static_pad)(tap, c"src".as_ptr()) };
        // SAFETY: Release our temporary ref to the `capssetter` element.
        unsafe { (api.gst_object_unref)(tap) };
        if pad.is_null() {
            return None;
        }
        let state = Arc::new(PipeWireRefineState {
            api,
            ingress,
            last_buf: Mutex::new(None),
            closing: AtomicBool::new(false),
        });
        let probe_ptr = Arc::into_raw(Arc::clone(&state)) as *mut c_void;
        // SAFETY: Registers a `GST_PAD_PROBE_TYPE_BUFFER` probe on `va_refine_tap:src`; GStreamer
        // invokes `pipewire_refine_destroy` when the probe is removed or the pad is destroyed.
        let buf_probe_id = unsafe {
            (api.gst_pad_add_probe)(
                pad,
                GST_PAD_PROBE_TYPE_BUFFER,
                pipewire_refine_buffer_probe,
                probe_ptr,
                Some(pipewire_refine_destroy),
            )
        };
        if buf_probe_id == 0 {
            // SAFETY: Registration of a BUFFER probe failed (never executes synchronously), so
            // reclaim `probe_ptr` and release `pad`.
            unsafe {
                drop(Arc::from_raw(probe_ptr as *const PipeWireRefineState));
                (api.gst_object_unref)(pad);
            }
            return None;
        }
        Some(Self {
            pad,
            buf_probe_id,
            state,
        })
    }

    fn trigger(&mut self) -> Result<bool, MediaError> {
        let has_buf = self
            .state
            .last_buf
            .lock()
            .is_ok_and(|g| !self.state.closing.load(Ordering::Acquire) && g.is_some());
        if !has_buf || self.pad.is_null() {
            return Ok(false);
        }
        let probe_ptr = Arc::into_raw(Arc::clone(&self.state)) as *mut c_void;
        // SAFETY: `self.pad` is an owned ref to `va_refine_tap:src` kept alive until `teardown`
        // (before `STATE_NULL`). GStreamer calls `pipewire_refine_destroy` exactly once when the
        // one-shot `IDLE` probe finishes (including synchronous execution returning
        // `GST_PAD_PROBE_REMOVE`, where `gst_pad_add_probe` returns `0`) or on pad teardown.
        let _probe_id = unsafe {
            (self.state.api.gst_pad_add_probe)(
                self.pad,
                GST_PAD_PROBE_TYPE_IDLE,
                pipewire_refine_idle_probe,
                probe_ptr,
                Some(pipewire_refine_destroy),
            )
        };
        Ok(true)
    }

    fn teardown(&mut self) {
        // Hold `last_buf` while flipping `closing` and draining the retained buffer so
        // `pipewire_refine_buffer_probe` can never retain a fresh buffer after drain.
        let retained = if let Ok(mut guard) = self.state.last_buf.lock() {
            self.state.closing.store(true, Ordering::Release);
            guard.take()
        } else {
            self.state.closing.store(true, Ordering::Release);
            None
        };
        if !self.pad.is_null() {
            if self.buf_probe_id != 0 {
                // SAFETY: `self.pad` is owned by `self` and `self.buf_probe_id` is live.
                unsafe { (self.state.api.gst_pad_remove_probe)(self.pad, self.buf_probe_id) };
                self.buf_probe_id = 0;
            }
            // SAFETY: Release our owned ref to `va_refine_tap:src` before `STATE_NULL`.
            unsafe { (self.state.api.gst_object_unref)(self.pad) };
            self.pad = ptr::null_mut();
        }
        if let Some(retained) = retained {
            // SAFETY: Unref the retained `VAMemory` buffer before `STATE_NULL` so `vapostproc`'s
            // pool shuts down cleanly with zero leaked VA surfaces.
            unsafe { (self.state.api.gst_mini_object_unref)(retained.buf_addr as *mut c_void) };
        }
    }
}

impl Drop for PipeWireRefineTap {
    fn drop(&mut self) {
        self.teardown();
    }
}

unsafe extern "C" fn pipewire_refine_buffer_probe(
    _pad: *mut c_void,
    info: *mut GstPadProbeInfo,
    user_data: *mut c_void,
) -> c_int {
    if user_data.is_null() || info.is_null() {
        return GST_PAD_PROBE_OK;
    }
    // SAFETY: `user_data` is an `Arc::into_raw` pointer kept alive until `pipewire_refine_destroy`.
    let state = unsafe { &*(user_data as *const PipeWireRefineState) };
    // SAFETY: BUFFER probe guarantees `info.data` points to a valid `GstBuffer` owned by the pad.
    let buf = unsafe { (*info).data };
    if buf.is_null() {
        return GST_PAD_PROBE_OK;
    }
    // SAFETY: `buf` is a live `GstBuffer` owned by the pad; read its PTS to match the exact
    // capture metadata recorded at PipeWire ingress before retaining it.
    let buf_pts = unsafe { (*buf.cast::<GstBufferHeader>()).pts };
    let Some(meta) = state.ingress.peek_for_pts(buf_pts) else {
        return GST_PAD_PROBE_OK;
    };
    let prev = if let Ok(mut guard) = state.last_buf.lock() {
        if state.closing.load(Ordering::Acquire) {
            None
        } else {
            // SAFETY: `buf` is valid for the duration of this probe callback; retain one ref.
            let reffed = unsafe { (state.api.gst_mini_object_ref)(buf) } as usize;
            guard.replace(RetainedRefineBuffer {
                buf_addr: reffed,
                meta,
            })
        }
    } else {
        None
    };
    if let Some(old) = prev {
        // SAFETY: Release the superseded buffer ref outside the mutex.
        unsafe { (state.api.gst_mini_object_unref)(old.buf_addr as *mut c_void) };
    }
    GST_PAD_PROBE_OK
}

unsafe extern "C" fn pipewire_refine_idle_probe(
    pad: *mut c_void,
    _info: *mut GstPadProbeInfo,
    user_data: *mut c_void,
) -> c_int {
    if user_data.is_null() || pad.is_null() {
        return GST_PAD_PROBE_REMOVE;
    }
    // SAFETY: `user_data` is an `Arc::into_raw` pointer kept alive until `pipewire_refine_destroy`.
    let state = unsafe { &*(user_data as *const PipeWireRefineState) };
    let snapshot = if let Ok(guard) = state.last_buf.lock() {
        if state.closing.load(Ordering::Acquire) {
            None
        } else if let Some(retained) = *guard {
            // SAFETY: `retained.buf_addr` holds an owned ref while locked; copy produces an
            // independent `GstBuffer` sharing the refcounted `VAMemory` surface, snapshotted
            // atomically with `retained.meta`.
            let copy =
                unsafe { (state.api.gst_mini_object_copy)(retained.buf_addr as *const c_void) };
            (!copy.is_null()).then_some((copy, retained.meta))
        } else {
            None
        }
    } else {
        None
    };
    if let Some((copy, base_meta)) = snapshot {
        // SAFETY: `pad` is a live `GstPad` with `GST_PAD_STREAM_LOCK` held by the IDLE probe.
        let peer = unsafe { (state.api.gst_pad_get_peer)(pad) };
        if !peer.is_null() {
            let refine_pts = state
                .ingress
                .record_refine_for_meta(base_meta, now_monotonic_us());
            // SAFETY: `copy` is a freshly allocated writable `GstBuffer` (refcount == 1)
            // returned by `gst_mini_object_copy`; stamping its PTS/DTS in the disjoint
            // `REFINE_PTS_BASE` range does not mutate the retained buffer.
            unsafe {
                let hdr = &mut *copy.cast::<GstBufferHeader>();
                hdr.pts = refine_pts;
                hdr.dts = refine_pts;
            }
            // SAFETY: `gst_pad_chain` takes ownership of `copy` and feeds `vah265enc:sink`
            // directly without re-entering `va_refine_tap:src`.
            let flow = unsafe { (state.api.gst_pad_chain)(peer, copy) };
            if flow != GST_FLOW_OK {
                state.ingress.cancel_refine(refine_pts);
            }
            // SAFETY: Release our temporary ref to `peer`.
            unsafe { (state.api.gst_object_unref)(peer) };
        } else {
            // SAFETY: No downstream peer; release unchained `copy`.
            unsafe { (state.api.gst_mini_object_unref)(copy) };
        }
    }
    GST_PAD_PROBE_REMOVE
}

unsafe extern "C" fn pipewire_refine_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        // SAFETY: Reclaims the `Arc<PipeWireRefineState>` reference transferred via `Arc::into_raw`.
        unsafe { drop(Arc::from_raw(user_data as *const PipeWireRefineState)) };
    }
}

/// Shared state for the zero-motion-overhead `pw_tile_tap:src` buffer probe that retains a
/// single latest PipeWire/live buffer and drops it before `vapostproc` during motion, then
/// pushes one shallow copy on demand into `vapostproc ! RGBA ! tile_sink` after quiet settle.
struct PipeWireStaticTileState {
    api: &'static GstApi,
    last_buf: Mutex<Option<usize>>,
    closing: AtomicBool,
}

impl Drop for PipeWireStaticTileState {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.last_buf.lock()
            && let Some(buf_addr) = guard.take()
        {
            // SAFETY: Last owner of `PipeWireStaticTileState`; release any retained buffer.
            unsafe { (self.api.gst_mini_object_unref)(buf_addr as *mut c_void) };
        }
    }
}

struct PipeWireStaticTileTap {
    pad: *mut c_void,
    tile_sink: *mut c_void,
    buf_probe_id: c_ulong,
    state: Arc<PipeWireStaticTileState>,
}

// SAFETY: `pad` and `tile_sink` are owned exclusively by `PipeWireStaticTileTap` and only
// accessed during `capture_settled_rgba(&mut self)` and `teardown(&mut self)` before `STATE_NULL`.
unsafe impl Send for PipeWireStaticTileTap {}

impl PipeWireStaticTileTap {
    fn install(api: &'static GstApi, pipeline: *mut c_void) -> Option<Self> {
        // SAFETY: `pipeline` is a live `GstPipeline` containing `identity name=pw_tile_tap`.
        let tap = unsafe { api.bin_get_by_name(pipeline, "pw_tile_tap") }.ok()?;
        // SAFETY: `tap` is a live `GstElement`; `"src"` is a valid NUL-terminated pad name.
        let pad = unsafe { (api.gst_element_get_static_pad)(tap, c"src".as_ptr()) };
        // SAFETY: Release our temporary ref to the `identity` element.
        unsafe { (api.gst_object_unref)(tap) };
        if pad.is_null() {
            return None;
        }
        // SAFETY: `pipeline` is a live `GstPipeline` containing `appsink name=tile_sink`.
        let Ok(tile_sink) = (unsafe { api.bin_get_by_name(pipeline, "tile_sink") }) else {
            // SAFETY: Release `pad` before returning `None`.
            unsafe { (api.gst_object_unref)(pad) };
            return None;
        };
        let state = Arc::new(PipeWireStaticTileState {
            api,
            last_buf: Mutex::new(None),
            closing: AtomicBool::new(false),
        });
        let probe_ptr = Arc::into_raw(Arc::clone(&state)) as *mut c_void;
        // SAFETY: Registers a `GST_PAD_PROBE_TYPE_BUFFER` probe on `pw_tile_tap:src`; GStreamer
        // invokes `pipewire_static_tile_destroy` when removed or when the pad is destroyed.
        let buf_probe_id = unsafe {
            (api.gst_pad_add_probe)(
                pad,
                GST_PAD_PROBE_TYPE_BUFFER,
                pipewire_static_tile_buffer_probe,
                probe_ptr,
                Some(pipewire_static_tile_destroy),
            )
        };
        if buf_probe_id == 0 {
            // SAFETY: Registration of a BUFFER probe failed (never executes synchronously), so
            // reclaim `probe_ptr` and release `pad` + `tile_sink`.
            unsafe {
                drop(Arc::from_raw(probe_ptr as *const PipeWireStaticTileState));
                (api.gst_object_unref)(tile_sink);
                (api.gst_object_unref)(pad);
            }
            return None;
        }
        Some(Self {
            pad,
            tile_sink,
            buf_probe_id,
            state,
        })
    }

    fn capture_rgba(&mut self, width: u32, height: u32, out: &mut Vec<u8>) -> Option<(u32, u32)> {
        let w = width as usize;
        let h = height as usize;
        let row_bytes = w.checked_mul(4)?;
        let expected_len = row_bytes.checked_mul(h)?;
        if h == 0 || self.pad.is_null() || self.tile_sink.is_null() {
            return None;
        }
        let has_buf = self
            .state
            .last_buf
            .lock()
            .is_ok_and(|g| !self.state.closing.load(Ordering::Acquire) && g.is_some());
        if !has_buf {
            return None;
        }
        let api = self.state.api;
        // Drain any stale sample queued in `tile_sink` before triggering a fresh RGBA conversion.
        loop {
            // SAFETY: `self.tile_sink` is an owned live `appsink` element.
            let stale = unsafe { (api.gst_app_sink_try_pull_sample)(self.tile_sink, 0) };
            if stale.is_null() {
                break;
            }
            // SAFETY: Release drained stale `GstSample`.
            unsafe { (api.gst_sample_unref)(stale) };
        }
        let probe_ptr = Arc::into_raw(Arc::clone(&self.state)) as *mut c_void;
        // SAFETY: `self.pad` is an owned ref to `pw_tile_tap:src` kept alive until `teardown`
        // (before `STATE_NULL`). GStreamer calls `pipewire_static_tile_destroy` exactly once when
        // the one-shot `IDLE` probe finishes or on pad teardown.
        let _probe_id = unsafe {
            (api.gst_pad_add_probe)(
                self.pad,
                GST_PAD_PROBE_TYPE_IDLE,
                pipewire_static_tile_idle_probe,
                probe_ptr,
                Some(pipewire_static_tile_destroy),
            )
        };
        // Pull the converted RGBA sample with a bounded 50 ms timeout.
        // SAFETY: `self.tile_sink` is an owned live `appsink` element.
        let sample_raw = unsafe { (api.gst_app_sink_try_pull_sample)(self.tile_sink, 50_000_000) };
        if sample_raw.is_null() {
            return None;
        }
        // SAFETY: Map the RGBA sample read-only, unpack tightly packed `w * h * 4` bytes
        // respecting any `GstVideoMeta` row stride/offset, then unmap and unref the sample.
        unsafe {
            let buf = (api.gst_sample_get_buffer)(sample_raw);
            if buf.is_null() {
                (api.gst_sample_unref)(sample_raw);
                return None;
            }
            let mut map: GstMapInfo = std::mem::zeroed();
            if (api.gst_buffer_map)(buf, &mut map, GST_MAP_READ) == 0 {
                (api.gst_sample_unref)(sample_raw);
                return None;
            }
            let vmeta = (api.gst_buffer_get_video_meta)(buf);
            let (plane_offset, row_stride) = if !vmeta.is_null() {
                let vm = &*vmeta;
                let stride_i = vm.stride[0];
                if vm.n_planes >= 1 && stride_i > 0 && (stride_i as usize) >= row_bytes {
                    (vm.offset[0], stride_i as usize)
                } else {
                    (0usize, row_bytes)
                }
            } else {
                (0usize, row_bytes)
            };
            let Some(required_size) = h
                .checked_sub(1)
                .and_then(|rows| rows.checked_mul(row_stride))
                .and_then(|v| v.checked_add(row_bytes))
                .and_then(|v| v.checked_add(plane_offset))
            else {
                (api.gst_buffer_unmap)(buf, &mut map);
                (api.gst_sample_unref)(sample_raw);
                return None;
            };
            if map.data.is_null() || map.size < required_size {
                (api.gst_buffer_unmap)(buf, &mut map);
                (api.gst_sample_unref)(sample_raw);
                return None;
            }
            let src = std::slice::from_raw_parts(
                map.data.add(plane_offset),
                required_size - plane_offset,
            );
            out.resize(expected_len, 0);
            if row_stride == row_bytes {
                out.copy_from_slice(&src[..expected_len]);
            } else {
                for row in 0..h {
                    let src_start = row * row_stride;
                    let dst_start = row * row_bytes;
                    out[dst_start..dst_start + row_bytes]
                        .copy_from_slice(&src[src_start..src_start + row_bytes]);
                }
            }
            (api.gst_buffer_unmap)(buf, &mut map);
            (api.gst_sample_unref)(sample_raw);
        }
        Some((width, height))
    }

    fn teardown(&mut self) {
        // Hold `last_buf` while flipping `closing` and draining the retained buffer so
        // `pipewire_static_tile_buffer_probe` can never retain a fresh buffer after drain.
        let retained = if let Ok(mut guard) = self.state.last_buf.lock() {
            self.state.closing.store(true, Ordering::Release);
            guard.take()
        } else {
            self.state.closing.store(true, Ordering::Release);
            None
        };
        if !self.pad.is_null() {
            if self.buf_probe_id != 0 {
                // SAFETY: `self.pad` is owned by `self` and `self.buf_probe_id` is live.
                unsafe { (self.state.api.gst_pad_remove_probe)(self.pad, self.buf_probe_id) };
                self.buf_probe_id = 0;
            }
            // SAFETY: Release our owned ref to `pw_tile_tap:src` before `STATE_NULL`.
            unsafe { (self.state.api.gst_object_unref)(self.pad) };
            self.pad = ptr::null_mut();
        }
        if !self.tile_sink.is_null() {
            // SAFETY: Release our owned ref to `tile_sink` before `STATE_NULL`.
            unsafe { (self.state.api.gst_object_unref)(self.tile_sink) };
            self.tile_sink = ptr::null_mut();
        }
        if let Some(buf_addr) = retained {
            // SAFETY: Unref the retained buffer before `STATE_NULL` so upstream pools shut down
            // cleanly with zero leaked DMA-BUF/VA surfaces.
            unsafe { (self.state.api.gst_mini_object_unref)(buf_addr as *mut c_void) };
        }
    }
}

impl Drop for PipeWireStaticTileTap {
    fn drop(&mut self) {
        self.teardown();
    }
}

unsafe extern "C" fn pipewire_static_tile_buffer_probe(
    _pad: *mut c_void,
    info: *mut GstPadProbeInfo,
    user_data: *mut c_void,
) -> c_int {
    if user_data.is_null() || info.is_null() {
        return GST_PAD_PROBE_DROP;
    }
    // SAFETY: `user_data` is an `Arc::into_raw` pointer kept alive until
    // `pipewire_static_tile_destroy`.
    let state = unsafe { &*(user_data as *const PipeWireStaticTileState) };
    // SAFETY: BUFFER probe guarantees `info.data` points to a valid `GstBuffer` owned by the pad.
    let buf = unsafe { (*info).data };
    if buf.is_null() {
        return GST_PAD_PROBE_DROP;
    }
    let prev = if let Ok(mut guard) = state.last_buf.lock() {
        if state.closing.load(Ordering::Acquire) {
            None
        } else {
            // SAFETY: `buf` is valid for the duration of this probe callback; retain one ref.
            let reffed = unsafe { (state.api.gst_mini_object_ref)(buf) } as usize;
            guard.replace(reffed)
        }
    } else {
        None
    };
    if let Some(old) = prev {
        // SAFETY: Release the superseded buffer ref outside the mutex.
        unsafe { (state.api.gst_mini_object_unref)(old as *mut c_void) };
    }
    // Always drop during normal motion so the tile `vapostproc ! RGBA` branch does zero GPU work.
    GST_PAD_PROBE_DROP
}

unsafe extern "C" fn pipewire_static_tile_idle_probe(
    pad: *mut c_void,
    _info: *mut GstPadProbeInfo,
    user_data: *mut c_void,
) -> c_int {
    if user_data.is_null() || pad.is_null() {
        return GST_PAD_PROBE_REMOVE;
    }
    // SAFETY: `user_data` is an `Arc::into_raw` pointer kept alive until
    // `pipewire_static_tile_destroy`.
    let state = unsafe { &*(user_data as *const PipeWireStaticTileState) };
    let copy = if let Ok(guard) = state.last_buf.lock() {
        if state.closing.load(Ordering::Acquire) {
            ptr::null_mut()
        } else if let Some(buf_addr) = *guard {
            // SAFETY: `buf_addr` holds an owned ref while locked; shallow copy creates an
            // independent `GstBuffer` sharing the refcounted DMA-BUF/system memory.
            unsafe { (state.api.gst_mini_object_copy)(buf_addr as *const c_void) }
        } else {
            ptr::null_mut()
        }
    } else {
        ptr::null_mut()
    };
    if !copy.is_null() {
        // SAFETY: `pad` is a live `GstPad` with `GST_PAD_STREAM_LOCK` held by the IDLE probe.
        let peer = unsafe { (state.api.gst_pad_get_peer)(pad) };
        if !peer.is_null() {
            // SAFETY: `gst_pad_chain` takes ownership of `copy` and feeds `vapostproc:sink`
            // directly without re-entering `pw_tile_tap:src`'s drop probe.
            let _flow = unsafe { (state.api.gst_pad_chain)(peer, copy) };
            // SAFETY: Release our temporary ref to `peer`.
            unsafe { (state.api.gst_object_unref)(peer) };
        } else {
            // SAFETY: No downstream peer; release unchained `copy`.
            unsafe { (state.api.gst_mini_object_unref)(copy) };
        }
    }
    GST_PAD_PROBE_REMOVE
}

unsafe extern "C" fn pipewire_static_tile_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        // SAFETY: Reclaims the `Arc<PipeWireStaticTileState>` reference transferred via
        // `Arc::into_raw`.
        unsafe { drop(Arc::from_raw(user_data as *const PipeWireStaticTileState)) };
    }
}

/// Build the PipeWire capsfilter placed after `pipewiresrc`, keeping `memory:DMABuf` preferred
/// ahead of system-memory fallback.
///
/// - **Physical monitors (`is_virtual == false`):** Prefer `framerate=0/1,max-framerate=0/1`
///   (variable-rate capture, supported by GNOME Mutter >= 50.5 / MR !5278, KWin, and wlroots) so
///   Mutter disables its `time_since_last_frame_us < min_interval_us` jitter gate that otherwise
///   drops ~25-30% of hardware VSyncs when presentation timestamps arrive microseconds early.
///   Fallback branches omit `max-framerate` so older compositors (e.g. Mutter 50.1 where
///   `maxFramerate` starts at `1/1`) still negotiate zero-copy `memory:DMABuf`.
/// - **Virtual monitors (`is_virtual == true`):** Never request `max-framerate=0/1`, because
///   Mutter's `meta-screen-cast-virtual-stream-src` computes the virtual CRTC refresh rate from
///   `max_framerate`. For `fps > 60`, explicitly prefer `max-framerate={fps}/1` so `RecordVirtual`
///   creates a high-refresh virtual mode instead of defaulting to 60 Hz.
fn pipewire_negotiation_caps(fps: u32, is_virtual: bool) -> Option<String> {
    if is_virtual {
        (fps > 60).then(|| {
            format!(
                "video/x-raw(memory:DMABuf),framerate=0/1,max-framerate={fps}/1;\
                 video/x-raw(memory:DMABuf),framerate=[0/1,{fps}/1];\
                 video/x-raw(memory:DMABuf);\
                 video/x-raw,framerate=0/1,max-framerate={fps}/1;\
                 video/x-raw,framerate=[0/1,{fps}/1];\
                 video/x-raw"
            )
        })
    } else if fps > 60 {
        Some(format!(
            "video/x-raw(memory:DMABuf),framerate=0/1,max-framerate=0/1;\
             video/x-raw(memory:DMABuf),framerate=[0/1,{fps}/1];\
             video/x-raw(memory:DMABuf);\
             video/x-raw,framerate=0/1,max-framerate=0/1;\
             video/x-raw,framerate=[0/1,{fps}/1];\
             video/x-raw"
        ))
    } else {
        Some(
            "video/x-raw(memory:DMABuf),framerate=0/1,max-framerate=0/1;\
             video/x-raw(memory:DMABuf);\
             video/x-raw,framerate=0/1,max-framerate=0/1;\
             video/x-raw"
                .to_owned(),
        )
    }
}

/// Persistent low-latency Linux VA-API hardware HEVC encoder (`vah265enc`) emitting HVCC
/// [`EncodedFrame`]s ready for `slice_encoded_frame` -> QUIC Media -> macOS `VideoToolbox`.
pub struct LinuxVaapiHevcEncoder {
    api: &'static GstApi,
    pipeline: *mut c_void,
    appsrc: Option<*mut c_void>,
    vaenc: *mut c_void,
    appsink: *mut c_void,
    /// Retained PipeWire portal `OwnedFd` kept alive until after `STATE_NULL` + pipeline unref.
    pipewire_fd: Option<OwnedFd>,
    stop_flag: Arc<AtomicBool>,
    reader_thread: Option<JoinHandle<()>>,
    rx: Option<EncoderChannel>,
    pending_fifo: Arc<Mutex<VecDeque<SubmittedEncMeta>>>,
    pw_ingress: Arc<PipeWireIngressState>,
    refine_tap: Option<PipeWireRefineTap>,
    static_tile_tap: Option<PipeWireStaticTileTap>,
    appsrc_capture_seq: u64,
    width: u32,
    height: u32,
    fps: u32,
    pixel_format: PixelFormat,
    bitrate_kbps: u32,
    last_cpb_kb: u32,
    current_target_usage: u32,
    pending_reconfig: bool,
    hw_accelerated: bool,
}

// SAFETY: Pipeline elements are owned exclusively by `LinuxVaapiHevcEncoder` (`&mut self`) while
// the pull thread only pulls samples from `appsink` until `stop_flag` + `STATE_NULL` in `Drop`.
unsafe impl Send for LinuxVaapiHevcEncoder {}

impl LinuxVaapiHevcEncoder {
    pub fn new(cfg: EncoderConfig, source: LinuxEncoderSource) -> Result<Self, MediaError> {
        Self::new_inner(cfg, source, false, false)
    }

    /// Start a live PipeWire VA-API HEVC encoder in `PLAYING` state with the post-frame-1 hold
    /// gate armed atomically BEFORE the first raw buffer arrives.
    ///
    /// Raw buffer #1 passes into `vapostproc ! vah265enc` so the initial IDR is pre-encoded and
    /// queued in `appsink`; subsequent buffers drop at the pad probe without incrementing
    /// `capture_seq` until [`Self::release_hold`] is called.
    pub fn new_pipewire_held(
        cfg: EncoderConfig,
        fd: OwnedFd,
        node_id: u32,
    ) -> Result<Self, MediaError> {
        Self::new_inner(
            cfg,
            LinuxEncoderSource::PipeWire { fd, node_id },
            true,
            false,
        )
    }

    /// Experimental single-image queue before VA-API for a physical monitor PipeWire stream.
    /// Waiting raw images may be superseded, already encoded references are always preserved.
    pub fn new_pipewire_latest(
        cfg: EncoderConfig,
        fd: OwnedFd,
        node_id: u32,
        hold: bool,
    ) -> Result<Self, MediaError> {
        Self::new_inner(
            cfg,
            LinuxEncoderSource::PipeWire { fd, node_id },
            hold,
            true,
        )
    }

    /// Experimental single-image queue before VA-API for a virtual monitor (`ScreenCastMode::Virtual`)
    /// PipeWire stream. Preserves explicit `max-framerate` negotiation for virtual CRTC mode creation.
    pub fn new_pipewire_virtual_latest(
        cfg: EncoderConfig,
        fd: OwnedFd,
        node_id: u32,
        hold: bool,
    ) -> Result<Self, MediaError> {
        Self::new_inner(
            cfg,
            LinuxEncoderSource::PipeWireVirtual { fd, node_id },
            hold,
            true,
        )
    }

    /// A speculative prebuild must match the eventual media carrier.
    pub fn has_raw_queue(&self) -> bool {
        self.pw_ingress.raw.is_some()
    }

    /// Pace the queue worker during sustained media congestion.
    pub fn set_raw_queue_pressure(&self, pressured: bool) {
        if let Some(raw) = &self.pw_ingress.raw {
            raw.set_pressure(pressured);
        }
    }

    /// Images replaced before entering the hardware encoder.
    pub fn raw_replaced_count(&self) -> u64 {
        self.pw_ingress
            .raw
            .as_ref()
            .map_or(0, |raw| raw.lock().replaced)
    }

    fn new_inner(
        cfg: EncoderConfig,
        source: LinuxEncoderSource,
        hold_after_first: bool,
        use_raw_queue: bool,
    ) -> Result<Self, MediaError> {
        let va_cfg = VaHevcConfig::new(cfg.target_bitrate_bps / 1_000);
        Self::new_with_va_config(cfg, source, hold_after_first, use_raw_queue, va_cfg)
    }

    fn new_with_va_config(
        cfg: EncoderConfig,
        source: LinuxEncoderSource,
        hold_after_first: bool,
        use_raw_queue: bool,
        va_cfg: VaHevcConfig,
    ) -> Result<Self, MediaError> {
        if cfg.width == 0
            || cfg.height == 0
            || !cfg.width.is_multiple_of(2)
            || !cfg.height.is_multiple_of(2)
        {
            return Err(MediaError::InvalidDimensions {
                width: cfg.width,
                height: cfg.height,
            });
        }
        let render_node = "/dev/dri/renderD128";
        if !Path::new(render_node).exists() {
            return Err(MediaError::Unavailable(format!(
                "{render_node} missing for Linux VA-API HEVC encode"
            )));
        }

        let api = GstApi::get().map_err(MediaError::Unavailable)?;
        let (raw_fmt, h265_profile_prefix) = vaapi_caps_for_format(cfg.pixel_format)?;
        let fps = cfg.fps.max(1);
        let bitrate_kbps = va_cfg.bitrate_kbps;
        let cpb_kb = va_cfg.cpb_kb;
        let initial_target_usage = va_cfg.target_usage;
        let vaenc_frag = va_cfg.vah265enc_pipeline_fragment();

        let colorimetry = match cfg.matrix {
            crate::types::ColorMatrix::Bt709Full => "1:3:5:1",
            crate::types::ColorMatrix::Bt709Video => "bt709",
        };
        let is_virtual = matches!(source, LinuxEncoderSource::PipeWireVirtual { .. });
        let is_pipewire = matches!(
            source,
            LinuxEncoderSource::PipeWire { .. } | LinuxEncoderSource::PipeWireVirtual { .. }
        );
        let queue = if use_raw_queue {
            " ! queue name=raw_latest leaky=downstream max-size-buffers=1 max-size-bytes=0 max-size-time=0"
        } else if is_pipewire {
            // Always decouple `pipewiresrc`'s streaming thread from `vapostproc ! vah265enc`
            // so PipeWire never blocks synchronously on encode.
            " ! queue name=pw_decouple leaky=downstream max-size-buffers=2 max-size-bytes=0 max-size-time=0"
        } else {
            ""
        };
        let live_pipeline = |src: &str| {
            // Keep DMA-BUF -> `vapostproc` -> `vah265enc` 100% in VRAM via `memory:VAMemory`,
            // disable QoS so live desktop frames are never dropped by GStreamer QoS heuristics,
            // decouple VPP from VCN with a 1-buffer VAMemory queue so the PipeWire DMA-BUF
            // returns to Mutter as soon as VPP finishes (~1 ms) while overlapping VPP with VCN,
            // and hint the target framerate via `capssetter` after `vapostproc` (preserving
            // upstream `memory:DMABuf` negotiation) so `vah265enc` does not fall back to 30 fps
            // when PipeWire negotiates variable `framerate=0/1`.
            // Clamp `min-qp=15` (>50 dB desktop UI/text on 35 Mbps Direct LAN; byte-identical to
            // `min-qp=18` at 20 Mbps and on 35 Mbps high-entropy `snow`) so high-frequency foliage
            // P-frames never explode to ~1 MB / 870 slices under VBR's default `min-qp=1`.
            // Apply backpressure before encoding. Discarding an encoded P-frame
            // at appsink would invalidate later references until the next IDR.
            format!(
                "{src} ! tee name=pw_tile_tee allow-not-linked=true \
                 pw_tile_tee.{queue} ! vapostproc qos=false \
                 ! video/x-raw(memory:VAMemory),format={raw_fmt},width={},height={},colorimetry=bt709 \
                 ! queue name=va_vpp_decouple max-size-buffers=1 max-size-bytes=0 max-size-time=0 \
                 ! capssetter name=va_refine_tap join=true replace=false caps=\"video/x-raw(memory:VAMemory),framerate={fps}/1\" \
                 ! {vaenc_frag} \
                 ! h265parse config-interval=-1 \
                 ! video/x-h265,{h265_profile_prefix}stream-format=byte-stream,alignment=au \
                 ! appsink name=sink sync=false drop=false max-buffers=2 \
                 pw_tile_tee. ! queue name=pw_tile_q max-size-buffers=1 max-size-bytes=0 max-size-time=0 leaky=downstream \
                 ! identity name=pw_tile_tap silent=true \
                 ! vapostproc qos=false \
                 ! video/x-raw,format=RGBA,width={},height={} \
                 ! appsink name=tile_sink sync=false async=false drop=true max-buffers=1",
                cfg.width, cfg.height, cfg.width, cfg.height
            )
        };
        let (desc, has_appsrc, mut pw_fd_opt) = match source {
            LinuxEncoderSource::AppSrcNv12 => (
                // Convert input BT.709 colorimetry to spec-standard BT.709 video-range via GPU
                // `vapostproc` when input is full-range so `vah265enc` (whose default HEVC VUI
                // signals video range) decodes with exact BT.709 colorimetry on macOS VideoToolbox.
                format!(
                    "appsrc name=src is-live=true format=time do-timestamp=false \
                     caps=video/x-raw,format={raw_fmt},width={},height={},framerate={}/1,colorimetry={} \
                     ! vapostproc qos=false \
                     ! video/x-raw(memory:VAMemory),format={raw_fmt},colorimetry=bt709 \
                     ! {vaenc_frag} \
                     ! h265parse config-interval=-1 \
                     ! video/x-h265,{h265_profile_prefix}stream-format=byte-stream,alignment=au \
                     ! appsink name=sink sync=false drop=false max-buffers=4",
                    cfg.width, cfg.height, fps, colorimetry
                ),
                true,
                None,
            ),
            LinuxEncoderSource::PipeWire { fd, node_id }
            | LinuxEncoderSource::PipeWireVirtual { fd, node_id } => {
                // Keep `fd` owned in `pipewire_fd` until after `STATE_NULL` + pipeline unref so
                // `pipewiresrc` never leaks the PipeWire remote descriptor.
                // Always list `video/x-raw(memory:DMABuf)` before bare `video/x-raw` so zero-copy
                // DMA-BUF negotiation into `vapostproc` stays preferred.
                let raw_fd = fd.as_raw_fd();
                // WirePlumber needs an explicit media type when the cursor stream
                // is already linked to this portal node.
                let pw_caps = pipewire_negotiation_caps(fps, is_virtual)
                    .map(|caps| format!(" ! {caps}"))
                    .unwrap_or_default();
                let src = format!(
                    "pipewiresrc name=pwsrc fd={raw_fd} path={node_id} \
                     stream-properties=\"props,media.type=(string)Video,media.category=(string)Capture\" \
                     min-buffers=6 max-buffers=8 do-timestamp=true keepalive-time=1000{pw_caps}"
                );
                (live_pipeline(&src), false, Some(fd))
            }
            #[cfg(test)]
            LinuxEncoderSource::FinitePattern => (
                live_pipeline(
                    "videotestsrc name=pwsrc is-live=true num-buffers=20 pattern=ball ! video/x-raw,format=NV12,width=640,height=360,framerate=60/1",
                ),
                false,
                None,
            ),
            #[cfg(test)]
            LinuxEncoderSource::TestPattern => (
                live_pipeline(
                    "videotestsrc name=pwsrc is-live=true pattern=ball ! video/x-raw,format=NV12,width=640,height=360,framerate=60/1",
                ),
                false,
                None,
            ),
        };

        let pipeline = api.parse_launch(&desc).map_err(MediaError::Unavailable)?;
        let appsrc = if has_appsrc {
            // SAFETY: `pipeline` is a live `GstPipeline` just created by `parse_launch`.
            let s = unsafe { api.bin_get_by_name(pipeline, "src") }.map_err(|e| {
                super::unref_gst_objects_bounded(
                    "linux-encoder-partial-cleanup",
                    api,
                    vec![pipeline as usize],
                    pw_fd_opt.take(),
                );
                MediaError::Unavailable(e)
            })?;
            Some(s)
        } else {
            None
        };
        // SAFETY: `pipeline` is a live `GstPipeline` with named `vah265enc name=vaenc`.
        let vaenc = unsafe { api.bin_get_by_name(pipeline, "vaenc") }.map_err(|e| {
            let mut objs = Vec::with_capacity(2);
            if let Some(s) = appsrc {
                objs.push(s as usize);
            }
            objs.push(pipeline as usize);
            super::unref_gst_objects_bounded(
                "linux-encoder-partial-cleanup",
                api,
                objs,
                pw_fd_opt.take(),
            );
            MediaError::Unavailable(e)
        })?;
        // SAFETY: `pipeline` is a live `GstPipeline` just created by `parse_launch`.
        let appsink = unsafe { api.bin_get_by_name(pipeline, "sink") }.map_err(|e| {
            let mut objs = Vec::with_capacity(3);
            if let Some(s) = appsrc {
                objs.push(s as usize);
            }
            objs.push(vaenc as usize);
            objs.push(pipeline as usize);
            super::unref_gst_objects_bounded(
                "linux-encoder-partial-cleanup",
                api,
                objs,
                pw_fd_opt.take(),
            );
            MediaError::Unavailable(e)
        })?;

        let mut ingress = PipeWireIngressState::new_with_hold(hold_after_first);
        ingress.api = Some(api);
        ingress.raw = use_raw_queue.then(|| RawQueue::new(fps));
        let pw_ingress = Arc::new(ingress);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let native = EncoderPipeline {
            api,
            pipeline,
            appsrc,
            vaenc,
            appsink,
            stop_flag,
            pipewire_fd: pw_fd_opt,
            refine_tap: None,
            static_tile_tap: None,
            send_eos_on_stop: false,
        };
        let pw_ingress_activate = Arc::clone(&pw_ingress);
        let pw_ingress_spawn = Arc::clone(&pw_ingress);
        let width = cfg.width;
        let height = cfg.height;

        let (native, reader_thread, (rx, pending_fifo)) = activate_and_spawn_pipeline(
            native,
            |native| {
                let api = native.api;
                let pipeline = native.pipeline;
                if !has_appsrc {
                    // Attach a buffer probe on `pipewiresrc`'s `src` pad to stamp true capture ingress
                    // time (`capture_ts_us` / `source_pts_us`) and monotonic `capture_seq` BEFORE
                    // `vapostproc` + `vah265enc`.
                    let install =
                        |name: &str, callback: crate::linux::gst_ffi::GstPadProbeCallback| {
                            let mut probe_installed = false;
                            // SAFETY: `pipeline` is a live `GstPipeline` containing `pipewiresrc name=pwsrc`.
                            if let Ok(pwsrc) = unsafe { api.bin_get_by_name(pipeline, name) } {
                                // SAFETY: `pwsrc` is a live `GstElement`; `"src"` is a valid NUL-terminated pad name.
                                let pad = unsafe {
                                    (api.gst_element_get_static_pad)(pwsrc, c"src".as_ptr())
                                };
                                if !pad.is_null() {
                                    let probe_ptr = Arc::into_raw(Arc::clone(&pw_ingress_activate))
                                        as *mut c_void;
                                    // SAFETY: Registers a `GST_PAD_PROBE_TYPE_BUFFER` probe on `pad`; GStreamer
                                    // invokes `pipewire_ingress_destroy` to drop the `Arc` when the pad is destroyed.
                                    let probe_id = unsafe {
                                        (api.gst_pad_add_probe)(
                                            pad,
                                            GST_PAD_PROBE_TYPE_BUFFER,
                                            callback,
                                            probe_ptr,
                                            Some(pipewire_ingress_destroy),
                                        )
                                    };
                                    if probe_id == 0 {
                                        // SAFETY: Probe registration failed, so reclaim `probe_ptr` immediately.
                                        unsafe {
                                            drop(Arc::from_raw(
                                                probe_ptr as *const PipeWireIngressState,
                                            ))
                                        };
                                    } else {
                                        probe_installed = true;
                                    }
                                    // SAFETY: Release our temporary ref to `pad`.
                                    unsafe { (api.gst_object_unref)(pad) };
                                }
                                // SAFETY: Release our temporary ref to `pwsrc`.
                                unsafe { (api.gst_object_unref)(pwsrc) };
                            }
                            probe_installed
                        };
                    let ingress_element = ingress_probe_element_name(use_raw_queue, is_pipewire);
                    let installed = install(ingress_element, pipewire_ingress_probe)
                        && (!use_raw_queue || install("raw_latest", queued_image_probe));
                    if (hold_after_first || use_raw_queue || is_pipewire) && !installed {
                        return Err(MediaError::Unavailable(
                            "failed to attach PipeWire admission pad probe".into(),
                        ));
                    }
                    native.refine_tap =
                        PipeWireRefineTap::install(api, pipeline, Arc::clone(&pw_ingress_activate));
                    native.static_tile_tap = PipeWireStaticTileTap::install(api, pipeline);
                }
                // SAFETY: Transition newly built pipeline to PLAYING and fail cleanly on state
                // error.
                let state_res = unsafe {
                    (native.api.gst_element_set_state)(native.pipeline, GST_STATE_PLAYING)
                };
                if state_res == GST_STATE_CHANGE_FAILURE {
                    return Err(MediaError::Unavailable(
                        "VA-API HEVC encoder pipeline failed to enter PLAYING state".into(),
                    ));
                }
                native.send_eos_on_stop = true;
                Ok(())
            },
            |native| {
                // The network sender can stall. Bound both sides of the reader so
                // latency and memory cannot grow by a frame on every capture tick.
                let (tx, rx) = mpsc::sync_channel(ENCODED_BACKLOG);
                let pending_fifo = Arc::new(Mutex::new(VecDeque::new()));
                let pending_rx = Arc::clone(&pending_fifo);
                let pw_ingress_rx = Arc::clone(&pw_ingress_spawn);
                let stop_rx = Arc::clone(&native.stop_flag);
                let api = native.api;
                let appsink_addr = native.appsink as usize;
                let pipeline_addr = native.pipeline as usize;

                let reader_thread = thread::Builder::new()
                    .name("plugged-in-linux-vaapi-enc".into())
                    .spawn(move || {
                        let appsink_ptr = appsink_addr as *mut c_void;
                        let pipeline_ptr = pipeline_addr as *mut c_void;
                        let mut auto_frame_id = 0u32;

                        while !stop_rx.load(Ordering::Relaxed) {
                            // SAFETY: `appsink_ptr` remains alive until this thread joins in
                            // `Drop`.
                            let sample_raw = unsafe {
                                (api.gst_app_sink_try_pull_sample)(appsink_ptr, 50_000_000)
                            };
                            if sample_raw.is_null() {
                                // SAFETY: `pipeline_ptr` remains alive until this thread joins in
                                // `Drop`.
                                if let Some(bus_err) = unsafe { api.pop_bus_error(pipeline_ptr) } {
                                    let _ = tx.send(Err(MediaError::Unavailable(format!(
                                        "GStreamer VA-API pipeline error: {bus_err}"
                                    ))));
                                    break;
                                }
                                // SAFETY: Query EOS on live `appsink_ptr`.
                                if unsafe { (api.gst_app_sink_is_eos)(appsink_ptr) } != 0 {
                                    break;
                                }
                                continue;
                            }
                            let encode_done_us = now_monotonic_us();

                            // SAFETY: Map the encoded Annex-B AU buffer read-only, parse to HVCC,
                            // then unmap+unref.
                            let parsed = unsafe {
                                let buf = (api.gst_sample_get_buffer)(sample_raw);
                                if buf.is_null() {
                                    (api.gst_sample_unref)(sample_raw);
                                    Err(MediaError::InvalidBitstream(
                                        "encoder sample had null buffer".into(),
                                    ))
                                } else {
                                    let out_pts = (*buf.cast::<GstBufferHeader>()).pts;
                                    let mut map: GstMapInfo = std::mem::zeroed();
                                    if (api.gst_buffer_map)(buf, &mut map, GST_MAP_READ) == 0 {
                                        (api.gst_sample_unref)(sample_raw);
                                        Err(MediaError::InvalidBitstream(
                                            "gst_buffer_map failed".into(),
                                        ))
                                    } else {
                                        let slice = if map.data.is_null() || map.size == 0 {
                                            &[]
                                        } else {
                                            std::slice::from_raw_parts(map.data, map.size)
                                        };
                                        let meta = pending_rx
                                            .lock()
                                            .ok()
                                            .and_then(|mut q| q.pop_front())
                                            .unwrap_or_else(|| {
                                                auto_frame_id =
                                                    auto_frame_id.wrapping_add(1).max(1);
                                                let pw = if out_pts != GST_CLOCK_TIME_NONE
                                                    && out_pts >= REFINE_PTS_BASE
                                                {
                                                    pw_ingress_rx.take_refine_for_pts(
                                                        out_pts,
                                                        encode_done_us,
                                                    )
                                                } else {
                                                    pw_ingress_rx.take_for_pts(out_pts)
                                                };
                                                if let Some(pw) = pw {
                                                    SubmittedEncMeta {
                                                        frame_id: auto_frame_id,
                                                        capture_seq: pw.capture_seq,
                                                        capture_ts_us: pw.capture_ts_us,
                                                        source_pts_us: pw.source_pts_us,
                                                        last_injected_input_seq: pw
                                                            .last_injected_input_seq,
                                                        kind: pw.kind,
                                                    }
                                                } else {
                                                    SubmittedEncMeta {
                                                        frame_id: auto_frame_id,
                                                        capture_seq: u64::from(auto_frame_id),
                                                        capture_ts_us: encode_done_us,
                                                        source_pts_us: encode_done_us,
                                                        last_injected_input_seq: 0,
                                                        kind: if out_pts != GST_CLOCK_TIME_NONE
                                                            && out_pts >= REFINE_PTS_BASE
                                                        {
                                                            EncodedFrameKind::StaticRefine
                                                        } else {
                                                            EncodedFrameKind::Content
                                                        },
                                                    }
                                                }
                                            });
                                        let kind = meta.kind;
                                        let res = EncodedFrame::from_annex_b(
                                            slice,
                                            meta.frame_id,
                                            meta.capture_ts_us,
                                            encode_done_us,
                                            width,
                                            height,
                                        )
                                        .map(|mut ef| {
                                            ef.capture_seq = meta.capture_seq;
                                            ef.source_pts_us = meta.source_pts_us;
                                            ef.last_injected_input_seq =
                                                meta.last_injected_input_seq;
                                            LinuxEncodedOutput { frame: ef, kind }
                                        });
                                        (api.gst_buffer_unmap)(buf, &mut map);
                                        (api.gst_sample_unref)(sample_raw);
                                        res
                                    }
                                }
                            };

                            if tx.send(parsed).is_err() {
                                break;
                            }
                        }
                    })
                    .map_err(|e| MediaError::Unavailable(format!("spawn encoder reader: {e}")))?;

                Ok((reader_thread, (rx, pending_fifo)))
            },
            "gst-encoder-init-teardown",
        )?;

        let EncoderPipeline {
            api,
            pipeline,
            appsrc,
            vaenc,
            appsink,
            stop_flag,
            pipewire_fd,
            refine_tap,
            static_tile_tap,
            ..
        } = native;

        Ok(Self {
            api,
            pipeline,
            appsrc,
            vaenc,
            appsink,
            pipewire_fd,
            stop_flag,
            reader_thread: Some(reader_thread),
            rx: Some(EncoderChannel::new(rx)),
            pending_fifo,
            pw_ingress,
            refine_tap,
            static_tile_tap,
            appsrc_capture_seq: 0,
            width,
            height,
            fps,
            pixel_format: cfg.pixel_format,
            bitrate_kbps,
            last_cpb_kb: cpb_kb,
            current_target_usage: initial_target_usage,
            pending_reconfig: false,
            hw_accelerated: true,
        })
    }

    /// Attach a shared host `last_injected_input_seq` counter sampled at PipeWire buffer
    /// ingress (before `vapostproc` + `vah265enc`) rather than post-encode.
    ///
    /// **Single-use contract:** must be called at most once per fresh encoder instance (backed by
    /// a lock-free [`std::sync::OnceLock`] to keep the PipeWire pad probe mutex-free). A second
    /// call panics in debug builds and is ignored in release builds.
    pub fn set_input_seq_source(&self, src: Arc<AtomicU64>) {
        self.pw_ingress.set_input_seq_source(src);
    }

    /// Cumulative count of PipeWire buffers observed entering the encoder pipeline before
    /// `vapostproc` + `vah265enc`.
    pub fn capture_seq_count(&self) -> u64 {
        self.pw_ingress.capture_seq.load(Ordering::Relaxed)
    }

    /// Live negotiated PipeWire capture dimensions `(width, height)` reported by the source pad
    /// caps, or `None` when no live PipeWire caps have been observed yet (including `AppSrcNv12`).
    pub fn negotiated_source_size(&self) -> Option<(u32, u32)> {
        let packed = self
            .pw_ingress
            .negotiated_source_size
            .load(Ordering::Acquire);
        let w = (packed >> 32) as u32;
        let h = (packed & u32::MAX as u64) as u32;
        if w > 0 && h > 0 { Some((w, h)) } else { None }
    }

    /// Dynamically set the live PipeWire pre-encode minimum frame interval in nanoseconds
    /// (`0` = unclamped direct pass-through, `u64::MAX` = paused / drop raw frames before encode).
    ///
    /// Raw buffers arriving faster than `min_interval_ns` are dropped on `pipewiresrc`'s `src`
    /// pad BEFORE `vapostproc` and `vah265enc` (never dropping already-encoded HEVC P-frames).
    /// Lifting the clamp (`0`) immediately resets the gate and restores unclamped pass-through.
    pub fn set_pre_encode_min_interval_ns(&self, min_interval_ns: u64) {
        self.pw_ingress
            .set_pre_encode_min_interval_ns(min_interval_ns);
    }

    /// Current live PipeWire pre-encode minimum frame interval in nanoseconds (`0` = unclamped).
    pub fn pre_encode_min_interval_ns(&self) -> u64 {
        self.pw_ingress.pre_encode_min_interval_ns()
    }

    /// Cumulative count of raw PipeWire buffers dropped by the pre-encode admission gate before
    /// `vapostproc` + `vah265enc`.
    pub fn pre_encode_dropped_count(&self) -> u64 {
        self.pw_ingress.pre_encode_dropped_count()
    }

    /// Arm or disarm the post-frame-1 hold gate on `pipewiresrc`'s `src` pad.
    ///
    /// While armed, the first raw buffer passes through (encoding the initial IDR into `appsink`)
    /// and subsequent buffers drop before `capture_seq` increments so no sequence gaps or
    /// timestamp-history entries are created during handshake prebuild.
    pub fn set_hold_after_first(&self, hold: bool) {
        self.pw_ingress.set_hold_after_first(hold);
    }

    /// Disarm the post-frame-1 hold gate so live PipeWire frames flow continuously after frame #1.
    pub fn release_hold(&self) {
        self.pw_ingress.release_hold();
    }

    /// Cumulative count of raw PipeWire buffers dropped while the post-frame-1 hold gate was
    /// active (tracked separately from [`Self::pre_encode_dropped_count`]).
    pub fn hold_dropped_count(&self) -> u64 {
        self.pw_ingress.hold_dropped_count()
    }

    pub fn is_hardware_accelerated(&self) -> bool {
        self.hw_accelerated
    }

    pub fn current_bitrate_kbps(&self) -> u32 {
        self.bitrate_kbps
    }

    /// Apply a live viewer-selected [`plugged_in_protocol::QualityPreset`] using only
    /// PLAYING-safe `vah265enc` properties (`target-usage`: `CrispText = 4`, `Auto = 6`,
    /// `LowLatencyMotion = 7`). Never mutates `min-qp`/`max-qp` while PLAYING and never
    /// overrides ABR bitrate or CPB limits.
    pub fn set_quality_preset(
        &mut self,
        preset: plugged_in_protocol::QualityPreset,
    ) -> Result<(), MediaError> {
        let tu = vaapi_target_usage_for_preset(preset);
        if tu == self.current_target_usage {
            return Ok(());
        }
        // SAFETY: `self.vaenc` is an owned live `vah265enc` element; `gst-inspect-1.0 vah265enc`
        // reports `target-usage` as changeable in NULL, READY, PAUSED, or PLAYING state.
        unsafe {
            self.api
                .set_uint_property(self.vaenc, "target-usage", tu)
                .map_err(MediaError::Unavailable)?;
        }
        self.current_target_usage = tu;
        Ok(())
    }

    /// Re-inject a copy of the last retained `memory:VAMemory` buffer from `vapostproc`'s pool
    /// directly into `vah265enc:sink` via a one-shot `GST_PAD_PROBE_TYPE_IDLE` probe on
    /// `va_refine_tap:src` for Crisp Still Paint-Over on live PipeWire sessions.
    ///
    /// Returns `Ok(false)` when no retained `VAMemory` buffer is available (for example, on
    /// `AppSrcNv12` encoders or before the first live frame passes `va_refine_tap:src`).
    pub fn trigger_pipewire_refine(&mut self) -> Result<bool, MediaError> {
        let Some(tap) = self.refine_tap.as_mut() else {
            return Ok(false);
        };
        tap.trigger()
    }

    /// Capture one tightly packed `RGBA8` (`width * height * 4` bytes) snapshot of the most
    /// recently settled live PipeWire frame via the zero-motion-overhead `pw_tile_tap` branch.
    ///
    /// Returns `None` on `AppSrcNv12` encoders, before the first live frame arrives, or if the
    /// bounded `tile_sink` readback times out.
    pub fn capture_settled_rgba(&mut self, out: &mut Vec<u8>) -> Option<(u32, u32)> {
        let tap = self.static_tile_tap.as_mut()?;
        tap.capture_rgba(self.width, self.height, out)
    }

    /// True after a dynamic [`Self::set_bitrate_kbps`] call on an `AppSrcNv12` encoder has armed
    /// a pending `vah265enc` reconfiguration IDR that has not yet been observed as a keyframe
    /// from [`Self::encode_nv12_with_meta`]. Always `false` in live `PipeWire` mode.
    pub fn has_pending_reconfig(&self) -> bool {
        self.appsrc.is_some() && self.pending_reconfig
    }

    /// Dynamically adjust `vah265enc` target VBR max bitrate (kbps) in PLAYING state without
    /// restarting the VA-API pipeline (aligned with `VirtualAbrV4`'s `750 kbps` floor).
    ///
    /// Also updates `cpb-size` via [`vaapi_cpb_size_kb`] when [`should_update_vaapi_cpb`] requires
    /// it: GStreamer's `vah265enc` never shrinks `cpb-size` on later `bitrate` changes unless
    /// explicitly updated, and keeping a stale 20–44 Mb CPB after a congestion cut to `750 kbps`
    /// causes AMD VCN VBR rate control to collapse recovery keyframes to ~49 KB (QP ~51, ~18 dB)
    /// until bitrate nears the initial ceiling. On ramp-ups, `cpb-size` is raised BEFORE `bitrate`
    /// so VA-API's `cpb >= max_bitrate / 2` HRD floor is never violated. On minor downward ripples
    /// (`< 33%`), `cpb-size` is left untouched to avoid a redundant second property reconfig stall.
    pub fn set_bitrate_kbps(&mut self, kbps: u32) -> Result<(), MediaError> {
        let clamped = kbps.clamp(750, 120_000);
        if clamped == self.bitrate_kbps {
            return Ok(());
        }
        let desired_cpb_kb = vaapi_cpb_size_kb(clamped);
        let update_cpb = should_update_vaapi_cpb(self.last_cpb_kb, desired_cpb_kb);
        // SAFETY: `self.vaenc` is an owned live `vah265enc` element with writable `guint`
        // `bitrate` and `cpb-size` properties.
        unsafe {
            if update_cpb && desired_cpb_kb > self.last_cpb_kb {
                self.api
                    .set_uint_property(self.vaenc, "cpb-size", desired_cpb_kb)
                    .map_err(MediaError::Unavailable)?;
                self.last_cpb_kb = desired_cpb_kb;
                self.api
                    .set_uint_property(self.vaenc, "bitrate", clamped)
                    .map_err(MediaError::Unavailable)?;
            } else {
                self.api
                    .set_uint_property(self.vaenc, "bitrate", clamped)
                    .map_err(MediaError::Unavailable)?;
                if update_cpb {
                    self.api
                        .set_uint_property(self.vaenc, "cpb-size", desired_cpb_kb)
                        .map_err(MediaError::Unavailable)?;
                    self.last_cpb_kb = desired_cpb_kb;
                }
            }
        }
        self.bitrate_kbps = clamped;
        if self.appsrc.is_some() {
            self.pending_reconfig = true;
        }
        Ok(())
    }

    /// Request an immediate IDR keyframe with fresh VPS/SPS/PPS headers on the next encoded frame
    /// (works in both `AppSrcNv12` and live `PipeWire` `ScreenCast` modes).
    /// Returns `Ok(true)` if the pipeline accepted the upstream force-key-unit event.
    pub fn force_keyframe(&self) -> Result<bool, MediaError> {
        // SAFETY: Creates a GStreamer upstream force-key-unit event (`all_headers = 1`) and
        // sends it upstream through `self.pipeline` into `vah265enc` (works in both AppSrc and PipeWire).
        let accepted = unsafe {
            let ev = (self.api.gst_video_event_new_upstream_force_key_unit)(
                GST_CLOCK_TIME_NONE,
                1, // all_headers = TRUE (emit VPS/SPS/PPS)
                0,
            );
            if ev.is_null() {
                return Err(MediaError::Unavailable(
                    "gst_video_event_new_upstream_force_key_unit returned null".into(),
                ));
            }
            (self.api.gst_element_send_event)(self.pipeline, ev) != 0
        };
        if accepted {
            // Let the very next PipeWire raw frame pass immediately without waiting for the
            // relay pacing slot so recovery IDRs are never delayed by 33 ms.
            self.pw_ingress.reset_admission_for_keyframe();
        }
        Ok(accepted)
    }

    /// Pre-warm the AMD/Intel VA-API HEVC encoder pipeline before live timing starts and return
    /// the real VA-API prewarm IDR AU (frame 0) so the receiver can warm `VTDecompressionSession`
    /// with byte-identical VPS/SPS/PPS before active frame #1 begins, then arm a fresh IDR.
    pub fn prewarm(&mut self) -> Result<Option<EncodedFrame>, MediaError> {
        if self.appsrc.is_none() {
            return Ok(None);
        }
        let dummy = crate::types::Nv12Buffer::with_format(
            self.width,
            self.height,
            self.pixel_format,
            crate::types::ColorMatrix::Bt709Full,
        );
        let warm_au = self.encode_nv12(dummy.planes(), 0, now_monotonic_us())?;
        if !self.force_keyframe()? {
            return Err(MediaError::Unavailable(
                "vah265enc rejected upstream force-key-unit after prewarm".into(),
            ));
        }
        Ok(Some(warm_au))
    }

    /// Push one tightly-packed or strided NV12 frame into `appsrc` and wait for the encoded HVCC
    /// [`EncodedFrame`] (for headless Linux → Mac LAN benchmarks).
    pub fn encode_nv12(
        &mut self,
        planes: Nv12PlanesRef<'_>,
        frame_id: u32,
        capture_ts_us: u64,
    ) -> Result<EncodedFrame, MediaError> {
        self.appsrc_capture_seq = self.appsrc_capture_seq.wrapping_add(1);
        let seq = self.appsrc_capture_seq;
        self.encode_nv12_with_meta(planes, frame_id, seq, capture_ts_us, capture_ts_us, 0)
    }

    /// Push one NV12 frame into `appsrc` with explicit capture sequence, OS source timestamp,
    /// and latest host-injected input sequence metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_nv12_with_meta(
        &mut self,
        planes: Nv12PlanesRef<'_>,
        frame_id: u32,
        capture_seq: u64,
        capture_ts_us: u64,
        source_pts_us: u64,
        last_injected_input_seq: u64,
    ) -> Result<EncodedFrame, MediaError> {
        let Some(appsrc) = self.appsrc else {
            return Err(MediaError::Unavailable(
                "encode_nv12 called on PipeWire-sourced encoder".into(),
            ));
        };
        if self.rx.as_ref().is_some_and(EncoderChannel::is_closed) {
            return Err(encoder_output_closed());
        }
        if planes.pixel_format != self.pixel_format {
            return Err(MediaError::InvalidBitstream(format!(
                "encoder expected {:?}, got {:?}",
                self.pixel_format, planes.pixel_format
            )));
        }
        if planes.width != self.width || planes.height != self.height {
            return Err(MediaError::InvalidDimensions {
                width: planes.width,
                height: planes.height,
            });
        }
        let h = self.height as usize;
        let uv_h = h / self.pixel_format.chroma_height_div() as usize;
        let y_row_bytes = self.pixel_format.y_row_bytes(self.width);
        let uv_row_bytes = self.pixel_format.uv_row_bytes(self.width);
        let y_min_len =
            min_strided_plane_len(h, planes.y_stride, y_row_bytes).ok_or_else(|| {
                MediaError::InvalidBitstream("invalid Y plane stride/dimensions".into())
            })?;
        let uv_min_len =
            min_strided_plane_len(uv_h, planes.uv_stride, uv_row_bytes).ok_or_else(|| {
                MediaError::InvalidBitstream("invalid UV plane stride/dimensions".into())
            })?;
        if planes.y_plane.len() < y_min_len || planes.uv_plane.len() < uv_min_len {
            return Err(MediaError::InvalidBitstream(format!(
                "truncated {:?} plane buffer (y={} < {}, uv={} < {})",
                planes.pixel_format,
                planes.y_plane.len(),
                y_min_len,
                planes.uv_plane.len(),
                uv_min_len
            )));
        }
        // GStreamer uses four-byte row alignment for both NV12 and P010_10LE planes without
        // GstVideoMeta.
        let y_dst_stride = y_row_bytes.next_multiple_of(4);
        let uv_dst_stride = uv_row_bytes.next_multiple_of(4);
        let y_bytes = y_dst_stride * h;
        let uv_bytes = uv_dst_stride * uv_h;
        let frame_bytes = y_bytes + uv_bytes;

        let frame_step_ns = 1_000_000_000 / u64::from(self.fps.max(1));
        let pts = (frame_id as u64).saturating_mul(frame_step_ns);
        if let Ok(mut q) = self.pending_fifo.lock() {
            q.push_back(SubmittedEncMeta {
                frame_id,
                capture_seq,
                capture_ts_us,
                source_pts_us,
                last_injected_input_seq,
                kind: EncodedFrameKind::Content,
            });
        }

        // SAFETY: Allocate a `GstBuffer` for this NV12 frame, map it write-only to copy Y and UV
        // directly without an intermediate 3.11 MB staging copy, tag PTS, and push to `appsrc`.
        let flow = unsafe {
            let gbuf =
                (self.api.gst_buffer_new_allocate)(ptr::null_mut(), frame_bytes, ptr::null_mut());
            if gbuf.is_null() {
                if let Ok(mut q) = self.pending_fifo.lock() {
                    let _ = q.pop_back();
                }
                return Err(MediaError::Unavailable(
                    "gst_buffer_new_allocate failed".into(),
                ));
            }
            let mut map: GstMapInfo = std::mem::zeroed();
            if (self.api.gst_buffer_map)(gbuf, &mut map, GST_MAP_WRITE) == 0
                || map.data.is_null()
                || map.size < frame_bytes
            {
                if !map.memory.is_null() {
                    (self.api.gst_buffer_unmap)(gbuf, &mut map);
                }
                (self.api.gst_mini_object_unref)(gbuf);
                if let Ok(mut q) = self.pending_fifo.lock() {
                    let _ = q.pop_back();
                }
                return Err(MediaError::Unavailable(
                    "gst_buffer_map(WRITE) failed for appsrc NV12".into(),
                ));
            }
            let dst = std::slice::from_raw_parts_mut(map.data, frame_bytes);
            let (y, uv) = dst.split_at_mut(y_bytes);
            copy_nv12_rows(
                y,
                y_dst_stride,
                planes.y_plane,
                planes.y_stride,
                y_row_bytes,
            );
            copy_nv12_rows(
                uv,
                uv_dst_stride,
                planes.uv_plane,
                planes.uv_stride,
                uv_row_bytes,
            );
            (self.api.gst_buffer_unmap)(gbuf, &mut map);
            let hdr = &mut *gbuf.cast::<GstBufferHeader>();
            hdr.pts = pts;
            hdr.dts = pts;
            (self.api.gst_app_src_push_buffer)(appsrc, gbuf)
        };
        if flow != GST_FLOW_OK {
            if let Ok(mut q) = self.pending_fifo.lock() {
                let _ = q.pop_back();
            }
            return Err(MediaError::InvalidBitstream(format!(
                "encoder gst_app_src_push_buffer failed (flow={flow})"
            )));
        }

        let result = self.recv_timeout(Duration::from_secs(3)).ok_or_else(|| {
            if self.rx.as_ref().is_some_and(EncoderChannel::is_closed) {
                encoder_output_closed()
            } else {
                MediaError::Unavailable("VA-API HEVC encoder timed out".into())
            }
        })?;
        if matches!(&result, Ok(ef) if ef.is_keyframe) {
            self.pending_reconfig = false;
        }
        result
    }

    /// Pull the next live-encoded frame (used in `PipeWire` `ScreenCast` mode).
    pub fn recv_timeout(&self, timeout: Duration) -> Option<Result<EncodedFrame, MediaError>> {
        self.recv_timeout_with_kind(timeout)
            .map(|res| res.map(|out| out.frame))
    }

    /// Pull the next live-encoded frame together with its [`EncodedFrameKind`] provenance
    /// (`Content`, `Keepalive`, or `StaticRefine`).
    pub fn recv_timeout_with_kind(
        &self,
        timeout: Duration,
    ) -> Option<Result<LinuxEncodedOutput, MediaError>> {
        receive_encoded(self.rx.as_ref()?, timeout)
    }

    /// Non-blocking poll for the next live-encoded frame.
    pub fn try_recv(&self) -> Option<Result<EncodedFrame, MediaError>> {
        try_receive_encoded(self.rx.as_ref()?).map(|res| res.map(|out| out.frame))
    }
}

struct EncoderChannel {
    rx: mpsc::Receiver<Result<LinuxEncodedOutput, MediaError>>,
    disconnect_reported: AtomicBool,
}

impl EncoderChannel {
    fn new(rx: mpsc::Receiver<Result<LinuxEncodedOutput, MediaError>>) -> Self {
        Self {
            rx,
            disconnect_reported: AtomicBool::new(false),
        }
    }

    fn is_closed(&self) -> bool {
        self.disconnect_reported.load(Ordering::Acquire)
    }

    fn on_disconnected(&self) -> Option<Result<LinuxEncodedOutput, MediaError>> {
        if !self.disconnect_reported.swap(true, Ordering::AcqRel) {
            Some(Err(encoder_output_closed()))
        } else {
            None
        }
    }
}

fn encoder_output_closed() -> MediaError {
    MediaError::Unavailable("VA-API HEVC encoder output closed".into())
}

fn try_receive_encoded(ch: &EncoderChannel) -> Option<Result<LinuxEncodedOutput, MediaError>> {
    match ch.rx.try_recv() {
        Ok(frame) => Some(frame),
        Err(mpsc::TryRecvError::Empty) => None,
        // Report unexpected disconnect once so `while let Some(res) = encoder.try_recv()`
        // surfaces the terminal error and then terminates cleanly instead of spinning forever.
        Err(mpsc::TryRecvError::Disconnected) => ch.on_disconnected(),
    }
}

fn receive_encoded(
    ch: &EncoderChannel,
    timeout: Duration,
) -> Option<Result<LinuxEncodedOutput, MediaError>> {
    match ch.rx.recv_timeout(timeout) {
        Ok(frame) => Some(frame),
        Err(mpsc::RecvTimeoutError::Timeout) => None,
        // An ended PipeWire stream cannot produce another frame. Report disconnect once so
        // draining loops observe the terminal error and then terminate cleanly.
        Err(mpsc::RecvTimeoutError::Disconnected) => ch.on_disconnected(),
    }
}

/// Native half of a [`LinuxVaapiHevcEncoder`] handed to the bounded teardown worker.
///
/// It owns the element references and the PipeWire portal fd together, so the fd closes only
/// after `STATE_NULL` and the final unref, even when the teardown is abandoned past its deadline.
struct EncoderPipeline {
    api: &'static GstApi,
    pipeline: *mut c_void,
    appsrc: Option<*mut c_void>,
    vaenc: *mut c_void,
    appsink: *mut c_void,
    stop_flag: Arc<AtomicBool>,
    pipewire_fd: Option<OwnedFd>,
    refine_tap: Option<PipeWireRefineTap>,
    static_tile_tap: Option<PipeWireStaticTileTap>,
    send_eos_on_stop: bool,
}

// SAFETY: The encoder hands over exclusive ownership of these element references in `Drop` and
// never touches them again; GStreamer state changes and unrefs may run on any thread.
unsafe impl Send for EncoderPipeline {}

impl OwnedPipeline for EncoderPipeline {
    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // Remove the `va_refine_tap:src` and `pw_tile_tap:src` buffer probes and release any
        // retained buffers BEFORE `GST_STATE_NULL` so upstream pools shut down with zero leaks.
        if let Some(mut tap) = self.refine_tap.take() {
            tap.teardown();
        }
        if let Some(mut tap) = self.static_tile_tap.take() {
            tap.teardown();
        }
        // SAFETY: Signal EOS (when activated) and transition the live pipeline to NULL so the
        // pull thread exits.
        unsafe {
            if self.send_eos_on_stop
                && let Some(appsrc) = self.appsrc
            {
                let _ = (self.api.gst_app_src_end_of_stream)(appsrc);
            }
            let _ = (self.api.gst_element_set_state)(self.pipeline, GST_STATE_NULL);
        }
    }

    fn release(self) {
        // SAFETY: `stop` returned and the reader thread joined; release each owned element
        // reference exactly once.
        unsafe {
            if let Some(appsrc) = self.appsrc {
                (self.api.gst_object_unref)(appsrc);
            }
            (self.api.gst_object_unref)(self.vaenc);
            (self.api.gst_object_unref)(self.appsink);
            (self.api.gst_object_unref)(self.pipeline);
        }
        // Hard contract #2: the PipeWire fd outlives `pipewiresrc`.
        drop(self.pipewire_fd);
    }
}

impl Drop for LinuxVaapiHevcEncoder {
    fn drop(&mut self) {
        if let Some(raw) = &self.pw_ingress.raw {
            raw.stop();
        }
        self.stop_flag.store(true, Ordering::SeqCst);
        // Unblock a full channel before waiting on either GStreamer or the
        // reader thread. No GStreamer sample is held across the blocking send.
        drop(self.rx.take());
        let native = EncoderPipeline {
            api: self.api,
            pipeline: self.pipeline,
            appsrc: self.appsrc,
            vaenc: self.vaenc,
            appsink: self.appsink,
            stop_flag: Arc::clone(&self.stop_flag),
            pipewire_fd: self.pipewire_fd.take(),
            refine_tap: self.refine_tap.take(),
            static_tile_tap: self.static_tile_tap.take(),
            send_eos_on_stop: true,
        };
        // `STATE_NULL` and the reader join can wedge in the VA-API or PipeWire stack. Bound them
        // so the caller can still close the portal session; a wedged worker keeps the fd and
        // pipeline alive and is reported with its age.
        let _ = PipelineTeardown::new(native, self.reader_thread.take())
            .run_bounded("gst-encoder-teardown");
    }
}

/// Runtime probe for VA-API HEVC Main 10 (`P010_10LE` -> `profile=main-10`) encoder support.
///
/// Cached once per process via [`std::sync::OnceLock`]. Fails closed (`false`) when no
/// VA-API render node exists, GStreamer fails to load, or `vapostproc ! vah265enc` rejects
/// Main 10 caps.
#[must_use]
pub fn probe_vaapi_p010_support() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        if !Path::new("/dev/dri/renderD128").exists() {
            return false;
        }
        let Ok(api) = GstApi::get() else {
            return false;
        };
        let Ok(pipeline) = api.parse_launch(
            "vapostproc ! video/x-raw,format=P010_10LE ! vah265enc ! video/x-h265,profile=main-10 ! fakesink",
        ) else {
            return false;
        };
        // SAFETY: `pipeline` is an owned `GstPipeline` from `parse_launch`. Transition to
        // `GST_STATE_READY` (bounded to 500 ms) so GStreamer opens the VA-API device and checks
        // real driver/caps readiness rather than plugin syntax alone, then return to `NULL`
        // before unreffing to release all handles.
        let ready_ok = unsafe {
            let set_rc = (api.gst_element_set_state)(pipeline, GST_STATE_READY);
            if set_rc == GST_STATE_CHANGE_FAILURE {
                false
            } else {
                let mut cur_state: c_int = 0;
                let mut pending_state: c_int = 0;
                let timeout_ns: u64 = 500 * 1_000_000;
                let get_rc = (api.gst_element_get_state)(
                    pipeline,
                    &mut cur_state,
                    &mut pending_state,
                    timeout_ns,
                );
                let bus_err = api.pop_bus_error(pipeline);
                matches!(
                    get_rc,
                    GST_STATE_CHANGE_SUCCESS | GST_STATE_CHANGE_NO_PREROLL
                ) && cur_state >= GST_STATE_READY
                    && pending_state == 0
                    && bus_err.is_none()
            }
        };
        // SAFETY: `pipeline` is still owned and live; transition back to `NULL` before
        // unreffing so any opened VA-API device handles are released cleanly.
        unsafe {
            let _ = (api.gst_element_set_state)(pipeline, GST_STATE_NULL);
            (api.gst_object_unref)(pipeline);
        }
        ready_ok
    })
}

/// Cached direct `libva.so.2` probe for HEVC Rolling Intra-Refresh (GDR) capabilities on
/// `/dev/dri/renderD128`. Leaves the production `vah265enc` pipeline untouched.
///
/// Always reports `decode_verified == false` and fail-closed `recovery_support` (on AMD VCN 4.0,
/// `max_ref_frames_l0 == 1` with `multi_ref == false` causes standard FFmpeg decoding to stop on
/// any missing reference POC, while mid-wave loss stays corrupted even with `ignore_err` +
/// `showall`; see `crates/plugged-in-media/src/linux/va_gdr.rs` for measured results). Production
/// sessions must NOT activate GDR until decoder-side missing-reference concealment is proven.
#[must_use]
pub fn probe_vaapi_gdr_capabilities() -> Option<crate::linux::va_gdr::VaGdrCapabilities> {
    static CAPS: std::sync::OnceLock<Option<crate::linux::va_gdr::VaGdrCapabilities>> =
        std::sync::OnceLock::new();
    CAPS.get_or_init(|| {
        let node = Path::new("/dev/dri/renderD128");
        if !node.exists() {
            return None;
        }
        crate::linux::va_gdr::probe_va_gdr_capabilities(node).ok()
    })
    .clone()
}

/// Pre-warm GStreamer `dlopen` + VA-API plugin (`vapostproc`, `vah265enc`) registry and
/// `/dev/dri/renderD128` display initialization once per Linux process.
///
/// The first `gst_parse_launch` mentioning `va` elements pays ~55–65 ms to initialize GStreamer
/// and probe VA-API capabilities, whereas subsequent pipelines parse in ~0.3 ms. Running this
/// asynchronously during QUIC handshake/rendezvous (in `NULL` state — zero capture, zero
/// virtual display, zero GPU frames) hides that cold start off the TTFF critical path.
pub fn prewarm_vaapi_encoder_plugins() {
    static PREWARMED: std::sync::Once = std::sync::Once::new();
    PREWARMED.call_once(|| {
        if !Path::new("/dev/dri/renderD128").exists() {
            return;
        }
        let Ok(api) = GstApi::get() else {
            return;
        };
        // Load the shared parser, output caps and sink without creating a PipeWire source.
        if let Ok(pipeline) = api.parse_launch(
            "vapostproc ! vah265enc ! h265parse ! video/x-h265,stream-format=byte-stream,alignment=au ! appsink",
        ) {
            // SAFETY: `pipeline` is an owned `GstPipeline` in `NULL` state from `parse_launch`.
            unsafe { (api.gst_object_unref)(pipeline) };
        }
    });
}

fn ingress_probe_element_name(use_raw_queue: bool, is_pipewire: bool) -> &'static str {
    if !use_raw_queue && is_pipewire {
        // Install downstream of the leaky `pw_decouple` queue so buffers dropped by
        // `pw_decouple` never push stale entries into `pw_ingress.pending`.
        "pw_decouple"
    } else {
        "pwsrc"
    }
}

fn min_strided_plane_len(height: usize, stride: usize, row_bytes: usize) -> Option<usize> {
    if stride < row_bytes {
        return None;
    }
    height
        .checked_sub(1)
        .and_then(|rows| rows.checked_mul(stride))
        .and_then(|offset| offset.checked_add(row_bytes))
}

fn copy_nv12_rows(dst: &mut [u8], stride: usize, src: &[u8], src_stride: usize, width: usize) {
    if stride == width && src_stride == width {
        dst.copy_from_slice(&src[..dst.len()]);
        return;
    }
    for (row, out) in dst.chunks_exact_mut(stride).enumerate() {
        let start = row * src_stride;
        out[..width].copy_from_slice(&src[start..start + width]);
        out[width..].fill(0);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::pattern::generate_test_card_with_format;
    use crate::types::{ColorMatrix, PixelFormat, VideoCodec};

    fn capture(seq: u64) -> PipeWireCaptureMeta {
        PipeWireCaptureMeta {
            capture_seq: seq,
            capture_ts_us: seq * 100,
            source_pts_us: seq * 100,
            last_injected_input_seq: seq * 3,
            kind: EncodedFrameKind::Content,
        }
    }

    #[test]
    fn ingress_consumes_each_capture_once_even_with_missing_or_duplicate_pts() {
        let q = PipeWireIngressState::new();
        for (i, pts) in [10, 20, 20, 30, GST_CLOCK_TIME_NONE]
            .into_iter()
            .enumerate()
        {
            q.record(pts, capture(i as u64 + 1));
        }
        // Skip frame 1. Consume the oldest duplicate, then take the FIFO fallback.
        assert_eq!(q.take_for_pts(20).unwrap().capture_seq, 2);
        assert_eq!(q.take_for_pts(GST_CLOCK_TIME_NONE).unwrap().capture_seq, 3);
        // Neither the skipped frame nor a fallback can be looked up a second time.
        assert_eq!(q.take_for_pts(10).unwrap().capture_seq, 4);
        assert_eq!(q.take_for_pts(20).unwrap().last_injected_input_seq, 15);
        assert!(q.take_for_pts(30).is_none());
    }

    fn raw_state() -> PipeWireIngressState {
        PipeWireIngressState {
            raw: Some(RawQueue::default()),
            ..PipeWireIngressState::new()
        }
    }

    fn image(buffer: usize) -> WaitingImage {
        WaitingImage {
            buffer,
            pts: buffer as u64,
            ingress_us: now_monotonic_us(),
            input_seq: buffer as u64,
            mem0: 0,
        }
    }

    #[test]
    fn raw_admission_does_not_drop_popped_buffer_when_next_arrives_unpaced() {
        let state = raw_state();
        let q = state.raw.as_ref().unwrap();
        let img1 = WaitingImage {
            buffer: 101,
            pts: 101,
            ingress_us: 1_000_000,
            input_seq: 10,
            mem0: 0,
        };
        let img2 = WaitingImage {
            buffer: 102,
            pts: 102,
            ingress_us: 1_008_333,
            input_seq: 11,
            mem0: 0,
        };
        // Simulate `raw_latest` popping buffer 101 right as PipeWire offers buffer 102.
        q.offer(img1);
        q.offer(img2);
        assert!(
            q.admit_latest(&state, 101, 101),
            "already-popped buffer must not be spuriously dropped when unpaced"
        );
        assert!(
            q.admit_latest(&state, 102, 102),
            "concurrently offered next buffer must still be admitted"
        );
        assert_eq!(q.lock().replaced, 0);
        let m1 = state.take_for_pts(101).expect("meta for buffer 101");
        let m2 = state.take_for_pts(102).expect("meta for buffer 102");
        assert_eq!(
            (m1.capture_seq, m1.source_pts_us, m1.last_injected_input_seq),
            (1, 1_000_000, 10)
        );
        assert_eq!(
            (m2.capture_seq, m2.source_pts_us, m2.last_injected_input_seq),
            (2, 1_008_333, 11)
        );

        // When GStreamer's leaky queue actually drops 103 before 104 is popped, account for it once.
        q.offer(image(103));
        q.offer(image(104));
        assert!(q.admit_latest(&state, 104, 104));
        assert_eq!(q.lock().replaced, 1);
        assert!(q.lock().queued.is_empty());
    }

    #[test]
    fn raw_admission_matches_by_pts_across_gst_buffer_make_writable_copy() {
        let state = raw_state();
        let q = state.raw.as_ref().unwrap();
        let leaked = WaitingImage {
            buffer: 0x1000,
            pts: 10_000_000,
            ingress_us: 1_000_000,
            input_seq: 41,
            mem0: 0,
        };
        let survivor = WaitingImage {
            buffer: 0x2000,
            pts: 26_666_667,
            ingress_us: 1_016_667,
            input_seq: 42,
            mem0: 0,
        };
        q.offer(leaked);
        q.offer(survivor);

        // Simulate `raw_latest` leaking buffer `N` and calling `gst_buffer_make_writable()` to
        // stamp `DISCONT` on `N+1`, yielding a different `GstBuffer*` address with the same PTS.
        assert!(
            q.admit_latest(&state, 0x9999, 26_666_667),
            "copied buffer with matching PTS must be admitted cleanly"
        );
        assert_eq!(q.lock().replaced, 1);
        assert!(q.lock().queued.is_empty());
        let meta = state
            .take_for_pts(26_666_667)
            .expect("final update metadata preserved");
        assert_eq!(
            (
                meta.capture_seq,
                meta.source_pts_us,
                meta.last_injected_input_seq
            ),
            (1, 1_016_667, 42)
        );

        // When PTS is unset (`GST_CLOCK_TIME_NONE`), matching falls back to buffer address.
        q.offer(WaitingImage {
            buffer: 0x3000,
            pts: GST_CLOCK_TIME_NONE,
            ingress_us: 1_033_333,
            input_seq: 43,
            mem0: 0,
        });
        assert!(!q.admit_latest(&state, 0x3001, GST_CLOCK_TIME_NONE));
        assert!(q.admit_latest(&state, 0x3000, GST_CLOCK_TIME_NONE));
        assert!(q.lock().queued.is_empty());
    }

    #[test]
    fn pipewire_ingress_probe_targets_pw_decouple_when_raw_queue_disabled() {
        assert_eq!(ingress_probe_element_name(false, true), "pw_decouple");
        assert_eq!(ingress_probe_element_name(true, true), "pwsrc");
        assert_eq!(ingress_probe_element_name(false, false), "pwsrc");
        assert_eq!(ingress_probe_element_name(true, false), "pwsrc");
    }

    #[test]
    fn raw_queue_scales_slot_us_with_source_fps() {
        assert_eq!(RawQueue::slot_us_for_fps(60), 34_532);
        assert_eq!(RawQueue::slot_us_for_fps(120), 17_866);
        assert_eq!(RawQueue::slot_us_for_fps(30), 67_866);
    }

    #[test]
    fn vaapi_cpb_size_matches_gst_half_second_floor_across_bitrate_range() {
        for bitrate_kbps in [750u32, 3_024, 6_216, 10_000, 20_000, 35_000, 120_000] {
            let max_bitrate_kbps = bitrate_kbps * 100 / 90;
            let cpb = vaapi_cpb_size_kb(bitrate_kbps);
            assert!(
                cpb > max_bitrate_kbps / 2,
                "cpb={cpb} must exceed GStreamer HRD floor for {bitrate_kbps} kbps"
            );
            assert!(
                cpb < max_bitrate_kbps,
                "cpb={cpb} must stay well below 2x default for {bitrate_kbps} kbps"
            );
        }
        assert!(vaapi_cpb_size_kb(750) < vaapi_cpb_size_kb(3_024));
        assert!(vaapi_cpb_size_kb(3_024) < vaapi_cpb_size_kb(6_216));
        assert!(vaapi_cpb_size_kb(6_216) < vaapi_cpb_size_kb(10_000));
    }

    #[test]
    fn raw_admission_retains_a_final_update_across_both_pacing_limits() {
        let state = raw_state();
        let q = state.raw.as_ref().unwrap();
        state.set_pre_encode_min_interval_ns(33_333_000);
        q.set_pressure(true);
        q.offer(image(1));
        assert!(q.admit_latest(&state, 1, 1));
        q.offer(image(2));
        let final_image = image(3);
        let source = final_image.ingress_us;
        q.offer(final_image);
        assert!(!q.admit_latest(&state, 2, 2));
        assert!(q.admit_latest(&state, 3, 3));
        assert!(!q.admit_latest(&state, 3, 3));
        let first = state.take_for_pts(1).unwrap();
        let last = state.take_for_pts(3).unwrap();
        assert_eq!(last.source_pts_us, source);
        assert!(last.capture_ts_us >= first.capture_ts_us + 33_333);
        assert_eq!((last.capture_seq, last.last_injected_input_seq), (2, 3));
        assert_eq!(q.lock().replaced, 1);
    }

    #[test]
    fn raw_admission_preserves_recovery_until_admitted() {
        let state = raw_state();
        let q = state.raw.as_ref().unwrap();
        q.set_pressure(true);
        state.reset_admission_for_keyframe();
        state.set_pre_encode_min_interval_ns(u64::MAX);
        q.offer(image(1));
        assert!(!q.admit_latest(&state, 1, 1));
        assert!(q.lock().recovery);
        state.set_pre_encode_min_interval_ns(0);
        q.offer(image(2));
        assert!(q.admit_latest(&state, 2, 2));
        assert!(!q.lock().recovery);
        q.stop();
        q.offer(image(3));
        assert!(!q.admit_latest(&state, 3, 3));
        assert_eq!(state.capture_seq.load(Ordering::Relaxed), 1);
    }

    fn raw_test_config() -> EncoderConfig {
        EncoderConfig {
            width: 640,
            height: 360,
            fps: 60,
            target_bitrate_bps: 4_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Video,
            data_rate_limit_multiplier: None,
        }
    }

    #[test]
    #[ignore = "requires Linux VA-API and the GStreamer test source"]
    fn raw_admission_live_final_image_survives_pressure_and_fps_cap() {
        for pressured in [false, true] {
            let enc = LinuxVaapiHevcEncoder::new_inner(
                raw_test_config(),
                LinuxEncoderSource::FinitePattern,
                false,
                true,
            )
            .unwrap();
            enc.set_raw_queue_pressure(pressured);
            enc.set_pre_encode_min_interval_ns(33_333_000);
            let mut frames = Vec::new();
            while let Some(Ok(frame)) = enc.recv_timeout(Duration::from_secs(2)) {
                frames.push(frame);
            }
            let last = frames.last().expect("final image");
            assert!(frames[0].is_keyframe);
            assert!(enc.raw_replaced_count() > 0);
            assert_eq!(last.capture_seq + enc.raw_replaced_count(), 20);
            assert_eq!(frames.len() as u64, last.capture_seq);
            assert!(
                enc.pw_ingress
                    .raw
                    .as_ref()
                    .unwrap()
                    .lock()
                    .queued
                    .is_empty()
            );
            assert_eq!(enc.pre_encode_dropped_count(), 0);
            eprintln!(
                "pressured={pressured} retained={} replaced={} final_dwell_us={}",
                frames.len(),
                enc.raw_replaced_count(),
                last.capture_ts_us.saturating_sub(last.source_pts_us)
            );
        }
    }
    #[test]
    #[ignore = "requires Linux VA-API and the GStreamer test source"]
    fn raw_admission_live_pressure_recovery_and_drain() {
        let enc = LinuxVaapiHevcEncoder::new_inner(
            raw_test_config(),
            LinuxEncoderSource::TestPattern,
            true,
            true,
        )
        .unwrap();
        let pull = || {
            enc.recv_timeout(Duration::from_secs(3))
                .expect("frame")
                .expect("encoded")
        };
        let first = pull();
        assert!(first.is_keyframe);
        assert_eq!(first.capture_seq, 1);
        thread::sleep(Duration::from_millis(80));
        assert_eq!(enc.capture_seq_count(), 1);
        enc.set_raw_queue_pressure(true);
        enc.release_hold();
        let mut last = first;
        for _ in 0..15 {
            let frame = pull();
            assert_eq!(frame.capture_seq, last.capture_seq + 1);
            assert!(frame.capture_ts_us > last.capture_ts_us);
            assert_eq!(frame.frame_id, last.frame_id + 1);
            last = frame;
        }
        assert!(enc.raw_replaced_count() > 0);
        assert!(enc.force_keyframe().unwrap());
        assert!((0..6).any(|_| pull().is_keyframe));
        enc.set_raw_queue_pressure(false);
        let start = pull();
        let mut end = pull();
        for _ in 0..11 {
            end = pull();
        }
        assert_eq!(end.capture_seq, start.capture_seq + 12);
        eprintln!(
            "replaced={} drained_12_frames_us={}",
            enc.raw_replaced_count(),
            end.capture_ts_us - start.capture_ts_us
        );
        assert!(end.capture_ts_us - start.capture_ts_us < 330_000);
    }

    #[test]
    fn pre_encode_gate_unclamped_passes_every_frame_without_drops() {
        let gate = PreEncodeAdmissionGate::new();
        assert_eq!(gate.min_interval_ns(), 0);
        for i in 0..120u64 {
            assert!(
                gate.admit_at_ns(i * 16_666_667),
                "direct unclamped frame {i} must pass"
            );
        }
        assert_eq!(gate.dropped_count(), 0);
    }

    #[test]
    fn pre_encode_gate_relay_30fps_paces_60hz_and_handles_phase_jitter() {
        let gate = PreEncodeAdmissionGate::new();
        let relay_ns = 33_333_000u64;
        gate.set_min_interval_ns(relay_ns);

        // Simulate 1 second of 60 Hz PipeWire delivery with small negative phase jitter (-400 us)
        // on even slots; must admit 30 frames and drop 30 frames rather than collapsing to 20 fps.
        let mut admitted = 0u64;
        for i in 0..60u64 {
            let base_ns = 1_000_000_000 + i * 16_666_667;
            let jittered_ns = if i > 0 && i.is_multiple_of(2) {
                base_ns - 400_000
            } else {
                base_ns
            };
            if gate.admit_at_ns(jittered_ns) {
                admitted += 1;
            }
        }
        assert_eq!(
            admitted, 30,
            "60 Hz input under 30 fps clamp must admit 30 fps"
        );
        assert_eq!(gate.dropped_count(), 30);

        // Static screen idle gap (> 500 ms): next frame passes immediately without burst credit.
        assert!(gate.admit_at_ns(3_000_000_000));
        assert!(!gate.admit_at_ns(3_016_666_667));
        assert!(gate.admit_at_ns(3_033_333_334));
    }

    #[test]
    fn pre_encode_gate_keyframe_and_lift_pass_immediately_without_waiting() {
        let gate = PreEncodeAdmissionGate::new();
        let relay_ns = 33_333_000u64;
        gate.set_min_interval_ns(relay_ns);

        // Admit frame at t = 100 ms; next regular slot is t = 133.333 ms.
        assert!(gate.admit_at_ns(100_000_000));
        assert!(!gate.admit_at_ns(110_000_000));

        // Recovery keyframe resets the gate so the very next frame at t = 112 ms passes immediately.
        gate.reset_for_keyframe();
        assert!(
            gate.admit_at_ns(112_000_000),
            "pending recovery keyframe must pass immediately without waiting 33 ms"
        );
        // Subsequent frames resume 30 fps pacing anchored to the recovery frame.
        assert!(!gate.admit_at_ns(128_000_000));
        assert!(gate.admit_at_ns(145_500_000));

        // Lifting the relay clamp immediately restores unclamped 60 fps pass-through.
        gate.set_min_interval_ns(0);
        assert!(gate.admit_at_ns(146_000_000));
        assert!(gate.admit_at_ns(162_666_667));
        assert!(gate.admit_at_ns(179_333_334));

        // DirectOnlyPause (`u64::MAX`) drops all raw frames (even after keyframe reset) until lifted.
        gate.set_min_interval_ns(u64::MAX);
        gate.reset_for_keyframe();
        assert!(!gate.admit_at_ns(200_000_000));
        assert!(!gate.admit_at_ns(300_000_000));
        gate.set_min_interval_ns(0);
        assert!(gate.admit_at_ns(301_000_000));
    }

    #[test]
    fn pre_encode_gate_dropped_frames_never_pollute_ingress_timestamp_history() {
        let ingress = PipeWireIngressState::new();
        let input_seq = Arc::new(AtomicU64::new(10));
        ingress.set_input_seq_source(Arc::clone(&input_seq));
        ingress.set_pre_encode_min_interval_ns(33_333_000);

        // 4 raw frames at 60 Hz (16.667 ms apart): frames 0 and 2 pass, frames 1 and 3 drop.
        assert!(ingress.on_raw_buffer(100_000, 1_000));
        input_seq.store(11, Ordering::Release);
        assert!(!ingress.on_raw_buffer(116_667, 2_000));
        input_seq.store(12, Ordering::Release);
        assert!(ingress.on_raw_buffer(133_334, 3_000));
        input_seq.store(13, Ordering::Release);
        assert!(!ingress.on_raw_buffer(150_000, 4_000));

        assert_eq!(ingress.capture_seq.load(Ordering::Relaxed), 2);
        assert_eq!(ingress.pre_encode_dropped_count(), 2);

        // Only the 2 admitted frames exist in the timestamp history, with contiguous capture_seq.
        let m1 = ingress
            .take_for_pts(1_000)
            .expect("admitted frame 1 in history");
        assert_eq!(m1.capture_seq, 1);
        assert_eq!(m1.capture_ts_us, 100_000);
        assert_eq!(m1.last_injected_input_seq, 10);

        let m2 = ingress
            .take_for_pts(3_000)
            .expect("admitted frame 2 in history");
        assert_eq!(m2.capture_seq, 2);
        assert_eq!(m2.capture_ts_us, 133_334);
        assert_eq!(m2.last_injected_input_seq, 12);

        // Dropped frames must NOT linger in the queue.
        assert!(ingress.take_for_pts(GST_CLOCK_TIME_NONE).is_none());
    }

    #[test]
    fn hold_gate_admits_one_then_drops_without_seq_gap() {
        let ingress = PipeWireIngressState::new_with_hold(true);

        // Buffer #1 passes (encodes initial IDR) and claims capture_seq == 1.
        assert!(ingress.on_raw_buffer(100_000, 1_000));
        assert_eq!(ingress.capture_seq.load(Ordering::Relaxed), 1);
        assert_eq!(ingress.hold_dropped_count(), 0);
        assert_eq!(ingress.pre_encode_dropped_count(), 0);

        // Buffers #2 and #3 drop while held without incrementing capture_seq or polluting history.
        assert!(!ingress.on_raw_buffer(116_667, 2_000));
        assert!(!ingress.on_raw_buffer(133_334, 3_000));
        assert_eq!(ingress.capture_seq.load(Ordering::Relaxed), 1);
        assert_eq!(ingress.hold_dropped_count(), 2);
        assert_eq!(ingress.pre_encode_dropped_count(), 0);

        // Releasing the hold gate admits the next buffer with contiguous capture_seq == 2.
        ingress.release_hold();
        assert!(ingress.on_raw_buffer(150_000, 4_000));
        assert_eq!(ingress.capture_seq.load(Ordering::Relaxed), 2);
        assert_eq!(ingress.hold_dropped_count(), 2);
        assert_eq!(ingress.pre_encode_dropped_count(), 0);

        let m1 = ingress
            .take_for_pts(1_000)
            .expect("held initial buffer #1 in history");
        assert_eq!(m1.capture_seq, 1);
        assert_eq!(m1.capture_ts_us, 100_000);

        let m2 = ingress
            .take_for_pts(4_000)
            .expect("post-release buffer #2 in history");
        assert_eq!(m2.capture_seq, 2);
        assert_eq!(m2.capture_ts_us, 150_000);

        assert!(ingress.take_for_pts(GST_CLOCK_TIME_NONE).is_none());
    }

    #[test]
    fn ingress_history_stays_bounded_when_the_encoder_skips_frames() {
        let q = PipeWireIngressState::new();
        for seq in 1..=1000 {
            q.record(seq, capture(seq));
        }
        assert_eq!(
            q.take_for_pts(1).unwrap().capture_seq,
            1001 - CAPTURE_HISTORY as u64
        );
        assert_eq!(q.take_for_pts(1000).unwrap().capture_seq, 1000);
        assert!(q.take_for_pts(GST_CLOCK_TIME_NONE).is_none());
    }

    #[test]
    fn reader_exit_is_terminal_but_an_idle_stream_can_resume() {
        let (tx, rx) = mpsc::sync_channel(ENCODED_BACKLOG);
        let ch = EncoderChannel::new(rx);
        assert!(receive_encoded(&ch, Duration::ZERO).is_none());
        assert!(try_receive_encoded(&ch).is_none());
        assert!(!ch.is_closed());
        tx.send(Err(MediaError::InvalidBitstream("bad sample".into())))
            .unwrap();
        drop(tx);
        assert!(matches!(
            receive_encoded(&ch, Duration::ZERO),
            Some(Err(MediaError::InvalidBitstream(_)))
        ));
        assert!(matches!(
            receive_encoded(&ch, Duration::ZERO),
            Some(Err(MediaError::Unavailable(_)))
        ));
        assert!(ch.is_closed());
        // Reported once so drain loops terminate cleanly; closed latch stays set.
        assert!(try_receive_encoded(&ch).is_none());
        assert!(receive_encoded(&ch, Duration::ZERO).is_none());
        assert!(ch.is_closed());
    }

    #[test]
    fn disconnected_empty_encoder_channel_reports_error_once_then_terminates_drain_loop() {
        let (tx, rx) = mpsc::sync_channel(ENCODED_BACKLOG);
        let ch = EncoderChannel::new(rx);
        drop(tx);

        assert!(matches!(
            try_receive_encoded(&ch),
            Some(Err(MediaError::Unavailable(_)))
        ));
        assert!(try_receive_encoded(&ch).is_none());
        assert!(ch.is_closed());

        // Verify a standard `while let Some(res)` drain loop terminates after the one-shot error.
        let (tx2, rx2) = mpsc::sync_channel(ENCODED_BACKLOG);
        let ch2 = EncoderChannel::new(rx2);
        drop(tx2);
        let mut iterations = 0usize;
        let mut saw_err = false;
        while let Some(res) = try_receive_encoded(&ch2) {
            iterations += 1;
            assert!(
                iterations <= 2,
                "drain loop must terminate after one-shot disconnect error"
            );
            assert!(matches!(res, Err(MediaError::Unavailable(_))));
            saw_err = true;
        }
        assert_eq!(iterations, 1);
        assert!(saw_err);
    }

    #[test]
    #[ignore = "requires Linux VA-API and the GStreamer test source"]
    fn live_encoder_backpressure_preserves_order_and_shutdown() {
        let cfg = EncoderConfig {
            width: 640,
            height: 360,
            fps: 60,
            target_bitrate_bps: 4_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Video,
            data_rate_limit_multiplier: None,
        };
        let enc = LinuxVaapiHevcEncoder::new(cfg, LinuxEncoderSource::TestPattern)
            .expect("live test source");
        let pull = || {
            enc.recv_timeout(Duration::from_secs(3))
                .expect("frame")
                .expect("encoded")
        };
        let first = pull();
        assert!(first.is_keyframe);
        assert!(enc.capture_seq_count() > 0);
        // Let the Rust handoff and appsink fill. An unbounded reader would
        // continue consuming 60 fps, while a leaky appsink would skip frame IDs.
        thread::sleep(Duration::from_millis(400));
        let stalled = enc.capture_seq_count();
        thread::sleep(Duration::from_millis(250));
        assert_eq!(
            enc.capture_seq_count(),
            stalled,
            "source must be backpressured"
        );
        for offset in 1..=12 {
            let frame = pull();
            assert_eq!(frame.capture_seq, first.capture_seq + offset);
            assert!(!frame.hvcc_payload.is_empty());
        }
        thread::sleep(Duration::from_millis(400));
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            drop(enc);
            tx.send(()).unwrap();
        });
        rx.recv_timeout(Duration::from_secs(3))
            .expect("full output must not block teardown");
    }

    #[test]
    fn appsrc_pads_nv12_rows_without_bleeding_into_the_next_row() {
        let mut dst = [255; 8];
        copy_nv12_rows(&mut dst, 4, &[1, 2, 3, 4], 2, 2);
        assert_eq!(dst, [1, 2, 0, 0, 3, 4, 0, 0]);
        copy_nv12_rows(&mut dst, 4, &[1, 2, 9, 3, 4], 3, 2);
        assert_eq!(dst, [1, 2, 0, 0, 3, 4, 0, 0]);
        copy_nv12_rows(&mut dst, 4, &[7; 8], 4, 4);
        assert_eq!(dst, [7; 8]);
    }

    #[test]
    fn linux_vaapi_encoder_supports_live_bitrate_change_and_force_keyframe() {
        if !Path::new("/dev/dri/renderD128").exists() {
            return;
        }
        let cfg = EncoderConfig {
            width: 1280,
            height: 720,
            fps: 60,
            target_bitrate_bps: 12_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: None,
        };
        let mut enc = match LinuxVaapiHevcEncoder::new(cfg, LinuxEncoderSource::AppSrcNv12) {
            Ok(e) => e,
            Err(_) => return,
        };
        let warm = enc
            .prewarm()
            .expect("prewarm succeeds")
            .expect("appsrc prewarm returns real VA IDR AU");
        assert!(warm.is_keyframe, "prewarm AU must be an IDR keyframe");
        assert!(
            warm.param_sets.as_ref().is_some_and(|p| !p.is_empty()),
            "prewarm AU must carry VPS/SPS/PPS"
        );

        let (card1, _) = generate_test_card_with_format(1280, 720, 1, PixelFormat::Nv12);
        let f1 = enc
            .encode_nv12(card1.planes(), 1, now_monotonic_us())
            .expect("encode frame 1");
        assert!(
            f1.is_keyframe,
            "frame 1 after prewarm must be an IDR keyframe"
        );

        // Dynamic ABR step down to 1_500 kbps and step back up to 16_000 kbps in PLAYING state.
        enc.set_bitrate_kbps(1_500)
            .expect("live bitrate step-down in PLAYING state");
        assert_eq!(enc.current_bitrate_kbps(), 1_500);
        let (card2, _) = generate_test_card_with_format(1280, 720, 2, PixelFormat::Nv12);
        let f2 = enc
            .encode_nv12(card2.planes(), 2, now_monotonic_us())
            .expect("encode frame 2 after bitrate step-down");
        assert!(!f2.hvcc_payload.is_empty());

        enc.set_bitrate_kbps(16_000)
            .expect("live bitrate step-up in PLAYING state");
        let accepted = enc.force_keyframe().expect("force_keyframe succeeds");
        assert!(
            accepted,
            "pipeline must accept upstream force-key-unit event"
        );
        let (card3, _) = generate_test_card_with_format(1280, 720, 3, PixelFormat::Nv12);
        let f3 = enc
            .encode_nv12(card3.planes(), 3, now_monotonic_us())
            .expect("encode frame 3 after force_keyframe");
        assert!(f3.is_keyframe, "forced recovery frame must be a keyframe");
        assert!(
            f3.param_sets.as_ref().is_some_and(|p| !p.is_empty()),
            "forced recovery frame must carry VPS/SPS/PPS"
        );
    }

    #[test]
    fn linux_vaapi_encoder_recovers_code_scroll_quality_after_750kbps_cut() {
        if !Path::new("/dev/dri/renderD128").exists() {
            return;
        }
        use crate::pattern::{CodeScrollHoldCard, nv12_to_rgba_bt709};

        let width = 1920u32;
        let height = 1080u32;
        let cfg = EncoderConfig {
            width,
            height,
            fps: 60,
            target_bitrate_bps: 10_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            data_rate_limit_multiplier: None,
        };
        let mut enc = match LinuxVaapiHevcEncoder::new(cfg, LinuxEncoderSource::AppSrcNv12) {
            Ok(e) => e,
            Err(_) => return,
        };
        let api = match GstApi::get() {
            Ok(a) => a,
            Err(_) => return,
        };
        let dec_pipe = match api.parse_launch(
            "appsrc name=dsrc is-live=true format=time do-timestamp=false \
             caps=video/x-h265,stream-format=byte-stream,alignment=au \
             ! h265parse ! vah265dec ! video/x-raw,format=NV12 \
             ! appsink name=dsink sync=false drop=false max-buffers=4",
        ) {
            Ok(p) => p,
            Err(_) => return,
        };
        // SAFETY: `dec_pipe` is a live `GstPipeline` just created by `parse_launch` with named `dsrc`/`dsink`.
        let dsrc = unsafe { api.bin_get_by_name(dec_pipe, "dsrc") }.expect("dsrc");
        // SAFETY: `dec_pipe` is a live `GstPipeline` containing `appsink name=dsink`.
        let dsink = unsafe { api.bin_get_by_name(dec_pipe, "dsink") }.expect("dsink");
        // SAFETY: Transition the freshly built test decoder pipeline to `PLAYING`.
        if unsafe { (api.gst_element_set_state)(dec_pipe, GST_STATE_PLAYING) }
            == GST_STATE_CHANGE_FAILURE
        {
            // SAFETY: Pipeline failed to start; release owned element refs once.
            unsafe {
                (api.gst_object_unref)(dsrc);
                (api.gst_object_unref)(dsink);
                (api.gst_object_unref)(dec_pipe);
            }
            return;
        }

        let decode_frame_rgba = |ef: &EncodedFrame, need_rgba: bool| -> Option<Vec<u8>> {
            let mut annex_b = Vec::with_capacity(ef.hvcc_payload.len() + 256);
            ef.to_annex_b_streaming(&mut annex_b, true, false)
                .expect("annex_b");
            // SAFETY: Allocates an owned `GstBuffer`, pushes it into live `dsrc`, pulls one decoded
            // NV12 sample from `dsink`, optionally maps it read-only, then unmaps and unrefs it.
            unsafe {
                let gbuf =
                    (api.gst_buffer_new_allocate)(ptr::null_mut(), annex_b.len(), ptr::null_mut());
                assert!(!gbuf.is_null());
                (api.gst_buffer_fill)(gbuf, 0, annex_b.as_ptr().cast(), annex_b.len());
                let hdr = &mut *gbuf.cast::<GstBufferHeader>();
                let pts = u64::from(ef.frame_id).saturating_mul(16_666_667);
                hdr.pts = pts;
                hdr.dts = pts;
                assert_eq!((api.gst_app_src_push_buffer)(dsrc, gbuf), GST_FLOW_OK);
                let sample = (api.gst_app_sink_try_pull_sample)(dsink, 3_000_000_000);
                assert!(!sample.is_null(), "decode timeout for f={}", ef.frame_id);
                let rgba = if need_rgba {
                    let buf = (api.gst_sample_get_buffer)(sample);
                    let vmeta = (api.gst_buffer_get_video_meta)(buf);
                    let (y_stride, uv_stride, uv_offset) =
                        if !vmeta.is_null() && (*vmeta).n_planes >= 2 {
                            (
                                (*vmeta).stride[0] as usize,
                                (*vmeta).stride[1] as usize,
                                (*vmeta).offset[1],
                            )
                        } else {
                            (width as usize, width as usize, (width * height) as usize)
                        };
                    let mut map: GstMapInfo = std::mem::zeroed();
                    assert_ne!((api.gst_buffer_map)(buf, &mut map, GST_MAP_READ), 0);
                    let data = std::slice::from_raw_parts(map.data, map.size);
                    let planes = Nv12PlanesRef {
                        width,
                        height,
                        pixel_format: PixelFormat::Nv12,
                        matrix: ColorMatrix::Bt709Video,
                        y_plane: &data[..uv_offset],
                        y_stride,
                        uv_plane: &data[uv_offset..],
                        uv_stride,
                    };
                    let out = nv12_to_rgba_bt709(planes);
                    (api.gst_buffer_unmap)(buf, &mut map);
                    Some(out)
                } else {
                    None
                };
                (api.gst_sample_unref)(sample);
                rgba
            }
        };

        let compute_psnr = |ref_rgba: &[u8], dec_rgba: &[u8]| -> (f64, f64) {
            let n = (width * height) as usize;
            let mut rgb_sq = 0.0f64;
            let mut y_sq = 0.0f64;
            for i in 0..n {
                let o = i * 4;
                let (rr, rg, rb) = (
                    ref_rgba[o] as f64,
                    ref_rgba[o + 1] as f64,
                    ref_rgba[o + 2] as f64,
                );
                let (dr, dg, db) = (
                    dec_rgba[o] as f64,
                    dec_rgba[o + 1] as f64,
                    dec_rgba[o + 2] as f64,
                );
                rgb_sq += (rr - dr).powi(2) + (rg - dg).powi(2) + (rb - db).powi(2);
                let ry = 0.2126 * rr + 0.7152 * rg + 0.0722 * rb;
                let dy = 0.2126 * dr + 0.7152 * dg + 0.0722 * db;
                y_sq += (ry - dy).powi(2);
            }
            let rgb_psnr = 10.0 * ((255.0 * 255.0) / (rgb_sq / (n * 3) as f64).max(1e-9)).log10();
            let y_psnr = 10.0 * ((255.0 * 255.0) / (y_sq / n as f64).max(1e-9)).log10();
            (rgb_psnr, y_psnr)
        };

        let mut card = CodeScrollHoldCard::new(width, height);
        let mut frame_id = 1u32;

        // Initial 10 Mbps encode + forced IDR on frame 5.
        assert!(!enc.has_pending_reconfig());
        for tick in 0..5u32 {
            if tick == 4 {
                enc.force_keyframe().expect("force_keyframe");
            }
            let (_, planes) = card.render_tick_nv12(tick);
            let _ = enc
                .encode_nv12(planes, frame_id, now_monotonic_us())
                .expect("encode init");
            frame_id += 1;
        }

        // Severe congestion cut to 750 kbps; no-op same-bitrate write must not arm reconfig.
        enc.set_bitrate_kbps(750).expect("cut to 750 kbps");
        assert!(enc.has_pending_reconfig());
        for tick in 5..15u32 {
            let (_, planes) = card.render_tick_nv12(tick);
            let _ = enc
                .encode_nv12(planes, frame_id, now_monotonic_us())
                .expect("encode 750k");
            assert!(!enc.has_pending_reconfig());
            frame_id += 1;
        }
        enc.set_bitrate_kbps(750).expect("no-op 750 kbps");
        assert!(
            !enc.has_pending_reconfig(),
            "unchanged bitrate must not arm a redundant VA-API reconfig"
        );

        // Step back up through coalesced rungs (3,024 -> 6,216 -> 10,000 kbps): without
        // resetting `cpb-size=0`, AMD VCN stalls recovery IDRs at ~49 KB (~17.8 dB RGB / ~18.3 dB luma).
        let mut tick = 15u32;
        for &(kbps, min_idr_bytes, min_rgb_db, min_y_db) in &[
            (3_024u32, 120_000usize, 23.0f64, 25.0f64),
            (6_216u32, 150_000usize, 25.5f64, 28.0f64),
            (10_000u32, 200_000usize, 27.5f64, 33.0f64),
        ] {
            enc.set_bitrate_kbps(kbps).expect("ramp bitrate");
            assert!(enc.has_pending_reconfig());
            let (cid, planes) = card.render_tick_nv12(tick);
            let idr = enc
                .encode_nv12(planes, frame_id, now_monotonic_us())
                .expect("encode recovery IDR");
            assert!(!enc.has_pending_reconfig());
            assert!(idr.is_keyframe, "reconfig at {kbps} kbps must emit IDR");
            let idr_bytes = idr.hvcc_payload.len();
            let idr_rgba = decode_frame_rgba(&idr, true).expect("idr rgba");
            let ref_rgba = card.render_content_rgba(cid);
            let (rgb_psnr, y_psnr) = compute_psnr(&ref_rgba, &idr_rgba);
            assert!(
                idr_bytes >= min_idr_bytes,
                "post-750k IDR at {kbps} kbps stayed collapsed: {idr_bytes} B < {min_idr_bytes} B"
            );
            assert!(
                rgb_psnr >= min_rgb_db && y_psnr >= min_y_db,
                "post-750k PSNR at {kbps} kbps regressed: rgb={rgb_psnr:.2}dB y={y_psnr:.2}dB"
            );
            frame_id += 1;
            tick += 1;

            // Advance 5 P-frames through the decoder so rate control and reference chain settle.
            for j in 0..5 {
                let (p_cid, p_planes) = card.render_tick_nv12(tick);
                let p_ef = enc
                    .encode_nv12(p_planes, frame_id, now_monotonic_us())
                    .expect("encode recovery P");
                let maybe_rgba = decode_frame_rgba(&p_ef, j == 4);
                if let Some(p_rgba) = maybe_rgba {
                    let p_ref = card.render_content_rgba(p_cid);
                    let (p_rgb, p_y) = compute_psnr(&p_ref, &p_rgba);
                    assert!(
                        p_rgb >= rgb_psnr && p_y >= y_psnr,
                        "P-frames at {kbps} kbps must converge upward: rgb={p_rgb:.2}<{rgb_psnr:.2} y={p_y:.2}<{y_psnr:.2}"
                    );
                }
                frame_id += 1;
                tick += 1;
            }
        }

        // SAFETY: End stream, transition live test decoder pipeline to `NULL`, and unref each owned element once.
        unsafe {
            let _ = (api.gst_app_src_end_of_stream)(dsrc);
            let _ = (api.gst_element_set_state)(dec_pipe, GST_STATE_NULL);
            (api.gst_object_unref)(dsrc);
            (api.gst_object_unref)(dsink);
            (api.gst_object_unref)(dec_pipe);
        }
    }

    #[test]
    fn pipewire_negotiation_caps_preserves_dmabuf_and_parses_in_gstreamer() {
        // Virtual monitors derive CRTC refresh from `max-framerate`: never emit `max-framerate=0/1`.
        assert_eq!(pipewire_negotiation_caps(60, true), None);
        let virtual_120 =
            pipewire_negotiation_caps(120, true).expect("120 fps virtual PipeWire caps");
        assert!(
            virtual_120
                .starts_with("video/x-raw(memory:DMABuf),framerate=0/1,max-framerate=120/1;"),
            "virtual 120 fps caps must prefer explicit DMABuf max-framerate=120/1: {virtual_120}"
        );
        assert!(
            !virtual_120.contains("max-framerate=0/1"),
            "virtual monitor caps must never request max-framerate=0/1: {virtual_120}"
        );
        assert!(virtual_120.ends_with(";video/x-raw"));

        // Physical monitors prefer variable-rate `max-framerate=0/1` on DMABuf (Mutter >= 50.5
        // MR !5278) with a DMABuf fallback for older Mutter 50.1 where maxFramerate starts at 1/1.
        let monitor_60 =
            pipewire_negotiation_caps(60, false).expect("60 fps monitor PipeWire caps");
        assert!(monitor_60.starts_with(
            "video/x-raw(memory:DMABuf),framerate=0/1,max-framerate=0/1;video/x-raw(memory:DMABuf);"
        ));
        assert!(monitor_60.ends_with(";video/x-raw"));

        let monitor_120 =
            pipewire_negotiation_caps(120, false).expect("120 fps monitor PipeWire caps");
        assert!(monitor_120.starts_with(
            "video/x-raw(memory:DMABuf),framerate=0/1,max-framerate=0/1;video/x-raw(memory:DMABuf),framerate=[0/1,120/1];"
        ));
        assert!(monitor_120.ends_with(";video/x-raw"));

        if !Path::new("/dev/dri/renderD128").exists() {
            return;
        }
        let Ok(api) = GstApi::get() else {
            return;
        };
        let Ok(probe_va) = api.parse_launch("vah265enc ! fakesink") else {
            return;
        };
        // SAFETY: `probe_va` is a freshly-parsed probe pipeline; unref immediately.
        unsafe { (api.gst_object_unref)(probe_va) };
        let vaenc_frag = VaHevcConfig::new(10_000).vah265enc_pipeline_fragment();
        for (label, caps, fps) in [
            ("monitor-60", &monitor_60, 60u32),
            ("monitor-120", &monitor_120, 120u32),
            ("virtual-120", &virtual_120, 120u32),
        ] {
            let desc = format!(
                "videotestsrc num-buffers=2 ! {caps} ! vapostproc qos=false \
                 ! video/x-raw(memory:VAMemory),format=NV12,width=640,height=360,colorimetry=bt709 \
                 ! queue name=va_vpp_decouple max-size-buffers=1 max-size-bytes=0 max-size-time=0 \
                 ! capssetter name=va_refine_tap join=true replace=false caps=\"video/x-raw(memory:VAMemory),framerate={fps}/1\" \
                 ! {vaenc_frag} \
                 ! h265parse config-interval=-1 ! video/x-h265,stream-format=byte-stream,alignment=au \
                 ! fakesink"
            );
            let pipeline = api.parse_launch(&desc).unwrap_or_else(|e| {
                panic!("{label} PipeWire DMABuf capsfilter pipeline must parse: {e}")
            });
            // SAFETY: `pipeline` is a valid freshly-parsed `GstPipeline`; unref once.
            unsafe { (api.gst_object_unref)(pipeline) };
        }
    }

    #[test]
    fn should_update_vaapi_cpb_raises_always_and_tightens_on_major_drops() {
        // Any upward move must update CPB so VA-API's `cpb >= max_bitrate / 2` floor holds.
        assert!(should_update_vaapi_cpb(1_000, 1_001));
        assert!(should_update_vaapi_cpb(
            vaapi_cpb_size_kb(750),
            vaapi_cpb_size_kb(3_024)
        ));
        assert!(should_update_vaapi_cpb(u32::MAX - 1, u32::MAX));

        // Unchanged or minor downward ripples (< 33.3%) skip redundant CPB reconfig.
        assert!(!should_update_vaapi_cpb(1_000, 1_000));
        assert!(!should_update_vaapi_cpb(1_000, 900));
        assert!(!should_update_vaapi_cpb(1_000, 667));
        assert!(!should_update_vaapi_cpb(
            vaapi_cpb_size_kb(20_000),
            vaapi_cpb_size_kb(15_000)
        ));
        assert!(!should_update_vaapi_cpb(u32::MAX, u32::MAX));

        // Major downward drops (>= 33.3%: desired * 3 <= current * 2) tighten VBV immediately.
        assert!(should_update_vaapi_cpb(1_000, 666));
        assert!(should_update_vaapi_cpb(3_000, 2_000));
        assert!(should_update_vaapi_cpb(
            vaapi_cpb_size_kb(10_000),
            vaapi_cpb_size_kb(750)
        ));
        assert!(should_update_vaapi_cpb(u32::MAX, u32::MAX / 2));
    }

    #[test]
    fn pre_encode_gate_slack_tolerates_60fps_jitter_and_rejects_120fps_double_trigger() {
        assert_eq!(pre_encode_pacing_slack_ns(33_333_000), 2_500_000);
        assert_eq!(pre_encode_pacing_slack_ns(16_666_667), 2_500_000);
        assert_eq!(pre_encode_pacing_slack_ns(15_000_000), 2_500_000);
        assert_eq!(pre_encode_pacing_slack_ns(14_999_999), 1_000_000);
        assert_eq!(pre_encode_pacing_slack_ns(8_333_333), 1_000_000);

        // 60 fps pacing: a 14.5 ms interval (2.17 ms early) after an anchor must be admitted
        // instead of halving cadence to 33.3 ms, while a true 13.5 ms early burst is dropped.
        let gate_60 = PreEncodeAdmissionGate::new();
        gate_60.set_min_interval_ns(16_666_667);
        assert!(gate_60.admit_at_ns(1_000_000_000));
        assert!(
            !gate_60.admit_at_ns(1_013_500_000),
            "13.5 ms interval (> 2.5 ms early) must still be dropped at 60 fps"
        );
        assert!(
            gate_60.admit_at_ns(1_014_500_000),
            "14.5 ms jitter interval (within 2.5 ms slack) must be admitted at 60 fps"
        );
        // Late 19 ms frame followed by 14.5 ms catch-up frame also maintains full 60 Hz cadence.
        assert!(gate_60.admit_at_ns(1_033_500_000));
        assert!(gate_60.admit_at_ns(1_048_000_000));
        assert_eq!(gate_60.dropped_count(), 1);

        // 120 fps ceiling (8.33 ms): keeps 1.0 ms slack so double-triggers (< 7.33 ms) drop.
        let gate_120 = PreEncodeAdmissionGate::new();
        gate_120.set_min_interval_ns(8_333_333);
        assert!(gate_120.admit_at_ns(1_000_000_000));
        assert!(
            !gate_120.admit_at_ns(1_007_000_000),
            "7.0 ms double-trigger (< 7.33 ms) must be rejected at 120 fps"
        );
        assert!(
            gate_120.admit_at_ns(1_007_500_000),
            "7.5 ms interval (within 1.0 ms slack) must be admitted at 120 fps"
        );
        assert_eq!(gate_120.dropped_count(), 1);
    }

    #[test]
    fn va_hevc_config_matches_production_defaults_and_emits_num_slices() {
        let default = VaHevcConfig::new(20_000);
        assert_eq!(
            default.vah265enc_pipeline_fragment(),
            format!(
                "vah265enc name=vaenc b-frames=0 target-usage=6 rate-control=vbr \
                 target-percentage=90 min-qp=15 bitrate=20000 cpb-size={} key-int-max=1024 \
                 ref-frames=1 aud=true",
                vaapi_cpb_size_kb(20_000),
            )
        );
        let sliced = VaHevcConfig {
            min_qp: 12,
            ref_frames: 2,
            num_slices: 4,
            ..default
        };
        assert_eq!(
            sliced.vah265enc_pipeline_fragment(),
            format!(
                "vah265enc name=vaenc b-frames=0 target-usage=6 rate-control=vbr \
                 target-percentage=90 min-qp=12 bitrate=20000 cpb-size={} key-int-max=1024 \
                 ref-frames=2 aud=true num-slices=4",
                vaapi_cpb_size_kb(20_000),
            )
        );
    }

    /// Generate a high-contrast 1920x1080 BT.709 video-range NV12 desktop UI/text frame with
    /// 1 px grid lines, pseudo-glyph blocks, smooth gradients, and scrolling motion.
    fn fill_desktop_ui_nv12(
        buf: &mut crate::types::Nv12Buffer,
        width: usize,
        height: usize,
        frame_idx: usize,
    ) {
        let scroll_y = frame_idx * 4;
        let scroll_x = frame_idx * 6;
        let y_plane = &mut buf.y_plane;
        let uv_plane = &mut buf.uv_plane;

        for y in 0..height {
            let row = &mut y_plane[y * width..(y + 1) * width];
            let sy = y + scroll_y;
            if y < height / 3 {
                // Dark terminal/editor pane with sharp 1 px grid lines and light glyph-like blocks.
                for (x, px) in row.iter_mut().enumerate() {
                    let sx = x + scroll_x;
                    if x.is_multiple_of(128) || sy.is_multiple_of(64) {
                        *px = 86;
                    } else {
                        let cell_x = sx % 8;
                        let cell_y = sy % 14;
                        let glyph_id = ((sx / 8).wrapping_mul(31) ^ (sy / 14).wrapping_mul(17)) & 7;
                        let ink = (1..=5).contains(&cell_x)
                            && (2..=9).contains(&cell_y)
                            && (((cell_x + cell_y * 3 + glyph_id) & 1) == 0);
                        *px = if ink { 226 } else { 26 };
                    }
                }
            } else if y < (height * 2) / 3 {
                // Light document pane with crisp dark glyph-like text and 1 px table borders.
                for (x, px) in row.iter_mut().enumerate() {
                    let sx = x + scroll_x / 2;
                    if sx.is_multiple_of(96) || sy.is_multiple_of(48) {
                        *px = 148;
                    } else {
                        let cell_x = sx % 7;
                        let cell_y = sy % 12;
                        let col = sx / 7;
                        let line = sy / 12;
                        let active_word = ((col + line * 5) % 11) < 8;
                        let ink = active_word
                            && (1..=4).contains(&cell_x)
                            && (2..=8).contains(&cell_y)
                            && !(cell_x * 5 + cell_y + col).is_multiple_of(3);
                        *px = if ink { 22 } else { 228 };
                    }
                }
            } else {
                // Smooth luma gradient + crisp 1 px vertical reference bars to expose banding & ringing.
                for (x, px) in row.iter_mut().enumerate() {
                    let sx = x + scroll_x;
                    if sx.is_multiple_of(16) || y.is_multiple_of(32) {
                        *px = if (sx / 16).is_multiple_of(2) { 235 } else { 16 };
                    } else {
                        let grad = 16 + ((sx % width) * 219) / width;
                        *px = grad as u8;
                    }
                }
            }
        }

        let uv_h = height / 2;
        for cy in 0..uv_h {
            let row = &mut uv_plane[cy * width..(cy + 1) * width];
            let sy = cy * 2;
            for cx in 0..(width / 2) {
                let sx = cx * 2 + scroll_x;
                let (u, v) = if sy < height / 3 {
                    if cx < 16 { (176, 108) } else { (128, 128) }
                } else if sy < (height * 2) / 3 {
                    (126, 130)
                } else {
                    let u = 96 + ((sx % width) * 64) / width;
                    let v = 160 - ((sx % width) * 64) / width;
                    (u as u8, v as u8)
                };
                row[cx * 2] = u;
                row[cx * 2 + 1] = v;
            }
        }
    }

    fn luma_psnr_db(src_y: &[u8], dec_y: &[u8]) -> f64 {
        assert_eq!(src_y.len(), dec_y.len());
        let sse: u64 = src_y
            .iter()
            .zip(dec_y.iter())
            .map(|(&a, &b)| {
                let d = i32::from(a) - i32::from(b);
                (d * d) as u64
            })
            .sum();
        if sse == 0 {
            return f64::INFINITY;
        }
        let mse = sse as f64 / src_y.len() as f64;
        10.0 * ((255.0_f64 * 255.0_f64) / mse).log10()
    }

    fn percentile_ms(samples: &[f64], pct: f64) -> f64 {
        if samples.is_empty() {
            return 0.0;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(f64::total_cmp);
        let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    fn decode_luma_via_ffmpeg(
        annex_b: Vec<u8>,
        width: usize,
        height: usize,
        frames: usize,
    ) -> Option<Vec<u8>> {
        use std::io::{Read, Write};
        use std::process::{Command, Stdio};

        let y_len = width * height;
        let frame_bytes = y_len + y_len / 2;
        let expected_bytes = frames * frame_bytes;
        let mut child = Command::new("ffmpeg")
            .args([
                "-loglevel",
                "error",
                "-f",
                "hevc",
                "-i",
                "-",
                "-f",
                "rawvideo",
                "-pix_fmt",
                "nv12",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;

        let mut stdin = child.stdin.take()?;
        let writer = thread::spawn(move || {
            let _ = stdin.write_all(&annex_b);
        });
        let mut decoded = Vec::with_capacity(expected_bytes);
        let read_res = child.stdout.take()?.read_to_end(&mut decoded);
        let _ = writer.join();
        let status = child.wait().ok()?;
        if !status.success() || read_res.is_err() || decoded.len() != expected_bytes {
            return None;
        }
        let mut luma = Vec::with_capacity(frames * y_len);
        for i in 0..frames {
            let start = i * frame_bytes;
            luma.extend_from_slice(&decoded[start..start + y_len]);
        }
        Some(luma)
    }

    #[test]
    #[ignore = "real-hardware AMD/Intel VA-API vah265enc A/B micro-benchmark"]
    fn vah265enc_hardware_ab_bench() {
        const WIDTH: u32 = 1920;
        const HEIGHT: u32 = 1080;
        const FPS: u32 = 60;
        const FRAMES: usize = 30;

        assert!(
            Path::new("/dev/dri/renderD128").exists(),
            "/dev/dri/renderD128 missing"
        );

        let w = WIDTH as usize;
        let h = HEIGHT as usize;
        let y_len = w * h;
        let mut frames = Vec::with_capacity(FRAMES);
        for idx in 0..FRAMES {
            let mut buf =
                crate::types::Nv12Buffer::new(WIDTH, HEIGHT, crate::types::ColorMatrix::Bt709Video);
            fill_desktop_ui_nv12(&mut buf, w, h, idx);
            frames.push(buf);
        }

        let variants: [(&str, u32, u32, u32, u32); 5] = [
            ("baseline", 6, 18, 1, 1),
            ("min-qp=15", 6, 15, 1, 1),
            ("min-qp=12", 6, 12, 1, 1),
            ("ref-frames=2", 6, 18, 2, 1),
            ("num-slices=4", 6, 18, 1, 4),
        ];

        println!(
            "| Bitrate | Variant | IDR (B) | Mean P (B) | IDR (ms) | P50 (ms) | P95 (ms) | IDR PSNR (dB) | Mean P PSNR (dB) |"
        );
        println!("|---:|---|---:|---:|---:|---:|---:|---:|---:|");

        for bitrate_kbps in [20_000u32, 35_000u32] {
            for (label, tu, min_qp, ref_frames, num_slices) in variants {
                let enc_cfg = EncoderConfig {
                    width: WIDTH,
                    height: HEIGHT,
                    fps: FPS,
                    target_bitrate_bps: bitrate_kbps * 1_000,
                    codec: crate::types::VideoCodec::Hevc,
                    pixel_format: crate::types::PixelFormat::Nv12,
                    matrix: crate::types::ColorMatrix::Bt709Video,
                    data_rate_limit_multiplier: None,
                };
                let va_cfg = VaHevcConfig {
                    target_usage: tu,
                    min_qp,
                    ref_frames,
                    num_slices,
                    ..VaHevcConfig::new(bitrate_kbps)
                };
                let mut enc = LinuxVaapiHevcEncoder::new_with_va_config(
                    enc_cfg,
                    LinuxEncoderSource::AppSrcNv12,
                    false,
                    false,
                    va_cfg,
                )
                .unwrap_or_else(|e| panic!("init {bitrate_kbps} kbps {label}: {e}"));

                let mut annex_b_stream = Vec::new();
                let mut tmp_au = Vec::new();
                let mut idr_bytes = 0usize;
                let mut idr_ms = 0.0_f64;
                let mut p_bytes = Vec::with_capacity(FRAMES - 1);
                let mut p_latencies_ms = Vec::with_capacity(FRAMES - 1);

                for (idx, frame) in frames.iter().enumerate() {
                    let t0 = std::time::Instant::now();
                    let ef = enc
                        .encode_nv12(frame.planes(), (idx + 1) as u32, now_monotonic_us())
                        .unwrap_or_else(|e| {
                            panic!("encode frame {idx} {bitrate_kbps} kbps {label}: {e}")
                        });
                    let dt_ms = t0.elapsed().as_secs_f64() * 1_000.0;
                    let wire_bytes = ef.hvcc_payload.len();
                    if idx == 0 {
                        idr_bytes = wire_bytes;
                        idr_ms = dt_ms;
                    } else {
                        p_bytes.push(wire_bytes);
                        p_latencies_ms.push(dt_ms);
                    }
                    ef.to_annex_b_streaming(&mut tmp_au, idx == 0, true)
                        .expect("to_annex_b_streaming");
                    annex_b_stream.extend_from_slice(&tmp_au);
                }
                drop(enc);

                let mean_p_bytes =
                    p_bytes.iter().copied().sum::<usize>() as f64 / p_bytes.len() as f64;
                let p50_ms = percentile_ms(&p_latencies_ms, 0.50);
                let p95_ms = percentile_ms(&p_latencies_ms, 0.95);

                let (idr_psnr_str, mean_p_psnr_str) =
                    match decode_luma_via_ffmpeg(annex_b_stream, w, h, FRAMES) {
                        Some(decoded) => {
                            let idr_psnr = luma_psnr_db(&frames[0].y_plane, &decoded[..y_len]);
                            let p_psnr_sum: f64 = (1..FRAMES)
                                .map(|i| {
                                    luma_psnr_db(
                                        &frames[i].y_plane,
                                        &decoded[i * y_len..(i + 1) * y_len],
                                    )
                                })
                                .sum();
                            let mean_p_psnr = p_psnr_sum / ((FRAMES - 1) as f64);
                            (format!("{idr_psnr:.2}"), format!("{mean_p_psnr:.2}"))
                        }
                        None => ("n/a".to_owned(), "n/a".to_owned()),
                    };

                println!(
                    "| {} Mbps | {label} | {idr_bytes} | {mean_p_bytes:.0} | {idr_ms:.2} | {p50_ms:.2} | {p95_ms:.2} | {idr_psnr_str} | {mean_p_psnr_str} |",
                    bitrate_kbps / 1_000,
                );
            }
        }
    }

    #[test]
    fn linux_vaapi_p010_gradient_roundtrip_and_live_quality_preset() {
        use crate::linux::LinuxVaapiHevcDecoder;
        use crate::types::Nv12Buffer;
        use plugged_in_protocol::QualityPreset;

        if !Path::new("/dev/dri/renderD128").exists() {
            return;
        }
        let width = 640u32;
        let height = 360u32;
        let cfg = EncoderConfig {
            width,
            height,
            fps: 60,
            target_bitrate_bps: 16_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::P010,
            matrix: ColorMatrix::Bt709Video,
            data_rate_limit_multiplier: None,
        };
        let mut enc = match LinuxVaapiHevcEncoder::new(cfg, LinuxEncoderSource::AppSrcNv12) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("[skip] VA-API P010 encoder unavailable: {e}");
                return;
            }
        };

        // Live PLAYING-safe `target-usage` preset switching must never fail or require reconfig.
        enc.set_quality_preset(QualityPreset::CrispText)
            .expect("set CrispText target-usage=4");
        enc.set_quality_preset(QualityPreset::LowLatencyMotion)
            .expect("set LowLatencyMotion target-usage=7");
        enc.set_quality_preset(QualityPreset::Auto)
            .expect("restore Auto target-usage=6");

        // Verify plane validation rejects mismatched pixel formats before copying.
        let wrong_fmt = Nv12Buffer::new(width, height, ColorMatrix::Bt709Video);
        assert!(
            enc.encode_nv12(wrong_fmt.planes(), 1, now_monotonic_us())
                .is_err(),
            "P010 encoder must reject NV12 plane buffer"
        );

        // Smooth 10-bit horizontal luma ramp (BT.709 video range 10-bit: 64..=940, MSB-aligned << 6)
        // with neutral 10-bit chroma (512 << 6 = 0x8000).
        let mut ramp =
            Nv12Buffer::with_format(width, height, PixelFormat::P010, ColorMatrix::Bt709Video);
        for y in 0..height as usize {
            let row_off = y * ramp.y_stride;
            for x in 0..width as usize {
                let code10 = (64 + (x * (940 - 64)) / (width as usize - 1)) as u16;
                let sample = (code10 << 6).to_ne_bytes();
                ramp.y_plane[row_off + x * 2..row_off + x * 2 + 2].copy_from_slice(&sample);
            }
        }

        let mut dec = LinuxVaapiHevcDecoder::new(width, height, ColorMatrix::Bt709Video)
            .expect("create Linux VA-API HEVC decoder");
        let mut saw_p010 = false;
        let mut saw_keyframe = false;
        for frame_id in 1..=3u32 {
            let ef = enc
                .encode_nv12(ramp.planes(), frame_id, now_monotonic_us())
                .expect("encode P010 gradient frame");
            if frame_id == 1 {
                assert!(ef.is_keyframe, "frame 1 must be IDR");
                saw_keyframe = true;
            }
            dec.submit(&ef, now_monotonic_us())
                .expect("submit Main10 AU to vah265dec");
            if let Some(Ok(decoded)) = dec.recv_timeout(Duration::from_millis(500))
                && decoded.frame.pixel_format == PixelFormat::P010
            {
                saw_p010 = true;
            }
        }
        dec.finish_input();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !saw_p010 && std::time::Instant::now() < deadline {
            match dec.recv_timeout(Duration::from_millis(100)) {
                Some(Ok(decoded)) => {
                    if decoded.frame.pixel_format == PixelFormat::P010 {
                        saw_p010 = true;
                    }
                }
                Some(Err(e)) => panic!("unexpected VA-API decode error: {e}"),
                None => break,
            }
        }
        assert!(saw_keyframe);
        assert!(
            saw_p010,
            "decoded VA-API DMA-BUF frame must propagate PixelFormat::P010"
        );
    }

    #[test]
    fn min_strided_plane_len_allows_exact_final_row_without_trailing_padding() {
        // 4 rows, row_bytes=10, padded stride=16: exact valid buffer ends at 3*16 + 10 = 58.
        let min = min_strided_plane_len(4, 16, 10).expect("valid padded plane geometry");
        assert_eq!(min, 58);

        // Tightly packed buffer: 3*10 + 10 = 40.
        assert_eq!(min_strided_plane_len(4, 10, 10), Some(40));

        // 1-byte shorter check rejects 57 bytes while accepting 58 bytes.
        let exact = [0u8; 58];
        let short = [0u8; 57];
        assert!(exact.len() >= min);
        assert!(short.len() < min);

        // Degenerate dimensions and stride < row_bytes are rejected.
        assert_eq!(min_strided_plane_len(0, 16, 10), None);
        assert_eq!(min_strided_plane_len(4, 9, 10), None);
        assert_eq!(min_strided_plane_len(usize::MAX, 2, 2), None);
    }

    #[test]
    fn live_pipeline_trigger_pipewire_refine_emits_second_p_frame() {
        if !Path::new("/dev/dri/renderD128").exists() {
            return;
        }
        let cfg = EncoderConfig {
            width: 640,
            height: 360,
            fps: 60,
            target_bitrate_bps: 8_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Video,
            data_rate_limit_multiplier: None,
        };
        // Hold after frame #1 so the ONLY way a second encoded frame can arrive is via
        // `trigger_pipewire_refine()` re-injecting the retained `VAMemory` buffer.
        let mut enc = match LinuxVaapiHevcEncoder::new_inner(
            cfg,
            LinuxEncoderSource::TestPattern,
            true,
            false,
        ) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("[skip] VA-API live_pipeline unavailable: {e}");
                return;
            }
        };
        let first = enc
            .recv_timeout_with_kind(Duration::from_secs(3))
            .expect("first live frame arrives")
            .expect("first live frame encodes cleanly");
        assert!(first.frame.is_keyframe, "first frame must be an IDR");
        assert_eq!(first.kind, EncodedFrameKind::Content);
        assert!(
            enc.recv_timeout(Duration::from_millis(80)).is_none(),
            "hold_after_first must stop subsequent live frames"
        );
        assert!(
            enc.trigger_pipewire_refine()
                .expect("trigger_pipewire_refine"),
            "retained VAMemory buffer must be available after frame #1"
        );
        let refine = enc
            .recv_timeout_with_kind(Duration::from_secs(3))
            .expect("refined frame arrives")
            .expect("refined frame encodes cleanly");
        assert!(
            !refine.frame.is_keyframe,
            "refined frame re-injected into vah265enc:sink must be a P-frame"
        );
        assert_eq!(
            refine.kind,
            EncodedFrameKind::StaticRefine,
            "refined frame must carry StaticRefine provenance"
        );
        assert_eq!(
            refine.frame.capture_seq, first.frame.capture_seq,
            "refined frame must preserve the last admitted capture_seq without regressing"
        );
    }

    #[test]
    fn pipewire_ingress_separates_refine_meta_from_real_pending_and_tags_keepalives() {
        let ingress = PipeWireIngressState::new();
        let input_seq = Arc::new(AtomicU64::new(42));
        ingress.set_input_seq_source(Arc::clone(&input_seq));

        // Frame #1 (A) arrives with distinct GstMemory pointer 0x1000 -> Content.
        assert!(ingress.on_raw_buffer_with_mem0(100_000, 10_000, 0x1000));
        // A passes `va_refine_tap:src` and snapshots its paired metadata while still in `pending`.
        let retained_a_meta = ingress
            .peek_for_pts(10_000)
            .expect("tap snapshots A metadata");
        assert_eq!(retained_a_meta.capture_seq, 1);
        assert_eq!(retained_a_meta.last_injected_input_seq, 42);

        // A 1 s PipeWire keepalive reuses the exact same GstMemory pointer 0x1000 -> Keepalive.
        assert!(ingress.on_raw_buffer_with_mem0(1_100_000, 20_000, 0x1000));
        // Newer capture B arrives upstream (new GstMemory 0x2000, newer input_seq 99) BEFORE
        // the tap reinjects A.
        input_seq.store(99, Ordering::Release);
        assert!(ingress.on_raw_buffer_with_mem0(1_116_667, 30_000, 0x2000));

        // Reinjecting A must carry A's snapshotted capture_seq (1) and input_seq (42), NOT B's
        // (3 / 99), and must NOT consume any entry from `pending`.
        let refine_pts = ingress.record_refine_for_meta(retained_a_meta, 1_250_000);
        assert!(refine_pts >= REFINE_PTS_BASE);
        assert!(refine_pts < GST_CLOCK_TIME_NONE);

        let r = ingress
            .take_refine_for_pts(refine_pts, 1_250_500)
            .expect("refine meta");
        assert_eq!(r.kind, EncodedFrameKind::StaticRefine);
        assert_eq!(r.capture_seq, 1);
        assert_eq!(r.capture_ts_us, 1_250_000);
        assert_eq!(r.source_pts_us, 100_000);
        assert_eq!(r.last_injected_input_seq, 42);

        // All three real PipeWire entries (A, keepalive, B) must remain intact in `pending`.
        let m1 = ingress.take_for_pts(10_000).expect("frame A");
        assert_eq!(m1.capture_seq, 1);
        assert_eq!(m1.kind, EncodedFrameKind::Content);
        assert_eq!(m1.last_injected_input_seq, 42);
        let m2 = ingress.take_for_pts(20_000).expect("keepalive");
        assert_eq!(m2.capture_seq, 2);
        assert_eq!(m2.kind, EncodedFrameKind::Keepalive);
        let m3 = ingress.take_for_pts(30_000).expect("frame B still pending");
        assert_eq!(m3.capture_seq, 3);
        assert_eq!(m3.kind, EncodedFrameKind::Content);
        assert_eq!(m3.last_injected_input_seq, 99);

        // Cancelled refine leaves no orphan entry.
        let cancelled_pts = ingress.record_refine_for_meta(retained_a_meta, 1_300_000);
        ingress.cancel_refine(cancelled_pts);
        assert!(ingress.refine_pending.lock().unwrap().is_empty());
    }

    #[test]
    fn r43_m12_pipewire_static_tile_tap_captures_rgba_and_tears_down_cleanly() {
        if !Path::new("/dev/dri/renderD128").exists() {
            return;
        }
        let cfg = EncoderConfig {
            width: 640,
            height: 360,
            fps: 60,
            target_bitrate_bps: 8_000_000,
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Video,
            data_rate_limit_multiplier: None,
        };
        let mut enc = match LinuxVaapiHevcEncoder::new_inner(
            cfg,
            LinuxEncoderSource::TestPattern,
            true,
            false,
        ) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("[skip] VA-API live_pipeline unavailable: {e}");
                return;
            }
        };
        let first = enc
            .recv_timeout_with_kind(Duration::from_secs(3))
            .expect("first live frame arrives")
            .expect("first live frame encodes cleanly");
        assert!(first.frame.is_keyframe, "first frame must be an IDR");

        let mut rgba = Vec::new();
        let mut captured = None;
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while captured.is_none() && std::time::Instant::now() < deadline {
            captured = enc.capture_settled_rgba(&mut rgba);
            if captured.is_none() {
                thread::sleep(Duration::from_millis(5));
            }
        }
        assert_eq!(captured, Some((640, 360)));
        assert_eq!(rgba.len(), 640 * 360 * 4);
        assert!(
            rgba.iter().any(|&b| b != 0),
            "captured RGBA frame must contain non-zero pixel data"
        );

        let mut rgba2 = Vec::new();
        assert_eq!(enc.capture_settled_rgba(&mut rgba2), Some((640, 360)));
        assert_eq!(rgba2, rgba);

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            drop(enc);
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(5))
            .expect("encoder with PipeWireStaticTileTap must tear down cleanly");
    }
}
