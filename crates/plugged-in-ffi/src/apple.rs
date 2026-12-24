//! Clean-room Apple iPadOS/iOS C FFI bridge for `CAMetalLayer` / `IOSurface` zero-copy video
//! presentation and `plugged-in-session` (legacy unpinned + Seat v2 mutually-pinned) viewer
//! lifecycle management.

use std::ffi::{CStr, CString, c_char, c_void};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use plugged_in_core::{
    MAX_TOUCH_FINGERS, TouchFramePoint, TouchGestureEngine, TouchMode, TouchPhase, TouchPoint,
    ViewportDisplayGeometry, ViewportInsets, empty_gesture_event_buf, empty_viewport_event_buf,
};
use plugged_in_media::apple::{AppleAvcEncoder, ca_media_time_to_monotonic_us};
use plugged_in_media::camera::CameraEncodeConfig;
use plugged_in_media::{
    DecoderFactory, EncodedFrame, FrameBacking, NativeDecoderFactory, ReceiverVideoCapability,
    VideoFrame, now_monotonic_us,
};
use plugged_in_protocol::{
    DisplayGeometryData, PortalRect, ScreenDialDirection, ViewerSessionGrant,
};
use plugged_in_session::camera::AppleAvcCameraEncoder;
use plugged_in_session::telemetry::TraceRole;
use plugged_in_session::{
    CursorUpdate, DecodedStaticTile, FramePresentation, PeerDirectory, PinnedViewerConfig,
    PinnedViewerTransport, PortalReceiverSink, PortalStateNotify, ScreenShareHandle,
    ScreenShareHost, SessionConfig, SessionLinkStatus, SessionStats, SessionTransportKind,
    StaticPeerDirectory, StaticTileReceiverSink, TelemetryHub, audio, camera,
    spawn_pinned_viewer_with_camera,
};

use crate::viewport::{
    PluggedInTouchFramePoint, PluggedInViewportState, ViewportHandle, decode_touch_mode,
    decode_touch_phase,
};
use crate::{
    CAMERA_FACING_FRONT, CAMERA_STATE_UNAVAILABLE, CursorSnapshot, MIC_STATE_UNAVAILABLE,
    MobileCameraRuntime, MobileSessionMetaContext, PinnedReadyPayload, ProbeStatsSnapshot,
    QUALITY_PRESET_AUTO, SOUND_STATE_OUTPUT_FAILED, SOUND_STATE_UNAVAILABLE,
    TOUCH_ACTION_POINTER_DOWN, TOUCH_ACTION_POINTER_UP, TOUCH_MODE_TRACKPAD, ViewerSessionBackend,
    camera_state_str, derive_mic_state, link_status_str, make_key_event, make_mouse_button_event,
    make_pointer_move_event, make_scroll_continuous_event, mic_state_str, quality_preset_code,
    quality_preset_from_code, quality_preset_str, sound_state_code, sound_state_str,
    stamp_event_seq_and_time, validate_camera_nv12_ffi,
};

/// C callback invoked from the session decode thread whenever a new hardware-decoded video frame
/// is ready for zero-copy Metal presentation.
///
/// Ownership contract: `iosurface_retained` carries a `+1` CoreFoundation retain count from
/// `CFRetain(CVPixelBufferGetIOSurface(...))`. The receiver MUST balance it with `CFRelease`
/// (e.g. Swift `Unmanaged<IOSurfaceRef>.fromOpaque(ptr).takeRetainedValue()`).
pub type IosFrameCallback = extern "C" fn(
    ctx: *mut c_void,
    frame_id: u32,
    width: u32,
    height: u32,
    iosurface_retained: *mut c_void,
);

/// C callback variant of [`IosFrameCallback`] carrying the active primary `stream_gen` so the
/// Metal renderer can fence lossless `MAGIC_RTIL` static tile patches by `(frame_id, stream_gen)`.
///
/// Ownership contract matches [`IosFrameCallback`]: `iosurface_retained` carries a `+1`
/// CoreFoundation retain count that the receiver MUST balance with `CFRelease`.
pub type IosFrameWithGenCallback = extern "C" fn(
    ctx: *mut c_void,
    frame_id: u32,
    stream_gen: u32,
    width: u32,
    height: u32,
    iosurface_retained: *mut c_void,
);

/// C callback invoked from the `VO` control leg whenever a separated `PICR` cursor update arrives.
/// Respects `CursorOwner::picr_renders_overlay()`: `visible` is `0` when the cursor is embedded
/// in video or hidden.
pub type IosCursorCallback = extern "C" fn(
    ctx: *mut c_void,
    visible: u8,
    norm_x: f32,
    norm_y: f32,
    shape_kind: u16,
    hotspot_x: f32,
    hotspot_y: f32,
    scale: f32,
);

/// C callback invoked from the `VO` control leg whenever explicit display geometry arrives.
pub type IosDisplayGeometryCallback = extern "C" fn(
    ctx: *mut c_void,
    display_id: u32,
    generation: u32,
    logical_w: u32,
    logical_h: u32,
    scale_milli: u32,
    encoded_w: u32,
    encoded_h: u32,
);

/// C callback invoked from the `VO` control leg whenever a validated `MAGIC_PRCT` portal layout
/// update arrives. Returns non-zero (`1`) iff a live handler accepted the update.
pub type IosPortalRectCallback = extern "C" fn(
    ctx: *mut c_void,
    stream_id: u8,
    norm_x: f32,
    norm_y: f32,
    norm_w: f32,
    norm_h: f32,
    z_order: i32,
    visible: u8,
    generation: u32,
) -> i32;

/// C callback invoked from the `VI` media leg whenever a 1st-generation portal HEVC access unit
/// completes reassembly (`MAGIC_PVID`).
///
/// Buffer pointers are borrowed strictly for the duration of the callback; callers must copy any
/// bytes retained past return. Non-keyframes pass null pointers and `0` lengths for parameter sets.
#[allow(clippy::too_many_arguments)]
pub type IosPortalFrameCallback = extern "C" fn(
    ctx: *mut c_void,
    stream_id: u8,
    frame_id: u32,
    width: u32,
    height: u32,
    is_keyframe: u8,
    vps_ptr: *const u8,
    vps_len: usize,
    sps_ptr: *const u8,
    sps_len: usize,
    pps_ptr: *const u8,
    pps_len: usize,
    hvcc_ptr: *const u8,
    hvcc_len: usize,
);

/// C callback invoked from the `VI` bulk lane whenever a validated lossless RGBA `MAGIC_RTIL`
/// dirty tile finishes decoding.
///
/// `rgba_ptr` is borrowed strictly for the duration of the callback; callers must copy any bytes
/// retained past return.
pub type IosStaticTileCallback = extern "C" fn(
    ctx: *mut c_void,
    frame_id: u32,
    stream_gen: u32,
    tile_x: u16,
    tile_y: u16,
    tile_w: u16,
    tile_h: u16,
    rgba_ptr: *const u8,
    rgba_len: usize,
);

/// Opaque callback context pointer passed by Swift/C caller.
#[derive(Clone, Copy)]
struct SendCtx(*mut c_void);

// SAFETY: The caller of `plugged_in_ios_start_viewer` / `plugged_in_ios_start_pinned_viewer`
// guarantees `cb_ctx` is safe to pass to callbacks from background threads and remains valid
// until `plugged_in_ios_stop_viewer` returns.
unsafe impl Send for SendCtx {}
// SAFETY: `cb_ctx` is only forwarded as an opaque pointer to thread-safe callbacks.
unsafe impl Sync for SendCtx {}

/// Synchronised callback lifetime gate preventing native C callbacks from running concurrently
/// with or after `disable_and_drain()` returns, so callers (e.g. Swift `Unmanaged.release()`)
/// can safely reclaim `cb_ctx` immediately after stop or callback replacement.
struct CallbackGate {
    active: RwLock<bool>,
}

impl CallbackGate {
    fn new(active: bool) -> Self {
        Self {
            active: RwLock::new(active),
        }
    }

    fn with_active<F: FnOnce()>(&self, f: F) {
        let guard = self.active.read().unwrap_or_else(|err| err.into_inner());
        if *guard {
            f();
        }
    }

    fn disable_and_drain(&self) {
        let mut guard = self.active.write().unwrap_or_else(|err| err.into_inner());
        *guard = false;
    }
}

#[derive(Clone)]
struct RegisteredFrameWithGenCallback {
    cb: IosFrameWithGenCallback,
    ctx: SendCtx,
    gate: Arc<CallbackGate>,
}

#[derive(Clone)]
struct RegisteredCursorCallback {
    cb: IosCursorCallback,
    ctx: SendCtx,
    gate: Arc<CallbackGate>,
}

#[derive(Clone)]
struct RegisteredDisplayGeometryCallback {
    cb: IosDisplayGeometryCallback,
    ctx: SendCtx,
    gate: Arc<CallbackGate>,
}

#[derive(Clone)]
struct RegisteredPortalRectCallback {
    cb: IosPortalRectCallback,
    ctx: SendCtx,
    gate: Arc<CallbackGate>,
}

#[derive(Clone)]
struct RegisteredPortalFrameCallback {
    cb: IosPortalFrameCallback,
    ctx: SendCtx,
    gate: Arc<CallbackGate>,
}

#[derive(Clone)]
struct RegisteredStaticTileCallback {
    cb: IosStaticTileCallback,
    ctx: SendCtx,
    gate: Arc<CallbackGate>,
}

struct AppleStaticTileSink {
    active: Arc<AtomicBool>,
    tile_cb: Arc<Mutex<Option<RegisteredStaticTileCallback>>>,
}

impl StaticTileReceiverSink for AppleStaticTileSink {
    fn on_static_tile(&self, tile: DecodedStaticTile) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let registered = self.tile_cb.lock().ok().and_then(|guard| guard.clone());
        if let Some(reg) = registered {
            reg.gate.with_active(|| {
                if !self.active.load(Ordering::Acquire) {
                    return;
                }
                let (rgba_ptr, rgba_len) = if tile.rgba.is_empty() {
                    (ptr::null(), 0)
                } else {
                    (tile.rgba.as_ptr(), tile.rgba.len())
                };
                (reg.cb)(
                    reg.ctx.0,
                    tile.frame_id,
                    tile.stream_gen,
                    tile.x,
                    tile.y,
                    tile.width,
                    tile.height,
                    rgba_ptr,
                    rgba_len,
                );
            });
        }
    }
}

const PORTAL_DECODE_STATE_PENDING: u8 = 0;
const PORTAL_DECODE_STATE_READY: u8 = 1;
const PORTAL_DECODE_STATE_FAILED_REVOKE: u8 = 2;

/// Tracks Apple per-stream portal hardware decode state bound to the single active Metal portal
/// surface and its layout `generation`, so displacing stream 1 with stream 2 or re-showing stream 1
/// at a newer generation never leaves stale readiness active before a fresh frame decodes (R48 H4).
#[derive(Default)]
struct PortalDecodeTracker {
    states: [u8; 16],
    visible_generations: [u32; 16],
    ready_generations: [u32; 16],
    active_visible_stream: u8,
}

impl PortalDecodeTracker {
    fn reset_all(&mut self) {
        self.states = [PORTAL_DECODE_STATE_PENDING; 16];
        self.visible_generations = [0; 16];
        self.ready_generations = [0; 16];
        self.active_visible_stream = 0;
    }

    fn begin_visible_rect(&mut self, stream_id: u8, generation: u32) -> Option<(u32, u8)> {
        let idx = usize::from(stream_id);
        if idx >= self.states.len() {
            return None;
        }
        let prev = (self.visible_generations[idx], self.states[idx]);
        if self.active_visible_stream != stream_id {
            self.visible_generations[idx] = generation;
            self.ready_generations[idx] = 0;
            if self.states[idx] != PORTAL_DECODE_STATE_FAILED_REVOKE {
                self.states[idx] = PORTAL_DECODE_STATE_PENDING;
            }
        }
        Some(prev)
    }

    fn commit_rect(
        &mut self,
        rect: PortalRect,
        generation: u32,
        accepted: bool,
        prev: Option<(u32, u8)>,
    ) {
        let idx = usize::from(rect.stream_id);
        if idx >= self.states.len() {
            return;
        }
        if !accepted {
            if rect.visible
                && self.active_visible_stream != rect.stream_id
                && let Some((prev_vis_gen, prev_state)) = prev
            {
                self.visible_generations[idx] = prev_vis_gen;
                if self.states[idx] != PORTAL_DECODE_STATE_FAILED_REVOKE {
                    self.states[idx] = prev_state;
                }
            }
            return;
        }
        if rect.visible {
            let prev_active = self.active_visible_stream;
            if prev_active != 0 && prev_active != rect.stream_id {
                let prev_idx = usize::from(prev_active);
                if prev_idx < self.states.len() {
                    self.visible_generations[prev_idx] = 0;
                    self.ready_generations[prev_idx] = 0;
                    if self.states[prev_idx] != PORTAL_DECODE_STATE_FAILED_REVOKE {
                        self.states[prev_idx] = PORTAL_DECODE_STATE_PENDING;
                    }
                }
            }
            let same_active_stream = prev_active == rect.stream_id;
            self.active_visible_stream = rect.stream_id;
            self.visible_generations[idx] = generation;
            if same_active_stream
                && self.states[idx] == PORTAL_DECODE_STATE_READY
                && self.ready_generations[idx] != 0
            {
                // Same stream remained continuously visible on screen (moved/resized): carry
                // readiness forward to the new layout generation.
                self.ready_generations[idx] = generation;
            } else if self.ready_generations[idx] != generation {
                // Newly shown or re-shown after displacement/hide: require a fresh decode unless
                // Swift already reported READY synchronously for this exact generation.
                self.ready_generations[idx] = 0;
                if self.states[idx] != PORTAL_DECODE_STATE_FAILED_REVOKE {
                    self.states[idx] = PORTAL_DECODE_STATE_PENDING;
                }
            }
        } else {
            self.visible_generations[idx] = 0;
            self.ready_generations[idx] = 0;
            if self.states[idx] != PORTAL_DECODE_STATE_FAILED_REVOKE {
                self.states[idx] = PORTAL_DECODE_STATE_PENDING;
            }
            if self.active_visible_stream == rect.stream_id {
                self.active_visible_stream = 0;
            }
        }
    }

    fn notify_decode_state(&mut self, stream_id: u8, state: u8) {
        let idx = usize::from(stream_id);
        if idx >= self.states.len() {
            return;
        }
        match state {
            PORTAL_DECODE_STATE_FAILED_REVOKE => {
                self.states[idx] = PORTAL_DECODE_STATE_FAILED_REVOKE;
                self.ready_generations[idx] = 0;
                self.visible_generations[idx] = 0;
                if self.active_visible_stream == stream_id {
                    self.active_visible_stream = 0;
                }
            }
            PORTAL_DECODE_STATE_READY => {
                if self.states[idx] != PORTAL_DECODE_STATE_FAILED_REVOKE {
                    let vis_gen = self.visible_generations[idx];
                    if vis_gen != 0
                        && (self.active_visible_stream == stream_id
                            || self.active_visible_stream == 0)
                    {
                        self.states[idx] = PORTAL_DECODE_STATE_READY;
                        self.ready_generations[idx] = vis_gen;
                    }
                }
            }
            _ => {
                if self.states[idx] != PORTAL_DECODE_STATE_FAILED_REVOKE {
                    self.states[idx] = PORTAL_DECODE_STATE_PENDING;
                    self.ready_generations[idx] = 0;
                }
            }
        }
    }

    fn is_input_ready(&self, stream_id: u8, generation: u32) -> bool {
        let idx = usize::from(stream_id);
        idx < self.states.len()
            && generation != 0
            && self.active_visible_stream == stream_id
            && self.states[idx] == PORTAL_DECODE_STATE_READY
            && self.ready_generations[idx] == generation
    }

    fn is_stream_failed(&self, stream_id: u8) -> bool {
        let idx = usize::from(stream_id);
        idx < self.states.len() && self.states[idx] == PORTAL_DECODE_STATE_FAILED_REVOKE
    }
}

fn new_portal_decode_states() -> Arc<Mutex<PortalDecodeTracker>> {
    Arc::new(Mutex::new(PortalDecodeTracker::default()))
}

struct ApplePortalSink {
    active: Arc<AtomicBool>,
    rect_cb: Arc<Mutex<Option<RegisteredPortalRectCallback>>>,
    frame_cb: Arc<Mutex<Option<RegisteredPortalFrameCallback>>>,
    decode_states: Arc<Mutex<PortalDecodeTracker>>,
    state_wakeup: Arc<Mutex<Option<Arc<PortalStateNotify>>>>,
}

impl ApplePortalSink {
    fn can_dispatch_rect(&self, visible: bool) -> bool {
        if visible {
            self.is_ready()
        } else {
            self.active.load(Ordering::Acquire) && self.rect_cb.lock().is_ok_and(|g| g.is_some())
        }
    }
}

impl PortalReceiverSink for ApplePortalSink {
    fn is_ready(&self) -> bool {
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        let has_rect = self.rect_cb.lock().is_ok_and(|g| g.is_some());
        let has_frame = self.frame_cb.lock().is_ok_and(|g| g.is_some());
        has_rect && has_frame
    }

    fn portal_input_ready(&self, stream_id: u8, generation: u32) -> bool {
        self.decode_states
            .lock()
            .is_ok_and(|tracker| tracker.is_input_ready(stream_id, generation))
    }

    fn portal_stream_failed(&self, stream_id: u8) -> bool {
        self.decode_states
            .lock()
            .is_ok_and(|tracker| tracker.is_stream_failed(stream_id))
    }

    fn set_portal_state_wakeup(&self, wakeup: Arc<PortalStateNotify>) {
        if let Ok(mut slot) = self.state_wakeup.lock() {
            *slot = Some(wakeup);
        }
    }

    fn on_portal_rect(&self, rect: PortalRect, generation: u32) -> bool {
        if !self.can_dispatch_rect(rect.visible) {
            return false;
        }
        let registered = self.rect_cb.lock().ok().and_then(|guard| guard.clone());
        let Some(reg) = registered else {
            return false;
        };
        let prev = if rect.visible {
            self.decode_states
                .lock()
                .ok()
                .and_then(|mut t| t.begin_visible_rect(rect.stream_id, generation))
        } else {
            None
        };
        let mut accepted = false;
        reg.gate.with_active(|| {
            if !self.can_dispatch_rect(rect.visible) {
                return;
            }
            accepted = (reg.cb)(
                reg.ctx.0,
                rect.stream_id,
                rect.norm_x,
                rect.norm_y,
                rect.norm_w,
                rect.norm_h,
                rect.z_order,
                u8::from(rect.visible),
                generation,
            ) != 0;
        });
        if let Ok(mut tracker) = self.decode_states.lock() {
            tracker.commit_rect(rect, generation, accepted, prev);
        }
        accepted
    }

    fn on_portal_encoded_frame(&self, stream_id: u8, frame: EncodedFrame) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let registered = self.frame_cb.lock().ok().and_then(|guard| guard.clone());
        if let Some(reg) = registered {
            reg.gate.with_active(|| {
                if !self.active.load(Ordering::Acquire) {
                    return;
                }
                let slice_ptr_len = |bytes: &[u8]| -> (*const u8, usize) {
                    if bytes.is_empty() {
                        (ptr::null(), 0)
                    } else {
                        (bytes.as_ptr(), bytes.len())
                    }
                };
                let (vps_ptr, vps_len, sps_ptr, sps_len, pps_ptr, pps_len) =
                    match frame.param_sets.as_ref() {
                        Some(ps) => {
                            let (vp, vl) = slice_ptr_len(&ps.vps);
                            let (sp, sl) = slice_ptr_len(&ps.sps);
                            let (pp, pl) = slice_ptr_len(&ps.pps);
                            (vp, vl, sp, sl, pp, pl)
                        }
                        None => (ptr::null(), 0, ptr::null(), 0, ptr::null(), 0),
                    };
                let (hvcc_ptr, hvcc_len) = slice_ptr_len(&frame.hvcc_payload);
                (reg.cb)(
                    reg.ctx.0,
                    stream_id,
                    frame.frame_id,
                    frame.width,
                    frame.height,
                    u8::from(frame.is_keyframe),
                    vps_ptr,
                    vps_len,
                    sps_ptr,
                    sps_len,
                    pps_ptr,
                    pps_len,
                    hvcc_ptr,
                    hvcc_len,
                );
            });
        }
    }
}

struct AppleProbeState {
    snapshot: ProbeStatsSnapshot,
    gesture: TouchGestureEngine,
    input_ignored_at: Option<std::time::Instant>,
}

impl AppleProbeState {
    fn snapshot(&self) -> ProbeStatsSnapshot {
        let mut snapshot = self.snapshot.clone();
        snapshot.control_elsewhere = self
            .input_ignored_at
            .is_some_and(|at| at.elapsed() < crate::INPUT_IGNORED_FOR);
        snapshot
    }
}

impl AppleProbeState {
    fn new(
        listen_port: u16,
        dial_host: Option<String>,
        surface_attached: bool,
        pinned: bool,
    ) -> Self {
        let mut snapshot = ProbeStatsSnapshot {
            listen_port,
            dial_host,
            surface_attached,
            pinned,
            ..ProbeStatsSnapshot::default()
        };
        snapshot.backend = "videotoolbox-hevc".to_owned();
        Self {
            snapshot,
            gesture: TouchGestureEngine::default(),
            input_ignored_at: None,
        }
    }
}

struct AppleProbeHost {
    state: Arc<Mutex<AppleProbeState>>,
    active: Arc<AtomicBool>,
    presented_frames: Arc<AtomicU64>,
    connected_us: Arc<AtomicU64>,
    first_frame_us: Arc<AtomicU64>,
    frame_cb: Option<IosFrameCallback>,
    frame_with_gen_cb: Arc<Mutex<Option<RegisteredFrameWithGenCallback>>>,
    decoded_frame_gen: Arc<Mutex<Option<Arc<AtomicU64>>>>,
    frame_gate: Arc<CallbackGate>,
    cb_ctx: SendCtx,
    cursor_cb: Arc<Mutex<Option<RegisteredCursorCallback>>>,
    display_geometry_cb: Arc<Mutex<Option<RegisteredDisplayGeometryCallback>>>,
}

impl ScreenShareHost for AppleProbeHost {
    fn on_video_frame(&self, frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
        if is_warmup || !self.active.load(Ordering::Acquire) {
            return FramePresentation {
                presented: false,
                zero_copy: frame.is_gpu_backed(),
                used_nv12_renderer: true,
                gpu_ms: 0.0,
            };
        }

        match &frame.backing {
            FrameBacking::MacPixelBuffer(pb) => {
                let gen_reg = self
                    .frame_with_gen_cb
                    .lock()
                    .ok()
                    .and_then(|guard| guard.clone());
                if let Some(reg) = gen_reg {
                    let mut invoked = false;
                    let mut had_iosurface = false;
                    let stream_gen = self
                        .decoded_frame_gen
                        .lock()
                        .ok()
                        .and_then(|g| g.as_ref().map(|a| a.load(Ordering::Acquire)))
                        .map(|packed| {
                            if (packed >> 32) as u32 == frame.frame_id {
                                (packed & 0xFFFF_FFFF) as u32
                            } else {
                                0
                            }
                        })
                        .unwrap_or(0);
                    reg.gate.with_active(|| {
                        if !self.active.load(Ordering::Acquire) {
                            return;
                        }
                        // Retain inside the gate so closing the gate never leaks a +1 IOSurfaceRef.
                        let iosurface = pb.iosurface_retained_ptr();
                        if !iosurface.is_null() {
                            had_iosurface = true;
                            invoked = true;
                            let _ = self.first_frame_us.compare_exchange(
                                0,
                                now_monotonic_us(),
                                Ordering::AcqRel,
                                Ordering::Relaxed,
                            );
                            (reg.cb)(
                                reg.ctx.0,
                                frame.frame_id,
                                stream_gen,
                                frame.width,
                                frame.height,
                                iosurface,
                            );
                        }
                    });
                    if invoked {
                        if let Ok(mut st) = self.state.lock() {
                            st.snapshot.last_frame_id = frame.frame_id;
                            st.snapshot.width = frame.width;
                            st.snapshot.height = frame.height;
                            st.snapshot.zero_copy = true;
                            st.snapshot.surface_attached = true;
                            st.snapshot.backend = "videotoolbox-hevc (zero-copy)".to_owned();
                        }
                        return FramePresentation {
                            presented: true,
                            zero_copy: true,
                            used_nv12_renderer: true,
                            gpu_ms: 0.0,
                        };
                    }
                    if !self.active.load(Ordering::Acquire) {
                        return FramePresentation {
                            presented: false,
                            zero_copy: frame.is_gpu_backed(),
                            used_nv12_renderer: true,
                            gpu_ms: 0.0,
                        };
                    }
                    if !had_iosurface && let Ok(mut st) = self.state.lock() {
                        st.snapshot.last_frame_id = frame.frame_id;
                        st.snapshot.width = frame.width;
                        st.snapshot.height = frame.height;
                        st.snapshot.zero_copy = false;
                        st.snapshot.backend = "videotoolbox-hevc (no-iosurface)".to_owned();
                    }
                    return FramePresentation {
                        presented: false,
                        zero_copy: false,
                        used_nv12_renderer: false,
                        gpu_ms: 0.0,
                    };
                }
                if let Some(cb) = self.frame_cb {
                    let mut invoked = false;
                    let mut had_iosurface = false;
                    self.frame_gate.with_active(|| {
                        if !self.active.load(Ordering::Acquire) {
                            return;
                        }
                        // Retain inside the gate so closing the gate never leaks a +1 IOSurfaceRef.
                        let iosurface = pb.iosurface_retained_ptr();
                        if !iosurface.is_null() {
                            had_iosurface = true;
                            invoked = true;
                            let _ = self.first_frame_us.compare_exchange(
                                0,
                                now_monotonic_us(),
                                Ordering::AcqRel,
                                Ordering::Relaxed,
                            );
                            cb(
                                self.cb_ctx.0,
                                frame.frame_id,
                                frame.width,
                                frame.height,
                                iosurface,
                            );
                        }
                    });
                    if invoked {
                        if let Ok(mut st) = self.state.lock() {
                            st.snapshot.last_frame_id = frame.frame_id;
                            st.snapshot.width = frame.width;
                            st.snapshot.height = frame.height;
                            st.snapshot.zero_copy = true;
                            st.snapshot.surface_attached = true;
                            st.snapshot.backend = "videotoolbox-hevc (zero-copy)".to_owned();
                        }
                        return FramePresentation {
                            presented: true,
                            zero_copy: true,
                            used_nv12_renderer: true,
                            gpu_ms: 0.0,
                        };
                    }
                    if !self.active.load(Ordering::Acquire) {
                        return FramePresentation {
                            presented: false,
                            zero_copy: frame.is_gpu_backed(),
                            used_nv12_renderer: true,
                            gpu_ms: 0.0,
                        };
                    }
                    if !had_iosurface && let Ok(mut st) = self.state.lock() {
                        st.snapshot.last_frame_id = frame.frame_id;
                        st.snapshot.width = frame.width;
                        st.snapshot.height = frame.height;
                        st.snapshot.zero_copy = false;
                        st.snapshot.backend = "videotoolbox-hevc (no-iosurface)".to_owned();
                    }
                    FramePresentation {
                        presented: false,
                        zero_copy: false,
                        used_nv12_renderer: false,
                        gpu_ms: 0.0,
                    }
                } else {
                    let has_iosurface = pb.has_iosurface();
                    if let Ok(mut st) = self.state.lock() {
                        st.snapshot.last_frame_id = frame.frame_id;
                        st.snapshot.width = frame.width;
                        st.snapshot.height = frame.height;
                        st.snapshot.zero_copy = has_iosurface;
                        st.snapshot.surface_attached = false;
                    }
                    FramePresentation {
                        presented: false,
                        zero_copy: has_iosurface,
                        used_nv12_renderer: false,
                        gpu_ms: 0.0,
                    }
                }
            }
            FrameBacking::CpuNv12(_) => FramePresentation::default(),
        }
    }

    fn presented_frame_count(&self) -> Option<u64> {
        if self.frame_cb.is_some() {
            let count = self.presented_frames.load(Ordering::Relaxed);
            if count > 0 {
                return Some(count);
            }
        }
        None
    }

    fn on_transport_discovered(&self, _kind: SessionTransportKind, label: String) {
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.transport = Some(label);
        }
    }

    fn on_peer_connected(&self, peer_addr: SocketAddr) {
        let _ = self.connected_us.compare_exchange(
            0,
            now_monotonic_us(),
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.peer_addr = Some(peer_addr.to_string());
            st.snapshot.notice = Some(format!("connected to {peer_addr}"));
        }
    }

    fn on_peer_disconnected(&self, listen_addr: SocketAddr) {
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.status = link_status_str(SessionLinkStatus::Waiting);
            st.snapshot.peer_addr = None;
            st.snapshot.fps = 0.0;
            st.snapshot.bitrate_mbps = 0.0;
            let keep_error = st
                .snapshot
                .notice
                .as_deref()
                .is_some_and(|n| n.contains("failed") || n.contains("error"));
            if !keep_error {
                st.snapshot.notice = Some(format!("waiting on {listen_addr}"));
            }
        }
    }

    fn on_stats(&self, stats: SessionStats) {
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.status = link_status_str(stats.status);
            st.snapshot.width = stats.width;
            st.snapshot.height = stats.height;
            st.snapshot.fps = stats.fps;
            st.snapshot.bitrate_mbps = stats.bitrate_mbps;
            st.snapshot.decode_ms = stats.decode_ms;
            st.snapshot.frames_rendered = stats.frames_rendered;
            st.snapshot.zero_copy = stats.zero_copy;
            st.snapshot.backend = if stats.zero_copy {
                "videotoolbox-hevc (zero-copy)".to_owned()
            } else {
                "videotoolbox-hevc".to_owned()
            };
            if let Some(notice) = stats.notice {
                st.snapshot.notice = Some(notice);
            }
        }
    }

    fn on_rtt_ms(&self, rtt_ms: f64) {
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.rtt_ms = rtt_ms;
        }
    }

    fn on_input_ignored(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.input_ignored_at = Some(std::time::Instant::now());
        }
    }

    fn on_notice(&self, message: String) {
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.notice = Some(message);
        }
    }

    fn on_cursor(&self, cursor: CursorUpdate) {
        let snap = CursorSnapshot::from_update(cursor);
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.cursor = Some(snap);
        }
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let registered = self.cursor_cb.lock().ok().and_then(|guard| guard.clone());
        if let Some(reg) = registered {
            reg.gate.with_active(|| {
                if !self.active.load(Ordering::Acquire) {
                    return;
                }
                (reg.cb)(
                    reg.ctx.0,
                    u8::from(snap.visible),
                    snap.norm_x,
                    snap.norm_y,
                    cursor.shape.as_u16(),
                    snap.hotspot_x,
                    snap.hotspot_y,
                    snap.scale,
                );
            });
        }
    }

    fn on_display_geometry(&self, geom: DisplayGeometryData) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let registered = self
            .display_geometry_cb
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        if let Some(reg) = registered {
            reg.gate.with_active(|| {
                if !self.active.load(Ordering::Acquire) {
                    return;
                }
                (reg.cb)(
                    reg.ctx.0,
                    geom.display_id,
                    geom.generation,
                    u32::from(geom.logical_w),
                    u32::from(geom.logical_h),
                    u32::from(geom.scale_milli),
                    u32::from(geom.encoded_w),
                    u32::from(geom.encoded_h),
                );
            });
        }
    }
}

struct PreparedIosPinnedViewer {
    transport: PinnedViewerTransport,
}

struct IosViewerHandle {
    session: Option<ViewerSessionBackend>,
    audio_open_failed: bool,
    mic: Option<Mutex<audio::ViewerMicController>>,
    camera: Option<Mutex<MobileCameraRuntime<AppleAvcCameraEncoder>>>,
    state: Arc<Mutex<AppleProbeState>>,
    active: Arc<AtomicBool>,
    presented_frames: Arc<AtomicU64>,
    connected_us: Arc<AtomicU64>,
    first_frame_us: Arc<AtomicU64>,
    frame_gate: Arc<CallbackGate>,
    frame_with_gen_cb: Arc<Mutex<Option<RegisteredFrameWithGenCallback>>>,
    cursor_cb: Arc<Mutex<Option<RegisteredCursorCallback>>>,
    display_geometry_cb: Arc<Mutex<Option<RegisteredDisplayGeometryCallback>>>,
    portal_rect_cb: Arc<Mutex<Option<RegisteredPortalRectCallback>>>,
    portal_frame_cb: Arc<Mutex<Option<RegisteredPortalFrameCallback>>>,
    portal_decode_states: Arc<Mutex<PortalDecodeTracker>>,
    portal_state_wakeup: Arc<Mutex<Option<Arc<PortalStateNotify>>>>,
    static_tile_cb: Arc<Mutex<Option<RegisteredStaticTileCallback>>>,
    input_seq: AtomicU64,
    meta_ctx: Option<MobileSessionMetaContext>,
    default_flight_path: Option<PathBuf>,
}

/// Convert an optional NUL-terminated C string pointer into `Option<String>`.
///
/// # Safety
/// `ptr` must be null or point to a valid NUL-terminated C string for the duration of this call.
unsafe fn cstr_to_option(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string.
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    if s.is_empty() { None } else { Some(s) }
}

fn alloc_c_string(text: &str) -> *mut c_char {
    let clean = text.replace('\0', "");
    match CString::new(clean) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn parse_dial_addr(raw: &str, default_port: u16) -> Result<SocketAddr, String> {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(format!("invalid dial_host '{raw}'"))
}

/// Bind dual-channel (`VO` + `VI`) Seat v2 mutually-pinned viewer endpoints for the requested
/// dial direction (`0` = `ViewerDialsHost`, `1` = `HostDialsViewer` late-armed mutual-mTLS
/// listeners) and return an opaque prepared handle plus a heap-allocated `PINNED_READY` JSON C
/// string via `ready_json_out`.
///
/// # Safety
/// `ready_json_out` must be null or point to writable `*mut c_char` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_prepare_pinned_viewer_for_direction(
    direction_code: i32,
    ready_json_out: *mut *mut c_char,
) -> *mut c_void {
    if !ready_json_out.is_null() {
        // SAFETY: Caller guarantees `ready_json_out` points to valid writable storage.
        unsafe { *ready_json_out = ptr::null_mut() };
    }
    let direction = if direction_code == 1 {
        ScreenDialDirection::HostDialsViewer
    } else {
        ScreenDialDirection::ViewerDialsHost
    };
    let Ok((transport, advert)) =
        PinnedViewerTransport::bind_for_direction(IpAddr::V4(Ipv4Addr::UNSPECIFIED), direction)
    else {
        return ptr::null_mut();
    };
    let payload = PinnedReadyPayload::viewer_from_advertisement(&advert);
    let Ok(mut payload_val) = serde_json::to_value(&payload) else {
        return ptr::null_mut();
    };
    let chroma_caps = plugged_in_media::apple::probe_apple_hevc_decode_chroma();
    if let (Some(obj), Ok(chroma_val)) = (
        payload_val.as_object_mut(),
        serde_json::to_value(chroma_caps),
    ) {
        obj.insert("video_chroma".to_owned(), chroma_val);
    }
    let Ok(ready_json) = serde_json::to_string(&payload_val) else {
        return ptr::null_mut();
    };
    if !ready_json_out.is_null() {
        // SAFETY: Caller guarantees `ready_json_out` points to valid writable storage.
        unsafe { *ready_json_out = alloc_c_string(&ready_json) };
    }
    let prepared = Box::new(PreparedIosPinnedViewer { transport });
    Box::into_raw(prepared).cast::<c_void>()
}

/// Bind dual-channel (`VO` + `VI`) Seat v2 mutually-pinned viewer endpoints in `ViewerDialsHost`
/// mode and return an opaque prepared handle plus a heap-allocated `PINNED_READY` JSON C string
/// (`{ role, control_node_id, media_node_id, control_addr, media_addr }`) via `ready_json_out`.
///
/// The caller MUST free `*ready_json_out` with [`plugged_in_ios_free_string`] and either consume
/// the returned prepared handle via [`plugged_in_ios_start_pinned_viewer`] or release it via
/// [`plugged_in_ios_cancel_prepared_pinned_viewer`].
///
/// # Safety
/// `ready_json_out` must be null or point to writable `*mut c_char` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_prepare_pinned_viewer(
    ready_json_out: *mut *mut c_char,
) -> *mut c_void {
    // SAFETY: Delegates directly to `plugged_in_ios_prepare_pinned_viewer_for_direction`.
    unsafe { plugged_in_ios_prepare_pinned_viewer_for_direction(0, ready_json_out) }
}

/// Release a prepared pinned viewer handle returned by [`plugged_in_ios_prepare_pinned_viewer`]
/// without starting a session.
///
/// # Safety
/// `prepared` must be null or a live pointer returned by [`plugged_in_ios_prepare_pinned_viewer`]
/// that has not yet been passed to [`plugged_in_ios_start_pinned_viewer`] or canceled.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_cancel_prepared_pinned_viewer(prepared: *mut c_void) {
    if prepared.is_null() {
        return;
    }
    // SAFETY: Reclaims the `Box<PreparedIosPinnedViewer>` allocated above.
    unsafe { drop(Box::from_raw(prepared.cast::<PreparedIosPinnedViewer>())) };
}

/// Consume `prepared`, validate `grant_json` (`ViewerSessionGrant`), and spawn a Seat v2
/// dual-channel mutually-pinned viewer (`spawn_pinned_viewer`) backed by hardware `VideoToolbox`
/// zero-copy `IOSurface` decode.
///
/// Always consumes `prepared` (even on error, returning null on invalid grant). Returns an opaque
/// handle compatible with [`plugged_in_ios_frame_presented`], [`plugged_in_ios_send_touch`],
/// [`plugged_in_ios_get_stats_json`], [`plugged_in_ios_dump_flight_recorder`], and
/// [`plugged_in_ios_stop_viewer`].
///
/// # Safety
/// - `prepared` must be a live handle from [`plugged_in_ios_prepare_pinned_viewer`].
/// - `grant_json`, `trace_path`, and `flight_path` must be null or valid UTF-8 C strings.
/// - `cb_ctx` must remain valid and thread-safe until [`plugged_in_ios_stop_viewer`] completes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_start_pinned_viewer(
    prepared: *mut c_void,
    grant_json: *const c_char,
    trace_path: *const c_char,
    flight_path: *const c_char,
    frame_cb: Option<IosFrameCallback>,
    cb_ctx: *mut c_void,
) -> *mut c_void {
    if prepared.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: Caller hands ownership of `PreparedIosPinnedViewer` to this call.
    let prepared_box = unsafe { Box::from_raw(prepared.cast::<PreparedIosPinnedViewer>()) };

    // SAFETY: Caller guarantees string pointers are null or valid UTF-8 C strings.
    let Some(grant_str) = (unsafe { cstr_to_option(grant_json) }) else {
        return ptr::null_mut();
    };
    // SAFETY: Caller guarantees `trace_path` is null or a valid UTF-8 C string.
    let trace_str = unsafe { cstr_to_option(trace_path) };
    // SAFETY: Caller guarantees `flight_path` is null or a valid UTF-8 C string.
    let flight_str = unsafe { cstr_to_option(flight_path) };

    let Ok(grant) = serde_json::from_str::<ViewerSessionGrant>(&grant_str) else {
        return ptr::null_mut();
    };
    let meta_ctx = MobileSessionMetaContext::from_grant("ios", &grant);
    let dial_hint = grant.control_candidates.first().map(|c| c.addr.to_string());
    let listen_port = prepared_box
        .transport
        .peers()
        .0
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(0);

    let Ok(mut cfg) = PinnedViewerConfig::from_grant(&grant, prepared_box.transport) else {
        return ptr::null_mut();
    };

    let telemetry = match trace_str {
        Some(ref tp) => match TelemetryHub::with_trace_out(&PathBuf::from(tp)) {
            Ok(hub) => Arc::new(hub),
            Err(_) => Arc::new(TelemetryHub::in_memory()),
        },
        None => Arc::new(TelemetryHub::in_memory()),
    };
    cfg = cfg.with_telemetry(Arc::clone(&telemetry));

    let state = Arc::new(Mutex::new(AppleProbeState::new(
        listen_port,
        dial_hint,
        frame_cb.is_some(),
        true,
    )));
    let active = Arc::new(AtomicBool::new(true));
    let presented_frames = Arc::new(AtomicU64::new(0));
    let connected_us = Arc::new(AtomicU64::new(0));
    let first_frame_us = Arc::new(AtomicU64::new(0));
    let frame_gate = Arc::new(CallbackGate::new(true));
    let frame_with_gen_cb: Arc<Mutex<Option<RegisteredFrameWithGenCallback>>> =
        Arc::new(Mutex::new(None));
    let decoded_frame_gen: Arc<Mutex<Option<Arc<AtomicU64>>>> = Arc::new(Mutex::new(None));
    let cursor_cb: Arc<Mutex<Option<RegisteredCursorCallback>>> = Arc::new(Mutex::new(None));
    let display_geometry_cb: Arc<Mutex<Option<RegisteredDisplayGeometryCallback>>> =
        Arc::new(Mutex::new(None));
    let portal_rect_cb: Arc<Mutex<Option<RegisteredPortalRectCallback>>> =
        Arc::new(Mutex::new(None));
    let portal_frame_cb: Arc<Mutex<Option<RegisteredPortalFrameCallback>>> =
        Arc::new(Mutex::new(None));
    let portal_decode_states = new_portal_decode_states();
    let portal_state_wakeup: Arc<Mutex<Option<Arc<PortalStateNotify>>>> =
        Arc::new(Mutex::new(None));
    let static_tile_cb: Arc<Mutex<Option<RegisteredStaticTileCallback>>> =
        Arc::new(Mutex::new(None));
    cfg = cfg.with_portal_receiver(Arc::new(ApplePortalSink {
        active: Arc::clone(&active),
        rect_cb: Arc::clone(&portal_rect_cb),
        frame_cb: Arc::clone(&portal_frame_cb),
        decode_states: Arc::clone(&portal_decode_states),
        state_wakeup: Arc::clone(&portal_state_wakeup),
    }));
    cfg = cfg.with_static_tile_receiver(Arc::new(AppleStaticTileSink {
        active: Arc::clone(&active),
        tile_cb: Arc::clone(&static_tile_cb),
    }));

    let host = Arc::new(AppleProbeHost {
        state: Arc::clone(&state),
        active: Arc::clone(&active),
        presented_frames: Arc::clone(&presented_frames),
        connected_us: Arc::clone(&connected_us),
        first_frame_us: Arc::clone(&first_frame_us),
        frame_cb,
        frame_with_gen_cb: Arc::clone(&frame_with_gen_cb),
        decoded_frame_gen: Arc::clone(&decoded_frame_gen),
        frame_gate: Arc::clone(&frame_gate),
        cb_ctx: SendCtx(cb_ctx),
        cursor_cb: Arc::clone(&cursor_cb),
        display_geometry_cb: Arc::clone(&display_geometry_cb),
    });

    // Leave `cfg.decoder_factory` as `None` so `spawn_pinned_viewer_*` uses
    // `NativeDecoderFactory` AND overlaps `prewarm_platform_decoder_async()` with the handshake.
    let track = audio::desktop_track(&grant.session_binding_token);
    let (playback, audio_open_failed) =
        match audio::desktop_playback(track).map(audio::AudioPlayback::wait_for_user) {
            Ok(pb) => (Some(pb), false),
            Err(err) => {
                if let Ok(mut st) = state.lock() {
                    st.snapshot.notice = Some(format!("audio playback unavailable: {err}"));
                }
                (None, true)
            }
        };

    // Uplink microphone starts locally disabled and awaiting explicit user consent so OS mic
    // hardware is never opened until the user enables it AND the host requests `UMQ1`.
    let mic_track = audio::desktop_mic_track_for_binding(&grant.session_binding_token);
    let (mic_source, mic_grant) = audio::MicSource::pending(mic_track);
    let (mic, mic_grant_opt) = match audio::desktop_mic_capture(mic_source, mic_track) {
        Ok(ctrl) => (Some(Mutex::new(ctrl)), Some(mic_grant)),
        Err(err) => {
            if let Ok(mut st) = state.lock() {
                st.snapshot.notice = Some(format!("mic uplink unavailable: {err}"));
            }
            (None, None)
        }
    };

    // Uplink camera starts dormant with no `VTCompressionSession` allocated until active.
    let camera_track = camera::desktop_camera_track_for_binding(&grant.session_binding_token);
    let (camera_source, camera_grant) = camera::CameraSource::pending(camera_track);
    let camera_rt = MobileCameraRuntime::new(
        camera_source,
        Box::new(|width, height, fps, bitrate_kbps| {
            AppleAvcEncoder::new(CameraEncodeConfig {
                width,
                height,
                fps,
                bitrate_kbps,
            })
            .map(AppleAvcCameraEncoder)
            .map_err(|e| e.to_string())
        }),
    );

    let pinned_handle =
        spawn_pinned_viewer_with_camera(cfg, host, playback, mic_grant_opt, Some(camera_grant));
    if let Ok(mut slot) = decoded_frame_gen.lock() {
        *slot = Some(pinned_handle.decoded_frame_stream_gen_handle());
    }

    let handle = Box::new(IosViewerHandle {
        session: Some(ViewerSessionBackend::Pinned {
            handle: pinned_handle,
            telemetry,
        }),
        audio_open_failed,
        mic,
        camera: Some(Mutex::new(camera_rt)),
        state,
        active,
        presented_frames,
        connected_us,
        first_frame_us,
        frame_gate,
        frame_with_gen_cb,
        cursor_cb,
        display_geometry_cb,
        portal_rect_cb,
        portal_frame_cb,
        portal_decode_states,
        portal_state_wakeup,
        static_tile_cb,
        input_seq: AtomicU64::new(0),
        meta_ctx: Some(meta_ctx),
        default_flight_path: flight_str.map(PathBuf::from),
    });

    Box::into_raw(handle).cast::<c_void>()
}

/// Start a legacy unpinned `plugged-in-session` iPadOS/iOS viewer backed by Apple hardware
/// `VideoToolbox` HEVC decode (`IOSurface` zero-copy) and register `frame_cb` for `CAMetalLayer`
/// presentation.
///
/// Returns an opaque non-null handle that must later be released with
/// [`plugged_in_ios_stop_viewer`].
///
/// # Safety
/// - `dial_host` and `trace_path` must be null or valid NUL-terminated UTF-8 C strings.
/// - If `frame_cb` is `Some`, `cb_ctx` must remain valid and thread-safe until
///   [`plugged_in_ios_stop_viewer`] completes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_start_viewer(
    listen_port: u16,
    dial_host: *const c_char,
    trace_path: *const c_char,
    frame_cb: Option<IosFrameCallback>,
    cb_ctx: *mut c_void,
) -> *mut c_void {
    let port = if listen_port == 0 { 24940 } else { listen_port };

    // SAFETY: Caller guarantees `dial_host` and `trace_path` are null or valid C strings.
    let dial_str = unsafe { cstr_to_option(dial_host) };
    // SAFETY: Caller guarantees `trace_path` is null or a valid C string.
    let trace_str = unsafe { cstr_to_option(trace_path) };

    let state = Arc::new(Mutex::new(AppleProbeState::new(
        port,
        dial_str.clone(),
        frame_cb.is_some(),
        false,
    )));
    let active = Arc::new(AtomicBool::new(true));
    let presented_frames = Arc::new(AtomicU64::new(0));
    let connected_us = Arc::new(AtomicU64::new(0));
    let first_frame_us = Arc::new(AtomicU64::new(0));
    let frame_gate = Arc::new(CallbackGate::new(true));
    let frame_with_gen_cb: Arc<Mutex<Option<RegisteredFrameWithGenCallback>>> =
        Arc::new(Mutex::new(None));
    let decoded_frame_gen: Arc<Mutex<Option<Arc<AtomicU64>>>> = Arc::new(Mutex::new(None));
    let cursor_cb: Arc<Mutex<Option<RegisteredCursorCallback>>> = Arc::new(Mutex::new(None));
    let display_geometry_cb: Arc<Mutex<Option<RegisteredDisplayGeometryCallback>>> =
        Arc::new(Mutex::new(None));
    let portal_rect_cb: Arc<Mutex<Option<RegisteredPortalRectCallback>>> =
        Arc::new(Mutex::new(None));
    let portal_frame_cb: Arc<Mutex<Option<RegisteredPortalFrameCallback>>> =
        Arc::new(Mutex::new(None));
    let portal_decode_states = new_portal_decode_states();
    let portal_state_wakeup: Arc<Mutex<Option<Arc<PortalStateNotify>>>> =
        Arc::new(Mutex::new(None));
    let static_tile_cb: Arc<Mutex<Option<RegisteredStaticTileCallback>>> =
        Arc::new(Mutex::new(None));

    let listen_addr = SocketAddr::from(([0, 0, 0, 0], port));
    let mut cfg = SessionConfig::new(listen_addr)
        .with_decoder_factory(Arc::new(NativeDecoderFactory) as Arc<dyn DecoderFactory>)
        .with_peer_directory(Arc::new(StaticPeerDirectory::default()) as Arc<dyn PeerDirectory>)
        .with_receiver_video_capability(ReceiverVideoCapability::hevc_1080p60());
    cfg.use_noop_injector = true;

    if let Some(ref dial) = dial_str {
        match parse_dial_addr(dial, port) {
            Ok(addr) => {
                cfg = cfg.with_viewer_dial_target(addr);
            }
            Err(err) => {
                if let Ok(mut st) = state.lock() {
                    st.snapshot.notice = Some(err);
                }
            }
        }
    }

    if let Some(ref tp) = trace_str {
        cfg = cfg.with_trace_out(PathBuf::from(tp));
    }

    let host = Arc::new(AppleProbeHost {
        state: Arc::clone(&state),
        active: Arc::clone(&active),
        presented_frames: Arc::clone(&presented_frames),
        connected_us: Arc::clone(&connected_us),
        first_frame_us: Arc::clone(&first_frame_us),
        frame_cb,
        frame_with_gen_cb: Arc::clone(&frame_with_gen_cb),
        decoded_frame_gen: Arc::clone(&decoded_frame_gen),
        frame_gate: Arc::clone(&frame_gate),
        cb_ctx: SendCtx(cb_ctx),
        cursor_cb: Arc::clone(&cursor_cb),
        display_geometry_cb: Arc::clone(&display_geometry_cb),
    });

    let session = ScreenShareHandle::spawn(cfg, host);

    let handle = Box::new(IosViewerHandle {
        session: Some(ViewerSessionBackend::Legacy(session)),
        audio_open_failed: false,
        mic: None,
        camera: None,
        state,
        active,
        presented_frames,
        connected_us,
        first_frame_us,
        frame_gate,
        frame_with_gen_cb,
        cursor_cb,
        display_geometry_cb,
        portal_rect_cb,
        portal_frame_cb,
        portal_decode_states,
        portal_state_wakeup,
        static_tile_cb,
        input_seq: AtomicU64::new(0),
        meta_ctx: None,
        default_flight_path: None,
    });

    Box::into_raw(handle).cast::<c_void>()
}

/// Report an asynchronous `CAMetalDrawable.presentedTime` (seconds on Apple's Mach monotonic
/// clock) back into `plugged-in-session` telemetry (`to_vsync` boundary).
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`] or
/// [`plugged_in_ios_start_pinned_viewer`] not yet freed by [`plugged_in_ios_stop_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_frame_presented(
    handle: *mut c_void,
    frame_id: u32,
    ca_presented_time_secs: f64,
) {
    if handle.is_null() || frame_id == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let present_ts_us = ca_media_time_to_monotonic_us(ca_presented_time_secs);
    viewer.presented_frames.fetch_add(1, Ordering::Relaxed);
    if let Some(ref session) = viewer.session {
        session.frame_presented(frame_id, present_ts_us);
    }
}

/// Register or clear the 120 Hz separated `PICR` cursor overlay callback.
///
/// # Safety
/// - `handle` must be null or a live handle.
/// - `cb_ctx` must remain valid and thread-safe until cleared or [`plugged_in_ios_stop_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_cursor_callback(
    handle: *mut c_void,
    cursor_cb: Option<IosCursorCallback>,
    cb_ctx: *mut c_void,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let next = if viewer.active.load(Ordering::Acquire) {
        cursor_cb.map(|cb| RegisteredCursorCallback {
            cb,
            ctx: SendCtx(cb_ctx),
            gate: Arc::new(CallbackGate::new(true)),
        })
    } else {
        None
    };
    let old = viewer
        .cursor_cb
        .lock()
        .ok()
        .and_then(|mut slot| std::mem::replace(&mut *slot, next));
    if let Some(old) = old {
        old.gate.disable_and_drain();
    }
}

/// Register or clear the explicit display geometry callback.
///
/// # Safety
/// - `handle` must be null or a live handle.
/// - `cb_ctx` must remain valid and thread-safe until cleared or [`plugged_in_ios_stop_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_display_geometry_callback(
    handle: *mut c_void,
    cb: Option<IosDisplayGeometryCallback>,
    cb_ctx: *mut c_void,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let next = if viewer.active.load(Ordering::Acquire) {
        cb.map(|cb| RegisteredDisplayGeometryCallback {
            cb,
            ctx: SendCtx(cb_ctx),
            gate: Arc::new(CallbackGate::new(true)),
        })
    } else {
        None
    };
    let old = viewer
        .display_geometry_cb
        .lock()
        .ok()
        .and_then(|mut slot| std::mem::replace(&mut *slot, next));
    if let Some(old) = old {
        old.gate.disable_and_drain();
    }
}

/// Register or clear the secondary Portal layout callback (`MAGIC_PRCT`).
///
/// # Safety
/// - `handle` must be null or a live handle.
/// - `cb_ctx` must remain valid and thread-safe until cleared or [`plugged_in_ios_stop_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_portal_rect_callback(
    handle: *mut c_void,
    cb: Option<IosPortalRectCallback>,
    cb_ctx: *mut c_void,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let next = if viewer.active.load(Ordering::Acquire) {
        cb.map(|cb| RegisteredPortalRectCallback {
            cb,
            ctx: SendCtx(cb_ctx),
            gate: Arc::new(CallbackGate::new(true)),
        })
    } else {
        None
    };
    let old = viewer
        .portal_rect_cb
        .lock()
        .ok()
        .and_then(|mut slot| std::mem::replace(&mut *slot, next));
    if let Some(old) = old {
        old.gate.disable_and_drain();
    }
    notify_apple_portal_ready_if_complete(viewer);
    wake_apple_portal_state(viewer);
}

fn wake_apple_portal_state(viewer: &IosViewerHandle) {
    let wakeup = viewer
        .portal_state_wakeup
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    if let Some(wakeup) = wakeup {
        wakeup.notify_one();
    }
}

fn notify_apple_portal_ready_if_complete(viewer: &IosViewerHandle) {
    if !viewer.active.load(Ordering::Acquire) {
        return;
    }
    let has_rect = viewer.portal_rect_cb.lock().is_ok_and(|g| g.is_some());
    let has_frame = viewer.portal_frame_cb.lock().is_ok_and(|g| g.is_some());
    if has_rect
        && has_frame
        && let Some(ViewerSessionBackend::Pinned { handle, .. }) = viewer.session.as_ref()
    {
        handle.notify_portal_ready();
    }
}

/// Register or clear the zero-reencode 1st-generation Portal HEVC access unit callback
/// (`MAGIC_PVID`).
///
/// # Safety
/// - `handle` must be null or a live handle.
/// - `cb_ctx` must remain valid and thread-safe until cleared or [`plugged_in_ios_stop_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_portal_frame_callback(
    handle: *mut c_void,
    cb: Option<IosPortalFrameCallback>,
    cb_ctx: *mut c_void,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let next = if viewer.active.load(Ordering::Acquire) {
        cb.map(|cb| RegisteredPortalFrameCallback {
            cb,
            ctx: SendCtx(cb_ctx),
            gate: Arc::new(CallbackGate::new(true)),
        })
    } else {
        None
    };
    let old = viewer
        .portal_frame_cb
        .lock()
        .ok()
        .and_then(|mut slot| std::mem::replace(&mut *slot, next));
    if let Some(old) = old {
        old.gate.disable_and_drain();
    }
    notify_apple_portal_ready_if_complete(viewer);
    wake_apple_portal_state(viewer);
}

/// Register or clear the zero-copy frame callback carrying the active primary `stream_gen`.
///
/// When registered, `on_video_frame` delivers frames exclusively through this callback (instead
/// of the legacy `IosFrameCallback` passed at viewer start).
///
/// # Safety
/// - `handle` must be null or a live handle.
/// - `cb_ctx` must remain valid and thread-safe until cleared or [`plugged_in_ios_stop_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_frame_with_gen_callback(
    handle: *mut c_void,
    cb: Option<IosFrameWithGenCallback>,
    cb_ctx: *mut c_void,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let next = if viewer.active.load(Ordering::Acquire) {
        cb.map(|cb| RegisteredFrameWithGenCallback {
            cb,
            ctx: SendCtx(cb_ctx),
            gate: Arc::new(CallbackGate::new(true)),
        })
    } else {
        None
    };
    let old = viewer
        .frame_with_gen_cb
        .lock()
        .ok()
        .and_then(|mut slot| std::mem::replace(&mut *slot, next));
    if let Some(old) = old {
        old.gate.disable_and_drain();
    }
}

/// Request an immediate recovery IDR keyframe for a portal stream (`MAGIC_PKFR` on `VO`).
///
/// Returns `1` when queued on an active pinned viewer session, or `0` otherwise.
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`] or
/// [`plugged_in_ios_start_pinned_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_request_portal_keyframe(
    handle: *mut c_void,
    stream_id: u8,
    stream_gen: u32,
) -> i32 {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    if !viewer.active.load(Ordering::Acquire) {
        return 0;
    }
    if let Some(ViewerSessionBackend::Pinned { handle, .. }) = viewer.session.as_ref() {
        return i32::from(handle.request_portal_keyframe(stream_id, stream_gen));
    }
    0
}

/// Update the per-stream portal hardware decode state (`0 = pending`, `1 = decoded_ready`,
/// `2 = failed_revoke`) and wake the viewer loop immediately so `MAGIC_PRCA` or host input
/// routing revocation (`MAGIC_PRSP(true)`) is transmitted without delay.
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`] or
/// [`plugged_in_ios_start_pinned_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_notify_portal_decode_state(
    handle: *mut c_void,
    stream_id: u8,
    state: u8,
) {
    if handle.is_null() {
        return;
    }
    let idx = usize::from(stream_id);
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    if !viewer.active.load(Ordering::Acquire) || idx >= 16 {
        return;
    }
    let normalized = match state {
        PORTAL_DECODE_STATE_READY => PORTAL_DECODE_STATE_READY,
        PORTAL_DECODE_STATE_FAILED_REVOKE => PORTAL_DECODE_STATE_FAILED_REVOKE,
        _ => PORTAL_DECODE_STATE_PENDING,
    };
    if let Ok(mut tracker) = viewer.portal_decode_states.lock() {
        tracker.notify_decode_state(stream_id, normalized);
    }
    wake_apple_portal_state(viewer);
}

/// Register or clear the Phase 4A `MAGIC_RTIL` lossless RGBA static dirty-tile callback.
///
/// # Safety
/// - `handle` must be null or a live handle.
/// - `cb_ctx` must remain valid and thread-safe until cleared or [`plugged_in_ios_stop_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_static_tile_callback(
    handle: *mut c_void,
    cb: Option<IosStaticTileCallback>,
    cb_ctx: *mut c_void,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let next = if viewer.active.load(Ordering::Acquire) {
        cb.map(|cb| RegisteredStaticTileCallback {
            cb,
            ctx: SendCtx(cb_ctx),
            gate: Arc::new(CallbackGate::new(true)),
        })
    } else {
        None
    };
    let old = viewer
        .static_tile_cb
        .lock()
        .ok()
        .and_then(|mut slot| std::mem::replace(&mut *slot, next));
    if let Some(old) = old {
        old.gate.disable_and_drain();
    }
}

/// Attribute a frame coalesced in the Swift `MetalVideoRenderer` latest-frame-wins slot so
/// `analyze-trace` always records zero unattributed drops even during Wi-Fi bursts.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_frame_overwritten(handle: *mut c_void, frame_id: u32) {
    if handle.is_null() || frame_id == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    if let Some(ref session) = viewer.session {
        session.frame_overwritten();
    }
    if let Some(hub) = viewer
        .session
        .as_ref()
        .and_then(ViewerSessionBackend::pinned_telemetry)
    {
        hub.record_drop_event(
            TraceRole::Viewer,
            "viewer_surface_overwritten",
            0,
            Some(frame_id),
            "MetalVideoRenderer latest-frame-wins slot overwritten before render",
        );
    }
}

/// Switch iPadOS touch gesture mode (`0 = Direct`, `1 = Trackpad`).
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_touch_mode(handle: *mut c_void, mode: i32) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let target = if mode == TOUCH_MODE_TRACKPAD {
        TouchMode::Trackpad
    } else {
        TouchMode::Direct
    };
    let forward_ts_us = now_monotonic_us();
    let mut cancel_events = empty_gesture_event_buf();
    let cancel_count = viewer
        .state
        .lock()
        .ok()
        .map(|mut st| {
            let n = st.gesture.cancel_all(forward_ts_us, &mut cancel_events);
            st.gesture.set_mode(target);
            n
        })
        .unwrap_or(0);
    if let Some(ref session) = viewer.session {
        for ev in &cancel_events[..cancel_count] {
            session.forward_input(stamp_event_seq_and_time(
                &viewer.input_seq,
                *ev,
                forward_ts_us,
            ));
        }
    }
}

/// Translate a multi-touch event (`action` packs `action_masked | ((pointer_id & 0xFFFF) << 8)`)
/// through [`TouchGestureEngine`] into zero-alloc 32-byte wire [`InputEvent`]s (`MouseAbs`,
/// `MouseButton`, `ScrollContinuous`) and forward over `SessionRole::Input`.
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`] or
/// [`plugged_in_ios_start_pinned_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_send_touch(
    handle: *mut c_void,
    action: i32,
    norm_x: f32,
    norm_y: f32,
    ts_us: u64,
) {
    if handle.is_null() {
        return;
    }
    let action_masked = action & 0xFF;
    let pointer_id = ((action >> 8) & 0xFFFF) as u32;
    let phase = match action_masked {
        crate::TOUCH_ACTION_DOWN | TOUCH_ACTION_POINTER_DOWN => TouchPhase::Down,
        crate::TOUCH_ACTION_MOVE => TouchPhase::Move,
        crate::TOUCH_ACTION_UP | TOUCH_ACTION_POINTER_UP => TouchPhase::Up,
        crate::TOUCH_ACTION_CANCEL => TouchPhase::Cancel,
        _ => return,
    };
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(ref session) = viewer.session else {
        return;
    };
    let gesture_ts_us = if ts_us > 0 { ts_us } else { now_monotonic_us() };
    let mut events = empty_gesture_event_buf();
    let count = viewer
        .state
        .lock()
        .ok()
        .map(|mut st| {
            st.gesture.process_touch(
                TouchPoint::new(pointer_id, norm_x, norm_y),
                phase,
                gesture_ts_us,
                &mut events,
            )
        })
        .unwrap_or(0);
    let forward_ts_us = now_monotonic_us();
    for ev in &events[..count] {
        session.forward_input(stamp_event_seq_and_time(
            &viewer.input_seq,
            *ev,
            forward_ts_us,
        ));
    }
}

/// Forward a direct absolute pointer move (Apple Pencil hover/draw, Magic Keyboard trackpad hover).
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_send_pointer_move(
    handle: *mut c_void,
    norm_x: f32,
    norm_y: f32,
    _ts_us: u64,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(ref session) = viewer.session else {
        return;
    };
    let ev = make_pointer_move_event(&viewer.input_seq, norm_x, norm_y, now_monotonic_us());
    session.forward_input(ev);
}

/// Forward a mouse/pencil button press or release (`button`: `0=left`, `1=right`, `2=middle`).
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_send_mouse_button(
    handle: *mut c_void,
    button: u16,
    pressed: u8,
    _ts_us: u64,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(ref session) = viewer.session else {
        return;
    };
    let ev = make_mouse_button_event(&viewer.input_seq, button, pressed != 0, now_monotonic_us());
    session.forward_input(ev);
}

/// Forward a continuous pixel-precision two-finger / trackpad scroll event.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_send_scroll(
    handle: *mut c_void,
    dx_px: f32,
    dy_px: f32,
    phase: i32,
    _ts_us: u64,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(ref session) = viewer.session else {
        return;
    };
    let ev =
        make_scroll_continuous_event(&viewer.input_seq, dx_px, dy_px, phase, now_monotonic_us());
    session.forward_input(ev);
}

/// Forward a hardware keyboard event (`UIKeyboardHIDUsage` -> USB HID Usage Page `0x07`).
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_send_key(
    handle: *mut c_void,
    hid_usage: u16,
    pressed: u8,
    _ts_us: u64,
) {
    if handle.is_null() || hid_usage == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(ref session) = viewer.session else {
        return;
    };
    let ev = make_key_event(
        &viewer.input_seq,
        hid_usage,
        pressed != 0,
        now_monotonic_us(),
    );
    session.forward_input(ev);
}

/// Return `1` when the active pinned session supports reliable UTF-8 text commits (`TextCommit`).
/// Legacy sessions and null handles return `0`.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_supports_text_commit(handle: *mut c_void) -> u8 {
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let Some(ViewerSessionBackend::Pinned { handle, .. }) = (unsafe { viewer_session(handle) })
    else {
        return 0;
    };
    u8::from(handle.supports_text_commit())
}

/// Queue a reliable UTF-8 text commit over the active pinned session's control channel.
/// Length-delimited so embedded NUL bytes never truncate the remaining text.
/// Returns `1` if accepted, `0` for null/legacy handles, invalid UTF-8, empty text, or >65536 bytes.
///
/// # Safety
/// - `handle` must be null or a live handle.
/// - `utf8_ptr` must be null or point to at least `utf8_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_send_text_commit(
    handle: *mut c_void,
    utf8_ptr: *const u8,
    utf8_len: usize,
) -> u8 {
    if utf8_ptr.is_null() || utf8_len == 0 || utf8_len > 65536 {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let Some(ViewerSessionBackend::Pinned { handle, .. }) = (unsafe { viewer_session(handle) })
    else {
        return 0;
    };
    // SAFETY: Caller guarantees `utf8_ptr` points to at least `utf8_len` readable bytes.
    let bytes = unsafe { std::slice::from_raw_parts(utf8_ptr, utf8_len) };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return 0;
    };
    u8::from(handle.send_text_commit(text))
}

/// Cancel any queued, not-yet-sent UTF-8 text commits on the active pinned session.
/// No-op for legacy sessions and null handles.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_cancel_text_commits(handle: *mut c_void) {
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    if let Some(ViewerSessionBackend::Pinned { handle, .. }) = unsafe { viewer_session(handle) } {
        handle.cancel_pending_text_commits();
    }
}

/// Request an immediate recovery IDR keyframe (useful after foreground resume on iPadOS).
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`] or
/// [`plugged_in_ios_start_pinned_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_force_keyframe(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    if let Some(ref session) = viewer.session {
        session.force_keyframe();
    }
}

/// Send an ungated 3x redundant `ReleaseAll` burst (call when iPadOS app moves to background).
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`] or
/// [`plugged_in_ios_start_pinned_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_release_all_keys(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    if let Some(ref session) = viewer.session {
        session.release_all_now();
    }
}

/// Freeze and dump the always-on ~1 MiB `rtrb` flight-recorder ring to `path` as JSONL.
///
/// # Safety
/// - `handle` must be null or a live handle.
/// - `path` and `reason` must be null or valid NUL-terminated UTF-8 C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_dump_flight_recorder(
    handle: *mut c_void,
    path: *const c_char,
    reason: *const c_char,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(ref session) = viewer.session else {
        return;
    };
    // SAFETY: Caller guarantees `path` and `reason` are null or valid C strings.
    let out_path = unsafe { cstr_to_option(path) }
        .map(PathBuf::from)
        .or_else(|| viewer.default_flight_path.clone());
    let Some(out_path) = out_path else {
        return;
    };
    // SAFETY: Caller guarantees `reason` is null or a valid C string.
    let reason_str = unsafe { cstr_to_option(reason) }.unwrap_or_else(|| "ios_probe".to_owned());
    session.dump_flight_recorder(out_path, reason_str);
}

/// Return the latest live viewer stats snapshot serialized as a heap-allocated NUL-terminated
/// UTF-8 JSON C string. The caller MUST free the returned pointer via
/// [`plugged_in_ios_free_string`].
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_get_stats_json(handle: *mut c_void) -> *mut c_char {
    let json = if handle.is_null() {
        "{\"status\":\"stopped\"}".to_owned()
    } else {
        // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
        let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
        viewer
            .state
            .lock()
            .ok()
            .map(|st| st.snapshot())
            .and_then(|mut snap| {
                if let Some(sound) = viewer
                    .session
                    .as_ref()
                    .and_then(ViewerSessionBackend::sound_state)
                {
                    snap.sound_state = sound_state_str(sound);
                    snap.sound_state_code = sound_state_code(sound);
                } else if viewer.audio_open_failed {
                    snap.sound_state = "output_failed";
                    snap.sound_state_code = SOUND_STATE_OUTPUT_FAILED;
                }
                if let Some(preset) = viewer
                    .session
                    .as_ref()
                    .and_then(ViewerSessionBackend::quality_preset)
                {
                    snap.quality_preset = quality_preset_str(preset);
                    snap.quality_preset_code = quality_preset_code(preset);
                }
                let mic_code = ios_mic_state_code(viewer);
                snap.mic_state = mic_state_str(mic_code);
                snap.mic_state_code = mic_code;
                let (cam_code, cam_facing) = ios_camera_state_and_facing(viewer);
                snap.camera_state = camera_state_str(cam_code);
                snap.camera_state_code = cam_code;
                snap.camera_facing = cam_facing;
                crate::wan_hud::global().decorate(&mut snap, viewer.session.as_ref());
                serde_json::to_string(&snap).ok()
            })
            .unwrap_or_else(|| "{\"status\":\"error\"}".to_owned())
    };

    alloc_c_string(&json)
}

/// Return the viewer's current sound state code (`PLUGGED_IN_SOUND_STATE_*`).
/// Null handles or legacy sessions without audio return `PLUGGED_IN_SOUND_STATE_UNAVAILABLE`.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_get_sound_state(handle: *mut c_void) -> i32 {
    if handle.is_null() {
        return i32::from(SOUND_STATE_UNAVAILABLE);
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    if let Some(state) = viewer
        .session
        .as_ref()
        .and_then(ViewerSessionBackend::sound_state)
    {
        return i32::from(sound_state_code(state));
    }
    if viewer.audio_open_failed {
        return i32::from(SOUND_STATE_OUTPUT_FAILED);
    }
    i32::from(SOUND_STATE_UNAVAILABLE)
}

/// Mute (`muted != 0`) or unmute (`muted == 0`) local viewer audio playback.
/// Returns `1` when forwarded to a live pinned session, `0` otherwise.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_audio_muted(handle: *mut c_void, muted: u8) -> u8 {
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let Some(session @ ViewerSessionBackend::Pinned { .. }) = (unsafe { viewer_session(handle) })
    else {
        return 0;
    };
    session.set_audio_muted(muted != 0);
    1
}

/// Cancel a pending viewer sound request.
/// Returns `1` when forwarded to a live pinned session, `0` otherwise.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_cancel_sound_request(handle: *mut c_void) -> u8 {
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let Some(session @ ViewerSessionBackend::Pinned { .. }) = (unsafe { viewer_session(handle) })
    else {
        return 0;
    };
    session.cancel_sound_request();
    1
}

fn ios_mic_state_code(viewer: &IosViewerHandle) -> u8 {
    let Some(mic_mu) = viewer.mic.as_ref() else {
        return MIC_STATE_UNAVAILABLE;
    };
    let Ok(mic) = mic_mu.lock() else {
        return MIC_STATE_UNAVAILABLE;
    };
    derive_mic_state(
        mic.is_enabled(),
        mic.requested(),
        mic.revoked(),
        mic.failed(),
    )
}

fn ios_camera_state_and_facing(viewer: &IosViewerHandle) -> (u8, u8) {
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return (CAMERA_STATE_UNAVAILABLE, CAMERA_FACING_FRONT);
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return (CAMERA_STATE_UNAVAILABLE, CAMERA_FACING_FRONT);
    };
    (cam.state_code(), cam.facing_code())
}

/// Current process-monotonic timestamp in microseconds for camera frame capture stamping.
/// Matches the clock domain expected by `plugged_in_ios_push_camera_nv12`.
#[unsafe(no_mangle)]
pub extern "C" fn plugged_in_ios_monotonic_us() -> u64 {
    now_monotonic_us()
}

/// Probe and return hardware-accelerated HEVC decode chroma capabilities for this Apple device
/// as a JSON string matching `VideoChromaCapabilities` (e.g. `{"hevc_p010_10":true}`,
/// `{"hevc_444_8":true,"hevc_p010_10":true}`, or `{}` for NV12-only).
///
/// Definitive results are cached per process while transient VideoToolbox resource errors retry
/// cleanly. Never reports CPU decode as supported.
/// Free the returned string with [`plugged_in_ios_free_string`].
#[unsafe(no_mangle)]
pub extern "C" fn plugged_in_ios_probe_hevc_decode_chroma_json() -> *mut c_char {
    let caps = plugged_in_media::apple::probe_apple_hevc_decode_chroma();
    alloc_c_string(&serde_json::to_string(&caps).unwrap_or_else(|_| "{}".to_owned()))
}

/// Return the viewer's current quality preset code (`PLUGGED_IN_QUALITY_PRESET_*`).
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_get_quality_preset(handle: *mut c_void) -> i32 {
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let Some(preset) =
        (unsafe { viewer_session(handle) }).and_then(ViewerSessionBackend::quality_preset)
    else {
        return i32::from(QUALITY_PRESET_AUTO);
    };
    i32::from(quality_preset_code(preset))
}

/// Update the viewer's live quality preset (`PLUGGED_IN_QUALITY_PRESET_*`).
/// Returns `1` if the preset code is valid and forwarded to a live pinned session.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_quality_preset(
    handle: *mut c_void,
    preset_code: i32,
) -> u8 {
    let Some(preset) = quality_preset_from_code(preset_code) else {
        return 0;
    };
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let Some(session) = (unsafe { viewer_session(handle) }) else {
        return 0;
    };
    u8::from(session.set_quality_preset(preset))
}

/// Return the viewer's current uplink microphone state (`PLUGGED_IN_MIC_STATE_*`).
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_get_mic_state(handle: *mut c_void) -> i32 {
    if handle.is_null() {
        return i32::from(MIC_STATE_UNAVAILABLE);
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    i32::from(ios_mic_state_code(viewer))
}

/// Enable (`enabled != 0`) or disable (`enabled == 0`) local viewer microphone uplink.
/// Disabling immediately mutes, clears queued packets, and closes OS mic hardware.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_mic_enabled(handle: *mut c_void, enabled: u8) -> u8 {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(mic_mu) = viewer.mic.as_ref() else {
        return 0;
    };
    let Ok(mic) = mic_mu.lock() else {
        return 0;
    };
    if enabled != 0 {
        if mic.revoked() || mic.failed() {
            return 0;
        }
        let _ = mic.authorise();
        mic.set_enabled(true);
    } else {
        mic.set_enabled(false);
    }
    1
}

/// Return the viewer's current uplink camera state (`PLUGGED_IN_CAMERA_STATE_*`).
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_get_camera_state(handle: *mut c_void) -> i32 {
    if handle.is_null() {
        return i32::from(CAMERA_STATE_UNAVAILABLE);
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    i32::from(ios_camera_state_and_facing(viewer).0)
}

/// Return `1` ONLY when local camera is enabled AND an active host camera grant exists
/// (`CAMERA_STATE_LIVE`), so mobile clients gate hardware camera capture on host grant.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_camera_capture_wanted(handle: *mut c_void) -> u8 {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return 0;
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return 0;
    };
    u8::from(cam.capture_wanted())
}

/// Return the viewer's current uplink camera facing (`PLUGGED_IN_CAMERA_FACING_*`).
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_get_camera_facing(handle: *mut c_void) -> i32 {
    if handle.is_null() {
        return i32::from(CAMERA_FACING_FRONT);
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    i32::from(ios_camera_state_and_facing(viewer).1)
}

/// Enable (`enabled != 0`) or disable (`enabled == 0`) local viewer camera uplink.
/// Disabling immediately mutes `CameraSource`, clears queued frames, and drops any active
/// `VTCompressionSession`.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_set_camera_enabled(handle: *mut c_void, enabled: u8) -> u8 {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return 0;
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return 0;
    };
    u8::from(cam.set_enabled(enabled != 0))
}

/// Toggle local uplink camera facing (`Front <-> Back`) and drop any active encoder so no
/// stale frames from the previous lens can escape.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_flip_camera(handle: *mut c_void) -> u8 {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return 0;
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return 0;
    };
    let _ = cam.flip();
    1
}

/// Submit one bi-planar NV12 camera frame for hardware H.264 uplink encoding.
///
/// Fast-returns `0` before copying any pixel bytes when the camera is disabled, muted,
/// unrequested, revoked, facing-mismatched, or stamped with `capture_ts_us == 0`.
/// Strictly validates pointers, even dimensions (`16..=3840`), strides (`>= width`),
/// `min_strided_plane_len`, facing, and rotation.
///
/// # Safety
/// - `handle` must be null or a live handle.
/// - `y_ptr` must be readable for `y_len` bytes and `uv_ptr` must be readable for `uv_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_push_camera_nv12(
    handle: *mut c_void,
    y_ptr: *const u8,
    y_len: usize,
    uv_ptr: *const u8,
    uv_len: usize,
    width: i32,
    height: i32,
    y_stride: i32,
    uv_stride: i32,
    facing_code: i32,
    rotation_deg: i32,
    capture_ts_us: u64,
) -> u8 {
    if handle.is_null() || y_ptr.is_null() || uv_ptr.is_null() || capture_ts_us == 0 {
        return 0;
    }
    let Some(layout) = validate_camera_nv12_ffi(
        width,
        height,
        y_stride,
        uv_stride,
        y_len,
        uv_len,
        facing_code,
        rotation_deg,
    ) else {
        return 0;
    };
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return 0;
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return 0;
    };
    // Fast-return before reading/copying pixel memory if camera is inactive or wrong facing.
    if !cam.is_push_eligible(layout.facing) {
        return 0;
    }
    // SAFETY: `y_ptr` is non-null and `validate_camera_nv12_ffi` verified `y_len >= layout.y_min_len <= isize::MAX`.
    let y_slice = unsafe { std::slice::from_raw_parts(y_ptr, layout.y_min_len) };
    // SAFETY: `uv_ptr` is non-null and `validate_camera_nv12_ffi` verified `uv_len >= layout.uv_min_len <= isize::MAX`.
    let uv_slice = unsafe { std::slice::from_raw_parts(uv_ptr, layout.uv_min_len) };
    u8::from(cam.push_nv12(y_slice, uv_slice, layout, capture_ts_us))
}

/// Live companion carrier tier code (`CarrierTier::to_code`: `0` DirectLan, `1`
/// TailscaleDirect, `2` TailscaleRelay, `3` IrohDirect, `4` IrohRelay (`| 0x80` when
/// `CappedRecovery`-clamped), `5` Idle, `6` Unavailable).
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_get_carrier_tier(handle: *mut c_void) -> u8 {
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let session = unsafe { viewer_session(handle) };
    let (tier, path) = crate::wan_hud::backend_link(session);
    let hud = crate::wan_hud::global().snapshot(tier, path);
    hud.carrier_tier_code
}

/// Forward an `NWPathMonitor.pathUpdateHandler` transition (`kind`: `0` Wi-Fi, `1` cellular,
/// `2` ethernet, other = offline; `interface_name` optional, e.g. `"en0"`). Rebinds the pinned
/// viewer's `quinn` endpoints and, when Tier 3 is active, its `iroh` rig at once.
///
/// # Safety
/// `handle` must be null or a live handle; `interface_name` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_notify_network_change(
    handle: *mut c_void,
    kind: i32,
    interface_name: *const c_char,
) {
    // SAFETY: Caller guarantees `interface_name` is null or a valid NUL-terminated C string.
    let interface_name = unsafe { cstr_to_option(interface_name) };
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    if let Some(session) = unsafe { viewer_session(handle) } {
        session.notify_network_change(crate::mobile_network_kind_from_code(kind), interface_name);
    }
}

/// `1` while the media leg is relayed over HTTPS/TCP and clamped (`Relayed · Low-Bandwidth`).
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_is_relayed_low_bandwidth(handle: *mut c_void) -> u8 {
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let session = unsafe { viewer_session(handle) };
    let (tier, path) = crate::wan_hud::backend_link(session);
    u8::from(crate::wan_hud::global().is_relayed_low_bandwidth(tier, &path))
}

/// WAN HUD JSON (tier, pill, stress state, latest 10 Hz waterfall sample). Free with
/// [`plugged_in_ios_free_string`].
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_get_wan_hud_json(handle: *mut c_void) -> *mut c_char {
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let session = unsafe { viewer_session(handle) };
    let (tier, path) = crate::wan_hud::backend_link(session);
    let snap = crate::wan_hud::global().snapshot(tier, path);
    alloc_c_string(&serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_owned()))
}

/// Start a stress preset (`"path_roam"`, `"netem_loss_2pct"`, `"abr_keyframe_sweep"`).
/// Returns `1` when the preset is known (host applies it only with `diagnostics_stress`).
///
/// # Safety
/// `handle` must be null or a live handle; `preset` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_stress_start(
    handle: *mut c_void,
    preset: *const c_char,
) -> u8 {
    // SAFETY: Caller guarantees `preset` is null or a valid NUL-terminated C string.
    let Some(preset) = (unsafe { cstr_to_option(preset) }) else {
        return 0;
    };
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let session = unsafe { viewer_session(handle) };
    u8::from(crate::wan_hud::global().stress_start(&preset, session))
}

/// Stop any running stress preset locally and on the host.
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_stress_stop(handle: *mut c_void) {
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let session = unsafe { viewer_session(handle) };
    crate::wan_hud::global().stress_stop(session);
}

/// Export the ratchet-compatible flight-recorder bundle JSON (`SCHEMA.md`). Free with
/// [`plugged_in_ios_free_string`].
///
/// # Safety
/// `handle` must be null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_export_flight_recorder_bundle_json(
    handle: *mut c_void,
) -> *mut c_char {
    // SAFETY: Caller guarantees `handle` is null or a live `IosViewerHandle` pointer.
    let session = unsafe { viewer_session(handle) };
    alloc_c_string(&crate::wan_hud::global().export_bundle_json(session))
}

/// Borrow the session backend of a live handle (`None` for null / stopped handles).
///
/// # Safety
/// `handle` must be null or a live `IosViewerHandle` pointer for the returned lifetime.
unsafe fn viewer_session<'a>(handle: *mut c_void) -> Option<&'a ViewerSessionBackend> {
    if handle.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    viewer.session.as_ref()
}

/// Forward a slice of viewport-emitted `InputEvent`s to an optional live `IosViewerHandle`,
/// stamping every event with the handle's single monotonic `input_seq`.
///
/// # Safety
/// `session_handle` must be null or a live `IosViewerHandle` pointer.
unsafe fn forward_viewport_events(
    session_handle: *mut c_void,
    events: &[plugged_in_protocol::InputEvent],
) {
    if session_handle.is_null() || events.is_empty() {
        return;
    }
    // SAFETY: Caller guarantees `session_handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*session_handle.cast::<IosViewerHandle>() };
    if let Some(ref session) = viewer.session {
        let forward_ts_us = now_monotonic_us();
        for ev in events {
            session.forward_input(stamp_event_seq_and_time(
                &viewer.input_seq,
                *ev,
                forward_ts_us,
            ));
        }
    }
}

#[inline]
unsafe fn write_viewport_state(
    out: *mut PluggedInViewportState,
    snap: plugged_in_core::ViewportSnapshot,
) {
    if !out.is_null() {
        // SAFETY: Caller provides a valid writable `PluggedInViewportState` pointer.
        unsafe { *out = PluggedInViewportState::from(snap) };
    }
}

/// Create a UI-thread viewport & multi-touch gesture handle that survives viewer reconnects.
#[unsafe(no_mangle)]
pub extern "C" fn plugged_in_ios_viewport_create(mode: i32) -> *mut c_void {
    let handle = Box::new(ViewportHandle::new(decode_touch_mode(mode)));
    Box::into_raw(handle).cast()
}

/// Destroy a viewport handle created by [`plugged_in_ios_viewport_create`].
///
/// # Safety
/// `vp` must be null or a live pointer not used again after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_destroy(vp: *mut c_void) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Reclaims the `Box<ViewportHandle>` created by `plugged_in_ios_viewport_create`.
    unsafe { drop(Box::from_raw(vp.cast::<ViewportHandle>())) };
}

/// Update logical view bounds and safe/overlay insets (`top`, `bottom`, `left`, `right`).
///
/// # Safety
/// `vp` must be null or a live `ViewportHandle`; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_set_layout(
    vp: *mut c_void,
    view_w: f32,
    view_h: f32,
    inset_top: f32,
    inset_bottom: f32,
    inset_left: f32,
    inset_right: f32,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let snap = handle.set_layout(
        view_w,
        view_h,
        ViewportInsets::new(inset_top, inset_bottom, inset_left, inset_right),
    );
    // SAFETY: `out` checked for null inside `write_viewport_state`.
    unsafe { write_viewport_state(out, snap) };
}

/// Update decoded remote video dimensions in pixels.
///
/// # Safety
/// `vp` must be null or a live `ViewportHandle`; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_set_video_size(
    vp: *mut c_void,
    video_w: u32,
    video_h: u32,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let snap = handle.set_video_size(video_w, video_h);
    // SAFETY: `out` checked for null inside `write_viewport_state`.
    unsafe { write_viewport_state(out, snap) };
}

/// Update explicit multi-monitor / HiDPI display geometry and encoded video dimensions.
///
/// # Safety
/// `vp` must be null or a live `ViewportHandle`; `out` may be null or writable.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn plugged_in_ios_viewport_set_display_geometry(
    vp: *mut c_void,
    display_id: u32,
    generation: u32,
    logical_w: u32,
    logical_h: u32,
    scale_milli: u32,
    encoded_w: u32,
    encoded_h: u32,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let snap = handle.set_display_geometry(ViewportDisplayGeometry {
        display_id,
        generation,
        logical_w,
        logical_h,
        scale_milli,
        encoded_w,
        encoded_h,
    });
    // SAFETY: `out` checked for null inside `write_viewport_state`.
    unsafe { write_viewport_state(out, snap) };
}

/// Reset per-session display geometry state (active geometry, generation fence, and saved
/// per-display viewport slots) so a new or restarted host never inherits stale state.
///
/// # Safety
/// `vp` must be null or a live `ViewportHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_reset_display_session(vp: *mut c_void) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    handle.reset_display_session();
}

/// Update Reduce Motion preference (`reduce_motion != 0` disables snap/toggle animations).
///
/// # Safety
/// `vp` must be null or a live `ViewportHandle`; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_set_reduce_motion(
    vp: *mut c_void,
    reduce_motion: u8,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let snap = handle.set_reduce_motion(reduce_motion != 0);
    // SAFETY: `out` checked for null inside `write_viewport_state`.
    unsafe { write_viewport_state(out, snap) };
}

/// Switch touch mode (`0 = Direct`, `1 = Trackpad`), cancelling any active gesture cleanly.
///
/// # Safety
/// `vp` and `session_handle` must be null or live handles; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_set_mode(
    vp: *mut c_void,
    session_handle: *mut c_void,
    mode: i32,
    ts_us: u64,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let event_ts = if ts_us > 0 { ts_us } else { now_monotonic_us() };
    let mut events = empty_viewport_event_buf();
    let (n, snap) = handle.set_mode(decode_touch_mode(mode), event_ts, &mut events);
    // SAFETY: Caller guarantees `session_handle` is null or live.
    unsafe {
        forward_viewport_events(session_handle, &events[..n]);
        write_viewport_state(out, snap);
    }
}

/// Seed the viewport's virtual cursor from a host `PICR` snapshot without moving the viewport.
///
/// # Safety
/// `vp` must be null or a live `ViewportHandle`; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_sync_cursor(
    vp: *mut c_void,
    norm_x: f32,
    norm_y: f32,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let snap = handle.sync_remote_cursor(norm_x, norm_y);
    // SAFETY: `out` checked for null inside `write_viewport_state`.
    unsafe { write_viewport_state(out, snap) };
}

/// Process an atomic multi-touch frame in view logical points and forward emitted input events
/// to `session_handle` (when non-null).
///
/// # Safety
/// `vp` and `session_handle` must be null or live; `points` must be valid for `count` items.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_touch_frame(
    vp: *mut c_void,
    session_handle: *mut c_void,
    points: *const PluggedInTouchFramePoint,
    count: u32,
    ts_us: u64,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let mut buf = [TouchFramePoint::new(0, 0.0, 0.0, TouchPhase::Move); MAX_TOUCH_FINGERS];
    let mut len = 0usize;
    if !points.is_null() && count > 0 {
        let cap = (count as usize).min(MAX_TOUCH_FINGERS);
        // SAFETY: Caller guarantees `points` is readable for at least `count` elements.
        let slice = unsafe { std::slice::from_raw_parts(points, cap) };
        for p in slice {
            if let Some(phase) = decode_touch_phase(p.phase) {
                buf[len] = TouchFramePoint::new(p.id, p.x_pt, p.y_pt, phase);
                len += 1;
            }
        }
    }
    let event_ts = if ts_us > 0 { ts_us } else { now_monotonic_us() };
    let mut events = empty_viewport_event_buf();
    let (n, snap) = handle.process_frame(&buf[..len], event_ts, &mut events);
    // SAFETY: Caller guarantees `session_handle` is null or live.
    unsafe {
        forward_viewport_events(session_handle, &events[..n]);
        write_viewport_state(out, snap);
    }
}

/// Advance viewport timers (hold-drag arm, delayed tap release, edge auto-pan, snap animation).
///
/// # Safety
/// `vp` and `session_handle` must be null or live; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_tick(
    vp: *mut c_void,
    session_handle: *mut c_void,
    ts_us: u64,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let event_ts = if ts_us > 0 { ts_us } else { now_monotonic_us() };
    let mut events = empty_viewport_event_buf();
    let (n, snap) = handle.tick(event_ts, &mut events);
    // SAFETY: Caller guarantees `session_handle` is null or live.
    unsafe {
        forward_viewport_events(session_handle, &events[..n]);
        write_viewport_state(out, snap);
    }
}

/// Toggle between aspect-fit (`1.0x`) and last zoom level (default `2.0x`).
///
/// # Safety
/// `vp` must be null or live; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_toggle_zoom(
    vp: *mut c_void,
    ts_us: u64,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let event_ts = if ts_us > 0 { ts_us } else { now_monotonic_us() };
    let snap = handle.toggle_zoom(event_ts);
    // SAFETY: `out` checked for null inside `write_viewport_state`.
    unsafe { write_viewport_state(out, snap) };
}

/// Reset zoom cleanly to aspect-fit (`1.0x`).
///
/// # Safety
/// `vp` must be null or live; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_reset_fit(
    vp: *mut c_void,
    ts_us: u64,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let event_ts = if ts_us > 0 { ts_us } else { now_monotonic_us() };
    let snap = handle.reset_fit(event_ts);
    // SAFETY: `out` checked for null inside `write_viewport_state`.
    unsafe { write_viewport_state(out, snap) };
}

/// Programmatic multiplicative zoom (for example VoiceOver actions).
///
/// # Safety
/// `vp` must be null or live; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_zoom_by(
    vp: *mut c_void,
    factor: f32,
    ts_us: u64,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let event_ts = if ts_us > 0 { ts_us } else { now_monotonic_us() };
    let snap = handle.zoom_by(factor, event_ts);
    // SAFETY: `out` checked for null inside `write_viewport_state`.
    unsafe { write_viewport_state(out, snap) };
}

/// Programmatic pan in logical view points (for accessibility actions).
///
/// # Safety
/// `vp` must be null or live; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_pan_by(
    vp: *mut c_void,
    dx_pt: f32,
    dy_pt: f32,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let snap = handle.pan_by(dx_pt, dy_pt);
    // SAFETY: `out` checked for null inside `write_viewport_state`.
    unsafe { write_viewport_state(out, snap) };
}

/// Cancel all active contacts, end any open scroll, and release any held mouse button.
///
/// # Safety
/// `vp` and `session_handle` must be null or live; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_cancel(
    vp: *mut c_void,
    session_handle: *mut c_void,
    ts_us: u64,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let event_ts = if ts_us > 0 { ts_us } else { now_monotonic_us() };
    let mut events = empty_viewport_event_buf();
    let (n, snap) = handle.cancel(event_ts, &mut events);
    // SAFETY: Caller guarantees `session_handle` is null or live.
    unsafe {
        forward_viewport_events(session_handle, &events[..n]);
        write_viewport_state(out, snap);
    }
}

/// Read the latest render-ready viewport snapshot.
///
/// # Safety
/// `vp` must be null or live; `out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_viewport_get(
    vp: *mut c_void,
    out: *mut PluggedInViewportState,
) {
    if vp.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*vp.cast::<ViewportHandle>() };
    let snap = handle.take_snapshot();
    // SAFETY: `out` checked for null inside `write_viewport_state`.
    unsafe { write_viewport_state(out, snap) };
}

/// Free a C string previously returned by `plugged_in_ios_*` functions.
///
/// # Safety
/// `ptr` must be null or a pointer returned by a `plugged_in_ios_*` function that has not yet
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Reclaims the `CString` allocated by `CString::into_raw`.
    unsafe { drop(CString::from_raw(ptr)) };
}

/// Shut down the live iPadOS/iOS viewer session, emit final `SessionMeta` + flush traces (when
/// running in Seat v2 pinned mode), and free the opaque native handle.
///
/// # Safety
/// `handle` must be null or a live handle that is not used again after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_stop_viewer(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Reconstructs the `Box<IosViewerHandle>` created on start, stops uplinks first,
    // joins the viewer thread, flushes telemetry, and frees it.
    let mut viewer = unsafe { Box::from_raw(handle.cast::<IosViewerHandle>()) };
    viewer.active.store(false, Ordering::Release);
    wake_apple_portal_state(&viewer);
    viewer.frame_gate.disable_and_drain();
    let old_frame_with_gen = viewer
        .frame_with_gen_cb
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    if let Some(old) = old_frame_with_gen {
        old.gate.disable_and_drain();
    }
    let old_cursor = viewer
        .cursor_cb
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    if let Some(old) = old_cursor {
        old.gate.disable_and_drain();
    }
    let old_display_geometry = viewer
        .display_geometry_cb
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    if let Some(old) = old_display_geometry {
        old.gate.disable_and_drain();
    }
    let old_portal_rect = viewer
        .portal_rect_cb
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    if let Some(old) = old_portal_rect {
        old.gate.disable_and_drain();
    }
    let old_portal_frame = viewer
        .portal_frame_cb
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    if let Some(old) = old_portal_frame {
        old.gate.disable_and_drain();
    }
    if let Ok(mut tracker) = viewer.portal_decode_states.lock() {
        tracker.reset_all();
    }
    if let Ok(mut wakeup) = viewer.portal_state_wakeup.lock()
        && let Some(w) = wakeup.take()
    {
        w.notify_one();
    }
    let old_static_tile = viewer
        .static_tile_cb
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    if let Some(old) = old_static_tile {
        old.gate.disable_and_drain();
    }

    if let Some(mic_mu) = viewer.mic.take() {
        if let Ok(mic) = mic_mu.lock() {
            mic.stop();
        }
        drop(mic_mu);
    }
    if let Some(cam_mu) = viewer.camera.take()
        && let Ok(cam) = cam_mu.into_inner()
    {
        cam.revoke_and_drop();
    }

    let telemetry = viewer
        .session
        .as_ref()
        .and_then(|s| s.pinned_telemetry().cloned());
    if let Some(session) = viewer.session.take() {
        session.shutdown();
        drop(session);
    }

    if let (Some(hub), Some(meta_ctx)) = (telemetry, viewer.meta_ctx.as_ref()) {
        let (width, height) = viewer
            .state
            .lock()
            .ok()
            .map(|st| (st.snapshot.width, st.snapshot.height))
            .unwrap_or((1920, 1080));
        meta_ctx.emit_to_hub(
            &hub,
            width,
            height,
            viewer.connected_us.load(Ordering::Acquire),
            viewer.first_frame_us.load(Ordering::Acquire),
            "nominal",
        );
        if let Some(ref flight_path) = viewer.default_flight_path {
            let _ = hub.dump_flight_recorder(flight_path, "ios_session_stop");
        }
        drop(hub);
    }
    drop(viewer);
}

#[cfg(test)]
mod tests {
    use super::CallbackGate;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn callback_gate_drains_in_flight_and_blocks_future_calls() {
        let gate = Arc::new(CallbackGate::new(true));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let finished = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));

        let g_worker = Arc::clone(&gate);
        let finished_worker = Arc::clone(&finished);
        let calls_worker = Arc::clone(&calls);
        let worker = thread::spawn(move || {
            g_worker.with_active(|| {
                calls_worker.fetch_add(1, Ordering::SeqCst);
                entered_tx.send(()).expect("signal entered");
                release_rx.recv().expect("wait for release");
                finished_worker.store(true, Ordering::SeqCst);
            });
        });

        entered_rx.recv().expect("worker entered callback");

        let g_drain = Arc::clone(&gate);
        let (drained_tx, drained_rx) = mpsc::channel();
        let drainer = thread::spawn(move || {
            g_drain.disable_and_drain();
            drained_tx.send(()).expect("signal drained");
        });

        // `disable_and_drain` must block until the in-flight callback returns.
        assert!(
            drained_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "disable_and_drain returned while callback was still active"
        );
        assert!(!finished.load(Ordering::SeqCst));

        release_tx.send(()).expect("release worker");
        drained_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("disable_and_drain should complete after callback exits");
        assert!(finished.load(Ordering::SeqCst));

        worker.join().expect("worker thread joined");
        drainer.join().expect("drainer thread joined");

        // Any subsequent invocation must be skipped.
        gate.with_active(|| {
            calls.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn callback_gate_recovers_from_poisoned_rwlock() {
        let gate = Arc::new(CallbackGate::new(true));
        let g = Arc::clone(&gate);
        let _ = thread::spawn(move || {
            g.with_active(|| panic!("intentional poison"));
        })
        .join();

        let ran = AtomicBool::new(false);
        gate.with_active(|| ran.store(true, Ordering::SeqCst));
        assert!(ran.load(Ordering::SeqCst));

        gate.disable_and_drain();
        let ran_after = AtomicBool::new(false);
        gate.with_active(|| ran_after.store(true, Ordering::SeqCst));
        assert!(!ran_after.load(Ordering::SeqCst));
    }

    #[test]
    fn r41_m7_prepare_pinned_viewer_always_emits_video_chroma_field() {
        use std::ffi::CStr;
        let mut ready_ptr: *mut std::os::raw::c_char = std::ptr::null_mut();
        // SAFETY: `ready_ptr` points to valid writable storage and is freed below.
        let handle = unsafe { super::plugged_in_ios_prepare_pinned_viewer(&mut ready_ptr) };
        assert!(!handle.is_null());
        assert!(!ready_ptr.is_null());
        // SAFETY: `ready_ptr` is a valid NUL-terminated UTF-8 string allocated by `alloc_c_string`.
        let json_str = unsafe { CStr::from_ptr(ready_ptr) }
            .to_str()
            .expect("valid utf8")
            .to_owned();
        // SAFETY: Free both handles returned by `plugged_in_ios_prepare_pinned_viewer`.
        unsafe {
            super::plugged_in_ios_free_string(ready_ptr);
            super::plugged_in_ios_cancel_prepared_pinned_viewer(handle);
        }
        let val: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
        assert!(
            val.get("video_chroma").is_some(),
            "R41 M7: PINNED_READY must always include video_chroma (even for NV12-only viewers): {json_str}"
        );
    }

    #[test]
    fn r46_h2_apple_portal_sink_delivers_hidden_rect_after_frame_cb_removed() {
        use std::ffi::c_void;
        use std::sync::Mutex;

        use plugged_in_protocol::PortalRect;
        use plugged_in_session::PortalReceiverSink;

        #[allow(clippy::too_many_arguments)]
        extern "C" fn record_rect_cb(
            ctx: *mut c_void,
            stream_id: u8,
            _norm_x: f32,
            _norm_y: f32,
            _norm_w: f32,
            _norm_h: f32,
            _z_order: i32,
            visible: u8,
            generation: u32,
        ) -> i32 {
            // SAFETY: `ctx` points to a live `Mutex<Vec<(u8, u8, u32)>>` for this test.
            let log = unsafe { &*ctx.cast::<Mutex<Vec<(u8, u8, u32)>>>() };
            log.lock()
                .expect("log lock")
                .push((stream_id, visible, generation));
            1
        }

        #[allow(clippy::too_many_arguments)]
        extern "C" fn noop_frame_cb(
            _ctx: *mut c_void,
            _stream_id: u8,
            _frame_id: u32,
            _width: u32,
            _height: u32,
            _is_keyframe: u8,
            _vps_ptr: *const u8,
            _vps_len: usize,
            _sps_ptr: *const u8,
            _sps_len: usize,
            _pps_ptr: *const u8,
            _pps_len: usize,
            _hvcc_ptr: *const u8,
            _hvcc_len: usize,
        ) {
        }

        let log: Mutex<Vec<(u8, u8, u32)>> = Mutex::new(Vec::new());
        let active = Arc::new(AtomicBool::new(true));
        let rect_cb = Arc::new(Mutex::new(Some(super::RegisteredPortalRectCallback {
            cb: record_rect_cb,
            ctx: super::SendCtx(std::ptr::from_ref(&log).cast_mut().cast()),
            gate: Arc::new(CallbackGate::new(true)),
        })));
        let frame_cb = Arc::new(Mutex::new(Some(super::RegisteredPortalFrameCallback {
            cb: noop_frame_cb,
            ctx: super::SendCtx(std::ptr::null_mut()),
            gate: Arc::new(CallbackGate::new(true)),
        })));
        let sink = super::ApplePortalSink {
            active: Arc::clone(&active),
            rect_cb: Arc::clone(&rect_cb),
            frame_cb: Arc::clone(&frame_cb),
            decode_states: super::new_portal_decode_states(),
            state_wakeup: Arc::new(Mutex::new(None)),
        };

        let visible_rect = PortalRect {
            stream_id: 1,
            norm_x: 0.25,
            norm_y: 0.25,
            norm_w: 0.5,
            norm_h: 0.5,
            z_order: 1,
            visible: true,
            generation: 7,
        };
        let hidden_rect = PortalRect {
            stream_id: 1,
            norm_x: 0.0,
            norm_y: 0.0,
            norm_w: 0.0,
            norm_h: 0.0,
            z_order: 0,
            visible: false,
            generation: 7,
        };

        assert!(sink.is_ready());
        assert!(sink.on_portal_rect(visible_rect, 7));

        // Removing `frame_cb` while `rect_cb` stays installed must keep blocking visible layouts
        // while still delivering local hide rects (`visible == false`) through `rect_cb`.
        *frame_cb.lock().expect("frame_cb lock") = None;
        assert!(!sink.is_ready());
        assert!(!sink.on_portal_rect(visible_rect, 8));
        assert!(sink.on_portal_rect(hidden_rect, 7));

        // Inactive sinks must not dispatch even hidden rects.
        active.store(false, Ordering::Release);
        assert!(!sink.on_portal_rect(hidden_rect, 8));

        let recorded = log.lock().expect("log lock").clone();
        assert_eq!(recorded, vec![(1, 1, 7), (1, 0, 7)]);
    }

    #[test]
    fn r48_h4_apple_portal_readiness_invalidated_on_stream_replacement_and_gen_change() {
        use std::ffi::c_void;
        use std::sync::Mutex;

        use plugged_in_protocol::PortalRect;
        use plugged_in_session::PortalReceiverSink;

        #[allow(clippy::too_many_arguments)]
        extern "C" fn accept_rect_cb(
            _ctx: *mut c_void,
            _stream_id: u8,
            _norm_x: f32,
            _norm_y: f32,
            _norm_w: f32,
            _norm_h: f32,
            _z_order: i32,
            _visible: u8,
            _generation: u32,
        ) -> i32 {
            1
        }

        #[allow(clippy::too_many_arguments)]
        extern "C" fn noop_frame_cb(
            _ctx: *mut c_void,
            _stream_id: u8,
            _frame_id: u32,
            _width: u32,
            _height: u32,
            _is_keyframe: u8,
            _vps_ptr: *const u8,
            _vps_len: usize,
            _sps_ptr: *const u8,
            _sps_len: usize,
            _pps_ptr: *const u8,
            _pps_len: usize,
            _hvcc_ptr: *const u8,
            _hvcc_len: usize,
        ) {
        }

        let decode_states = super::new_portal_decode_states();
        let sink = super::ApplePortalSink {
            active: Arc::new(AtomicBool::new(true)),
            rect_cb: Arc::new(Mutex::new(Some(super::RegisteredPortalRectCallback {
                cb: accept_rect_cb,
                ctx: super::SendCtx(std::ptr::null_mut()),
                gate: Arc::new(CallbackGate::new(true)),
            }))),
            frame_cb: Arc::new(Mutex::new(Some(super::RegisteredPortalFrameCallback {
                cb: noop_frame_cb,
                ctx: super::SendCtx(std::ptr::null_mut()),
                gate: Arc::new(CallbackGate::new(true)),
            }))),
            decode_states: Arc::clone(&decode_states),
            state_wakeup: Arc::new(Mutex::new(None)),
        };

        let rect_for = |stream_id: u8, generation: u32| PortalRect {
            stream_id,
            norm_x: 0.25,
            norm_y: 0.25,
            norm_w: 0.5,
            norm_h: 0.5,
            z_order: 1,
            visible: true,
            generation,
        };

        // 1. Show stream 1 (gen 1) and mark decoded ready.
        assert!(sink.on_portal_rect(rect_for(1, 1), 1));
        assert!(!sink.portal_input_ready(1, 1));
        decode_states
            .lock()
            .unwrap()
            .notify_decode_state(1, super::PORTAL_DECODE_STATE_READY);
        assert!(sink.portal_input_ready(1, 1));
        assert!(!sink.portal_input_ready(1, 2));

        // 2. Show stream 2 (gen 1) without hiding stream 1 -> displaces stream 1 surface.
        assert!(sink.on_portal_rect(rect_for(2, 1), 1));
        assert!(
            !sink.portal_input_ready(1, 1),
            "R48 H4: displacing stream 1 with stream 2 must revoke stream 1 readiness"
        );
        assert!(!sink.portal_input_ready(2, 1));

        // 3. Show stream 1 again at generation 2 BEFORE decoding another frame -> NOT ready!
        assert!(sink.on_portal_rect(rect_for(1, 2), 2));
        assert!(
            !sink.portal_input_ready(1, 2),
            "R48 H4: re-shown stream 1 at gen 2 must not be ready before decoding a fresh frame"
        );
        assert!(!sink.portal_input_ready(1, 1));

        // 4. Decode succeeds on stream 1 gen 2 -> ready for gen 2 only.
        decode_states
            .lock()
            .unwrap()
            .notify_decode_state(1, super::PORTAL_DECODE_STATE_READY);
        assert!(sink.portal_input_ready(1, 2));
        assert!(!sink.portal_input_ready(1, 1));

        // 5. Moving/resizing the SAME active stream 1 to gen 3 preserves readiness.
        assert!(sink.on_portal_rect(rect_for(1, 3), 3));
        assert!(sink.portal_input_ready(1, 3));
        assert!(!sink.portal_input_ready(1, 2));
    }
}
