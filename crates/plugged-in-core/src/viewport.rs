//! Pure-Rust, zero-allocation mobile viewport transform and unified multi-touch gesture engine
//! (`#![forbid(unsafe_code)]`).
//!
//! Single source of truth for iOS (`PluggedInAppleSurface`) and Android (`dev.pluggedin.surface`):
//! - Inset-aware aspect-fit layout, zoom (`1.0x..=z_max`), focal-point pinch, hard edge clamps,
//!   rotation preservation, and resolution/aspect-change rules.
//! - Unified Direct & Trackpad gesture arbitration processing whole touch frames in view
//!   points/dp so two-finger pinch never leaks remote scrolls or clicks, dragging works cleanly
//!   in both modes (Direct hold-drag + Trackpad tap-then-drag), and zero stuck mouse buttons or
//!   unclosed scrolls can ever occur.

use plugged_in_protocol::{InputEvent, InputKind, ScrollPhase};

use crate::gesture::{
    MAX_TOUCH_FINGERS, MOUSE_BUTTON_LEFT, MOUSE_BUTTON_RIGHT, TouchMode, TouchPhase,
};

/// Maximum number of [`InputEvent`]s emitted by a single viewport frame or tick.
pub const MAX_VIEWPORT_EVENTS: usize = 12;

/// Minimum allowed zoom factor (aspect-fit).
pub const MIN_ZOOM: f32 = 1.0;
/// Lower bound on the dynamic maximum zoom cap.
pub const MIN_MAX_ZOOM: f32 = 4.0;
/// Upper bound on the dynamic maximum zoom cap.
pub const MAX_MAX_ZOOM: f32 = 10.0;
/// Release zoom below this threshold snaps cleanly back to `1.0x` fit.
pub const DEFAULT_SNAP_TO_FIT_THRESHOLD: f32 = 1.08;
/// Default toggle zoom level when no prior zoom was chosen.
pub const DEFAULT_TOGGLE_ZOOM: f32 = 2.0;

/// Snapshot bitflag: viewport is zoomed past aspect-fit (`zoom > 1.001`).
pub const VIEWPORT_FLAG_ZOOMED: u32 = 1 << 0;
/// Snapshot bitflag: platform should keep running its vsync tick callback.
pub const VIEWPORT_FLAG_NEEDS_TICK: u32 = 1 << 1;
/// Snapshot bitflag: edge-triggered haptic pulse (for example Direct drag-arm hold).
pub const VIEWPORT_FLAG_HAPTIC: u32 = 1 << 2;
/// Snapshot bitflag: cursor overlay should render the engine's predicted cursor instead of `PICR`.
pub const VIEWPORT_FLAG_PREDICTED_CURSOR: u32 = 1 << 3;
/// Snapshot bitflag: viewport origin, size, or zoom changed since the previous snapshot.
pub const VIEWPORT_FLAG_TRANSFORM_CHANGED: u32 = 1 << 4;
/// Snapshot bitflag: user is actively pinching (show transient zoom badge).
pub const VIEWPORT_FLAG_PINCH_ACTIVE: u32 = 1 << 5;
/// Snapshot bitflag: one-shot flag set when a remote mouse button press was emitted.
/// Cleared when taken (like [`VIEWPORT_FLAG_HAPTIC`]); never set on local pinch, pan, or hover.
pub const VIEWPORT_FLAG_REMOTE_POINTER_CLICK: u32 = 1 << 6;
/// Snapshot bitflag: continuous animation or edge auto-pan requires display-rate ticks.
/// [`VIEWPORT_FLAG_NEEDS_TICK`] remains set for both continuous ticks and stationary deadlines.
pub const VIEWPORT_FLAG_CONTINUOUS_TICK: u32 = 1 << 7;

const EPS: f32 = 1e-4;
const SNAP_ANIM_DURATION_US: u64 = 140_000;
const PREDICTED_CURSOR_SETTLE_US: u64 = 120_000;
const MAX_SAVED_DISPLAY_VIEWPORTS: usize = 4;

/// Explicit display identity, generation, logical dimensions, HiDPI scale, and encoded stream
/// dimensions for multi-monitor and ABR-aware viewport preservation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ViewportDisplayGeometry {
    pub display_id: u32,
    pub generation: u32,
    pub logical_w: u32,
    pub logical_h: u32,
    /// Scale factor in thousandths (`1000` = 1.0x, `2000` = 2.0x Retina/HiDPI).
    pub scale_milli: u32,
    pub encoded_w: u32,
    pub encoded_h: u32,
}

#[derive(Clone, Copy, Debug)]
struct SavedDisplayViewport {
    display_id: u32,
    logical_aspect: f32,
    zoom: f32,
    anchor_norm_x: f32,
    anchor_norm_y: f32,
    last_nonzero_zoom: f32,
    lru_tick: u64,
}

/// Safe-area and overlay bar insets in logical view points/dp.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ViewportInsets {
    pub top: f32,
    pub bottom: f32,
    pub left: f32,
    pub right: f32,
}

impl ViewportInsets {
    #[inline]
    #[must_use]
    pub const fn new(top: f32, bottom: f32, left: f32, right: f32) -> Self {
        Self {
            top,
            bottom,
            left,
            right,
        }
    }

    #[inline]
    fn sanitized(self) -> Self {
        Self {
            top: sanitize_nonneg(self.top),
            bottom: sanitize_nonneg(self.bottom),
            left: sanitize_nonneg(self.left),
            right: sanitize_nonneg(self.right),
        }
    }
}

/// One finger contact inside an atomic multi-touch frame (coordinates in view logical points/dp).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TouchFramePoint {
    pub id: u32,
    pub x_pt: f32,
    pub y_pt: f32,
    pub phase: TouchPhase,
}

impl TouchFramePoint {
    #[inline]
    #[must_use]
    pub const fn new(id: u32, x_pt: f32, y_pt: f32, phase: TouchPhase) -> Self {
        Self {
            id,
            x_pt,
            y_pt,
            phase,
        }
    }
}

/// Tunable viewport and multi-touch gesture parameters (all spatial thresholds in view points/dp).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ViewportConfig {
    pub mode: TouchMode,
    pub tap_max_us: u64,
    pub two_finger_tap_max_us: u64,
    pub tap_slop_pt: f32,
    pub hold_arm_us: u64,
    pub hold_drag_slop_pt: f32,
    pub trackpad_tap_drag_window_us: u64,
    pub double_tap_window_us: u64,
    pub double_tap_snap_pt: f32,
    pub pinch_span_threshold_pt: f32,
    pub scroll_centroid_threshold_pt: f32,
    pub pinch_ratio_bias: f32,
    pub snap_to_fit_threshold: f32,
    pub default_toggle_zoom: f32,
    pub trackpad_gain: f32,
    pub trackpad_accel_max: f32,
    pub scroll_px_per_pt: f32,
    pub natural_scroll: bool,
    pub edge_autopan_margin_pt: f32,
    pub edge_autopan_max_speed_pt_per_s: f32,
    pub reduce_motion: bool,
}

impl Default for ViewportConfig {
    fn default() -> Self {
        Self {
            mode: TouchMode::Trackpad,
            tap_max_us: 220_000,
            two_finger_tap_max_us: 250_000,
            tap_slop_pt: 10.0,
            hold_arm_us: 400_000,
            hold_drag_slop_pt: 6.0,
            trackpad_tap_drag_window_us: 180_000,
            double_tap_window_us: 300_000,
            double_tap_snap_pt: 24.0,
            pinch_span_threshold_pt: 12.0,
            scroll_centroid_threshold_pt: 8.0,
            pinch_ratio_bias: 1.25,
            snap_to_fit_threshold: DEFAULT_SNAP_TO_FIT_THRESHOLD,
            default_toggle_zoom: DEFAULT_TOGGLE_ZOOM,
            trackpad_gain: 1.2,
            trackpad_accel_max: 2.8,
            scroll_px_per_pt: 1.5,
            natural_scroll: true,
            edge_autopan_margin_pt: 40.0,
            edge_autopan_max_speed_pt_per_s: 360.0,
            reduce_motion: false,
        }
    }
}

/// Render-ready snapshot consumed by iOS Metal / CoreAnimation and Android `SurfaceView`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ViewportSnapshot {
    /// Content rect origin X in view logical points/dp.
    pub origin_x: f32,
    /// Content rect origin Y in view logical points/dp.
    pub origin_y: f32,
    /// Scaled content width in view logical points/dp (`fit_w * zoom`).
    pub content_w: f32,
    /// Scaled content height in view logical points/dp (`fit_h * zoom`).
    pub content_h: f32,
    /// Aspect-fit width at `1.0x` in view logical points/dp.
    pub fit_w: f32,
    /// Aspect-fit height at `1.0x` in view logical points/dp.
    pub fit_h: f32,
    /// Current zoom factor (`1.0..=max_zoom`).
    pub zoom: f32,
    /// Maximum allowed zoom factor for the current view + video dimensions.
    pub max_zoom: f32,
    /// Normalized cursor X (`0.0..=1.0`) to display when `VIEWPORT_FLAG_PREDICTED_CURSOR` is set.
    pub cursor_norm_x: f32,
    /// Normalized cursor Y (`0.0..=1.0`) to display when `VIEWPORT_FLAG_PREDICTED_CURSOR` is set.
    pub cursor_norm_y: f32,
    /// Bitmask of `VIEWPORT_FLAG_*`.
    pub flags: u32,
}

#[derive(Clone, Copy, Debug)]
struct ActiveContact {
    id: u32,
    start_x: f32,
    start_y: f32,
    last_x: f32,
    last_y: f32,
    last_ts_us: u64,
    frame_dx: f32,
    frame_dy: f32,
    frame_dt_us: u64,
    frame_moved: bool,
    max_travel_pt: f32,
    started_in_video: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum InteractionState {
    #[default]
    Idle,
    /// One finger down; waiting to disambiguate tap, drag/pan/cursor, hold, or 2nd finger.
    OnePending,
    /// Direct mode: finger held past `hold_arm_us` without moving (haptic fired).
    HoldArmed,
    /// Local viewport panning (Direct mode 1-finger drag when zoomed or occluded).
    Pan,
    /// Direct mode 1-finger move when fully visible at fit (pointer hover).
    Hover,
    /// Trackpad mode 1-finger relative cursor movement (with deadzone viewport follow).
    Cursor,
    /// Active remote object drag (Direct hold-drag OR Trackpad tap-then-drag) with `LEFT` held.
    Drag,
    /// Two fingers down; waiting to disambiguate right-click tap, pinch, or remote scroll.
    TwoPending,
    /// Active local two-finger pinch-to-zoom + pan.
    Pinch,
    /// Active remote two-finger continuous scroll (`ScrollPhase::Began` already emitted).
    Scroll,
    /// Gesture ended or >2 fingers; wait until all contacts lift.
    Consumed,
}

#[derive(Clone, Copy, Debug)]
struct ViewportAnimation {
    start_ts_us: u64,
    duration_us: u64,
    from_ox: f32,
    from_oy: f32,
    from_zoom: f32,
    to_ox: f32,
    to_oy: f32,
    to_zoom: f32,
}

struct EventSink<'a> {
    out: &'a mut [InputEvent; MAX_VIEWPORT_EVENTS],
    len: usize,
}

impl<'a> EventSink<'a> {
    #[inline]
    fn new(out: &'a mut [InputEvent; MAX_VIEWPORT_EVENTS]) -> Self {
        Self { out, len: 0 }
    }

    #[inline]
    fn push(&mut self, ev: InputEvent) {
        if self.len < MAX_VIEWPORT_EVENTS {
            self.out[self.len] = ev;
            self.len += 1;
        }
    }
}

/// Zero-allocation stack-resident buffer for [`ViewportTouchEngine`] output events.
#[inline]
#[must_use]
pub const fn empty_viewport_event_buf() -> [InputEvent; MAX_VIEWPORT_EVENTS] {
    [InputEvent::new(0, 0, InputKind::MouseAbs, 0, 0, 0); MAX_VIEWPORT_EVENTS]
}

/// Unified mobile viewport transform + multi-touch gesture engine.
#[derive(Clone, Debug)]
pub struct ViewportTouchEngine {
    config: ViewportConfig,

    // Geometry & transform state (logical points/dp).
    view_w: f32,
    view_h: f32,
    insets: ViewportInsets,
    video_w: u32,
    video_h: u32,
    display_geom: Option<ViewportDisplayGeometry>,
    last_geom_generation: u32,
    saved_displays: [Option<SavedDisplayViewport>; MAX_SAVED_DISPLAY_VIEWPORTS],
    saved_display_tick: u64,
    fit_w: f32,
    fit_h: f32,
    max_zoom: f32,
    zoom: f32,
    origin_x: f32,
    origin_y: f32,
    last_nonzero_zoom: f32,
    animation: Option<ViewportAnimation>,
    transform_dirty: bool,

    // Multi-touch state.
    contacts: [Option<ActiveContact>; MAX_TOUCH_FINGERS],
    state: InteractionState,
    primary_drag_id: Option<u32>,
    gesture_start_ts_us: u64,
    last_tick_ts_us: u64,
    max_fingers_in_gesture: u8,
    max_travel_in_gesture_pt: f32,

    // Two-finger disambiguation & pinch anchors.
    two_start_centroid: (f32, f32),
    two_last_centroid: (f32, f32),
    two_start_span: f32,
    pinch_anchor_norm: (f32, f32),
    pinch_start_zoom: f32,
    pinch_start_span: f32,

    // Direct double-tap snapping.
    last_direct_tap_ts_us: u64,
    last_direct_tap_pt: (f32, f32),
    last_direct_tap_norm: (f32, f32),
    has_last_direct_tap: bool,

    // Trackpad tap-then-drag delayed release.
    pending_tap_release_deadline_us: Option<u64>,
    tap_drag_holding: bool,

    // Cursor & wire output state.
    cursor_x: f32,
    cursor_y: f32,
    cursor_seeded: bool,
    cursor_predict_until_us: u64,
    last_event_ts_us: u64,
    held_buttons_mask: u16,
    scroll_open: bool,
    pending_haptic: bool,
    pending_remote_pointer_click: bool,
    next_seq: u64,
}

impl Default for ViewportTouchEngine {
    fn default() -> Self {
        Self::new(ViewportConfig::default())
    }
}

impl ViewportTouchEngine {
    /// Construct a new viewport & gesture engine.
    #[must_use]
    pub const fn new(config: ViewportConfig) -> Self {
        Self {
            config,
            view_w: 0.0,
            view_h: 0.0,
            insets: ViewportInsets::new(0.0, 0.0, 0.0, 0.0),
            video_w: 0,
            video_h: 0,
            display_geom: None,
            last_geom_generation: 0,
            saved_displays: [None; MAX_SAVED_DISPLAY_VIEWPORTS],
            saved_display_tick: 0,
            fit_w: 0.0,
            fit_h: 0.0,
            max_zoom: MIN_MAX_ZOOM,
            zoom: MIN_ZOOM,
            origin_x: 0.0,
            origin_y: 0.0,
            last_nonzero_zoom: config.default_toggle_zoom,
            animation: None,
            transform_dirty: true,
            contacts: [None; MAX_TOUCH_FINGERS],
            state: InteractionState::Idle,
            primary_drag_id: None,
            gesture_start_ts_us: 0,
            last_tick_ts_us: 0,
            max_fingers_in_gesture: 0,
            max_travel_in_gesture_pt: 0.0,
            two_start_centroid: (0.0, 0.0),
            two_last_centroid: (0.0, 0.0),
            two_start_span: 1.0,
            pinch_anchor_norm: (0.5, 0.5),
            pinch_start_zoom: MIN_ZOOM,
            pinch_start_span: 1.0,
            last_direct_tap_ts_us: 0,
            last_direct_tap_pt: (0.0, 0.0),
            last_direct_tap_norm: (0.5, 0.5),
            has_last_direct_tap: false,
            pending_tap_release_deadline_us: None,
            tap_drag_holding: false,
            cursor_x: 0.5,
            cursor_y: 0.5,
            cursor_seeded: false,
            cursor_predict_until_us: 0,
            last_event_ts_us: 0,
            held_buttons_mask: 0,
            scroll_open: false,
            pending_haptic: false,
            pending_remote_pointer_click: false,
            next_seq: 0,
        }
    }

    /// Current configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> ViewportConfig {
        self.config
    }

    /// Update Reduce Motion preference (disables snap/toggle animations).
    #[inline]
    pub fn set_reduce_motion(&mut self, reduce_motion: bool) {
        self.config.reduce_motion = reduce_motion;
        if reduce_motion && let Some(anim) = self.animation.take() {
            self.zoom = anim.to_zoom;
            self.origin_x = anim.to_ox;
            self.origin_y = anim.to_oy;
            self.clamp_origin();
            self.transform_dirty = true;
        }
    }

    /// Current touch mode (`Direct` vs `Trackpad`).
    #[inline]
    #[must_use]
    pub const fn mode(&self) -> TouchMode {
        self.config.mode
    }

    /// Switch touch mode cleanly, cancelling any active gesture and releasing any held button or
    /// open scroll first.
    pub fn set_mode(
        &mut self,
        mode: TouchMode,
        ts_us: u64,
        out: &mut [InputEvent; MAX_VIEWPORT_EVENTS],
    ) -> usize {
        if self.config.mode == mode {
            return 0;
        }
        let n = self.cancel_all(ts_us, out);
        self.invalidate_direct_tap();
        self.config.mode = mode;
        n
    }

    /// Current bitmask of logically held mouse buttons (must be `0` when idle or cancelled).
    #[inline]
    #[must_use]
    pub const fn held_buttons_mask(&self) -> u16 {
        self.held_buttons_mask
    }

    /// Whether a `ScrollContinuous` gesture is currently open (`Began` sent without `Ended`/`Cancelled`).
    #[inline]
    #[must_use]
    pub const fn is_scroll_open(&self) -> bool {
        self.scroll_open
    }

    /// Current zoom scale (`1.0..=max_zoom`).
    #[inline]
    #[must_use]
    pub const fn zoom(&self) -> f32 {
        self.zoom
    }

    /// Maximum zoom scale for the current layout and video resolution.
    #[inline]
    #[must_use]
    pub const fn max_zoom(&self) -> f32 {
        self.max_zoom
    }

    /// Current normalized cursor position (`0.0..=1.0`).
    #[inline]
    #[must_use]
    pub const fn cursor_norm(&self) -> (f32, f32) {
        (self.cursor_x, self.cursor_y)
    }

    /// Seed or update the virtual cursor position from the host's separated `PICR` cursor feed.
    /// Never moves the viewport (only local input drives cursor-follow).
    /// While local prediction or its brief settle grace window is active, ignores stale host
    /// updates until the host catches up near the predicted position or the grace window expires.
    pub fn sync_remote_cursor(&mut self, norm_x: f32, norm_y: f32) {
        let nx = sanitize_unit(norm_x);
        let ny = sanitize_unit(norm_y);
        if !self.cursor_seeded {
            self.cursor_x = nx;
            self.cursor_y = ny;
            self.cursor_seeded = true;
            return;
        }
        if self.is_actively_predicting_cursor() {
            return;
        }
        if self.cursor_predict_until_us > self.last_event_ts_us {
            let dist = hypot2(nx - self.cursor_x, ny - self.cursor_y);
            if dist > 0.006 {
                return;
            }
            self.cursor_predict_until_us = 0;
        }
        self.cursor_x = nx;
        self.cursor_y = ny;
    }

    /// Update view bounds and safe/overlay insets (rotation, Stage Manager, toolbar, Code Keys, IME).
    ///
    /// - If previously at aspect-fit (`zoom <= 1.001`), stays at aspect-fit and re-clamps.
    /// - If zoomed, preserves visual text size (`fit_w * zoom`) and the safe-area centre point.
    pub fn set_layout(&mut self, view_w: f32, view_h: f32, insets: ViewportInsets) {
        let new_vw = sanitize_pos(view_w);
        let new_vh = sanitize_pos(view_h);
        let new_insets = insets.sanitized();
        if new_vw <= 0.0 || new_vh <= 0.0 {
            return;
        }

        let size_changed =
            (self.view_w - new_vw).abs() > 0.25 || (self.view_h - new_vh).abs() > 0.25;
        let insets_changed = (self.insets.top - new_insets.top).abs() > 0.25
            || (self.insets.bottom - new_insets.bottom).abs() > 0.25
            || (self.insets.left - new_insets.left).abs() > 0.25
            || (self.insets.right - new_insets.right).abs() > 0.25;
        if !size_changed && !insets_changed && self.fit_w > 0.0 {
            return;
        }

        let had_layout = self.view_w > 0.0 && self.view_h > 0.0 && self.fit_w > 0.0;
        let was_zoomed = had_layout && self.zoom > MIN_ZOOM + 0.001;
        let old_cw = self.fit_w * self.zoom;
        let old_safe_cx = self.insets.left + self.safe_w() * 0.5;
        let old_safe_cy = self.insets.top + self.safe_h() * 0.5;
        let (center_nx, center_ny) = if had_layout {
            self.inverse_unclamped(old_safe_cx, old_safe_cy)
        } else {
            (0.5, 0.5)
        };

        self.view_w = new_vw;
        self.view_h = new_vh;
        self.insets = new_insets;
        self.animation = None;
        self.recompute_fit_metrics();

        if size_changed && was_zoomed && self.fit_w > 0.0 {
            let preserved_z = (old_cw / self.fit_w).clamp(MIN_ZOOM, self.max_zoom);
            self.zoom = if preserved_z < self.config.snap_to_fit_threshold {
                MIN_ZOOM
            } else {
                preserved_z
            };
            let new_cw = self.fit_w * self.zoom;
            let new_ch = self.fit_h * self.zoom;
            let new_safe_cx = self.insets.left + self.safe_w() * 0.5;
            let new_safe_cy = self.insets.top + self.safe_h() * 0.5;
            self.origin_x = new_safe_cx - center_nx * new_cw;
            self.origin_y = new_safe_cy - center_ny * new_ch;
        } else if !had_layout {
            self.zoom = MIN_ZOOM;
        }

        self.clamp_origin();
        self.invalidate_direct_tap();
        self.transform_dirty = true;
    }

    /// Drop any previously advertised explicit display geometry and revert cleanly to `1.0x` fit
    /// while preserving `video_w`/`video_h` for aspect-ratio fallback.
    pub fn clear_display_geometry(&mut self, generation: u32) {
        if self.last_geom_generation > 0 && generation < self.last_geom_generation {
            return;
        }
        if generation > 0 {
            self.last_geom_generation = generation;
        }
        self.display_geom = None;
        self.animation = None;
        self.zoom = MIN_ZOOM;
        self.origin_x = 0.0;
        self.origin_y = 0.0;
        self.last_nonzero_zoom = self.config.default_toggle_zoom;
        self.recompute_fit_metrics();
        self.clamp_origin();
        self.invalidate_direct_tap();
        self.transform_dirty = true;
    }

    /// Update explicit multi-monitor / HiDPI display geometry.
    ///
    /// - An all-zero geometry payload (except `generation`) is treated as an explicit clear
    ///   sentinel and delegates to [`Self::clear_display_geometry`].
    /// - Same `display_id` and logical aspect (within 1%): preserves zoom and focal pan (ABR
    ///   downscale or HiDPI scale change), re-clamping zoom and active animation bounds.
    /// - Different `display_id`: saves the previous display's viewport into a 4-slot LRU table and
    ///   restores the target display if saved with matching logical aspect, otherwise resets to fit.
    /// - Same `display_id` with changed logical aspect (e.g. rotated monitor): clears saved state
    ///   and resets to fit.
    pub fn set_display_geometry(&mut self, geom: ViewportDisplayGeometry) {
        if geom.display_id == 0
            && geom.logical_w == 0
            && geom.logical_h == 0
            && geom.scale_milli == 0
            && geom.encoded_w == 0
            && geom.encoded_h == 0
        {
            self.clear_display_geometry(geom.generation);
            return;
        }
        if geom.logical_w == 0 || geom.logical_h == 0 || geom.encoded_w == 0 || geom.encoded_h == 0
        {
            return;
        }
        if self.last_geom_generation > 0 && geom.generation < self.last_geom_generation {
            return;
        }
        if self.display_geom == Some(geom)
            && self.video_w == geom.encoded_w
            && self.video_h == geom.encoded_h
        {
            return;
        }

        let prev_geom = self.display_geom;
        let prev_video_w = self.video_w;
        let prev_video_h = self.video_h;
        let new_logical_aspect = (geom.logical_w as f32) / (geom.logical_h as f32);

        self.display_geom = Some(geom);
        if geom.generation > 0 {
            self.last_geom_generation = geom.generation;
        }
        self.video_w = geom.encoded_w;
        self.video_h = geom.encoded_h;

        match prev_geom {
            Some(prev) if prev.display_id == geom.display_id => {
                let old_logical_aspect = (prev.logical_w as f32) / (prev.logical_h as f32);
                if aspects_match(old_logical_aspect, new_logical_aspect) {
                    // Case A: same display, ABR resolution or HiDPI scale change.
                    let safe_c = self.safe_center();
                    let had_fit = self.fit_w > EPS && self.fit_h > EPS;
                    let (anchor_nx, anchor_ny) = if had_fit {
                        self.inverse_unclamped(safe_c.0, safe_c.1)
                    } else {
                        (0.5, 0.5)
                    };
                    let old_zoom = self.zoom;
                    self.recompute_fit_metrics();
                    self.zoom = old_zoom.clamp(MIN_ZOOM, self.max_zoom);
                    if had_fit
                        && self.zoom > MIN_ZOOM + 0.001
                        && self.fit_w > EPS
                        && self.fit_h > EPS
                    {
                        self.origin_x = safe_c.0 - anchor_nx * self.content_w();
                        self.origin_y = safe_c.1 - anchor_ny * self.content_h();
                    }
                    self.reclamp_animation_bounds();
                } else {
                    // Case C: same display, logical aspect changed (e.g. rotated monitor).
                    self.clear_saved_display_viewport(geom.display_id);
                    self.recompute_fit_metrics();
                    self.animation = None;
                    self.zoom = MIN_ZOOM;
                    self.origin_x = 0.0;
                    self.origin_y = 0.0;
                }
            }
            Some(prev) => {
                // Case B: different display_id (monitor switch, even if both are 16:9).
                let prev_aspect = (prev.logical_w as f32) / (prev.logical_h as f32);
                self.save_display_viewport(prev.display_id, prev_aspect);
                self.recompute_fit_metrics();
                self.animation = None;

                if let Some(saved) = self.find_saved_display_viewport(geom.display_id) {
                    if aspects_match(saved.logical_aspect, new_logical_aspect) {
                        self.zoom = saved.zoom.clamp(MIN_ZOOM, self.max_zoom);
                        self.last_nonzero_zoom = saved.last_nonzero_zoom;
                        if self.zoom > MIN_ZOOM + 0.001 && self.fit_w > EPS && self.fit_h > EPS {
                            let safe_c = self.safe_center();
                            self.origin_x = safe_c.0 - saved.anchor_norm_x * self.content_w();
                            self.origin_y = safe_c.1 - saved.anchor_norm_y * self.content_h();
                        } else {
                            self.origin_x = 0.0;
                            self.origin_y = 0.0;
                        }
                    } else {
                        self.clear_saved_display_viewport(geom.display_id);
                        self.zoom = MIN_ZOOM;
                        self.origin_x = 0.0;
                        self.origin_y = 0.0;
                        self.last_nonzero_zoom = 0.0;
                    }
                } else {
                    self.zoom = MIN_ZOOM;
                    self.origin_x = 0.0;
                    self.origin_y = 0.0;
                    self.last_nonzero_zoom = 0.0;
                }
            }
            None => {
                let had_video = prev_video_w > 0 && prev_video_h > 0;
                let keep_legacy = had_video
                    && aspects_match(
                        (prev_video_w as f32) / (prev_video_h as f32),
                        new_logical_aspect,
                    );
                self.recompute_fit_metrics();
                if keep_legacy {
                    self.zoom = self.zoom.clamp(MIN_ZOOM, self.max_zoom);
                    self.reclamp_animation_bounds();
                } else {
                    self.animation = None;
                    self.zoom = MIN_ZOOM;
                    self.origin_x = 0.0;
                    self.origin_y = 0.0;
                }
            }
        }

        self.clamp_origin();
        self.invalidate_direct_tap();
        self.transform_dirty = true;
    }

    fn save_display_viewport(&mut self, display_id: u32, logical_aspect: f32) {
        let (anchor_norm_x, anchor_norm_y) = if self.fit_w > EPS && self.fit_h > EPS {
            let safe_c = self.safe_center();
            let (nx, ny) = self.inverse_unclamped(safe_c.0, safe_c.1);
            (sanitize_unit(nx), sanitize_unit(ny))
        } else {
            (0.5, 0.5)
        };
        self.saved_display_tick = self.saved_display_tick.wrapping_add(1);
        let entry = SavedDisplayViewport {
            display_id,
            logical_aspect,
            zoom: self.zoom,
            anchor_norm_x,
            anchor_norm_y,
            last_nonzero_zoom: self.last_nonzero_zoom,
            lru_tick: self.saved_display_tick,
        };
        if let Some(slot) = self
            .saved_displays
            .iter_mut()
            .find(|s| s.is_some_and(|e| e.display_id == display_id))
        {
            *slot = Some(entry);
            return;
        }
        if let Some(empty) = self.saved_displays.iter_mut().find(|s| s.is_none()) {
            *empty = Some(entry);
            return;
        }
        // All 4 slots occupied: evict least-recently-used.
        let mut oldest_idx = 0usize;
        let mut oldest_tick = u64::MAX;
        for (idx, slot) in self.saved_displays.iter().enumerate() {
            if let Some(e) = slot
                && e.lru_tick <= oldest_tick
            {
                oldest_tick = e.lru_tick;
                oldest_idx = idx;
            }
        }
        self.saved_displays[oldest_idx] = Some(entry);
    }

    fn find_saved_display_viewport(&mut self, display_id: u32) -> Option<SavedDisplayViewport> {
        self.saved_display_tick = self.saved_display_tick.wrapping_add(1);
        let tick = self.saved_display_tick;
        for slot in &mut self.saved_displays {
            if let Some(entry) = slot
                && entry.display_id == display_id
            {
                entry.lru_tick = tick;
                return Some(*entry);
            }
        }
        None
    }

    fn clear_saved_display_viewport(&mut self, display_id: u32) {
        for slot in &mut self.saved_displays {
            if slot.is_some_and(|e| e.display_id == display_id) {
                *slot = None;
            }
        }
    }

    /// Update decoded remote video dimensions in pixels.
    ///
    /// - When [`Self::set_display_geometry`] is active, updates `encoded_w`/`encoded_h` without
    ///   resetting same-display zoom.
    /// - For legacy hosts (`display_geom` is `None`): first video size sets fit geometry cleanly;
    ///   same aspect ratio (within 1%, e.g. ABR downscale/upscale) preserves zoom and pan,
    ///   re-clamping any active zoom animation to the new `max_zoom`; aspect change over 1% resets
    ///   cleanly to fit.
    pub fn set_video_size(&mut self, video_w: u32, video_h: u32) {
        if video_w == 0 || video_h == 0 {
            return;
        }
        if let Some(mut geom) = self.display_geom {
            if geom.encoded_w == video_w
                && geom.encoded_h == video_h
                && self.video_w == video_w
                && self.video_h == video_h
            {
                return;
            }
            geom.encoded_w = video_w;
            geom.encoded_h = video_h;
            self.display_geom = Some(geom);
            self.video_w = video_w;
            self.video_h = video_h;
            self.recompute_fit_metrics();
            self.zoom = self.zoom.clamp(MIN_ZOOM, self.max_zoom);
            self.reclamp_animation_bounds();
            self.clamp_origin();
            self.invalidate_direct_tap();
            self.transform_dirty = true;
            return;
        }
        if self.video_w == video_w && self.video_h == video_h {
            return;
        }
        let had_video = self.video_w > 0 && self.video_h > 0;
        let aspect_changed = if had_video {
            let old_aspect = (self.video_w as f32) / (self.video_h as f32);
            let new_aspect = (video_w as f32) / (video_h as f32);
            !aspects_match(old_aspect, new_aspect)
        } else {
            false
        };

        self.video_w = video_w;
        self.video_h = video_h;
        self.recompute_fit_metrics();

        if !had_video || aspect_changed {
            self.animation = None;
            self.zoom = MIN_ZOOM;
            self.origin_x = 0.0;
            self.origin_y = 0.0;
        } else {
            self.zoom = self.zoom.clamp(MIN_ZOOM, self.max_zoom);
            self.reclamp_animation_bounds();
        }

        self.clamp_origin();
        self.invalidate_direct_tap();
        self.transform_dirty = true;
    }

    /// Forward projection: normalized remote desktop coordinate `(0..1, 0..1)` -> view point/dp.
    #[inline]
    #[must_use]
    pub fn forward(&self, norm_x: f32, norm_y: f32) -> (f32, f32) {
        let cw = self.content_w();
        let ch = self.content_h();
        (self.origin_x + norm_x * cw, self.origin_y + norm_y * ch)
    }

    /// Inverse projection (unclamped): view point/dp -> normalized remote desktop coordinate.
    #[inline]
    #[must_use]
    pub fn inverse_unclamped(&self, x_pt: f32, y_pt: f32) -> (f32, f32) {
        let cw = self.content_w();
        let ch = self.content_h();
        if cw <= EPS || ch <= EPS {
            return (0.5, 0.5);
        }
        ((x_pt - self.origin_x) / cw, (y_pt - self.origin_y) / ch)
    }

    /// Inverse projection clamped to `[0.0, 1.0]`.
    #[inline]
    #[must_use]
    pub fn inverse_clamped(&self, x_pt: f32, y_pt: f32) -> (f32, f32) {
        let (nx, ny) = self.inverse_unclamped(x_pt, y_pt);
        (nx.clamp(0.0, 1.0), ny.clamp(0.0, 1.0))
    }

    /// Whether a view point/dp falls inside the rendered remote video rectangle (not letterbox).
    #[inline]
    #[must_use]
    pub fn contains_video_point(&self, x_pt: f32, y_pt: f32) -> bool {
        let cw = self.content_w();
        let ch = self.content_h();
        cw > EPS
            && ch > EPS
            && x_pt >= self.origin_x
            && x_pt <= self.origin_x + cw
            && y_pt >= self.origin_y
            && y_pt <= self.origin_y + ch
    }

    /// True if any part of the remote desktop is cropped or covered by bars/insets.
    #[inline]
    #[must_use]
    pub fn can_pan(&self) -> bool {
        self.zoom > MIN_ZOOM + 0.001
            || self.content_w() > self.safe_w() + 0.5
            || self.content_h() > self.safe_h() + 0.5
    }

    /// Toggle between aspect-fit (`1.0x`) and the user's last zoom level (default `2.0x`), anchored
    /// around the current cursor (or safe-area centre if cursor is off-screen).
    pub fn toggle_zoom(&mut self, ts_us: u64) {
        if self.zoom > MIN_ZOOM + 0.001 {
            if self.zoom >= self.config.snap_to_fit_threshold {
                self.last_nonzero_zoom = self.zoom;
            }
            self.animate_or_set_zoom(MIN_ZOOM, self.safe_center(), (0.5, 0.5), ts_us);
        } else {
            let min_restore = self
                .config
                .snap_to_fit_threshold
                .max(MIN_ZOOM)
                .min(self.max_zoom);
            let fallback = self
                .config
                .default_toggle_zoom
                .clamp(min_restore, self.max_zoom);
            let target =
                if self.last_nonzero_zoom.is_finite() && self.last_nonzero_zoom >= min_restore {
                    self.last_nonzero_zoom.clamp(min_restore, self.max_zoom)
                } else {
                    fallback
                };
            let anchor_norm = (self.cursor_x.clamp(0.0, 1.0), self.cursor_y.clamp(0.0, 1.0));
            let safe_center = self.safe_center();
            self.animate_or_set_zoom(target, safe_center, anchor_norm, ts_us);
        }
    }

    /// Reset zoom cleanly to aspect-fit (`1.0x`).
    pub fn reset_fit(&mut self, ts_us: u64) {
        if self.zoom >= self.config.snap_to_fit_threshold {
            self.last_nonzero_zoom = self.zoom;
        }
        self.animate_or_set_zoom(MIN_ZOOM, self.safe_center(), (0.5, 0.5), ts_us);
    }

    /// Clear all per-session display geometry, generation fencing, and saved per-display
    /// viewports, resetting the viewport transform cleanly back to `1.0x` fit.
    pub fn reset_display_session(&mut self) {
        self.display_geom = None;
        self.last_geom_generation = 0;
        self.saved_displays = [None; MAX_SAVED_DISPLAY_VIEWPORTS];
        self.saved_display_tick = 0;
        self.video_w = 0;
        self.video_h = 0;
        self.zoom = MIN_ZOOM;
        self.origin_x = 0.0;
        self.origin_y = 0.0;
        self.last_nonzero_zoom = self.config.default_toggle_zoom;
        self.animation = None;
        self.recompute_fit_metrics();
        self.clamp_origin();
        self.invalidate_direct_tap();
        self.transform_dirty = true;
    }

    /// Programmatic multiplicative zoom (for example VoiceOver/TalkBack actions).
    pub fn zoom_by(&mut self, factor: f32, ts_us: u64) {
        if !factor.is_finite() || factor <= 0.0 {
            return;
        }
        let target_raw = (self.zoom * factor).clamp(MIN_ZOOM, self.max_zoom);
        let target = if target_raw < self.config.snap_to_fit_threshold {
            MIN_ZOOM
        } else {
            self.last_nonzero_zoom = target_raw;
            target_raw
        };
        let safe_center = self.safe_center();
        let anchor_norm = self.inverse_unclamped(safe_center.0, safe_center.1);
        self.animate_or_set_zoom(target, safe_center, anchor_norm, ts_us);
    }

    /// Programmatic pan in logical view points/dp (for accessibility actions).
    pub fn pan_by(&mut self, dx_pt: f32, dy_pt: f32) {
        if !dx_pt.is_finite() || !dy_pt.is_finite() {
            return;
        }
        self.animation = None;
        self.origin_x += dx_pt;
        self.origin_y += dy_pt;
        self.clamp_origin();
        self.invalidate_direct_tap();
        self.transform_dirty = true;
    }

    /// Take the latest render-ready [`ViewportSnapshot`], clearing one-shot edge flags
    /// (`HAPTIC`, `TRANSFORM_CHANGED`, `REMOTE_POINTER_CLICK`).
    pub fn take_snapshot(&mut self) -> ViewportSnapshot {
        let flags = self.snapshot_flags();
        self.pending_haptic = false;
        self.transform_dirty = false;
        self.pending_remote_pointer_click = false;
        self.build_snapshot(flags)
    }

    /// Read-only peek of the current [`ViewportSnapshot`] without clearing one-shot flags.
    #[must_use]
    pub fn peek_snapshot(&self) -> ViewportSnapshot {
        self.build_snapshot(self.snapshot_flags())
    }

    #[inline]
    fn snapshot_flags(&self) -> u32 {
        let mut flags = 0u32;
        if self.zoom > MIN_ZOOM + 0.001 {
            flags |= VIEWPORT_FLAG_ZOOMED;
        }
        if self.needs_tick() {
            flags |= VIEWPORT_FLAG_NEEDS_TICK;
        }
        if self.pending_haptic {
            flags |= VIEWPORT_FLAG_HAPTIC;
        }
        if self.is_predicting_cursor() {
            flags |= VIEWPORT_FLAG_PREDICTED_CURSOR;
        }
        if self.transform_dirty {
            flags |= VIEWPORT_FLAG_TRANSFORM_CHANGED;
        }
        if self.state == InteractionState::Pinch {
            flags |= VIEWPORT_FLAG_PINCH_ACTIVE;
        }
        if self.pending_remote_pointer_click {
            flags |= VIEWPORT_FLAG_REMOTE_POINTER_CLICK;
        }
        if self.needs_continuous_tick() {
            flags |= VIEWPORT_FLAG_CONTINUOUS_TICK;
        }
        flags
    }

    #[inline]
    fn build_snapshot(&self, flags: u32) -> ViewportSnapshot {
        ViewportSnapshot {
            origin_x: self.origin_x,
            origin_y: self.origin_y,
            content_w: self.content_w(),
            content_h: self.content_h(),
            fit_w: self.fit_w,
            fit_h: self.fit_h,
            zoom: self.zoom,
            max_zoom: self.max_zoom,
            cursor_norm_x: self.cursor_x,
            cursor_norm_y: self.cursor_y,
            flags,
        }
    }

    /// Process an atomic multi-touch frame (all pointers in the frame at one monotonic timestamp
    /// `ts_us`). Writes up to [`MAX_VIEWPORT_EVENTS`] events into `out` and returns the count.
    ///
    /// Performs zero heap allocations.
    pub fn process_frame(
        &mut self,
        points: &[TouchFramePoint],
        ts_us: u64,
        out: &mut [InputEvent; MAX_VIEWPORT_EVENTS],
    ) -> usize {
        let mut sink = EventSink::new(out);
        self.last_event_ts_us = self.last_event_ts_us.max(ts_us);
        if self.cursor_predict_until_us > 0 && ts_us >= self.cursor_predict_until_us {
            self.cursor_predict_until_us = 0;
        }

        if points.iter().any(|p| p.phase == TouchPhase::Cancel) {
            self.cancel_all_into(ts_us, &mut sink);
            return sink.len;
        }

        // Advance expired deadlines (Trackpad delayed tap-release and Direct hold-arm timer)
        // BEFORE processing finger movement so a contact held >= hold_arm_us that moves slightly
        // before the next display tick arms Drag rather than falling into pan/hover.
        self.advance_deadlines(ts_us, &mut sink);

        // Advance any in-flight snap/toggle animation without aborting it on taps or staggered
        // pinch lifts; only viewport-taking gestures (Pan, Pinch, cursor-follow) cancel it.
        if self.animation.is_some() {
            self.step_animation(ts_us);
        }

        if points.is_empty() {
            return sink.len;
        }

        for contact in self.contacts.iter_mut().flatten() {
            contact.frame_dx = 0.0;
            contact.frame_dy = 0.0;
            contact.frame_dt_us = 0;
            contact.frame_moved = false;
        }

        let prev_active = self.active_contact_count();
        let mut had_down = false;
        let mut had_move = false;
        let mut had_up = false;

        // Pass 1: apply downs, moves, and final Up-frame coordinates atomically across the frame.
        for &pt in points {
            let x = sanitize_coord(pt.x_pt);
            let y = sanitize_coord(pt.y_pt);
            match pt.phase {
                TouchPhase::Down => {
                    had_down = true;
                    let in_video = self.contains_video_point(x, y);
                    self.upsert_contact(ActiveContact {
                        id: pt.id,
                        start_x: x,
                        start_y: y,
                        last_x: x,
                        last_y: y,
                        last_ts_us: ts_us,
                        frame_dx: 0.0,
                        frame_dy: 0.0,
                        frame_dt_us: 0,
                        frame_moved: false,
                        max_travel_pt: 0.0,
                        started_in_video: in_video,
                    });
                }
                TouchPhase::Move | TouchPhase::Up => {
                    if pt.phase == TouchPhase::Up {
                        had_up = true;
                    }
                    if let Some(idx) = self.find_contact(pt.id)
                        && let Some(c) = self.contacts[idx].as_mut()
                    {
                        let dx = x - c.last_x;
                        let dy = y - c.last_y;
                        let dt_us = ts_us.saturating_sub(c.last_ts_us);
                        c.last_x = x;
                        c.last_y = y;
                        c.last_ts_us = ts_us;
                        let travel = hypot2(x - c.start_x, y - c.start_y);
                        if travel > c.max_travel_pt {
                            c.max_travel_pt = travel;
                        }
                        if travel > self.max_travel_in_gesture_pt {
                            self.max_travel_in_gesture_pt = travel;
                        }
                        if dx.abs() > 1e-4 || dy.abs() > 1e-4 {
                            c.frame_dx = dx;
                            c.frame_dy = dy;
                            c.frame_dt_us = dt_us;
                            c.frame_moved = true;
                            had_move = true;
                        }
                    }
                }
                TouchPhase::Cancel => {}
            }
        }

        let active_after_down = self.active_contact_count();
        if prev_active == 0 && active_after_down > 0 {
            self.gesture_start_ts_us = ts_us;
            self.last_tick_ts_us = ts_us;
            self.max_fingers_in_gesture = active_after_down as u8;
            self.max_travel_in_gesture_pt = 0.0;
        } else if active_after_down > 0 {
            self.max_fingers_in_gesture = self.max_fingers_in_gesture.max(active_after_down as u8);
        }

        // State transitions caused by finger downs.
        if had_down {
            self.on_down_transition(active_after_down, ts_us, &mut sink);
        }

        // Process movement for the whole frame atomically (including final movement carried on an
        // Up frame before releasing buttons).
        if had_move {
            self.on_move_frame(active_after_down, ts_us, &mut sink);
        }

        // Pass 2: remove Up contacts and handle lift transitions.
        if had_up {
            let mut lifted_primary_drag = false;
            let mut last_lifted: Option<ActiveContact> = None;
            for &pt in points {
                if pt.phase == TouchPhase::Up
                    && let Some(idx) = self.find_contact(pt.id)
                {
                    let lifted = self.contacts[idx].take();
                    if let Some(c) = lifted {
                        last_lifted = Some(c);
                        if self.primary_drag_id == Some(c.id) {
                            lifted_primary_drag = true;
                        }
                    }
                }
            }
            self.on_up_transition(lifted_primary_drag, last_lifted, ts_us, &mut sink);
        }

        sink.len
    }

    /// Periodic vsync tick (call only while `VIEWPORT_FLAG_NEEDS_TICK` is set).
    /// Handles Direct hold-arm timer, Trackpad delayed tap-release, Drag edge auto-pan, and
    /// snap/toggle animations.
    pub fn tick(&mut self, ts_us: u64, out: &mut [InputEvent; MAX_VIEWPORT_EVENTS]) -> usize {
        let mut sink = EventSink::new(out);
        self.last_event_ts_us = self.last_event_ts_us.max(ts_us);
        if self.cursor_predict_until_us > 0 && ts_us >= self.cursor_predict_until_us {
            self.cursor_predict_until_us = 0;
        }

        // 1. Trackpad delayed tap-release expiry and Direct hold-to-arm timer.
        self.advance_deadlines(ts_us, &mut sink);

        // 2. Smooth snap / toggle zoom animation.
        if self.animation.is_some() {
            self.step_animation(ts_us);
        }

        // 4. Edge auto-pan while actively dragging an object near the safe-rect boundary.
        // Direct mode watches the finger position; Trackpad mode watches the cursor position so a
        // thumb resting near the screen edge never drifts the cursor by itself.
        if self.state == InteractionState::Drag && self.can_pan() {
            let dt_us = ts_us.saturating_sub(self.last_tick_ts_us).min(50_000);
            if dt_us > 0
                && let Some(drag_contact) = self.drag_contact()
            {
                let dt_s = (dt_us as f32) * 1e-6;
                let (probe_x, probe_y) = match self.config.mode {
                    TouchMode::Direct => (drag_contact.last_x, drag_contact.last_y),
                    TouchMode::Trackpad => self.forward(self.cursor_x, self.cursor_y),
                };
                let (vx, vy) = self.edge_autopan_velocity(probe_x, probe_y);
                if vx.abs() > 0.1 || vy.abs() > 0.1 {
                    self.animation = None;
                    let old_ox = self.origin_x;
                    let old_oy = self.origin_y;
                    self.origin_x -= vx * dt_s;
                    self.origin_y -= vy * dt_s;
                    self.clamp_origin();
                    let moved_x = self.origin_x - old_ox;
                    let moved_y = self.origin_y - old_oy;
                    if moved_x.abs() > EPS || moved_y.abs() > EPS {
                        self.invalidate_direct_tap();
                        self.transform_dirty = true;
                        match self.config.mode {
                            TouchMode::Direct => {
                                let (nx, ny) =
                                    self.inverse_clamped(drag_contact.last_x, drag_contact.last_y);
                                self.cursor_x = nx;
                                self.cursor_y = ny;
                                self.cursor_seeded = true;
                                self.push_mouse_abs(ts_us, &mut sink);
                            }
                            TouchMode::Trackpad => {
                                let cw = self.content_w().max(1.0);
                                let ch = self.content_h().max(1.0);
                                self.cursor_x = (self.cursor_x - moved_x / cw).clamp(0.0, 1.0);
                                self.cursor_y = (self.cursor_y - moved_y / ch).clamp(0.0, 1.0);
                                self.cursor_seeded = true;
                                self.push_mouse_abs(ts_us, &mut sink);
                            }
                        }
                    }
                }
            }
        }

        self.last_tick_ts_us = ts_us;
        sink.len
    }

    /// Cancel all active contacts, end any open scroll with `Cancelled`, release every held mouse
    /// button, and return cleanly to `Idle`.
    pub fn cancel_all(&mut self, ts_us: u64, out: &mut [InputEvent; MAX_VIEWPORT_EVENTS]) -> usize {
        let mut sink = EventSink::new(out);
        self.cancel_all_into(ts_us, &mut sink);
        sink.len
    }

    fn on_down_transition(&mut self, active: usize, ts_us: u64, sink: &mut EventSink<'_>) {
        // Extra fingers during an active Drag are ignored so a stray palm/finger never drops a
        // dragged file or window mid-drag.
        if self.state == InteractionState::Drag {
            return;
        }

        match active {
            1 => {
                // Check if the user touched down again within the Trackpad tap-then-drag window.
                if self.config.mode == TouchMode::Trackpad
                    && self.pending_tap_release_deadline_us.is_some()
                {
                    self.pending_tap_release_deadline_us = None;
                    self.tap_drag_holding = true;
                }
                self.state = InteractionState::OnePending;
                // Deliberately send NOTHING to the host on finger down!
            }
            2 => {
                // If a delayed Trackpad tap-release was armed, release it before entering TwoPending.
                if self.pending_tap_release_deadline_us.take().is_some() || self.tap_drag_holding {
                    self.tap_drag_holding = false;
                    self.release_all_buttons(ts_us, sink);
                }
                if self.state == InteractionState::HoldArmed {
                    // Hold never pressed any button; smoothly hand over to TwoPending.
                    self.pending_haptic = false;
                }
                if matches!(
                    self.state,
                    InteractionState::Idle
                        | InteractionState::OnePending
                        | InteractionState::HoldArmed
                        | InteractionState::Pan
                        | InteractionState::Hover
                        | InteractionState::Cursor
                        | InteractionState::TwoPending
                ) && let Some((centroid, span)) = self.two_finger_geometry()
                {
                    self.two_start_centroid = centroid;
                    self.two_last_centroid = centroid;
                    self.two_start_span = span.max(1.0);
                    self.state = InteractionState::TwoPending;
                }
            }
            _ => {
                // 3+ fingers: finish any active pinch/scroll/drag cleanly and consume until all lift.
                self.finish_active_interaction(ts_us, ScrollPhase::Ended, sink);
                self.state = InteractionState::Consumed;
            }
        }
    }

    fn on_move_frame(&mut self, active: usize, ts_us: u64, sink: &mut EventSink<'_>) {
        match self.state {
            InteractionState::OnePending if active == 1 => {
                let Some(c) = self.first_contact() else {
                    return;
                };
                if c.max_travel_pt < self.config.tap_slop_pt {
                    return;
                }
                let total_dx = c.last_x - c.start_x;
                let total_dy = c.last_y - c.start_y;
                // Use elapsed time since finger-down so crossing the 10 pt slop never looks like
                // a high-velocity flick in Trackpad mode.
                let gesture_dt_us = ts_us.saturating_sub(self.gesture_start_ts_us).max(16_000);
                match self.config.mode {
                    TouchMode::Direct => {
                        if self.can_pan() {
                            self.cancel_animation_cleanly();
                            self.state = InteractionState::Pan;
                            self.apply_pan_delta(total_dx, total_dy);
                        } else if c.started_in_video {
                            self.state = InteractionState::Hover;
                            let (nx, ny) = self.inverse_clamped(c.last_x, c.last_y);
                            self.cursor_x = nx;
                            self.cursor_y = ny;
                            self.cursor_seeded = true;
                            self.push_mouse_abs(ts_us, sink);
                        } else {
                            self.state = InteractionState::Consumed;
                        }
                    }
                    TouchMode::Trackpad => {
                        if self.tap_drag_holding {
                            // Continue the armed tap press as a live drag!
                            self.tap_drag_holding = false;
                            self.primary_drag_id = Some(c.id);
                            self.state = InteractionState::Drag;
                            self.apply_trackpad_move(
                                total_dx,
                                total_dy,
                                gesture_dt_us,
                                ts_us,
                                sink,
                            );
                        } else {
                            self.state = InteractionState::Cursor;
                            self.apply_trackpad_move(
                                total_dx,
                                total_dy,
                                gesture_dt_us,
                                ts_us,
                                sink,
                            );
                        }
                    }
                }
            }
            InteractionState::HoldArmed if active == 1 => {
                let Some(c) = self.first_contact() else {
                    return;
                };
                let dist_from_origin = hypot2(c.last_x - c.start_x, c.last_y - c.start_y);
                if dist_from_origin >= self.config.hold_drag_slop_pt {
                    // Press at the original hold point (double MouseAbs before click), then move.
                    let (orig_nx, orig_ny) = self.inverse_clamped(c.start_x, c.start_y);
                    self.cursor_x = orig_nx;
                    self.cursor_y = orig_ny;
                    self.cursor_seeded = true;
                    self.push_mouse_abs_twice(ts_us, sink);
                    self.press_button(MOUSE_BUTTON_LEFT, ts_us, sink);
                    self.primary_drag_id = Some(c.id);
                    self.state = InteractionState::Drag;

                    let (cur_nx, cur_ny) = self.inverse_clamped(c.last_x, c.last_y);
                    self.cursor_x = cur_nx;
                    self.cursor_y = cur_ny;
                    self.push_mouse_abs(ts_us, sink);
                }
            }
            InteractionState::Pan if active == 1 => {
                if let Some(c) = self.first_contact()
                    && c.frame_moved
                {
                    self.cancel_animation_cleanly();
                    self.apply_pan_delta(c.frame_dx, c.frame_dy);
                }
            }
            InteractionState::Hover if active == 1 => {
                if let Some(c) = self.first_contact()
                    && c.frame_moved
                {
                    let (nx, ny) = self.inverse_clamped(c.last_x, c.last_y);
                    self.cursor_x = nx;
                    self.cursor_y = ny;
                    self.cursor_seeded = true;
                    self.push_mouse_abs(ts_us, sink);
                }
            }
            InteractionState::Cursor if active == 1 => {
                if let Some(c) = self.first_contact()
                    && c.frame_moved
                {
                    self.apply_trackpad_move(c.frame_dx, c.frame_dy, c.frame_dt_us, ts_us, sink);
                }
            }
            InteractionState::Drag => {
                // Always read movement directly from the primary drag contact; stray palm/finger
                // jitter on other contacts can never freeze or drop the drag.
                if let Some(c) = self.drag_contact()
                    && c.frame_moved
                {
                    match self.config.mode {
                        TouchMode::Direct => {
                            let (nx, ny) = self.inverse_clamped(c.last_x, c.last_y);
                            self.cursor_x = nx;
                            self.cursor_y = ny;
                            self.cursor_seeded = true;
                            self.push_mouse_abs(ts_us, sink);
                        }
                        TouchMode::Trackpad => {
                            self.apply_trackpad_move(
                                c.frame_dx,
                                c.frame_dy,
                                c.frame_dt_us,
                                ts_us,
                                sink,
                            );
                        }
                    }
                }
            }
            InteractionState::TwoPending if active == 2 => {
                let Some((centroid, span)) = self.two_finger_geometry() else {
                    return;
                };
                let span_delta = (span - self.two_start_span).abs();
                let centroid_travel = hypot2(
                    centroid.0 - self.two_start_centroid.0,
                    centroid.1 - self.two_start_centroid.1,
                );
                if span_delta >= self.config.pinch_span_threshold_pt
                    || centroid_travel >= self.config.scroll_centroid_threshold_pt
                {
                    if span_delta > self.config.pinch_ratio_bias * centroid_travel {
                        // Lock into local Pinch for the rest of this gesture.
                        self.animation = None;
                        self.pinch_anchor_norm = self.inverse_unclamped(
                            self.two_start_centroid.0,
                            self.two_start_centroid.1,
                        );
                        self.pinch_start_zoom = self.zoom;
                        self.pinch_start_span = self.two_start_span.max(1.0);
                        self.state = InteractionState::Pinch;
                        self.apply_pinch_update(centroid, span);
                    } else {
                        // Lock into remote ScrollContinuous for the rest of this gesture.
                        self.state = InteractionState::Scroll;
                        let (sx, sy) = self.scale_scroll_fixed(
                            centroid.0 - self.two_start_centroid.0,
                            centroid.1 - self.two_start_centroid.1,
                        );
                        self.scroll_open = true;
                        self.push_scroll(ts_us, ScrollPhase::Began, sx, sy, sink);
                    }
                }
                self.two_last_centroid = centroid;
            }
            InteractionState::Pinch if active == 2 => {
                if let Some((centroid, span)) = self.two_finger_geometry() {
                    self.animation = None;
                    self.apply_pinch_update(centroid, span);
                    self.two_last_centroid = centroid;
                }
            }
            InteractionState::Scroll if active == 2 => {
                if let Some((centroid, _)) = self.two_finger_geometry() {
                    let dcx = centroid.0 - self.two_last_centroid.0;
                    let dcy = centroid.1 - self.two_last_centroid.1;
                    self.two_last_centroid = centroid;
                    let (sx, sy) = self.scale_scroll_fixed(dcx, dcy);
                    if sx != 0 || sy != 0 {
                        self.push_scroll(ts_us, ScrollPhase::Changed, sx, sy, sink);
                    }
                }
            }
            _ => {}
        }
    }

    fn on_up_transition(
        &mut self,
        lifted_primary_drag: bool,
        last_lifted: Option<ActiveContact>,
        ts_us: u64,
        sink: &mut EventSink<'_>,
    ) {
        let remaining = self.active_contact_count();

        let was_predicting = self.is_actively_predicting_cursor();

        // If Drag's primary finger lifted, end the drag cleanly (even if a stray finger remains).
        if self.state == InteractionState::Drag && (lifted_primary_drag || remaining == 0) {
            self.release_all_buttons(ts_us, sink);
            self.primary_drag_id = None;
            self.cursor_predict_until_us = ts_us.saturating_add(PREDICTED_CURSOR_SETTLE_US);
            self.state = if remaining > 0 {
                InteractionState::Consumed
            } else {
                InteractionState::Idle
            };
        }

        // Scroll ends as soon as either finger lifts.
        if self.state == InteractionState::Scroll && remaining < 2 {
            if self.scroll_open {
                self.push_scroll(ts_us, ScrollPhase::Ended, 0, 0, sink);
                self.scroll_open = false;
            }
            self.state = InteractionState::Consumed;
        }

        // Pinch ends as soon as either finger lifts; apply snap-to-fit below 1.08x.
        if self.state == InteractionState::Pinch && remaining < 2 {
            self.finish_pinch(ts_us);
            self.state = InteractionState::Consumed;
        }

        if remaining > 0 {
            return;
        }

        if was_predicting {
            self.cursor_predict_until_us = ts_us.saturating_add(PREDICTED_CURSOR_SETTLE_US);
        }

        // All fingers lifted.
        let elapsed_us = ts_us.saturating_sub(self.gesture_start_ts_us);
        match self.state {
            InteractionState::OnePending
                if self.max_fingers_in_gesture == 1
                    && self.max_travel_in_gesture_pt < self.config.tap_slop_pt =>
            {
                match self.config.mode {
                    TouchMode::Direct => {
                        if let Some(c) = last_lifted
                            && c.started_in_video
                        {
                            if elapsed_us >= self.config.hold_arm_us {
                                // Stationary hold >= 400 ms (even if tick hasn't fired yet): right-click.
                                let (nx, ny) = self.inverse_clamped(c.start_x, c.start_y);
                                self.cursor_x = nx;
                                self.cursor_y = ny;
                                self.cursor_seeded = true;
                                self.push_mouse_abs_twice(ts_us, sink);
                                self.push_button_click(MOUSE_BUTTON_RIGHT, ts_us, sink);
                            } else {
                                // Any stationary lift before HoldArmed (< 400 ms) is a left-click;
                                // eliminates the 220..400 ms silent drop zone (B3).
                                let (nx, ny) =
                                    self.resolve_direct_tap_norm(c.last_x, c.last_y, ts_us);
                                self.cursor_x = nx;
                                self.cursor_y = ny;
                                self.cursor_seeded = true;
                                self.push_mouse_abs_twice(ts_us, sink);
                                self.push_button_click(MOUSE_BUTTON_LEFT, ts_us, sink);
                            }
                        }
                    }
                    TouchMode::Trackpad if elapsed_us < self.config.tap_max_us => {
                        if self.tap_drag_holding {
                            // User tapped a second time quickly within 180 ms: finish click 1 and
                            // emit click 2 so Trackpad double-tap performs a true double-click!
                            self.tap_drag_holding = false;
                            self.release_all_buttons(ts_us, sink);
                            self.push_mouse_abs_twice(ts_us, sink);
                            self.push_button_click(MOUSE_BUTTON_LEFT, ts_us, sink);
                        } else {
                            // Press LEFT now and arm 180 ms release delay so a second touch + move
                            // seamlessly continues into Drag without sending a double-click.
                            self.push_mouse_abs_twice(ts_us, sink);
                            self.press_button(MOUSE_BUTTON_LEFT, ts_us, sink);
                            self.pending_tap_release_deadline_us =
                                Some(ts_us.saturating_add(self.config.trackpad_tap_drag_window_us));
                        }
                    }
                    TouchMode::Trackpad => {
                        if self.tap_drag_holding {
                            self.tap_drag_holding = false;
                            self.release_all_buttons(ts_us, sink);
                        }
                    }
                }
            }
            InteractionState::HoldArmed => {
                // Direct hold + lift without dragging -> right-click at the hold point.
                if let Some(c) = last_lifted
                    && c.started_in_video
                {
                    let (nx, ny) = self.inverse_clamped(c.start_x, c.start_y);
                    self.cursor_x = nx;
                    self.cursor_y = ny;
                    self.cursor_seeded = true;
                    self.push_mouse_abs_twice(ts_us, sink);
                    self.push_button_click(MOUSE_BUTTON_RIGHT, ts_us, sink);
                }
            }
            InteractionState::TwoPending
                if self.max_fingers_in_gesture == 2
                    && elapsed_us < self.config.two_finger_tap_max_us
                    && self.max_travel_in_gesture_pt < self.config.tap_slop_pt =>
            {
                match self.config.mode {
                    TouchMode::Direct => {
                        if self.contains_video_point(
                            self.two_start_centroid.0,
                            self.two_start_centroid.1,
                        ) {
                            let (nx, ny) = self.inverse_clamped(
                                self.two_start_centroid.0,
                                self.two_start_centroid.1,
                            );
                            self.cursor_x = nx;
                            self.cursor_y = ny;
                            self.cursor_seeded = true;
                            self.push_mouse_abs_twice(ts_us, sink);
                            self.push_button_click(MOUSE_BUTTON_RIGHT, ts_us, sink);
                        }
                    }
                    TouchMode::Trackpad => {
                        self.push_mouse_abs_twice(ts_us, sink);
                        self.push_button_click(MOUSE_BUTTON_RIGHT, ts_us, sink);
                    }
                }
            }
            _ => {
                // If user tapped once (arming tap_drag_holding) then touched and waited > 220 ms
                // without moving and lifted, release the armed button cleanly!
                if self.tap_drag_holding {
                    self.tap_drag_holding = false;
                    self.release_all_buttons(ts_us, sink);
                }
            }
        }

        // Release any held button EXCEPT an intentionally armed Trackpad delayed tap-release.
        if self.pending_tap_release_deadline_us.is_none() {
            self.release_all_buttons(ts_us, sink);
        }
        self.reset_gesture_tracking();
    }

    fn cancel_all_into(&mut self, ts_us: u64, sink: &mut EventSink<'_>) {
        self.finish_active_interaction(ts_us, ScrollPhase::Cancelled, sink);
        self.pending_remote_pointer_click = false;
        self.contacts = [None; MAX_TOUCH_FINGERS];
        self.reset_gesture_tracking();
    }

    /// Centralised termination path for active gestures (pinch snap-to-fit, open scroll closure,
    /// drag button release, delayed tap-release teardown, and pending haptic cleanup).
    fn finish_active_interaction(
        &mut self,
        ts_us: u64,
        scroll_end_phase: ScrollPhase,
        sink: &mut EventSink<'_>,
    ) {
        self.pending_tap_release_deadline_us = None;
        self.tap_drag_holding = false;
        self.primary_drag_id = None;
        self.pending_haptic = false;
        if self.scroll_open {
            self.push_scroll(ts_us, scroll_end_phase, 0, 0, sink);
            self.scroll_open = false;
        }
        if self.state == InteractionState::Pinch {
            self.finish_pinch(ts_us);
        }
        self.release_all_buttons(ts_us, sink);
    }

    fn advance_deadlines(&mut self, ts_us: u64, sink: &mut EventSink<'_>) {
        self.flush_expired_tap_release(ts_us, sink);
        if self.config.mode == TouchMode::Direct
            && self.state == InteractionState::OnePending
            && self.active_contact_count() == 1
            && let Some(c) = self.first_contact()
        {
            let elapsed = ts_us.saturating_sub(self.gesture_start_ts_us);
            if c.started_in_video
                && elapsed >= self.config.hold_arm_us
                && c.max_travel_pt < self.config.tap_slop_pt
            {
                self.state = InteractionState::HoldArmed;
                self.pending_haptic = true;
            }
        }
    }

    #[inline]
    fn invalidate_direct_tap(&mut self) {
        self.has_last_direct_tap = false;
    }

    fn flush_expired_tap_release(&mut self, ts_us: u64, sink: &mut EventSink<'_>) {
        if let Some(deadline) = self.pending_tap_release_deadline_us
            && ts_us >= deadline
        {
            self.pending_tap_release_deadline_us = None;
            self.tap_drag_holding = false;
            self.release_all_buttons(ts_us, sink);
        }
    }

    fn resolve_direct_tap_norm(&mut self, x_pt: f32, y_pt: f32, ts_us: u64) -> (f32, f32) {
        if self.has_last_direct_tap
            && ts_us.saturating_sub(self.last_direct_tap_ts_us) <= self.config.double_tap_window_us
            && hypot2(
                x_pt - self.last_direct_tap_pt.0,
                y_pt - self.last_direct_tap_pt.1,
            ) <= self.config.double_tap_snap_pt
        {
            self.last_direct_tap_ts_us = ts_us;
            return self.last_direct_tap_norm;
        }
        let norm = self.inverse_clamped(x_pt, y_pt);
        self.last_direct_tap_ts_us = ts_us;
        self.last_direct_tap_pt = (x_pt, y_pt);
        self.last_direct_tap_norm = norm;
        self.has_last_direct_tap = true;
        norm
    }

    fn apply_pan_delta(&mut self, dx_pt: f32, dy_pt: f32) {
        let old_ox = self.origin_x;
        let old_oy = self.origin_y;
        self.origin_x += dx_pt;
        self.origin_y += dy_pt;
        self.clamp_origin();
        if (self.origin_x - old_ox).abs() > EPS || (self.origin_y - old_oy).abs() > EPS {
            self.invalidate_direct_tap();
            self.transform_dirty = true;
        }
    }

    fn apply_pinch_update(&mut self, centroid: (f32, f32), span: f32) {
        let ratio = (span.max(1.0)) / self.pinch_start_span.max(1.0);
        let next_zoom = (self.pinch_start_zoom * ratio).clamp(MIN_ZOOM, self.max_zoom);
        self.zoom = next_zoom;
        let cw = self.content_w();
        let ch = self.content_h();
        self.origin_x = centroid.0 - self.pinch_anchor_norm.0 * cw;
        self.origin_y = centroid.1 - self.pinch_anchor_norm.1 * ch;
        self.clamp_origin();
        self.invalidate_direct_tap();
        self.transform_dirty = true;
    }

    fn finish_pinch(&mut self, ts_us: u64) {
        self.invalidate_direct_tap();
        if self.zoom < self.config.snap_to_fit_threshold {
            self.animate_or_set_zoom(MIN_ZOOM, self.safe_center(), (0.5, 0.5), ts_us);
        } else {
            self.last_nonzero_zoom = self.zoom;
        }
    }

    fn apply_trackpad_move(
        &mut self,
        dx_pt: f32,
        dy_pt: f32,
        dt_us: u64,
        ts_us: u64,
        sink: &mut EventSink<'_>,
    ) {
        let cw = self.content_w();
        let ch = self.content_h();
        if cw <= EPS || ch <= EPS {
            return;
        }
        let dist_pt = hypot2(dx_pt, dy_pt);
        if dist_pt <= 1e-4 {
            return;
        }
        // Compute velocity in screen-widths per second (using safe floor when dt is tiny).
        let dt_s = (dt_us.max(4_000) as f32) * 1e-6;
        let ref_span = self.view_w.max(self.view_h).max(320.0);
        let speed_spans_per_s = (dist_pt / ref_span) / dt_s;
        let max_mult = self.config.trackpad_accel_max.max(1.0);
        let curve = (speed_spans_per_s / (speed_spans_per_s + 0.6)).clamp(0.0, 1.0);
        let accel = 1.0 + curve * (max_mult - 1.0);
        let gain = self.config.trackpad_gain.max(0.05);

        // Divide by `(fit * zoom)` so on-screen cursor speed stays constant and zooming gives
        // finer remote-pixel precision!
        let dnx = (dx_pt * gain * accel) / cw;
        let dny = (dy_pt * gain * accel) / ch;
        self.cursor_x = (self.cursor_x + dnx).clamp(0.0, 1.0);
        self.cursor_y = (self.cursor_y + dny).clamp(0.0, 1.0);
        self.cursor_seeded = true;

        self.follow_cursor_deadzone();
        self.push_mouse_abs(ts_us, sink);
    }

    /// Pan viewport by exact overflow whenever the locally-driven cursor exits the deadzone box
    /// inside the safe rect (`min(20%, 96 pt)` margin). Leaves an active zoom-toggle animation
    /// untouched so moving the cursor during a toolbar zoom tap never stops it partway.
    fn follow_cursor_deadzone(&mut self) {
        if !self.can_pan() || self.animation.is_some() {
            return;
        }
        let safe_w = self.safe_w();
        let safe_h = self.safe_h();
        let margin_x = (safe_w * 0.20).min(96.0);
        let margin_y = (safe_h * 0.20).min(96.0);

        let inner_left = self.insets.left + margin_x;
        let inner_right = (self.view_w - self.insets.right - margin_x).max(inner_left);
        let inner_top = self.insets.top + margin_y;
        let inner_bottom = (self.view_h - self.insets.bottom - margin_y).max(inner_top);

        let (px, py) = self.forward(self.cursor_x, self.cursor_y);
        let mut shift_x = 0.0f32;
        let mut shift_y = 0.0f32;
        if px < inner_left {
            shift_x = inner_left - px;
        } else if px > inner_right {
            shift_x = inner_right - px;
        }
        if py < inner_top {
            shift_y = inner_top - py;
        } else if py > inner_bottom {
            shift_y = inner_bottom - py;
        }
        if shift_x.abs() > EPS || shift_y.abs() > EPS {
            self.apply_pan_delta(shift_x, shift_y);
        }
    }

    /// Cancel an in-flight animation when the user starts panning; if the animation was snapping
    /// back below `snap_to_fit_threshold`, settle zoom cleanly to `MIN_ZOOM` so panning never
    /// leaves zoom stranded at e.g. `1.03x`.
    fn cancel_animation_cleanly(&mut self) {
        if let Some(anim) = self.animation.take()
            && anim.to_zoom <= MIN_ZOOM + EPS
            && self.zoom < self.config.snap_to_fit_threshold
        {
            self.zoom = MIN_ZOOM;
            self.clamp_origin();
            self.transform_dirty = true;
        }
    }

    fn edge_autopan_velocity(&self, x_pt: f32, y_pt: f32) -> (f32, f32) {
        // Clamp auto-pan margin strictly inside the 20% deadzone follow margin (`<= 15%`) so
        // short landscape viewports with a keyboard never creep during a stationary Trackpad drag.
        let margin_x = self
            .config
            .edge_autopan_margin_pt
            .min(self.safe_w() * 0.15)
            .max(1.0);
        let margin_y = self
            .config
            .edge_autopan_margin_pt
            .min(self.safe_h() * 0.15)
            .max(1.0);
        let max_v = self.config.edge_autopan_max_speed_pt_per_s.max(0.0);
        let left = self.insets.left;
        let right = (self.view_w - self.insets.right).max(left);
        let top = self.insets.top;
        let bottom = (self.view_h - self.insets.bottom).max(top);

        let vx = if x_pt < left + margin_x {
            let t = ((left + margin_x - x_pt) / margin_x).clamp(0.0, 1.0);
            -max_v * t * t
        } else if x_pt > right - margin_x {
            let t = ((x_pt - (right - margin_x)) / margin_x).clamp(0.0, 1.0);
            max_v * t * t
        } else {
            0.0
        };

        let vy = if y_pt < top + margin_y {
            let t = ((top + margin_y - y_pt) / margin_y).clamp(0.0, 1.0);
            -max_v * t * t
        } else if y_pt > bottom - margin_y {
            let t = ((y_pt - (bottom - margin_y)) / margin_y).clamp(0.0, 1.0);
            max_v * t * t
        } else {
            0.0
        };

        (vx, vy)
    }

    fn animate_or_set_zoom(
        &mut self,
        target_zoom: f32,
        target_screen_pt: (f32, f32),
        anchor_norm: (f32, f32),
        ts_us: u64,
    ) {
        let clamped_z = target_zoom.clamp(MIN_ZOOM, self.max_zoom);
        let target_cw = self.fit_w * clamped_z;
        let target_ch = self.fit_h * clamped_z;
        let raw_ox = target_screen_pt.0 - anchor_norm.0 * target_cw;
        let raw_oy = target_screen_pt.1 - anchor_norm.1 * target_ch;
        let to_ox = clamp_axis(
            raw_ox,
            target_cw,
            self.view_w,
            self.insets.left,
            self.insets.right,
        );
        let to_oy = clamp_axis(
            raw_oy,
            target_ch,
            self.view_h,
            self.insets.top,
            self.insets.bottom,
        );

        self.invalidate_direct_tap();
        if self.config.reduce_motion
            || ts_us == 0
            || ((self.zoom - clamped_z).abs() < EPS
                && (self.origin_x - to_ox).abs() < 0.25
                && (self.origin_y - to_oy).abs() < 0.25)
        {
            self.animation = None;
            self.zoom = clamped_z;
            self.origin_x = to_ox;
            self.origin_y = to_oy;
            self.transform_dirty = true;
        } else {
            self.animation = Some(ViewportAnimation {
                start_ts_us: ts_us,
                duration_us: SNAP_ANIM_DURATION_US,
                from_ox: self.origin_x,
                from_oy: self.origin_y,
                from_zoom: self.zoom,
                to_ox,
                to_oy,
                to_zoom: clamped_z,
            });
            self.transform_dirty = true;
        }
    }

    fn reclamp_animation_bounds(&mut self) {
        let Some(mut anim) = self.animation else {
            return;
        };
        let old_to_zoom = anim.to_zoom;
        let clamped_to_zoom = old_to_zoom.clamp(MIN_ZOOM, self.max_zoom);
        anim.from_zoom = anim.from_zoom.clamp(MIN_ZOOM, self.max_zoom);
        let to_cw = self.fit_w * clamped_to_zoom;
        let to_ch = self.fit_h * clamped_to_zoom;
        if clamped_to_zoom < old_to_zoom - EPS {
            let old_cw = self.fit_w * old_to_zoom;
            let old_ch = self.fit_h * old_to_zoom;
            let safe_c = self.safe_center();
            let (anchor_nx, anchor_ny) = if old_cw > EPS && old_ch > EPS {
                (
                    (safe_c.0 - anim.to_ox) / old_cw,
                    (safe_c.1 - anim.to_oy) / old_ch,
                )
            } else {
                (0.5, 0.5)
            };
            anim.to_zoom = clamped_to_zoom;
            anim.to_ox = safe_c.0 - anchor_nx * to_cw;
            anim.to_oy = safe_c.1 - anchor_ny * to_ch;
        }
        anim.to_ox = clamp_axis(
            anim.to_ox,
            to_cw,
            self.view_w,
            self.insets.left,
            self.insets.right,
        );
        anim.to_oy = clamp_axis(
            anim.to_oy,
            to_ch,
            self.view_h,
            self.insets.top,
            self.insets.bottom,
        );
        anim.from_ox = clamp_axis(
            anim.from_ox,
            self.fit_w * anim.from_zoom,
            self.view_w,
            self.insets.left,
            self.insets.right,
        );
        anim.from_oy = clamp_axis(
            anim.from_oy,
            self.fit_h * anim.from_zoom,
            self.view_h,
            self.insets.top,
            self.insets.bottom,
        );
        self.animation = Some(anim);
    }

    fn step_animation(&mut self, ts_us: u64) {
        let Some(anim) = self.animation else {
            return;
        };
        let elapsed = ts_us.saturating_sub(anim.start_ts_us);
        if elapsed >= anim.duration_us || anim.duration_us == 0 {
            self.zoom = anim.to_zoom.clamp(MIN_ZOOM, self.max_zoom);
            self.origin_x = anim.to_ox;
            self.origin_y = anim.to_oy;
            self.animation = None;
        } else {
            let t = (elapsed as f32) / (anim.duration_us as f32);
            let eased = 1.0 - (1.0 - t) * (1.0 - t) * (1.0 - t);
            self.zoom = (anim.from_zoom + (anim.to_zoom - anim.from_zoom) * eased)
                .clamp(MIN_ZOOM, self.max_zoom);
            self.origin_x = anim.from_ox + (anim.to_ox - anim.from_ox) * eased;
            self.origin_y = anim.from_oy + (anim.to_oy - anim.from_oy) * eased;
        }
        self.clamp_origin();
        self.transform_dirty = true;
    }

    #[inline]
    fn recompute_fit_metrics(&mut self) {
        if self.view_w <= 0.0 || self.view_h <= 0.0 {
            self.fit_w = 0.0;
            self.fit_h = 0.0;
            self.max_zoom = MIN_MAX_ZOOM;
            return;
        }
        let vw = if self.video_w > 0 {
            self.video_w as f32
        } else {
            16.0
        };
        let vh = if self.video_h > 0 {
            self.video_h as f32
        } else {
            9.0
        };
        let view_aspect = self.view_w / self.view_h;
        let video_aspect = vw / vh;
        if video_aspect > view_aspect {
            self.fit_w = self.view_w;
            self.fit_h = (self.view_w / video_aspect).max(1.0);
        } else {
            self.fit_h = self.view_h;
            self.fit_w = (self.view_h * video_aspect).max(1.0);
        }
        if self.video_w > 0 && self.video_h > 0 {
            let raw_max = (vw / self.fit_w).max(vh / self.fit_h);
            self.max_zoom = raw_max.clamp(MIN_MAX_ZOOM, MAX_MAX_ZOOM);
        } else {
            self.max_zoom = MIN_MAX_ZOOM;
        }
    }

    #[inline]
    fn clamp_origin(&mut self) {
        let cw = self.content_w();
        let ch = self.content_h();
        self.origin_x = clamp_axis(
            self.origin_x,
            cw,
            self.view_w,
            self.insets.left,
            self.insets.right,
        );
        self.origin_y = clamp_axis(
            self.origin_y,
            ch,
            self.view_h,
            self.insets.top,
            self.insets.bottom,
        );
    }

    #[inline]
    fn content_w(&self) -> f32 {
        self.fit_w * self.zoom
    }

    #[inline]
    fn content_h(&self) -> f32 {
        self.fit_h * self.zoom
    }

    #[inline]
    fn safe_w(&self) -> f32 {
        (self.view_w - self.insets.left - self.insets.right).max(1.0)
    }

    #[inline]
    fn safe_h(&self) -> f32 {
        (self.view_h - self.insets.top - self.insets.bottom).max(1.0)
    }

    #[inline]
    fn safe_center(&self) -> (f32, f32) {
        (
            self.insets.left + self.safe_w() * 0.5,
            self.insets.top + self.safe_h() * 0.5,
        )
    }

    #[inline]
    fn needs_continuous_tick(&self) -> bool {
        self.animation.is_some() || (self.state == InteractionState::Drag && self.can_pan())
    }

    #[inline]
    fn needs_tick(&self) -> bool {
        self.needs_continuous_tick()
            || self.pending_tap_release_deadline_us.is_some()
            || (self.cursor_predict_until_us > self.last_event_ts_us)
            || (self.config.mode == TouchMode::Direct
                && self.state == InteractionState::OnePending
                && self.active_contact_count() == 1)
    }

    #[inline]
    fn is_actively_predicting_cursor(&self) -> bool {
        matches!(
            self.state,
            InteractionState::Hover | InteractionState::Cursor | InteractionState::Drag
        )
    }

    #[inline]
    fn is_predicting_cursor(&self) -> bool {
        self.is_actively_predicting_cursor() || self.cursor_predict_until_us > self.last_event_ts_us
    }

    #[inline]
    fn active_contact_count(&self) -> usize {
        self.contacts.iter().filter(|c| c.is_some()).count()
    }

    #[inline]
    fn find_contact(&self, id: u32) -> Option<usize> {
        self.contacts
            .iter()
            .position(|slot| slot.is_some_and(|c| c.id == id))
    }

    #[inline]
    fn first_contact(&self) -> Option<ActiveContact> {
        self.contacts.iter().flatten().next().copied()
    }

    #[inline]
    fn drag_contact(&self) -> Option<ActiveContact> {
        if let Some(pid) = self.primary_drag_id
            && let Some(idx) = self.find_contact(pid)
        {
            return self.contacts[idx];
        }
        self.first_contact()
    }

    fn upsert_contact(&mut self, contact: ActiveContact) {
        if let Some(idx) = self.find_contact(contact.id) {
            self.contacts[idx] = Some(contact);
            return;
        }
        if let Some(empty) = self.contacts.iter_mut().find(|slot| slot.is_none()) {
            *empty = Some(contact);
        }
    }

    fn two_finger_geometry(&self) -> Option<((f32, f32), f32)> {
        let mut iter = self.contacts.iter().flatten();
        let a = iter.next()?;
        let b = iter.next()?;
        let cx = (a.last_x + b.last_x) * 0.5;
        let cy = (a.last_y + b.last_y) * 0.5;
        let span = hypot2(b.last_x - a.last_x, b.last_y - a.last_y);
        Some(((cx, cy), span))
    }

    fn reset_gesture_tracking(&mut self) {
        self.state = InteractionState::Idle;
        self.primary_drag_id = None;
        self.gesture_start_ts_us = 0;
        self.max_fingers_in_gesture = 0;
        self.max_travel_in_gesture_pt = 0.0;
        self.two_start_centroid = (0.0, 0.0);
        self.two_last_centroid = (0.0, 0.0);
        self.two_start_span = 1.0;
    }

    #[inline]
    fn scale_scroll_fixed(&self, dcx_pt: f32, dcy_pt: f32) -> (i32, i32) {
        let sign = if self.config.natural_scroll {
            1.0f32
        } else {
            -1.0f32
        };
        let scale = self.config.scroll_px_per_pt * 256.0 * sign;
        let sx = (dcx_pt * scale).round().clamp(-1_000_000.0, 1_000_000.0) as i32;
        let sy = (dcy_pt * scale).round().clamp(-1_000_000.0, 1_000_000.0) as i32;
        (sx, sy)
    }

    #[inline]
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    #[inline]
    fn push_event(
        &mut self,
        sink: &mut EventSink<'_>,
        kind: InputKind,
        code: u16,
        val_a: i32,
        val_b: i32,
        ts_us: u64,
    ) {
        if kind == InputKind::MouseButton && val_a != 0 {
            self.pending_remote_pointer_click = true;
        }
        let seq = self.alloc_seq();
        sink.push(InputEvent::new(seq, ts_us, kind, code, val_a, val_b));
    }

    #[inline]
    fn push_mouse_abs(&mut self, ts_us: u64, sink: &mut EventSink<'_>) {
        let abs_x = norm_to_abs(self.cursor_x);
        let abs_y = norm_to_abs(self.cursor_y);
        self.push_event(sink, InputKind::MouseAbs, 0, abs_x, abs_y, ts_us);
    }

    /// Emit `MouseAbs` twice before a deferred click so a single dropped unreliable datagram
    /// cannot click the wrong remote coordinate.
    #[inline]
    fn push_mouse_abs_twice(&mut self, ts_us: u64, sink: &mut EventSink<'_>) {
        self.push_mouse_abs(ts_us, sink);
        self.push_mouse_abs(ts_us, sink);
    }

    #[inline]
    fn push_button_click(&mut self, button: u16, ts_us: u64, sink: &mut EventSink<'_>) {
        self.push_event(sink, InputKind::MouseButton, button, 1, 0, ts_us);
        self.push_event(sink, InputKind::MouseButton, button, 0, 0, ts_us);
    }

    #[inline]
    fn press_button(&mut self, button: u16, ts_us: u64, sink: &mut EventSink<'_>) {
        if button < 16 {
            let bit = 1u16 << button;
            if (self.held_buttons_mask & bit) == 0 {
                self.held_buttons_mask |= bit;
                self.push_event(sink, InputKind::MouseButton, button, 1, 0, ts_us);
            }
        }
    }

    fn release_all_buttons(&mut self, ts_us: u64, sink: &mut EventSink<'_>) {
        let mut mask = self.held_buttons_mask;
        self.held_buttons_mask = 0;
        while mask != 0 {
            let btn = mask.trailing_zeros() as u16;
            mask &= !(1u16 << btn);
            self.push_event(sink, InputKind::MouseButton, btn, 0, 0, ts_us);
        }
    }

    #[inline]
    fn push_scroll(
        &mut self,
        ts_us: u64,
        phase: ScrollPhase,
        dx_fixed: i32,
        dy_fixed: i32,
        sink: &mut EventSink<'_>,
    ) {
        let packed = ScrollPhase::pack(phase, ScrollPhase::None);
        self.push_event(
            sink,
            InputKind::ScrollContinuous,
            packed,
            dx_fixed,
            dy_fixed,
            ts_us,
        );
    }
}

#[inline]
fn clamp_axis(
    origin: f32,
    content_size: f32,
    view_size: f32,
    inset_start: f32,
    inset_end: f32,
) -> f32 {
    let safe = view_size - inset_start - inset_end;
    if safe <= 0.0 {
        let min_o = inset_start - content_size;
        return origin.clamp(min_o, inset_start);
    }
    if content_size <= safe {
        inset_start + (safe - content_size) * 0.5
    } else {
        let min_o = view_size - inset_end - content_size;
        let max_o = inset_start;
        origin.clamp(min_o, max_o)
    }
}

#[inline]
fn aspects_match(old_aspect: f32, new_aspect: f32) -> bool {
    old_aspect.is_finite()
        && new_aspect.is_finite()
        && old_aspect > EPS
        && new_aspect > EPS
        && ((new_aspect - old_aspect).abs() / old_aspect) <= 0.01
}

#[inline]
fn sanitize_pos(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

#[inline]
fn sanitize_nonneg(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

#[inline]
fn sanitize_coord(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

#[inline]
fn sanitize_unit(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.5
    }
}

#[inline]
fn hypot2(dx: f32, dy: f32) -> f32 {
    (dx * dx + dy * dy).sqrt()
}

#[inline]
fn norm_to_abs(v: f32) -> i32 {
    (v.clamp(0.0, 1.0) * 65_535.0).round() as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn phone_portrait_4k(mode: TouchMode) -> ViewportTouchEngine {
        let cfg = ViewportConfig {
            mode,
            reduce_motion: true,
            ..ViewportConfig::default()
        };
        let mut vp = ViewportTouchEngine::new(cfg);
        vp.set_video_size(3840, 2160);
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        vp
    }

    #[test]
    fn forward_inverse_round_trip_and_zoom_bounds() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        let snap = vp.take_snapshot();
        assert!((snap.zoom - 1.0).abs() < 1e-5);
        // 3840 / 390 = 9.846 -> inside [4, 10].
        assert!(snap.max_zoom > 9.5 && snap.max_zoom <= 10.0);

        vp.zoom_by(3.0, 1_000_000);
        let s2 = vp.take_snapshot();
        assert!((s2.zoom - 3.0).abs() < 1e-4);

        for &(nx, ny) in &[(0.0, 0.0), (0.25, 0.75), (0.5, 0.5), (1.0, 1.0)] {
            let (px, py) = vp.forward(nx, ny);
            let (rnx, rny) = vp.inverse_unclamped(px, py);
            assert!((rnx - nx).abs() < 1e-4, "nx mismatch: {nx} vs {rnx}");
            assert!((rny - ny).abs() < 1e-4, "ny mismatch: {ny} vs {rny}");
        }
    }

    #[test]
    fn pinch_keeps_focal_point_under_fingers_and_emits_zero_remote_events() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        let mut out = empty_viewport_event_buf();

        // Start two fingers centred on the video rect.
        let s0 = vp.take_snapshot();
        let cy = s0.origin_y + s0.content_h * 0.5;
        let cx = s0.origin_x + s0.content_w * 0.5;
        let anchor_before = vp.inverse_unclamped(cx, cy);

        let n1 = vp.process_frame(
            &[
                TouchFramePoint::new(1, cx - 40.0, cy, TouchPhase::Down),
                TouchFramePoint::new(2, cx + 40.0, cy, TouchPhase::Down),
            ],
            100_000,
            &mut out,
        );
        assert_eq!(n1, 0, "finger down must emit zero remote events");

        // Spread fingers from 80 pt -> 320 pt (4.0x zoom, exceeds both safe_w and safe_h)
        // while shifting slightly right and up.
        let new_cx = cx + 12.0;
        let new_cy = cy - 8.0;
        let n2 = vp.process_frame(
            &[
                TouchFramePoint::new(1, new_cx - 160.0, new_cy, TouchPhase::Move),
                TouchFramePoint::new(2, new_cx + 160.0, new_cy, TouchPhase::Move),
            ],
            116_000,
            &mut out,
        );
        assert_eq!(n2, 0, "pinch must emit zero remote scroll/button events");

        let s1 = vp.take_snapshot();
        assert!((s1.zoom - 4.0).abs() < 1e-3);
        assert_ne!(s1.flags & VIEWPORT_FLAG_PINCH_ACTIVE, 0);

        let (focal_x, focal_y) = vp.forward(anchor_before.0, anchor_before.1);
        // Unclamped along both axes at 4x near centre -> focal point stays glued to fingers.
        assert!(
            (focal_x - new_cx).abs() < 0.5,
            "focal_x={focal_x} vs {new_cx}"
        );
        assert!(
            (focal_y - new_cy).abs() < 0.5,
            "focal_y={focal_y} vs {new_cy}"
        );

        // Release both fingers -> still zero remote events.
        let n3 = vp.process_frame(
            &[
                TouchFramePoint::new(1, new_cx - 160.0, new_cy, TouchPhase::Up),
                TouchFramePoint::new(2, new_cx + 160.0, new_cy, TouchPhase::Up),
            ],
            140_000,
            &mut out,
        );
        assert_eq!(n3, 0);
        assert_eq!(vp.held_buttons_mask(), 0);
        assert!(!vp.is_scroll_open());
    }

    #[test]
    fn thumb_anchored_pinch_and_drifting_scroll_and_late_second_finger() {
        let mut out = empty_viewport_event_buf();

        // 1. Thumb-anchored pinch: finger 1 stays fixed, finger 2 moves 40 pt outward.
        let mut vp = phone_portrait_4k(TouchMode::Trackpad);
        vp.process_frame(
            &[
                TouchFramePoint::new(1, 150.0, 400.0, TouchPhase::Down),
                TouchFramePoint::new(2, 210.0, 400.0, TouchPhase::Down),
            ],
            100_000,
            &mut out,
        );
        let n_pinch = vp.process_frame(
            &[
                TouchFramePoint::new(1, 150.0, 400.0, TouchPhase::Move),
                TouchFramePoint::new(2, 250.0, 400.0, TouchPhase::Move),
            ],
            120_000,
            &mut out,
        );
        assert_eq!(n_pinch, 0, "thumb-anchored pinch must not leak scroll");
        assert!(vp.zoom() > 1.5);

        // 2. Drifting scroll: both fingers scroll 35 pt downward while span drifts 6 pt.
        let mut vp2 = phone_portrait_4k(TouchMode::Trackpad);
        vp2.process_frame(
            &[
                TouchFramePoint::new(1, 150.0, 400.0, TouchPhase::Down),
                TouchFramePoint::new(2, 210.0, 400.0, TouchPhase::Down),
            ],
            100_000,
            &mut out,
        );
        let n_scroll = vp2.process_frame(
            &[
                TouchFramePoint::new(1, 147.0, 435.0, TouchPhase::Move),
                TouchFramePoint::new(2, 213.0, 435.0, TouchPhase::Move),
            ],
            120_000,
            &mut out,
        );
        assert_eq!(n_scroll, 1);
        assert_eq!(out[0].kind, InputKind::ScrollContinuous);
        assert!((vp2.zoom() - 1.0).abs() < 1e-5);

        // 3. Late second finger: finger 1 lands, shifts 5 pt (< 10 pt slop), then finger 2 lands & spreads.
        let mut vp3 = phone_portrait_4k(TouchMode::Direct);
        let s = vp3.take_snapshot();
        let cx = s.origin_x + s.content_w * 0.5;
        let cy = s.origin_y + s.content_h * 0.5;
        assert_eq!(
            vp3.process_frame(
                &[TouchFramePoint::new(1, cx - 30.0, cy, TouchPhase::Down)],
                100_000,
                &mut out
            ),
            0
        );
        assert_eq!(
            vp3.process_frame(
                &[TouchFramePoint::new(1, cx - 35.0, cy, TouchPhase::Move)],
                116_000,
                &mut out
            ),
            0
        );
        assert_eq!(
            vp3.process_frame(
                &[
                    TouchFramePoint::new(1, cx - 35.0, cy, TouchPhase::Move),
                    TouchFramePoint::new(2, cx + 35.0, cy, TouchPhase::Down),
                ],
                130_000,
                &mut out,
            ),
            0
        );
        assert_eq!(
            vp3.process_frame(
                &[
                    TouchFramePoint::new(1, cx - 95.0, cy, TouchPhase::Move),
                    TouchFramePoint::new(2, cx + 95.0, cy, TouchPhase::Move),
                ],
                150_000,
                &mut out,
            ),
            0
        );
        assert!(vp3.zoom() > 2.0);
    }

    #[test]
    fn cursor_follow_deadzone_tracks_local_moves_and_ignores_host_moves() {
        let mut vp = phone_portrait_4k(TouchMode::Trackpad);
        vp.zoom_by(4.0, 100_000);
        let before = vp.take_snapshot();

        // Host PICR moves cursor near the right edge -> viewport must NOT move!
        vp.sync_remote_cursor(0.95, 0.5);
        let after_host = vp.take_snapshot();
        assert!((after_host.origin_x - before.origin_x).abs() < 1e-4);

        // Local Trackpad swipe right pushes cursor past deadzone -> viewport pans left (origin_x decreases)!
        vp.sync_remote_cursor(0.5, 0.5);
        let before_local = vp.take_snapshot();
        let mut out = empty_viewport_event_buf();
        vp.process_frame(
            &[TouchFramePoint::new(1, 100.0, 400.0, TouchPhase::Down)],
            200_000,
            &mut out,
        );
        vp.process_frame(
            &[TouchFramePoint::new(1, 280.0, 400.0, TouchPhase::Move)],
            250_000,
            &mut out,
        );
        let after_local = vp.take_snapshot();
        assert!(
            after_local.origin_x < before_local.origin_x - 10.0,
            "expected deadzone cursor-follow pan: before={} after={}",
            before_local.origin_x,
            after_local.origin_x
        );
    }

    #[test]
    fn edge_autopan_during_drag_pans_and_emits_mouse_abs() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        vp.zoom_by(4.0, 100_000);
        let mut out = empty_viewport_event_buf();

        // Hold-arm near right edge (x = 380, within 40 pt of view_w=390) and drag slightly.
        let y0 = 400.0;
        vp.process_frame(
            &[TouchFramePoint::new(1, 360.0, y0, TouchPhase::Down)],
            1_000_000,
            &mut out,
        );
        vp.tick(1_420_000, &mut out);
        vp.process_frame(
            &[TouchFramePoint::new(1, 382.0, y0, TouchPhase::Move)],
            1_440_000,
            &mut out,
        );
        assert_eq!(vp.held_buttons_mask(), 1 << MOUSE_BUTTON_LEFT);

        let before = vp.take_snapshot();
        let n = vp.tick(1_470_000, &mut out);
        let after = vp.take_snapshot();
        assert!(
            after.origin_x < before.origin_x - 0.5,
            "expected edge auto-pan"
        );
        assert_eq!(n, 1);
        assert_eq!(out[0].kind, InputKind::MouseAbs);
    }

    #[test]
    fn pinch_snap_to_fit_below_1_08() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        let mut out = empty_viewport_event_buf();
        let s0 = vp.take_snapshot();
        let cx = s0.origin_x + s0.content_w * 0.5;
        let cy = s0.origin_y + s0.content_h * 0.5;

        vp.process_frame(
            &[
                TouchFramePoint::new(1, cx - 100.0, cy, TouchPhase::Down),
                TouchFramePoint::new(2, cx + 100.0, cy, TouchPhase::Down),
            ],
            100_000,
            &mut out,
        );
        // 200 -> 214 = 1.07x (< 1.08x threshold, delta 14 >= 12 pt).
        vp.process_frame(
            &[
                TouchFramePoint::new(1, cx - 107.0, cy, TouchPhase::Move),
                TouchFramePoint::new(2, cx + 107.0, cy, TouchPhase::Move),
            ],
            116_000,
            &mut out,
        );
        assert!(vp.zoom() > 1.05 && vp.zoom() < 1.08);
        vp.process_frame(
            &[
                TouchFramePoint::new(1, cx - 107.0, cy, TouchPhase::Up),
                TouchFramePoint::new(2, cx + 107.0, cy, TouchPhase::Up),
            ],
            132_000,
            &mut out,
        );
        assert!((vp.zoom() - 1.0).abs() < 1e-5, "expected snap to 1.0x");
    }

    #[test]
    fn all_four_edges_reachable_with_code_keys_bar_in_landscape() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            reduce_motion: true,
            ..ViewportConfig::default()
        });
        vp.set_video_size(1920, 1080);
        // Landscape phone with tall 220 pt Code Keys bar at bottom + 44 pt status bar at top.
        let insets = ViewportInsets::new(44.0, 220.0, 32.0, 32.0);
        vp.set_layout(844.0, 390.0, insets);

        // Even at 1.0x zoom, vertical content (390 pt) > safe_h (126 pt) -> can pan!
        assert!(vp.can_pan());

        // Pan all the way up to pull the bottom taskbar above the 220 pt bottom bar.
        vp.pan_by(0.0, -5000.0);
        let (_, bottom_y) = vp.forward(0.5, 1.0);
        assert!(
            (bottom_y - (390.0 - insets.bottom)).abs() < 0.5,
            "bottom edge {bottom_y} should reach safe bottom {}",
            390.0 - insets.bottom
        );

        // Pan all the way down to see the top menu bar below the 44 pt top bar.
        vp.pan_by(0.0, 5000.0);
        let (_, top_y) = vp.forward(0.5, 0.0);
        assert!((top_y - insets.top).abs() < 0.5);

        // At 2.5x zoom, left and right edges are also reachable inside side insets.
        vp.zoom_by(2.5, 1_000_000);
        vp.pan_by(5000.0, 0.0);
        let (left_x, _) = vp.forward(0.0, 0.5);
        assert!((left_x - insets.left).abs() < 0.5);

        vp.pan_by(-5000.0, 0.0);
        let (right_x, _) = vp.forward(1.0, 0.5);
        assert!((right_x - (844.0 - insets.right)).abs() < 0.5);
    }

    #[test]
    fn rotation_preserves_text_size_and_round_trips() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        vp.zoom_by(3.0, 1_000_000);
        let portrait_cw = vp.take_snapshot().content_w;
        assert!((vp.zoom() - 3.0).abs() < 1e-4);

        // Rotate to landscape (844 x 390).
        vp.set_layout(844.0, 390.0, ViewportInsets::new(20.0, 60.0, 44.0, 44.0));
        let landscape_snap = vp.take_snapshot();
        assert!((landscape_snap.content_w - portrait_cw).abs() < 1.0);
        assert!(landscape_snap.zoom > 1.6 && landscape_snap.zoom < 1.75);

        // Rotate back to portrait -> returns to 3.0x!
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        assert!((vp.zoom() - 3.0).abs() < 0.02, "zoom={}", vp.zoom());
    }

    #[test]
    fn resolution_change_preserves_same_aspect_and_resets_aspect_change() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        vp.zoom_by(2.5, 1_000_000);
        assert!((vp.zoom() - 2.5).abs() < 1e-4);

        // ABR drops 4K -> 1080p (identical 16:9 aspect) -> keep 2.5x zoom!
        vp.set_video_size(1920, 1080);
        assert!((vp.zoom() - 2.5).abs() < 1e-4);

        // Host switches to 16:10 monitor (aspect change > 1%) -> reset to 1.0x!
        vp.set_video_size(1920, 1200);
        assert!((vp.zoom() - 1.0).abs() < 1e-5);
    }

    #[test]
    fn direct_letterbox_tap_is_ignored_and_double_tap_snaps_coordinate() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        let mut out = empty_viewport_event_buf();

        // Tap in top letterbox (y = 60, well above video origin_y ~ 273) -> zero events!
        assert_eq!(
            vp.process_frame(
                &[TouchFramePoint::new(1, 200.0, 60.0, TouchPhase::Down)],
                100_000,
                &mut out
            ),
            0
        );
        assert_eq!(
            vp.process_frame(
                &[TouchFramePoint::new(1, 200.0, 60.0, TouchPhase::Up)],
                150_000,
                &mut out
            ),
            0
        );

        // First tap inside video.
        let s = vp.take_snapshot();
        let tx = s.origin_x + s.content_w * 0.4;
        let ty = s.origin_y + s.content_h * 0.5;
        vp.process_frame(
            &[TouchFramePoint::new(1, tx, ty, TouchPhase::Down)],
            200_000,
            &mut out,
        );
        let n1 = vp.process_frame(
            &[TouchFramePoint::new(1, tx, ty, TouchPhase::Up)],
            260_000,
            &mut out,
        );
        assert_eq!(n1, 4); // MouseAbs x2 + Left Down + Left Up
        assert_eq!(out[0].kind, InputKind::MouseAbs);
        assert_eq!(out[1].kind, InputKind::MouseAbs);
        assert_eq!(out[2].kind, InputKind::MouseButton);
        assert_eq!(out[2].val_a, 1);
        assert_eq!(out[3].kind, InputKind::MouseButton);
        assert_eq!(out[3].val_a, 0);
        let first_abs = (out[0].val_a, out[0].val_b);

        // Second tap 15 pt away within 300 ms -> snaps to exact first tap coordinate!
        vp.process_frame(
            &[TouchFramePoint::new(
                2,
                tx + 12.0,
                ty + 8.0,
                TouchPhase::Down,
            )],
            380_000,
            &mut out,
        );
        let n2 = vp.process_frame(
            &[TouchFramePoint::new(2, tx + 12.0, ty + 8.0, TouchPhase::Up)],
            430_000,
            &mut out,
        );
        assert_eq!(n2, 4);
        assert_eq!((out[0].val_a, out[0].val_b), first_abs);
    }

    #[test]
    fn direct_hold_drag_arms_haptic_preserves_origin_and_ignores_extra_finger() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        let mut out = empty_viewport_event_buf();
        let s = vp.take_snapshot();
        let x0 = s.origin_x + s.content_w * 0.5;
        let y0 = s.origin_y + s.content_h * 0.5;

        assert_eq!(
            vp.process_frame(
                &[TouchFramePoint::new(1, x0, y0, TouchPhase::Down)],
                1_000_000,
                &mut out
            ),
            0
        );
        // Tick past 400 ms -> arms hold with haptic flag, still zero host events!
        assert_eq!(vp.tick(1_420_000, &mut out), 0);
        let snap = vp.take_snapshot();
        assert_ne!(snap.flags & VIEWPORT_FLAG_HAPTIC, 0);
        assert_eq!(vp.held_buttons_mask(), 0);

        // Move > 6 pt -> presses LEFT at origin + moves cursor.
        let n = vp.process_frame(
            &[TouchFramePoint::new(
                1,
                x0 + 25.0,
                y0 + 10.0,
                TouchPhase::Move,
            )],
            1_440_000,
            &mut out,
        );
        assert!(n >= 4);
        assert_eq!(vp.held_buttons_mask(), 1 << MOUSE_BUTTON_LEFT);

        // Stray second finger lands during drag -> ignored, LEFT stays held!
        let n_extra = vp.process_frame(
            &[
                TouchFramePoint::new(1, x0 + 30.0, y0 + 10.0, TouchPhase::Move),
                TouchFramePoint::new(2, x0 - 40.0, y0, TouchPhase::Down),
            ],
            1_460_000,
            &mut out,
        );
        assert_eq!(vp.held_buttons_mask(), 1 << MOUSE_BUTTON_LEFT);
        for ev in &out[..n_extra] {
            assert_ne!(ev.kind, InputKind::MouseButton);
        }

        // Lift primary drag finger -> releases LEFT cleanly.
        let n_up = vp.process_frame(
            &[
                TouchFramePoint::new(1, x0 + 30.0, y0 + 10.0, TouchPhase::Up),
                TouchFramePoint::new(2, x0 - 40.0, y0, TouchPhase::Move),
            ],
            1_480_000,
            &mut out,
        );
        assert!(n_up >= 1);
        assert_eq!(vp.held_buttons_mask(), 0);
    }

    #[test]
    fn trackpad_tap_then_drag_avoids_double_click_and_follows_cursor() {
        let mut vp = phone_portrait_4k(TouchMode::Trackpad);
        vp.zoom_by(3.0, 500_000);
        let mut out = empty_viewport_event_buf();

        // Tap 1: presses LEFT and holds release for 180 ms.
        vp.process_frame(
            &[TouchFramePoint::new(1, 200.0, 400.0, TouchPhase::Down)],
            1_000_000,
            &mut out,
        );
        let n1 = vp.process_frame(
            &[TouchFramePoint::new(1, 200.0, 400.0, TouchPhase::Up)],
            1_060_000,
            &mut out,
        );
        assert_eq!(n1, 3); // MouseAbs x2 + Left Down (delayed release)
        assert_eq!(vp.held_buttons_mask(), 1 << MOUSE_BUTTON_LEFT);

        // Second touch within 180 ms + drag -> continues SAME press (zero extra button presses!).
        let n2 = vp.process_frame(
            &[TouchFramePoint::new(2, 200.0, 400.0, TouchPhase::Down)],
            1_140_000,
            &mut out,
        );
        assert_eq!(n2, 0);
        let n3 = vp.process_frame(
            &[TouchFramePoint::new(2, 260.0, 400.0, TouchPhase::Move)],
            1_170_000,
            &mut out,
        );
        assert_eq!(n3, 1);
        assert_eq!(out[0].kind, InputKind::MouseAbs);
        assert_eq!(vp.held_buttons_mask(), 1 << MOUSE_BUTTON_LEFT);

        // Lift releases LEFT once.
        let n4 = vp.process_frame(
            &[TouchFramePoint::new(2, 260.0, 400.0, TouchPhase::Up)],
            1_250_000,
            &mut out,
        );
        assert_eq!(n4, 1);
        assert_eq!(out[0].kind, InputKind::MouseButton);
        assert_eq!(out[0].val_a, 0);
        assert_eq!(vp.held_buttons_mask(), 0);
    }

    #[test]
    fn trackpad_single_tap_releases_after_180ms_tick() {
        let mut vp = phone_portrait_4k(TouchMode::Trackpad);
        let mut out = empty_viewport_event_buf();

        vp.process_frame(
            &[TouchFramePoint::new(1, 200.0, 400.0, TouchPhase::Down)],
            1_000_000,
            &mut out,
        );
        vp.process_frame(
            &[TouchFramePoint::new(1, 200.0, 400.0, TouchPhase::Up)],
            1_050_000,
            &mut out,
        );
        assert_eq!(vp.held_buttons_mask(), 1 << MOUSE_BUTTON_LEFT);
        assert_ne!(vp.peek_snapshot().flags & VIEWPORT_FLAG_NEEDS_TICK, 0);

        let n = vp.tick(1_240_000, &mut out);
        assert_eq!(n, 1);
        assert_eq!(out[0].kind, InputKind::MouseButton);
        assert_eq!(out[0].val_a, 0);
        assert_eq!(vp.held_buttons_mask(), 0);
    }

    #[test]
    fn two_finger_scroll_has_balanced_began_and_ended() {
        let mut vp = phone_portrait_4k(TouchMode::Trackpad);
        let mut out = empty_viewport_event_buf();

        vp.process_frame(
            &[
                TouchFramePoint::new(1, 150.0, 400.0, TouchPhase::Down),
                TouchFramePoint::new(2, 250.0, 400.0, TouchPhase::Down),
            ],
            100_000,
            &mut out,
        );
        // Parallel downward drag (span unchanged, centroid moved 30 pt).
        let n1 = vp.process_frame(
            &[
                TouchFramePoint::new(1, 150.0, 430.0, TouchPhase::Move),
                TouchFramePoint::new(2, 250.0, 430.0, TouchPhase::Move),
            ],
            116_000,
            &mut out,
        );
        assert_eq!(n1, 1);
        assert_eq!(out[0].kind, InputKind::ScrollContinuous);
        assert_eq!(ScrollPhase::unpack(out[0].code).0, ScrollPhase::Began);
        assert!(vp.is_scroll_open());

        // Lift one finger -> ScrollPhase::Ended immediately.
        let n2 = vp.process_frame(
            &[
                TouchFramePoint::new(1, 150.0, 430.0, TouchPhase::Up),
                TouchFramePoint::new(2, 250.0, 430.0, TouchPhase::Move),
            ],
            140_000,
            &mut out,
        );
        assert_eq!(n2, 1);
        assert_eq!(out[0].kind, InputKind::ScrollContinuous);
        assert_eq!(ScrollPhase::unpack(out[0].code).0, ScrollPhase::Ended);
        assert!(!vp.is_scroll_open());
    }

    #[test]
    fn fuzz_100k_random_touch_streams_preserve_all_safety_invariants() {
        let mut vp = phone_portrait_4k(TouchMode::Trackpad);
        let mut out = empty_viewport_event_buf();
        let mut rng: u64 = 0x5EED_CAFE_BABE_1234;
        let mut next_u32 = || -> u32 {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (rng >> 32) as u32
        };

        let mut active: [Option<(u32, f32, f32)>; MAX_TOUCH_FINGERS] = [None; MAX_TOUCH_FINGERS];
        let mut next_id = 1u32;
        let mut ts_us = 1_000_000u64;
        let mut open_scroll_depth: i32 = 0;

        for step in 0..100_000usize {
            ts_us += 8_000 + (next_u32() % 60_000) as u64;
            let op = next_u32() % 100;

            let mut frame =
                [TouchFramePoint::new(0, 0.0, 0.0, TouchPhase::Move); MAX_TOUCH_FINGERS];
            let mut frame_len = 0usize;

            let n = if op < 3 {
                // Mode switch
                let next_mode = if (next_u32() & 1) == 0 {
                    TouchMode::Direct
                } else {
                    TouchMode::Trackpad
                };
                active = [None; MAX_TOUCH_FINGERS];
                vp.set_mode(next_mode, ts_us, &mut out)
            } else if op < 6 {
                // OS cancel
                active = [None; MAX_TOUCH_FINGERS];
                vp.cancel_all(ts_us, &mut out)
            } else if op < 16 {
                // Tick
                vp.tick(ts_us, &mut out)
            } else if op < 19 {
                // Layout / rotation / inset change
                let land = (next_u32() & 1) == 0;
                if land {
                    vp.set_layout(844.0, 390.0, ViewportInsets::new(40.0, 160.0, 32.0, 32.0));
                } else {
                    vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 200.0, 0.0, 0.0));
                }
                0
            } else {
                // Touch frame
                let current_count = active.iter().filter(|a| a.is_some()).count();
                let mut down_slot = None;
                let mut up_slot = None;

                if current_count < 3 && (current_count == 0 || (next_u32() % 4) == 0) {
                    if let Some(slot) = active.iter().position(|a| a.is_none()) {
                        let x = (next_u32() % 390) as f32;
                        let y = (next_u32() % 844) as f32;
                        active[slot] = Some((next_id, x, y));
                        next_id = next_id.wrapping_add(1).max(1);
                        down_slot = Some(slot);
                    }
                } else if current_count > 0 && (next_u32() % 4) == 0 {
                    up_slot = active.iter().position(|a| a.is_some());
                }

                for (idx, slot) in active.iter_mut().enumerate() {
                    if let Some((id, x, y)) = slot.as_mut() {
                        let phase = if down_slot == Some(idx) {
                            TouchPhase::Down
                        } else if up_slot == Some(idx) {
                            TouchPhase::Up
                        } else {
                            *x = (*x + ((next_u32() % 61) as f32 - 30.0)).clamp(0.0, 844.0);
                            *y = (*y + ((next_u32() % 61) as f32 - 30.0)).clamp(0.0, 844.0);
                            TouchPhase::Move
                        };
                        frame[frame_len] = TouchFramePoint::new(*id, *x, *y, phase);
                        frame_len += 1;
                    }
                }
                if let Some(u) = up_slot {
                    active[u] = None;
                }
                vp.process_frame(&frame[..frame_len], ts_us, &mut out)
            };

            let was_pinch = vp.state == InteractionState::Pinch;
            for ev in &out[..n] {
                if was_pinch {
                    assert_ne!(
                        ev.kind,
                        InputKind::ScrollContinuous,
                        "step {step}: pinch emitted scroll"
                    );
                    assert_ne!(
                        ev.kind,
                        InputKind::MouseButton,
                        "step {step}: pinch emitted button"
                    );
                }
                if ev.kind == InputKind::ScrollContinuous {
                    let phase = ScrollPhase::unpack(ev.code).0;
                    match phase {
                        ScrollPhase::Began => open_scroll_depth += 1,
                        ScrollPhase::Ended | ScrollPhase::Cancelled => open_scroll_depth -= 1,
                        _ => {}
                    }
                    assert!(
                        open_scroll_depth == 0 || open_scroll_depth == 1,
                        "step {step}: unbalanced scroll depth {open_scroll_depth}"
                    );
                }
            }

            let snap = vp.peek_snapshot();
            assert!(snap.zoom.is_finite() && snap.zoom >= 1.0 && snap.zoom <= snap.max_zoom + 1e-4);
            assert!(snap.origin_x.is_finite() && snap.origin_y.is_finite());

            if vp.state == InteractionState::Idle && vp.pending_tap_release_deadline_us.is_none() {
                assert_eq!(
                    vp.held_buttons_mask(),
                    0,
                    "step {step}: stuck button when idle"
                );
                assert_eq!(open_scroll_depth, 0, "step {step}: open scroll when idle");
            }
        }

        // Final cancel clears everything cleanly.
        let n_end = vp.cancel_all(ts_us + 10_000, &mut out);
        for ev in &out[..n_end] {
            if ev.kind == InputKind::ScrollContinuous {
                let phase = ScrollPhase::unpack(ev.code).0;
                if matches!(phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
                    open_scroll_depth -= 1;
                }
            }
        }
        assert_eq!(vp.held_buttons_mask(), 0);
        assert_eq!(open_scroll_depth, 0);
    }

    #[test]
    fn b1_jittering_second_finger_and_up_frame_move_never_freeze_active_drag() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        let mut out = empty_viewport_event_buf();
        let s = vp.take_snapshot();
        let x0 = s.origin_x + s.content_w * 0.25;
        let y0 = s.origin_y + s.content_h * 0.5;

        // Hold-arm and begin drag with primary finger 1.
        vp.process_frame(
            &[TouchFramePoint::new(1, x0, y0, TouchPhase::Down)],
            1_000_000,
            &mut out,
        );
        vp.tick(1_420_000, &mut out);
        vp.process_frame(
            &[TouchFramePoint::new(1, x0 + 10.0, y0, TouchPhase::Move)],
            1_440_000,
            &mut out,
        );
        assert_eq!(vp.held_buttons_mask(), 1 << MOUSE_BUTTON_LEFT);

        // Palm/second finger lands.
        vp.process_frame(
            &[
                TouchFramePoint::new(1, x0 + 10.0, y0, TouchPhase::Move),
                TouchFramePoint::new(2, x0 - 40.0, y0 + 20.0, TouchPhase::Down),
            ],
            1_460_000,
            &mut out,
        );

        // Primary moves 100 pt over 20 frames while second finger jitters 0.5 pt LAST in the slice.
        let mut emitted_moves = 0usize;
        for step in 1..=20u64 {
            let px = x0 + 10.0 + (step as f32) * 5.0;
            let jitter = if (step & 1) == 0 { 0.5 } else { -0.5 };
            let n = vp.process_frame(
                &[
                    TouchFramePoint::new(1, px, y0, TouchPhase::Move),
                    TouchFramePoint::new(2, x0 - 40.0 + jitter, y0 + 20.0, TouchPhase::Move),
                ],
                1_460_000 + step * 16_000,
                &mut out,
            );
            assert_eq!(
                n, 1,
                "step {step}: primary drag move must not be masked by jittering 2nd finger"
            );
            assert_eq!(out[0].kind, InputKind::MouseAbs);
            emitted_moves += 1;
        }
        assert_eq!(emitted_moves, 20);

        // Final Up frame carries an extra 55 pt move -> must emit MouseAbs BEFORE MouseButton up!
        let final_x = x0 + 165.0;
        let n_up = vp.process_frame(
            &[
                TouchFramePoint::new(1, final_x, y0, TouchPhase::Up),
                TouchFramePoint::new(2, x0 - 40.0, y0 + 20.0, TouchPhase::Move),
            ],
            1_800_000,
            &mut out,
        );
        assert_eq!(
            n_up, 2,
            "Up-frame drag movement must emit MouseAbs then button release"
        );
        assert_eq!(out[0].kind, InputKind::MouseAbs);
        assert_eq!(out[1].kind, InputKind::MouseButton);
        assert_eq!(out[1].val_a, 0);
        assert_eq!(vp.held_buttons_mask(), 0);
    }

    #[test]
    fn b2_staggered_pinch_lift_and_tap_during_toggle_complete_animation() {
        // Reduce motion OFF (real animated path!).
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: false,
            ..ViewportConfig::default()
        });
        vp.set_video_size(3840, 2160);
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        let mut out = empty_viewport_event_buf();
        let s0 = vp.take_snapshot();
        let cx = s0.origin_x + s0.content_w * 0.5;
        let cy = s0.origin_y + s0.content_h * 0.5;

        // Pinch to 1.07x (< 1.08x snap threshold).
        vp.process_frame(
            &[
                TouchFramePoint::new(1, cx - 100.0, cy, TouchPhase::Down),
                TouchFramePoint::new(2, cx + 100.0, cy, TouchPhase::Down),
            ],
            100_000,
            &mut out,
        );
        vp.process_frame(
            &[
                TouchFramePoint::new(1, cx - 107.0, cy, TouchPhase::Move),
                TouchFramePoint::new(2, cx + 107.0, cy, TouchPhase::Move),
            ],
            120_000,
            &mut out,
        );
        // Finger 1 lifts at 140 ms (starts 140 ms snap animation), finger 2 lifts 20 ms later!
        vp.process_frame(
            &[
                TouchFramePoint::new(1, cx - 107.0, cy, TouchPhase::Up),
                TouchFramePoint::new(2, cx + 107.0, cy, TouchPhase::Move),
            ],
            140_000,
            &mut out,
        );
        vp.process_frame(
            &[TouchFramePoint::new(2, cx + 107.0, cy, TouchPhase::Up)],
            160_000,
            &mut out,
        );
        // Tick past animation duration -> MUST settle cleanly to 1.0x!
        vp.tick(400_000, &mut out);
        assert!(
            (vp.zoom() - 1.0).abs() < 1e-4,
            "staggered pinch lift aborted snap-to-fit: zoom={}",
            vp.zoom()
        );
        assert_eq!(vp.peek_snapshot().flags & VIEWPORT_FLAG_ZOOMED, 0);

        // Toggle zoom to 2.0x and tap mid-animation -> animation MUST still finish at 2.0x!
        vp.toggle_zoom(500_000);
        vp.process_frame(
            &[TouchFramePoint::new(3, cx, cy, TouchPhase::Down)],
            540_000,
            &mut out,
        );
        vp.process_frame(
            &[TouchFramePoint::new(3, cx, cy, TouchPhase::Up)],
            580_000,
            &mut out,
        );
        vp.tick(700_000, &mut out);
        assert!(
            (vp.zoom() - 2.0).abs() < 1e-4,
            "tap during toggle animation aborted zoom: zoom={}",
            vp.zoom()
        );
    }

    #[test]
    fn b3_direct_taps_have_no_dead_zone_between_220ms_and_400ms() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        let mut out = empty_viewport_event_buf();
        let s = vp.take_snapshot();
        let cx = s.origin_x + s.content_w * 0.5;
        let cy = s.origin_y + s.content_h * 0.5;

        let mut base = 1_000_000u64;
        for &dur_ms in &[100u64, 200, 230, 300, 380] {
            vp.process_frame(
                &[TouchFramePoint::new(1, cx, cy, TouchPhase::Down)],
                base,
                &mut out,
            );
            let n = vp.process_frame(
                &[TouchFramePoint::new(1, cx, cy, TouchPhase::Up)],
                base + dur_ms * 1_000,
                &mut out,
            );
            assert_eq!(n, 4, "Direct tap of {dur_ms}ms must click");
            assert_eq!(out[2].code, MOUSE_BUTTON_LEFT);
            base += 1_000_000;
        }

        // 420 ms stationary hold -> right-click!
        vp.process_frame(
            &[TouchFramePoint::new(1, cx, cy, TouchPhase::Down)],
            base,
            &mut out,
        );
        vp.tick(base + 410_000, &mut out);
        let n_rc = vp.process_frame(
            &[TouchFramePoint::new(1, cx, cy, TouchPhase::Up)],
            base + 420_000,
            &mut out,
        );
        assert_eq!(n_rc, 4);
        assert_eq!(out[2].code, MOUSE_BUTTON_RIGHT);
    }

    #[test]
    fn b4_replacing_finger_in_two_pending_reanchors_without_zoom_jump() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        vp.zoom_by(2.0, 100_000);
        let mut out = empty_viewport_event_buf();

        // Two fingers down 60 pt apart -> TwoPending.
        vp.process_frame(
            &[
                TouchFramePoint::new(1, 150.0, 400.0, TouchPhase::Down),
                TouchFramePoint::new(2, 210.0, 400.0, TouchPhase::Down),
            ],
            200_000,
            &mut out,
        );
        // Lift finger 2, then place finger 3 150 pt away from finger 1 -> must re-anchor!
        vp.process_frame(
            &[
                TouchFramePoint::new(1, 150.0, 400.0, TouchPhase::Move),
                TouchFramePoint::new(2, 210.0, 400.0, TouchPhase::Up),
            ],
            220_000,
            &mut out,
        );
        vp.process_frame(
            &[
                TouchFramePoint::new(1, 150.0, 400.0, TouchPhase::Move),
                TouchFramePoint::new(3, 300.0, 400.0, TouchPhase::Down),
            ],
            240_000,
            &mut out,
        );
        // Tiny 1 pt move -> zoom must NOT jump from 2.0x to 5.0x!
        vp.process_frame(
            &[
                TouchFramePoint::new(1, 150.0, 400.0, TouchPhase::Move),
                TouchFramePoint::new(3, 301.0, 400.0, TouchPhase::Move),
            ],
            260_000,
            &mut out,
        );
        assert!(
            (vp.zoom() - 2.0).abs() < 0.05,
            "unexpected zoom jump: {}",
            vp.zoom()
        );
    }

    #[test]
    fn trackpad_initial_move_no_lurch_and_still_thumb_drag_no_drift_and_cursor_settle() {
        let mut vp = phone_portrait_4k(TouchMode::Trackpad);
        vp.zoom_by(3.0, 100_000);
        let mut out = empty_viewport_event_buf();
        let before_x = vp.cursor_norm().0;

        // Slow 10 pt drag over 120 ms -> should move smoothly (not 27 pt flick!).
        vp.process_frame(
            &[TouchFramePoint::new(1, 200.0, 400.0, TouchPhase::Down)],
            200_000,
            &mut out,
        );
        vp.process_frame(
            &[TouchFramePoint::new(1, 210.0, 400.0, TouchPhase::Move)],
            320_000,
            &mut out,
        );
        let moved_pt = (vp.cursor_norm().0 - before_x) * vp.peek_snapshot().content_w;
        assert!(
            moved_pt > 10.0 && moved_pt < 18.0,
            "unexpected initial Trackpad lurch: {moved_pt} pt"
        );
        vp.process_frame(
            &[TouchFramePoint::new(1, 210.0, 400.0, TouchPhase::Up)],
            340_000,
            &mut out,
        );

        // Stale PICR within 120 ms settle window must NOT rewind cursor!
        let predicted = vp.cursor_norm();
        vp.sync_remote_cursor(0.1, 0.1);
        assert!((vp.cursor_norm().0 - predicted.0).abs() < 1e-4);
        // After 120 ms tick, PICR settles normally.
        vp.tick(500_000, &mut out);
        vp.sync_remote_cursor(0.5, 0.5);
        assert!((vp.cursor_norm().0 - 0.5).abs() < 1e-4);

        // Trackpad tap-then-drag with thumb near right edge (x = 385) while cursor is centred (0.5):
        // holding thumb still must NOT drift the cursor!
        vp.process_frame(
            &[TouchFramePoint::new(2, 370.0, 400.0, TouchPhase::Down)],
            600_000,
            &mut out,
        );
        vp.process_frame(
            &[TouchFramePoint::new(2, 370.0, 400.0, TouchPhase::Up)],
            640_000,
            &mut out,
        );
        vp.process_frame(
            &[TouchFramePoint::new(3, 370.0, 400.0, TouchPhase::Down)],
            700_000,
            &mut out,
        );
        vp.process_frame(
            &[TouchFramePoint::new(3, 382.0, 400.0, TouchPhase::Move)],
            740_000,
            &mut out,
        );
        let cursor_after_start = vp.cursor_norm();
        for i in 1..=20u64 {
            vp.tick(740_000 + i * 20_000, &mut out);
        }
        assert!(
            (vp.cursor_norm().0 - cursor_after_start.0).abs() < 1e-4,
            "still thumb near edge drifted Trackpad cursor"
        );
    }

    #[test]
    fn fuzz_animated_streams_preserve_all_safety_invariants() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: false,
            ..ViewportConfig::default()
        });
        vp.set_video_size(3840, 2160);
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        let mut out = empty_viewport_event_buf();
        let mut rng: u64 = 0xA11A_7ED0_F00D_9999;
        let mut next_u32 = || -> u32 {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (rng >> 32) as u32
        };

        let mut active: [Option<(u32, f32, f32)>; MAX_TOUCH_FINGERS] = [None; MAX_TOUCH_FINGERS];
        let mut next_id = 1u32;
        let mut ts_us = 1_000_000u64;
        let mut open_scroll_depth = 0i32;

        for step in 0..50_000usize {
            ts_us += 8_000 + (next_u32() % 50_000) as u64;
            let op = next_u32() % 100;
            let n = if op < 4 {
                vp.toggle_zoom(ts_us);
                0
            } else if op < 7 {
                active = [None; MAX_TOUCH_FINGERS];
                vp.cancel_all(ts_us, &mut out)
            } else if op < 10 {
                // Random video-size / resolution / aspect changes (including ABR drops mid-animation).
                match next_u32() % 5 {
                    0 => vp.set_video_size(3840, 2160),
                    1 => vp.set_video_size(1920, 1080),
                    2 => vp.set_video_size(1280, 720),
                    3 => vp.set_video_size(640, 360),
                    _ => vp.set_video_size(1920, 1200),
                }
                0
            } else if op < 13 {
                // Random layout / orientation / inset change.
                if (next_u32() & 1) == 0 {
                    vp.set_layout(844.0, 390.0, ViewportInsets::new(24.0, 80.0, 32.0, 32.0));
                } else {
                    vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
                }
                0
            } else if op < 26 {
                vp.tick(ts_us, &mut out)
            } else {
                let mut frame =
                    [TouchFramePoint::new(0, 0.0, 0.0, TouchPhase::Move); MAX_TOUCH_FINGERS];
                let mut frame_len = 0usize;
                let current_count = active.iter().filter(|a| a.is_some()).count();
                let mut down_slot = None;
                let mut up_slot = None;
                if current_count < 3 && (current_count == 0 || (next_u32() % 3) == 0) {
                    if let Some(slot) = active.iter().position(|a| a.is_none()) {
                        active[slot] = Some((
                            next_id,
                            (next_u32() % 390) as f32,
                            (next_u32() % 844) as f32,
                        ));
                        next_id = next_id.wrapping_add(1).max(1);
                        down_slot = Some(slot);
                    }
                } else if current_count > 0 && (next_u32() % 4) == 0 {
                    up_slot = active.iter().position(|a| a.is_some());
                }
                for (idx, slot) in active.iter_mut().enumerate() {
                    if let Some((id, x, y)) = slot.as_mut() {
                        let phase = if down_slot == Some(idx) {
                            TouchPhase::Down
                        } else if up_slot == Some(idx) {
                            TouchPhase::Up
                        } else {
                            *x = (*x + ((next_u32() % 41) as f32 - 20.0)).clamp(0.0, 390.0);
                            *y = (*y + ((next_u32() % 41) as f32 - 20.0)).clamp(0.0, 844.0);
                            TouchPhase::Move
                        };
                        frame[frame_len] = TouchFramePoint::new(*id, *x, *y, phase);
                        frame_len += 1;
                    }
                }
                if let Some(u) = up_slot {
                    active[u] = None;
                }
                vp.process_frame(&frame[..frame_len], ts_us, &mut out)
            };

            for ev in &out[..n] {
                if ev.kind == InputKind::ScrollContinuous {
                    match ScrollPhase::unpack(ev.code).0 {
                        ScrollPhase::Began => open_scroll_depth += 1,
                        ScrollPhase::Ended | ScrollPhase::Cancelled => open_scroll_depth -= 1,
                        _ => {}
                    }
                    assert!(
                        open_scroll_depth == 0 || open_scroll_depth == 1,
                        "step {step}"
                    );
                }
            }
            let snap = vp.peek_snapshot();
            assert!(
                snap.zoom.is_finite() && snap.zoom >= MIN_ZOOM && snap.zoom <= snap.max_zoom + 1e-4,
                "step {step}: zoom {} out of [1.0, {}]",
                snap.zoom,
                snap.max_zoom
            );
            assert!(
                snap.origin_x.is_finite() && snap.origin_y.is_finite(),
                "step {step}: non-finite origin"
            );
            if vp.state == InteractionState::Idle && vp.pending_tap_release_deadline_us.is_none() {
                assert_eq!(vp.held_buttons_mask(), 0, "step {step}");
                assert_eq!(open_scroll_depth, 0, "step {step}");
            }
        }
        let n_end = vp.cancel_all(ts_us + 10_000, &mut out);
        for ev in &out[..n_end] {
            if ev.kind == InputKind::ScrollContinuous
                && matches!(
                    ScrollPhase::unpack(ev.code).0,
                    ScrollPhase::Ended | ScrollPhase::Cancelled
                )
            {
                open_scroll_depth -= 1;
            }
        }
        assert_eq!(vp.held_buttons_mask(), 0);
        assert_eq!(open_scroll_depth, 0);
    }

    #[test]
    fn resolution_reduction_during_animation_clamps_target_zoom_and_origin() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: false,
            ..ViewportConfig::default()
        });
        vp.set_video_size(3840, 2160);
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        let mut out = empty_viewport_event_buf();

        // Start an animated zoom toward 8.0x (valid at 4K where max_zoom ~ 9.85x).
        vp.zoom_by(8.0, 1_000_000);
        assert!(vp.animation.is_some());
        vp.tick(1_020_000, &mut out);

        // ABR drops to 1280x720 (same 16:9 aspect) where max_zoom clamps down to MIN_MAX_ZOOM (4.0x).
        vp.set_video_size(1280, 720);
        let new_max = vp.max_zoom();
        assert!((new_max - MIN_MAX_ZOOM).abs() < 1e-4);

        // Advance past animation end -> zoom MUST settle <= new max_zoom and never restore 8.0x.
        vp.tick(1_200_000, &mut out);
        let snap = vp.take_snapshot();
        assert!(
            snap.zoom <= new_max + 1e-4,
            "animated zoom {} exceeded reduced max_zoom {}",
            snap.zoom,
            new_max
        );
        assert!(snap.origin_x.is_finite() && snap.origin_y.is_finite());
    }

    #[test]
    fn third_finger_during_small_pinch_finishes_pinch_and_snaps_to_fit() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        let mut out = empty_viewport_event_buf();
        let s0 = vp.take_snapshot();
        let cx = s0.origin_x + s0.content_w * 0.5;
        let cy = s0.origin_y + s0.content_h * 0.5;

        // Pinch from 300 pt span -> 315 pt (1.05x, delta 15 >= 12 pt, below 1.08x snap threshold).
        vp.process_frame(
            &[
                TouchFramePoint::new(1, cx - 150.0, cy, TouchPhase::Down),
                TouchFramePoint::new(2, cx + 150.0, cy, TouchPhase::Down),
            ],
            100_000,
            &mut out,
        );
        vp.process_frame(
            &[
                TouchFramePoint::new(1, cx - 157.5, cy, TouchPhase::Move),
                TouchFramePoint::new(2, cx + 157.5, cy, TouchPhase::Move),
            ],
            120_000,
            &mut out,
        );
        assert!(vp.zoom() > 1.03 && vp.zoom() < 1.08);

        // Third finger lands -> must call finish_pinch before Consumed, snapping 1.05x -> 1.0x!
        let n = vp.process_frame(
            &[
                TouchFramePoint::new(1, cx - 157.5, cy, TouchPhase::Move),
                TouchFramePoint::new(2, cx + 157.5, cy, TouchPhase::Move),
                TouchFramePoint::new(3, cx, cy + 40.0, TouchPhase::Down),
            ],
            140_000,
            &mut out,
        );
        assert_eq!(n, 0);
        assert!(
            (vp.zoom() - MIN_ZOOM).abs() < 1e-5,
            "expected snap-to-fit after 3rd finger, got zoom={}",
            vp.zoom()
        );
        assert_eq!(vp.held_buttons_mask(), 0);
        assert!(!vp.is_scroll_open());
    }

    #[test]
    fn rapid_tap_after_pan_pinch_toggle_layout_or_video_size_does_not_reuse_old_anchor() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        vp.zoom_by(2.0, 100_000);
        let mut out = empty_viewport_event_buf();
        let s = vp.take_snapshot();
        let tx = s.origin_x + 120.0;
        let ty = s.origin_y + 120.0;

        let tap_at = |vp: &mut ViewportTouchEngine, x: f32, y: f32, ts: u64| -> (i32, i32) {
            let mut local_out = empty_viewport_event_buf();
            vp.process_frame(
                &[TouchFramePoint::new(1, x, y, TouchPhase::Down)],
                ts,
                &mut local_out,
            );
            let n = vp.process_frame(
                &[TouchFramePoint::new(1, x, y, TouchPhase::Up)],
                ts + 20_000,
                &mut local_out,
            );
            assert_eq!(n, 4);
            (local_out[0].val_a, local_out[0].val_b)
        };

        // 1. After pan: second tap within 300 ms and 24 pt must NOT snap to pre-pan norm.
        let before_pan = tap_at(&mut vp, tx, ty, 200_000);
        vp.pan_by(-100.0, 0.0);
        let after_pan = tap_at(&mut vp, tx + 4.0, ty, 260_000);
        assert_ne!(
            after_pan, before_pan,
            "pan must invalidate double-tap anchor"
        );

        // 2. After zoom toggle: must NOT snap to pre-toggle norm.
        let before_toggle = tap_at(&mut vp, tx, ty, 400_000);
        vp.toggle_zoom(440_000);
        let s_fit = vp.take_snapshot();
        let tx_fit = (s_fit.origin_x + 120.0)
            .clamp(s_fit.origin_x + 5.0, s_fit.origin_x + s_fit.content_w - 5.0);
        let ty_fit = (s_fit.origin_y + 120.0)
            .clamp(s_fit.origin_y + 5.0, s_fit.origin_y + s_fit.content_h - 5.0);
        let after_toggle = tap_at(&mut vp, tx_fit, ty_fit, 460_000);
        assert_ne!(
            after_toggle, before_toggle,
            "toggle_zoom must invalidate double-tap anchor"
        );

        // 3. After pinch: must NOT snap to pre-pinch norm.
        let before_pinch = tap_at(&mut vp, tx_fit, ty_fit, 600_000);
        vp.process_frame(
            &[
                TouchFramePoint::new(1, tx_fit - 30.0, ty_fit, TouchPhase::Down),
                TouchFramePoint::new(2, tx_fit + 30.0, ty_fit, TouchPhase::Down),
            ],
            640_000,
            &mut out,
        );
        vp.process_frame(
            &[
                TouchFramePoint::new(1, tx_fit - 90.0, ty_fit, TouchPhase::Move),
                TouchFramePoint::new(2, tx_fit + 90.0, ty_fit, TouchPhase::Move),
            ],
            660_000,
            &mut out,
        );
        vp.process_frame(
            &[
                TouchFramePoint::new(1, tx_fit - 90.0, ty_fit, TouchPhase::Up),
                TouchFramePoint::new(2, tx_fit + 90.0, ty_fit, TouchPhase::Up),
            ],
            680_000,
            &mut out,
        );
        let after_pinch = tap_at(&mut vp, tx_fit + 2.0, ty_fit, 700_000);
        assert_ne!(
            after_pinch, before_pinch,
            "pinch must invalidate double-tap anchor"
        );

        // 4. After layout change: must NOT snap to pre-layout norm.
        let before_layout = tap_at(&mut vp, 200.0, 400.0, 900_000);
        vp.set_layout(844.0, 390.0, ViewportInsets::new(20.0, 40.0, 30.0, 30.0));
        let after_layout = tap_at(&mut vp, 202.0, 200.0, 950_000);
        assert_ne!(
            after_layout, before_layout,
            "set_layout must invalidate double-tap anchor"
        );

        // 5. After video-size change (aspect change): must NOT snap to pre-resize norm.
        let s_v = vp.take_snapshot();
        let vx = s_v.origin_x + s_v.content_w * 0.4;
        let vy = s_v.origin_y + s_v.content_h * 0.5;
        let before_video = tap_at(&mut vp, vx, vy, 1_100_000);
        vp.set_video_size(1920, 1200);
        let after_video = tap_at(&mut vp, vx + 2.0, vy, 1_150_000);
        assert_ne!(
            after_video, before_video,
            "set_video_size must invalidate double-tap anchor"
        );
    }

    #[test]
    fn toggle_zoom_restores_remembered_zoom_below_2x() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        // Set zoom to 1.5x (below DEFAULT_TOGGLE_ZOOM=2.0x, above snap_to_fit_threshold=1.08x).
        vp.zoom_by(1.5, 100_000);
        assert!((vp.zoom() - 1.5).abs() < 1e-4);

        // Reset to fit, then toggle zoom -> must restore 1.5x, NOT jump to 2.0x!
        vp.reset_fit(200_000);
        assert!((vp.zoom() - 1.0).abs() < 1e-4);

        vp.toggle_zoom(300_000);
        assert!(
            (vp.zoom() - 1.5).abs() < 1e-4,
            "expected remembered 1.5x zoom, got {}",
            vp.zoom()
        );

        // If no valid remembered zoom exists, fall back to default_toggle_zoom (2.0x).
        vp.last_nonzero_zoom = 1.02;
        vp.reset_fit(400_000);
        vp.last_nonzero_zoom = 1.02;
        vp.toggle_zoom(500_000);
        assert!(
            (vp.zoom() - DEFAULT_TOGGLE_ZOOM).abs() < 1e-4,
            "expected fallback 2.0x zoom, got {}",
            vp.zoom()
        );
    }

    #[test]
    fn direct_hold_past_400ms_moving_before_tick_arms_drag_not_pan_or_hover() {
        let mut vp = phone_portrait_4k(TouchMode::Direct);
        // Zoomed so a non-armed move would fall into local Pan instead of Drag.
        vp.zoom_by(2.5, 100_000);
        let before = vp.take_snapshot();
        let mut out = empty_viewport_event_buf();

        let x0 = before.origin_x + before.content_w * 0.5;
        let y0 = before.origin_y + before.content_h * 0.5;

        assert_eq!(
            vp.process_frame(
                &[TouchFramePoint::new(1, x0, y0, TouchPhase::Down)],
                1_000_000,
                &mut out,
            ),
            0
        );

        // No tick() call! Move 12 pt at +420 ms (>= hold_arm_us=400 ms, >= hold_drag_slop_pt=6 pt).
        let n = vp.process_frame(
            &[TouchFramePoint::new(1, x0 + 12.0, y0, TouchPhase::Move)],
            1_420_000,
            &mut out,
        );
        assert!(n >= 4, "expected MouseAbs x2 + Left Down + MouseAbs");
        assert_eq!(vp.held_buttons_mask(), 1 << MOUSE_BUTTON_LEFT);
        assert_eq!(vp.state, InteractionState::Drag);

        let snap = vp.take_snapshot();
        assert_ne!(snap.flags & VIEWPORT_FLAG_HAPTIC, 0);
        assert_ne!(snap.flags & VIEWPORT_FLAG_REMOTE_POINTER_CLICK, 0);
        assert!(
            (snap.origin_x - before.origin_x).abs() < 1e-4,
            "must NOT pan"
        );
    }

    #[test]
    fn remote_pointer_click_and_continuous_tick_flags_match_lifecycle() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: false,
            ..ViewportConfig::default()
        });
        vp.set_video_size(3840, 2160);
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        let mut out = empty_viewport_event_buf();
        let s0 = vp.take_snapshot();
        let cx = s0.origin_x + s0.content_w * 0.5;
        let cy = s0.origin_y + s0.content_h * 0.5;

        // 1. Direct stationary hold sets NEEDS_TICK, NOT CONTINUOUS_TICK, and NOT REMOTE_POINTER_CLICK.
        vp.process_frame(
            &[TouchFramePoint::new(1, cx, cy, TouchPhase::Down)],
            1_000_000,
            &mut out,
        );
        let hold_snap = vp.take_snapshot();
        assert_ne!(hold_snap.flags & VIEWPORT_FLAG_NEEDS_TICK, 0);
        assert_eq!(hold_snap.flags & VIEWPORT_FLAG_CONTINUOUS_TICK, 0);
        assert_eq!(hold_snap.flags & VIEWPORT_FLAG_REMOTE_POINTER_CLICK, 0);

        // 2. Direct tap emits MouseButton press -> sets REMOTE_POINTER_CLICK once, cleared on next take.
        vp.process_frame(
            &[TouchFramePoint::new(1, cx, cy, TouchPhase::Up)],
            1_080_000,
            &mut out,
        );
        let click_snap = vp.take_snapshot();
        assert_ne!(click_snap.flags & VIEWPORT_FLAG_REMOTE_POINTER_CLICK, 0);
        let next_snap = vp.take_snapshot();
        assert_eq!(next_snap.flags & VIEWPORT_FLAG_REMOTE_POINTER_CLICK, 0);

        // 3. Direct hover move must NOT set REMOTE_POINTER_CLICK.
        vp.process_frame(
            &[TouchFramePoint::new(2, cx, cy, TouchPhase::Down)],
            1_200_000,
            &mut out,
        );
        vp.process_frame(
            &[TouchFramePoint::new(2, cx + 30.0, cy, TouchPhase::Move)],
            1_220_000,
            &mut out,
        );
        let hover_snap = vp.take_snapshot();
        assert_eq!(hover_snap.flags & VIEWPORT_FLAG_REMOTE_POINTER_CLICK, 0);
        vp.process_frame(
            &[TouchFramePoint::new(2, cx + 30.0, cy, TouchPhase::Up)],
            1_240_000,
            &mut out,
        );

        // 4. Local pinch must NOT set REMOTE_POINTER_CLICK.
        vp.process_frame(
            &[
                TouchFramePoint::new(3, cx - 40.0, cy, TouchPhase::Down),
                TouchFramePoint::new(4, cx + 40.0, cy, TouchPhase::Down),
            ],
            1_300_000,
            &mut out,
        );
        vp.process_frame(
            &[
                TouchFramePoint::new(3, cx - 100.0, cy, TouchPhase::Move),
                TouchFramePoint::new(4, cx + 100.0, cy, TouchPhase::Move),
            ],
            1_320_000,
            &mut out,
        );
        let pinch_snap = vp.take_snapshot();
        assert_eq!(pinch_snap.flags & VIEWPORT_FLAG_REMOTE_POINTER_CLICK, 0);
        vp.process_frame(
            &[
                TouchFramePoint::new(3, cx - 100.0, cy, TouchPhase::Up),
                TouchFramePoint::new(4, cx + 100.0, cy, TouchPhase::Up),
            ],
            1_340_000,
            &mut out,
        );

        // 5. Local pan while zoomed must NOT set REMOTE_POINTER_CLICK.
        vp.process_frame(
            &[TouchFramePoint::new(5, cx, cy, TouchPhase::Down)],
            1_400_000,
            &mut out,
        );
        vp.process_frame(
            &[TouchFramePoint::new(5, cx + 40.0, cy, TouchPhase::Move)],
            1_420_000,
            &mut out,
        );
        let pan_snap = vp.take_snapshot();
        assert_eq!(pan_snap.flags & VIEWPORT_FLAG_REMOTE_POINTER_CLICK, 0);
        vp.process_frame(
            &[TouchFramePoint::new(5, cx + 40.0, cy, TouchPhase::Up)],
            1_440_000,
            &mut out,
        );

        // 6. Active zoom animation sets BOTH NEEDS_TICK and CONTINUOUS_TICK.
        vp.reset_fit(1_500_000);
        let anim_snap = vp.take_snapshot();
        assert_ne!(anim_snap.flags & VIEWPORT_FLAG_NEEDS_TICK, 0);
        assert_ne!(anim_snap.flags & VIEWPORT_FLAG_CONTINUOUS_TICK, 0);
    }

    #[test]
    fn display_geometry_abr_downscale_preserves_zoom_and_clamps_max_zoom() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: true,
            ..ViewportConfig::default()
        });
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 1,
            generation: 1,
            logical_w: 1920,
            logical_h: 1080,
            scale_milli: 2000,
            encoded_w: 3840,
            encoded_h: 2160,
        });
        vp.zoom_by(3.0, 100_000);
        vp.pan_by(-120.0, 0.0);
        let safe_c = vp.safe_center();
        let focal_before = vp.inverse_unclamped(safe_c.0, safe_c.1);
        let max_before = vp.max_zoom();
        assert!(max_before > 9.5);

        // ABR downscale on same display_id & logical size preserves zoom and focal point.
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 1,
            generation: 2,
            logical_w: 1920,
            logical_h: 1080,
            scale_milli: 2000,
            encoded_w: 1920,
            encoded_h: 1080,
        });
        assert!((vp.zoom() - 3.0).abs() < 1e-4);
        let focal_after = vp.inverse_unclamped(safe_c.0, safe_c.1);
        assert!((focal_after.0 - focal_before.0).abs() < 1e-4);
        assert!((focal_after.1 - focal_before.1).abs() < 1e-4);
        // 1920 / 390 = 4.923 -> max_zoom clamped lower than 4K.
        assert!(vp.max_zoom() < max_before);
        assert!((vp.max_zoom() - (1920.0 / 390.0)).abs() < 1e-3);

        // Further zoom to 4.8x then ABR drop to 1280x720 clamps zoom to MIN_MAX_ZOOM (4.0x).
        vp.zoom_by(4.8 / vp.zoom(), 200_000);
        assert!((vp.zoom() - 4.8).abs() < 1e-3);
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 1,
            generation: 3,
            logical_w: 1920,
            logical_h: 1080,
            scale_milli: 2000,
            encoded_w: 1280,
            encoded_h: 720,
        });
        assert!((vp.zoom() - MIN_MAX_ZOOM).abs() < 1e-4);
        assert!((vp.max_zoom() - MIN_MAX_ZOOM).abs() < 1e-4);
    }

    #[test]
    fn display_geometry_switch_same_aspect_resets_and_restores_per_display() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: true,
            ..ViewportConfig::default()
        });
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        let mon1 = ViewportDisplayGeometry {
            display_id: 1,
            generation: 1,
            logical_w: 1920,
            logical_h: 1080,
            scale_milli: 1000,
            encoded_w: 1920,
            encoded_h: 1080,
        };
        let mon2 = ViewportDisplayGeometry {
            display_id: 2,
            generation: 1,
            logical_w: 2560,
            logical_h: 1440,
            scale_milli: 1000,
            encoded_w: 2560,
            encoded_h: 1440,
        };
        vp.set_display_geometry(mon1);
        vp.zoom_by(2.75, 100_000);
        vp.pan_by(-140.0, 0.0);
        let safe_c = vp.safe_center();
        let mon1_focal = vp.inverse_unclamped(safe_c.0, safe_c.1);

        // Switch to Monitor 2 (also 16:9) -> must reset cleanly to 1.0x fit!
        vp.set_display_geometry(mon2);
        assert!((vp.zoom() - MIN_ZOOM).abs() < 1e-4);

        // Switch back to Monitor 1 -> restores zoom & focal point!
        vp.set_display_geometry(mon1);
        assert!((vp.zoom() - 2.75).abs() < 1e-4);
        let restored_focal = vp.inverse_unclamped(safe_c.0, safe_c.1);
        assert!((restored_focal.0 - mon1_focal.0).abs() < 1e-3);
        assert!((restored_focal.1 - mon1_focal.1).abs() < 1e-3);
    }

    #[test]
    fn display_geometry_rotation_resets_and_stale_generation_ignored() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: true,
            ..ViewportConfig::default()
        });
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 7,
            generation: 5,
            logical_w: 1920,
            logical_h: 1080,
            scale_milli: 2000,
            encoded_w: 3840,
            encoded_h: 2160,
        });
        vp.zoom_by(2.5, 100_000);
        assert!((vp.zoom() - 2.5).abs() < 1e-4);

        // Stale generation (4 < 5) for same display_id must be ignored completely.
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 7,
            generation: 4,
            logical_w: 1080,
            logical_h: 1920,
            scale_milli: 2000,
            encoded_w: 1080,
            encoded_h: 1920,
        });
        assert!((vp.zoom() - 2.5).abs() < 1e-4);
        assert_eq!(vp.video_w, 3840);
        assert_eq!(vp.video_h, 2160);

        // Newer generation (6) rotating 16:9 -> 9:16 resets cleanly to fit.
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 7,
            generation: 6,
            logical_w: 1080,
            logical_h: 1920,
            scale_milli: 2000,
            encoded_w: 2160,
            encoded_h: 3840,
        });
        assert!((vp.zoom() - MIN_ZOOM).abs() < 1e-4);
        assert_eq!(vp.video_w, 2160);
        assert_eq!(vp.video_h, 3840);
    }

    #[test]
    fn display_geometry_rejects_stale_generation_across_different_displays() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: true,
            ..ViewportConfig::default()
        });
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        let mon_a = ViewportDisplayGeometry {
            display_id: 7,
            generation: 5,
            logical_w: 1920,
            logical_h: 1080,
            scale_milli: 2000,
            encoded_w: 3840,
            encoded_h: 2160,
        };
        vp.set_display_geometry(mon_a);
        vp.zoom_by(2.5, 100_000);
        assert!((vp.zoom() - 2.5).abs() < 1e-4);

        // Stale generation (4 < 5) for a DIFFERENT display_id must still be rejected.
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 9,
            generation: 4,
            logical_w: 2560,
            logical_h: 1440,
            scale_milli: 1000,
            encoded_w: 2560,
            encoded_h: 1440,
        });
        assert_eq!(vp.display_geom, Some(mon_a));
        assert!((vp.zoom() - 2.5).abs() < 1e-4);
        assert_eq!(vp.video_w, 3840);
        assert_eq!(vp.video_h, 2160);

        // Newer generation (6 > 5) for display_id 9 is accepted.
        let mon_b = ViewportDisplayGeometry {
            display_id: 9,
            generation: 6,
            logical_w: 2560,
            logical_h: 1440,
            scale_milli: 1000,
            encoded_w: 2560,
            encoded_h: 1440,
        };
        vp.set_display_geometry(mon_b);
        assert_eq!(vp.display_geom, Some(mon_b));
        assert!((vp.zoom() - MIN_ZOOM).abs() < 1e-4);
        assert_eq!(vp.video_w, 2560);
        assert_eq!(vp.video_h, 1440);
    }

    #[test]
    fn display_geometry_rejects_zero_generation_after_nonzero() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: true,
            ..ViewportConfig::default()
        });
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        let mon_a = ViewportDisplayGeometry {
            display_id: 7,
            generation: 5,
            logical_w: 1920,
            logical_h: 1080,
            scale_milli: 2000,
            encoded_w: 3840,
            encoded_h: 2160,
        };
        vp.set_display_geometry(mon_a);
        vp.zoom_by(2.25, 100_000);

        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 8,
            generation: 0,
            logical_w: 1080,
            logical_h: 1920,
            scale_milli: 1000,
            encoded_w: 1080,
            encoded_h: 1920,
        });
        assert_eq!(vp.display_geom, Some(mon_a));
        assert_eq!(vp.last_geom_generation, 5);
        assert!((vp.zoom() - 2.25).abs() < 1e-4);
        assert_eq!(vp.video_w, 3840);
        assert_eq!(vp.video_h, 2160);
    }

    #[test]
    fn display_geometry_reset_display_session_accepts_restarted_host_and_legacy_fallback() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: true,
            ..ViewportConfig::default()
        });
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 1,
            generation: 10,
            logical_w: 1920,
            logical_h: 1080,
            scale_milli: 2000,
            encoded_w: 3840,
            encoded_h: 2160,
        });
        vp.zoom_by(3.0, 100_000);

        // Reset session: restarted host B starting at generation 1 must be accepted cleanly.
        vp.reset_display_session();
        assert_eq!(vp.display_geom, None);
        assert_eq!(vp.last_geom_generation, 0);
        assert!(vp.saved_displays.iter().all(Option::is_none));
        assert!((vp.zoom() - MIN_ZOOM).abs() < 1e-4);

        let host_b = ViewportDisplayGeometry {
            display_id: 2,
            generation: 1,
            logical_w: 2560,
            logical_h: 1440,
            scale_milli: 1000,
            encoded_w: 2560,
            encoded_h: 1440,
        };
        vp.set_display_geometry(host_b);
        assert_eq!(vp.display_geom, Some(host_b));
        assert_eq!(vp.last_geom_generation, 1);
        assert_eq!(vp.video_w, 2560);
        assert_eq!(vp.video_h, 1440);

        // Reset again: legacy host without VGEO uses aspect-ratio fallback with no stale geometry.
        vp.zoom_by(2.5, 200_000);
        vp.reset_display_session();
        vp.set_video_size(1920, 1080);
        assert_eq!(vp.display_geom, None);
        assert_eq!(vp.video_w, 1920);
        assert_eq!(vp.video_h, 1080);
        vp.zoom_by(2.0, 300_000);
        assert!((vp.zoom() - 2.0).abs() < 1e-4);
        // Same aspect ABR downscale preserves zoom.
        vp.set_video_size(1280, 720);
        assert!((vp.zoom() - 2.0).abs() < 1e-4);
        // Aspect change resets cleanly to fit.
        vp.set_video_size(1080, 1920);
        assert!((vp.zoom() - MIN_ZOOM).abs() < 1e-4);
    }

    #[test]
    fn display_geometry_clear_sentinel_drops_active_geometry_and_updates_generation() {
        let mut vp = ViewportTouchEngine::new(ViewportConfig {
            mode: TouchMode::Direct,
            reduce_motion: true,
            ..ViewportConfig::default()
        });
        vp.set_layout(390.0, 844.0, ViewportInsets::new(54.0, 84.0, 0.0, 0.0));
        let active = ViewportDisplayGeometry {
            display_id: 42,
            generation: 5,
            logical_w: 1920,
            logical_h: 1080,
            scale_milli: 2000,
            encoded_w: 3840,
            encoded_h: 2160,
        };
        vp.set_display_geometry(active);
        vp.zoom_by(2.5, 100_000);
        assert!((vp.zoom() - 2.5).abs() < 1e-4);

        // Stale clear sentinel (lower generation) must be ignored.
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 0,
            generation: 4,
            logical_w: 0,
            logical_h: 0,
            scale_milli: 0,
            encoded_w: 0,
            encoded_h: 0,
        });
        assert_eq!(vp.display_geom, Some(active));
        assert_eq!(vp.last_geom_generation, 5);
        assert!((vp.zoom() - 2.5).abs() < 1e-4);

        // Valid clear sentinel bumps generation, clears active geometry, resets zoom, and keeps
        // video_w/video_h intact for aspect-ratio fallback.
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 0,
            generation: 7,
            logical_w: 0,
            logical_h: 0,
            scale_milli: 0,
            encoded_w: 0,
            encoded_h: 0,
        });
        assert_eq!(vp.display_geom, None);
        assert_eq!(vp.last_geom_generation, 7);
        assert!((vp.zoom() - MIN_ZOOM).abs() < 1e-4);
        assert_eq!(vp.video_w, 3840);
        assert_eq!(vp.video_h, 2160);

        // Subsequent stale display geometry (including gen 6 and gen 0) is rejected.
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 99,
            generation: 6,
            logical_w: 2560,
            logical_h: 1440,
            scale_milli: 1000,
            encoded_w: 2560,
            encoded_h: 1440,
        });
        assert_eq!(vp.display_geom, None);
        assert_eq!(vp.last_geom_generation, 7);
        vp.set_display_geometry(ViewportDisplayGeometry {
            display_id: 99,
            generation: 0,
            logical_w: 2560,
            logical_h: 1440,
            scale_milli: 1000,
            encoded_w: 2560,
            encoded_h: 1440,
        });
        assert_eq!(vp.display_geom, None);
        assert_eq!(vp.last_geom_generation, 7);

        // Newer generation is accepted again.
        let newer = ViewportDisplayGeometry {
            display_id: 99,
            generation: 8,
            logical_w: 2560,
            logical_h: 1440,
            scale_milli: 1000,
            encoded_w: 2560,
            encoded_h: 1440,
        };
        vp.set_display_geometry(newer);
        assert_eq!(vp.display_geom, Some(newer));
        assert_eq!(vp.last_geom_generation, 8);
    }
}
