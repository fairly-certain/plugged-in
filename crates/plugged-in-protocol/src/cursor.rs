//! Clean-room hardware cursor metadata, single-owner cursor rendering policy, and
//! multi-monitor / rotated / HiDPI cursor coordinate + hotspot mapping.
//!
//! Every function here is pure, allocation-free, and safe to call on the 120 Hz `PICR`
//! cursor hot path.

use serde::{Deserialize, Serialize};

/// Canonical cursor shape vocabulary shared by every host platform.
///
/// Codes `1..=15` are built-in shapes. [`CursorShape::Custom`] covers any bitmap cursor
/// delivered out-of-band (for example via `ControlMessage::CursorShape`).
#[repr(u16)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CursorShape {
    Hidden = 0,
    #[default]
    Arrow = 1,
    IBeam = 2,
    PointingHand = 3,
    OpenHand = 4,
    ClosedHand = 5,
    Crosshair = 6,
    ResizeLeftRight = 7,
    ResizeUpDown = 8,
    ResizeDiagonalNwSe = 9,
    ResizeDiagonalNeSw = 10,
    NotAllowed = 11,
    Wait = 12,
    Copy = 13,
    ContextMenu = 14,
    Alias = 15,
    Custom = 0xFFFF,
}

impl CursorShape {
    /// Wire `shape_kind` code.
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Canonical `shape_id` for built-in shapes. [`CursorShape::Custom`] returns `0xFFFF`;
    /// callers with a custom bitmap pass their own `shape_id >= 0x0001_0000` instead.
    #[inline]
    pub const fn as_shape_id(self) -> u32 {
        self as u32
    }

    /// Decodes a wire `shape_kind` code. Unknown codes map to [`CursorShape::Custom`].
    #[inline]
    pub const fn from_u16(code: u16) -> Self {
        match code {
            0 => Self::Hidden,
            1 => Self::Arrow,
            2 => Self::IBeam,
            3 => Self::PointingHand,
            4 => Self::OpenHand,
            5 => Self::ClosedHand,
            6 => Self::Crosshair,
            7 => Self::ResizeLeftRight,
            8 => Self::ResizeUpDown,
            9 => Self::ResizeDiagonalNwSe,
            10 => Self::ResizeDiagonalNeSw,
            11 => Self::NotAllowed,
            12 => Self::Wait,
            13 => Self::Copy,
            14 => Self::ContextMenu,
            15 => Self::Alias,
            _ => Self::Custom,
        }
    }

    /// Derives a shape from a `shape_id`: `0 => Hidden`, `1..=15 => built-in`, else `Custom`.
    #[inline]
    pub const fn from_shape_id(shape_id: u32) -> Self {
        if shape_id <= 15 {
            Self::from_u16(shape_id as u16)
        } else {
            Self::Custom
        }
    }

    /// Clean-room default hotspot in logical points for a standard-size cursor image.
    #[inline]
    pub const fn default_hotspot_logical(self) -> (f32, f32) {
        match self {
            Self::Hidden | Self::Custom => (0.0, 0.0),
            Self::Arrow | Self::Copy | Self::ContextMenu | Self::Alias => (0.0, 0.0),
            Self::IBeam => (4.0, 9.0),
            Self::PointingHand => (5.0, 1.0),
            Self::Crosshair => (9.0, 9.0),
            Self::OpenHand
            | Self::ClosedHand
            | Self::ResizeLeftRight
            | Self::ResizeUpDown
            | Self::ResizeDiagonalNwSe
            | Self::ResizeDiagonalNeSw
            | Self::NotAllowed
            | Self::Wait => (8.0, 8.0),
        }
    }
}

/// Which side renders the cursor. Exactly one owner may draw it, so the viewer never shows
/// a ghost double cursor.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CursorOwner {
    /// The `PICR` hardware cursor plane renders on the viewer; host capture MUST NOT
    /// include cursor pixels (`shows_cursor = false`).
    #[default]
    PicrOverlay = 0,
    /// Host capture embeds cursor pixels (`shows_cursor = true`); `PICR` MUST report
    /// `visible = false`.
    EmbeddedInVideo = 1,
}

impl CursorOwner {
    /// Whether host capture should composite the cursor into video frames.
    #[inline]
    pub const fn capture_shows_cursor(self) -> bool {
        matches!(self, Self::EmbeddedInVideo)
    }

    /// Whether the viewer should render the `PICR` overlay cursor.
    #[inline]
    pub const fn picr_renders_overlay(self) -> bool {
        matches!(self, Self::PicrOverlay)
    }

    /// Returns `true` when the observed capture/overlay state has exactly one renderer.
    #[inline]
    pub const fn enforces_single_owner(
        self,
        capture_shows_cursor: bool,
        picr_visible: bool,
    ) -> bool {
        match self {
            Self::PicrOverlay => !capture_shows_cursor,
            Self::EmbeddedInVideo => capture_shows_cursor && !picr_visible,
        }
    }
}

/// Resolved cursor ownership for one capture session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorOwnershipDecision {
    pub owner: CursorOwner,
    pub capture_shows_cursor: bool,
    pub cursor_separated: bool,
}

/// Resolves cursor ownership. The `PICR` overlay owns the cursor only when requested and the
/// host can sample cursor state; otherwise the cursor is embedded in video.
#[inline]
pub const fn resolve_cursor_ownership(
    requested: CursorOwner,
    can_sample_picr: bool,
) -> CursorOwnershipDecision {
    if matches!(requested, CursorOwner::PicrOverlay) && can_sample_picr {
        CursorOwnershipDecision {
            owner: CursorOwner::PicrOverlay,
            capture_shows_cursor: false,
            cursor_separated: true,
        }
    } else {
        CursorOwnershipDecision {
            owner: CursorOwner::EmbeddedInVideo,
            capture_shows_cursor: true,
            cursor_separated: false,
        }
    }
}

/// `1.0x` backing scale in Q8 fixed point.
pub const CURSOR_SCALE_1X_Q8: u16 = 256;
/// `2.0x` (Retina) backing scale in Q8 fixed point.
pub const CURSOR_SCALE_2X_Q8: u16 = 512;
/// Hotspot Q4 resolution: `1/16` logical point.
pub const CURSOR_HOTSPOT_Q4_SCALE: f32 = 16.0;

/// Converts a backing scale to Q8. Non-finite or non-positive input maps to `1.0x`;
/// valid input is clamped to `0.25..=8.0`.
#[inline]
pub fn scale_to_q8(scale: f32) -> u16 {
    if !scale.is_finite() || scale <= 0.0 {
        return CURSOR_SCALE_1X_Q8;
    }
    (scale.clamp(0.25, 8.0) * 256.0).round() as u16
}

/// Converts a Q8 backing scale back to `f32`. `0` maps to `1.0`.
#[inline]
pub fn q8_to_scale(q8: u16) -> f32 {
    if q8 == 0 { 1.0 } else { f32::from(q8) / 256.0 }
}

/// Converts a logical-point hotspot coordinate to Q4 (`1/16` pt), clamped to `±2047` pt.
#[inline]
pub fn hotspot_to_q4(pt: f32) -> i16 {
    if !pt.is_finite() {
        return 0;
    }
    (pt.clamp(-2047.0, 2047.0) * CURSOR_HOTSPOT_Q4_SCALE).round() as i16
}

/// Converts a Q4 hotspot coordinate back to logical points.
#[inline]
pub fn q4_to_hotspot(q4: i16) -> f32 {
    f32::from(q4) / CURSOR_HOTSPOT_Q4_SCALE
}

/// Geometry of the captured display in the global desktop coordinate space (logical points).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct CapturedDisplayGeometry {
    /// Global desktop origin X (negative for displays left of the primary).
    pub origin_x: f64,
    /// Global desktop origin Y (negative for displays above the primary).
    pub origin_y: f64,
    pub logical_width: f64,
    pub logical_height: f64,
    /// `1.0` non-Retina, `2.0` Retina, `1.5` fractional HiDPI.
    pub backing_scale: f32,
    /// Clockwise display rotation: `0`, `90`, `180`, or `270`.
    pub rotation_deg: u16,
    /// `true` when the capture API delivers upright, already-rotated desktop frames;
    /// `false` for raw unrotated scanout buffers.
    pub capture_is_upright: bool,
}

/// Cursor state sampled on the host and mapped into capture-normalised coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct HostCursorSample {
    pub visible: bool,
    pub norm_x: f32,
    pub norm_y: f32,
    pub shape: CursorShape,
    pub shape_id: u32,
    /// Hotspot X in logical points.
    pub hotspot_x: f32,
    /// Hotspot Y in logical points.
    pub hotspot_y: f32,
    pub backing_scale: f32,
    pub owner: CursorOwner,
}

/// Maps any angle in degrees to the nearest of `{0, 90, 180, 270}`.
#[inline]
pub const fn normalize_cursor_rotation_deg(deg: i32) -> u16 {
    let d = deg.rem_euclid(360);
    (((d + 45) / 90) % 4 * 90) as u16
}

#[inline]
const fn canonical_rotation(rotation_deg: u16) -> u16 {
    normalize_cursor_rotation_deg(rotation_deg as i32)
}

/// Maps an upright-desktop normalised point into the raw (unrotated) buffer for a display
/// rotated `rotation_deg` clockwise.
#[inline]
pub fn rotate_normalized_point(u: f32, v: f32, rotation_deg: u16) -> (f32, f32) {
    match canonical_rotation(rotation_deg) {
        90 => (v, 1.0 - u),
        180 => (1.0 - u, 1.0 - v),
        270 => (1.0 - v, u),
        _ => (u, v),
    }
}

/// Exact inverse of [`rotate_normalized_point`].
#[inline]
pub fn unrotate_normalized_point(bx: f32, by: f32, rotation_deg: u16) -> (f32, f32) {
    match canonical_rotation(rotation_deg) {
        90 => (1.0 - by, bx),
        180 => (1.0 - bx, 1.0 - by),
        270 => (by, 1.0 - bx),
        _ => (bx, by),
    }
}

/// Rotates a hotspot (logical points) inside a `cursor_w x cursor_h` image to match
/// [`rotate_normalized_point`].
#[inline]
pub fn rotate_hotspot_logical(
    hx: f32,
    hy: f32,
    cursor_w: f32,
    cursor_h: f32,
    rotation_deg: u16,
) -> (f32, f32) {
    match canonical_rotation(rotation_deg) {
        90 => (hy, (cursor_w - hx).max(0.0)),
        180 => ((cursor_w - hx).max(0.0), (cursor_h - hy).max(0.0)),
        270 => ((cursor_h - hy).max(0.0), hx),
        _ => (hx, hy),
    }
}

#[inline]
fn unit_f32(x: f64) -> f32 {
    if x.is_finite() {
        x.clamp(0.0, 1.0) as f32
    } else {
        0.0
    }
}

/// Maps a global-desktop cursor position onto one captured display.
///
/// Cursors outside the display (or on a zero-sized display) are reported hidden so a
/// multi-monitor host never draws the cursor on the wrong stream.
#[allow(clippy::too_many_arguments)]
pub fn map_cursor_to_display(
    cursor_x: f64,
    cursor_y: f64,
    os_visible: bool,
    shape: CursorShape,
    shape_id: u32,
    hotspot_logical: (f32, f32),
    cursor_size_logical: (f32, f32),
    geom: &CapturedDisplayGeometry,
) -> HostCursorSample {
    let backing_scale = if geom.backing_scale.is_finite() && geom.backing_scale > 0.0 {
        geom.backing_scale
    } else {
        1.0
    };
    let degenerate = !(geom.logical_width > 0.0 && geom.logical_height > 0.0);
    if degenerate {
        return HostCursorSample {
            visible: false,
            norm_x: 0.0,
            norm_y: 0.0,
            shape,
            shape_id,
            hotspot_x: hotspot_logical.0,
            hotspot_y: hotspot_logical.1,
            backing_scale,
            owner: CursorOwner::PicrOverlay,
        };
    }

    let in_bounds = cursor_x >= geom.origin_x
        && cursor_x <= geom.origin_x + geom.logical_width
        && cursor_y >= geom.origin_y
        && cursor_y <= geom.origin_y + geom.logical_height;
    let u = unit_f32((cursor_x - geom.origin_x) / geom.logical_width);
    let v = unit_f32((cursor_y - geom.origin_y) / geom.logical_height);

    let ((norm_x, norm_y), (hx, hy)) = if geom.capture_is_upright {
        ((u, v), hotspot_logical)
    } else {
        (
            rotate_normalized_point(u, v, geom.rotation_deg),
            rotate_hotspot_logical(
                hotspot_logical.0,
                hotspot_logical.1,
                cursor_size_logical.0,
                cursor_size_logical.1,
                geom.rotation_deg,
            ),
        )
    };

    HostCursorSample {
        visible: os_visible && in_bounds && shape != CursorShape::Hidden,
        norm_x,
        norm_y,
        shape,
        shape_id,
        hotspot_x: hx,
        hotspot_y: hy,
        backing_scale,
        owner: CursorOwner::PicrOverlay,
    }
}

/// Computes the overlay sprite top-left in canvas pixels so the hotspot lands exactly on
/// `(norm_x * canvas_w, norm_y * canvas_h)` for any backing scale and canvas/video ratio.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn cursor_overlay_top_left_px(
    norm_x: f32,
    norm_y: f32,
    hotspot_logical_x: f32,
    hotspot_logical_y: f32,
    backing_scale: f32,
    video_w: f32,
    video_h: f32,
    canvas_w: f32,
    canvas_h: f32,
) -> (f32, f32) {
    let scale = if backing_scale.is_finite() && backing_scale > 0.0 {
        backing_scale
    } else {
        1.0
    };
    let tip_x = norm_x.clamp(0.0, 1.0) * canvas_w;
    let tip_y = norm_y.clamp(0.0, 1.0) * canvas_h;
    let offset_x = if video_w > 0.0 {
        hotspot_logical_x * scale * (canvas_w / video_w)
    } else {
        hotspot_logical_x
    };
    let offset_y = if video_h > 0.0 {
        hotspot_logical_y * scale * (canvas_h / video_h)
    } else {
        hotspot_logical_y
    };
    (tip_x - offset_x, tip_y - offset_y)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPS: f32 = 1e-5;

    const ALL_SHAPES: [CursorShape; 17] = [
        CursorShape::Hidden,
        CursorShape::Arrow,
        CursorShape::IBeam,
        CursorShape::PointingHand,
        CursorShape::OpenHand,
        CursorShape::ClosedHand,
        CursorShape::Crosshair,
        CursorShape::ResizeLeftRight,
        CursorShape::ResizeUpDown,
        CursorShape::ResizeDiagonalNwSe,
        CursorShape::ResizeDiagonalNeSw,
        CursorShape::NotAllowed,
        CursorShape::Wait,
        CursorShape::Copy,
        CursorShape::ContextMenu,
        CursorShape::Alias,
        CursorShape::Custom,
    ];

    fn close(a: (f32, f32), b: (f32, f32)) -> bool {
        (a.0 - b.0).abs() < EPS && (a.1 - b.1).abs() < EPS
    }

    fn geom(
        origin: (f64, f64),
        size: (f64, f64),
        scale: f32,
        rotation_deg: u16,
        upright: bool,
    ) -> CapturedDisplayGeometry {
        CapturedDisplayGeometry {
            origin_x: origin.0,
            origin_y: origin.1,
            logical_width: size.0,
            logical_height: size.1,
            backing_scale: scale,
            rotation_deg,
            capture_is_upright: upright,
        }
    }

    #[test]
    fn shape_round_trips_u16_and_shape_id() {
        for shape in ALL_SHAPES {
            assert_eq!(CursorShape::from_u16(shape.as_u16()), shape);
            assert_eq!(CursorShape::from_shape_id(shape.as_shape_id()), shape);
            assert_eq!(u32::from(shape.as_u16()), shape.as_shape_id());
        }
        assert_eq!(CursorShape::default(), CursorShape::Arrow);
        assert_eq!(CursorShape::Custom.as_u16(), 0xFFFF);
        assert_eq!(CursorShape::Custom.as_shape_id(), 0xFFFF);
        // Unknown wire codes and custom shape ids map to Custom.
        assert_eq!(CursorShape::from_u16(16), CursorShape::Custom);
        assert_eq!(CursorShape::from_u16(0x7FFF), CursorShape::Custom);
        assert_eq!(CursorShape::from_shape_id(0), CursorShape::Hidden);
        assert_eq!(CursorShape::from_shape_id(15), CursorShape::Alias);
        assert_eq!(CursorShape::from_shape_id(16), CursorShape::Custom);
        assert_eq!(CursorShape::from_shape_id(77), CursorShape::Custom);
        assert_eq!(CursorShape::from_shape_id(0x1_0001), CursorShape::Custom);
        assert_eq!(CursorShape::from_shape_id(u32::MAX), CursorShape::Custom);
    }

    #[test]
    fn shape_default_hotspots() {
        assert_eq!(CursorShape::Arrow.default_hotspot_logical(), (0.0, 0.0));
        assert_eq!(CursorShape::IBeam.default_hotspot_logical(), (4.0, 9.0));
        assert_eq!(
            CursorShape::PointingHand.default_hotspot_logical(),
            (5.0, 1.0)
        );
        assert_eq!(CursorShape::Crosshair.default_hotspot_logical(), (9.0, 9.0));
        for s in [
            CursorShape::OpenHand,
            CursorShape::ClosedHand,
            CursorShape::ResizeLeftRight,
            CursorShape::ResizeUpDown,
            CursorShape::ResizeDiagonalNwSe,
            CursorShape::ResizeDiagonalNeSw,
            CursorShape::NotAllowed,
            CursorShape::Wait,
        ] {
            assert_eq!(s.default_hotspot_logical(), (8.0, 8.0));
        }
        assert_eq!(CursorShape::Hidden.default_hotspot_logical(), (0.0, 0.0));
        assert_eq!(CursorShape::Custom.default_hotspot_logical(), (0.0, 0.0));
    }

    #[test]
    fn shape_and_owner_serde_round_trip() {
        for shape in ALL_SHAPES {
            let bytes = postcard::to_allocvec(&shape).unwrap();
            assert_eq!(postcard::from_bytes::<CursorShape>(&bytes).unwrap(), shape);
        }
        for owner in [CursorOwner::PicrOverlay, CursorOwner::EmbeddedInVideo] {
            let json = serde_json::to_string(&owner).unwrap();
            assert_eq!(serde_json::from_str::<CursorOwner>(&json).unwrap(), owner);
        }
    }

    #[test]
    fn owner_single_owner_invariant_matrix() {
        assert_eq!(CursorOwner::default(), CursorOwner::PicrOverlay);
        assert!(!CursorOwner::PicrOverlay.capture_shows_cursor());
        assert!(CursorOwner::PicrOverlay.picr_renders_overlay());
        assert!(CursorOwner::EmbeddedInVideo.capture_shows_cursor());
        assert!(!CursorOwner::EmbeddedInVideo.picr_renders_overlay());

        for owner in [CursorOwner::PicrOverlay, CursorOwner::EmbeddedInVideo] {
            for capture in [false, true] {
                for picr_visible in [false, true] {
                    let ok = owner.enforces_single_owner(capture, picr_visible);
                    let expected = match owner {
                        CursorOwner::PicrOverlay => !capture,
                        CursorOwner::EmbeddedInVideo => capture && !picr_visible,
                    };
                    assert_eq!(
                        ok, expected,
                        "{owner:?} capture={capture} picr={picr_visible}"
                    );
                }
            }
            // The owner's own policy always satisfies the invariant.
            assert!(owner.enforces_single_owner(owner.capture_shows_cursor(), false));
        }
    }

    #[test]
    fn resolve_ownership_matrix() {
        for requested in [CursorOwner::PicrOverlay, CursorOwner::EmbeddedInVideo] {
            for can_sample in [false, true] {
                let d = resolve_cursor_ownership(requested, can_sample);
                match d.owner {
                    CursorOwner::PicrOverlay => {
                        assert!(requested == CursorOwner::PicrOverlay && can_sample);
                        assert!(!d.capture_shows_cursor);
                        assert!(d.cursor_separated);
                    }
                    CursorOwner::EmbeddedInVideo => {
                        assert!(!(requested == CursorOwner::PicrOverlay && can_sample));
                        assert!(d.capture_shows_cursor);
                        assert!(!d.cursor_separated);
                        // PICR must report hidden so the viewer draws no ghost cursor.
                        assert!(!d.owner.picr_renders_overlay());
                    }
                }
                assert_eq!(d.capture_shows_cursor, d.owner.capture_shows_cursor());
                assert!(d.owner.enforces_single_owner(d.capture_shows_cursor, false));
                assert!(
                    !CursorOwner::EmbeddedInVideo.enforces_single_owner(true, true),
                    "embedded video + visible PICR is a double cursor"
                );
            }
        }
    }

    #[test]
    fn scale_q8_round_trips() {
        assert_eq!(scale_to_q8(1.0), CURSOR_SCALE_1X_Q8);
        assert_eq!(scale_to_q8(2.0), CURSOR_SCALE_2X_Q8);
        assert_eq!(scale_to_q8(1.5), 384);
        for s in [1.0f32, 1.25, 1.5, 1.75, 2.0, 3.0] {
            assert!((q8_to_scale(scale_to_q8(s)) - s).abs() < EPS);
        }
        assert_eq!(scale_to_q8(0.0), CURSOR_SCALE_1X_Q8);
        assert_eq!(scale_to_q8(-2.0), CURSOR_SCALE_1X_Q8);
        assert_eq!(scale_to_q8(f32::NAN), CURSOR_SCALE_1X_Q8);
        assert_eq!(scale_to_q8(f32::INFINITY), CURSOR_SCALE_1X_Q8);
        assert_eq!(scale_to_q8(0.01), 64);
        assert_eq!(scale_to_q8(100.0), 2048);
        assert_eq!(q8_to_scale(0), 1.0);
        assert_eq!(q8_to_scale(512), 2.0);
    }

    #[test]
    fn hotspot_q4_round_trips() {
        for pt in [
            0.0f32, 4.0, 9.0, 0.5, 0.0625, 8.4375, -3.25, 2047.0, -2047.0,
        ] {
            assert!((q4_to_hotspot(hotspot_to_q4(pt)) - pt).abs() < EPS, "{pt}");
        }
        assert_eq!(hotspot_to_q4(4.0), 64);
        assert_eq!(hotspot_to_q4(f32::NAN), 0);
        assert_eq!(hotspot_to_q4(f32::NEG_INFINITY), 0);
        assert_eq!(hotspot_to_q4(1e9), 2047 * 16);
        assert_eq!(hotspot_to_q4(-1e9), -2047 * 16);
    }

    #[test]
    fn overlay_hotspot_lands_on_tip_at_1x_2x_and_1_5x() {
        // 1x non-Retina: 1920x1080 video drawn into a 960x540 canvas.
        let (x, y) =
            cursor_overlay_top_left_px(0.5, 0.5, 4.0, 9.0, 1.0, 1920.0, 1080.0, 960.0, 540.0);
        let s = 960.0 / 1920.0;
        assert!(close((x, y), (480.0 - 4.0 * s, 270.0 - 9.0 * s)));
        // Hotspot (scaled into canvas pixels) added back lands exactly on the tip.
        assert!(close((x + 4.0 * s, y + 9.0 * s), (480.0, 270.0)));

        // 2x Retina: 3840x2160 physical video into a 1920x1080 canvas.
        let (x, y) =
            cursor_overlay_top_left_px(0.25, 0.75, 5.0, 1.0, 2.0, 3840.0, 2160.0, 1920.0, 1080.0);
        let k = 2.0 * (1920.0 / 3840.0);
        assert!(close((x, y), (480.0 - 5.0 * k, 810.0 - 1.0 * k)));

        // 2x Retina into a same-size canvas: hotspot offset is in physical pixels.
        let (x, y) =
            cursor_overlay_top_left_px(0.5, 0.5, 8.0, 8.0, 2.0, 2880.0, 1800.0, 2880.0, 1800.0);
        assert!(close((x, y), (1440.0 - 16.0, 900.0 - 16.0)));

        // 1.5x fractional HiDPI, non-matching aspect canvas.
        let (x, y) =
            cursor_overlay_top_left_px(1.0, 0.0, 9.0, 9.0, 1.5, 2400.0, 1600.0, 1200.0, 1000.0);
        assert!(close(
            (x, y),
            (1200.0 - 9.0 * 1.5 * 0.5, -(9.0 * 1.5 * 0.625))
        ));

        // Invalid scale falls back to 1.0; zero video size uses raw logical offset.
        let (x, y) =
            cursor_overlay_top_left_px(0.5, 0.5, 4.0, 4.0, f32::NAN, 0.0, 0.0, 100.0, 100.0);
        assert!(close((x, y), (46.0, 46.0)));
        // Out-of-range norm clamps to canvas edge.
        let (x, y) =
            cursor_overlay_top_left_px(2.0, -1.0, 0.0, 0.0, 1.0, 100.0, 100.0, 100.0, 100.0);
        assert!(close((x, y), (100.0, 0.0)));
    }

    #[test]
    fn multi_monitor_negative_and_offset_origins() {
        // Secondary display left of and above the primary.
        let left = geom((-1440.0, -200.0), (1440.0, 900.0), 2.0, 0, true);
        let s = map_cursor_to_display(
            -720.0,
            250.0,
            true,
            CursorShape::Arrow,
            1,
            (0.0, 0.0),
            (16.0, 16.0),
            &left,
        );
        assert!(s.visible);
        assert!(close((s.norm_x, s.norm_y), (0.5, 0.5)));
        assert_eq!(s.backing_scale, 2.0);
        assert_eq!(s.owner, CursorOwner::PicrOverlay);

        // Secondary display to the right with vertical offset.
        let right = geom((2560.0, 120.0), (1920.0, 1080.0), 1.0, 0, true);
        let s = map_cursor_to_display(
            2560.0 + 480.0,
            120.0 + 810.0,
            true,
            CursorShape::IBeam,
            2,
            (4.0, 9.0),
            (9.0, 18.0),
            &right,
        );
        assert!(s.visible);
        assert!(close((s.norm_x, s.norm_y), (0.25, 0.75)));
        assert!(close((s.hotspot_x, s.hotspot_y), (4.0, 9.0)));

        // Exact edges are in bounds.
        let s = map_cursor_to_display(
            2560.0,
            120.0,
            true,
            CursorShape::Arrow,
            1,
            (0.0, 0.0),
            (16.0, 16.0),
            &right,
        );
        assert!(s.visible);
        let s = map_cursor_to_display(
            4480.0,
            1200.0,
            true,
            CursorShape::Arrow,
            1,
            (0.0, 0.0),
            (16.0, 16.0),
            &right,
        );
        assert!(s.visible);
        assert!(close((s.norm_x, s.norm_y), (1.0, 1.0)));

        // Cursor on the primary display is out of bounds for both secondaries -> hidden.
        for g in [&left, &right] {
            let s = map_cursor_to_display(
                100.0,
                100.0,
                true,
                CursorShape::Arrow,
                1,
                (0.0, 0.0),
                (16.0, 16.0),
                g,
            );
            assert!(!s.visible);
            assert!((0.0..=1.0).contains(&s.norm_x) && (0.0..=1.0).contains(&s.norm_y));
        }
        // Just outside each edge.
        for (x, y) in [
            (2559.9, 500.0),
            (4480.1, 500.0),
            (3000.0, 119.9),
            (3000.0, 1200.1),
        ] {
            let s = map_cursor_to_display(
                x,
                y,
                true,
                CursorShape::Arrow,
                1,
                (0.0, 0.0),
                (16.0, 16.0),
                &right,
            );
            assert!(!s.visible, "({x}, {y}) must hide");
        }

        // OS-hidden or Hidden shape hides even in bounds.
        let s = map_cursor_to_display(
            3000.0,
            500.0,
            false,
            CursorShape::Arrow,
            1,
            (0.0, 0.0),
            (16.0, 16.0),
            &right,
        );
        assert!(!s.visible);
        let s = map_cursor_to_display(
            3000.0,
            500.0,
            true,
            CursorShape::Hidden,
            0,
            (0.0, 0.0),
            (16.0, 16.0),
            &right,
        );
        assert!(!s.visible);
    }

    #[test]
    fn degenerate_geometry_and_invalid_scale_are_graceful() {
        for size in [
            (0.0, 1080.0),
            (1920.0, 0.0),
            (-5.0, -5.0),
            (f64::NAN, 100.0),
        ] {
            let g = geom((0.0, 0.0), size, 2.0, 0, true);
            let s = map_cursor_to_display(
                10.0,
                10.0,
                true,
                CursorShape::Arrow,
                1,
                (0.0, 0.0),
                (16.0, 16.0),
                &g,
            );
            assert!(!s.visible);
            assert_eq!((s.norm_x, s.norm_y), (0.0, 0.0));
        }
        for bad in [0.0f32, -1.0, f32::NAN, f32::INFINITY] {
            let g = geom((0.0, 0.0), (100.0, 100.0), bad, 0, true);
            let s = map_cursor_to_display(
                50.0,
                50.0,
                true,
                CursorShape::Arrow,
                1,
                (0.0, 0.0),
                (16.0, 16.0),
                &g,
            );
            assert_eq!(s.backing_scale, 1.0);
        }
        let g = geom((0.0, 0.0), (100.0, 100.0), 1.0, 0, true);
        let s = map_cursor_to_display(
            f64::NAN,
            50.0,
            true,
            CursorShape::Arrow,
            1,
            (0.0, 0.0),
            (16.0, 16.0),
            &g,
        );
        assert!(!s.visible);
        assert!(s.norm_x.is_finite());
    }

    #[test]
    fn normalize_rotation() {
        assert_eq!(normalize_cursor_rotation_deg(0), 0);
        assert_eq!(normalize_cursor_rotation_deg(90), 90);
        assert_eq!(normalize_cursor_rotation_deg(180), 180);
        assert_eq!(normalize_cursor_rotation_deg(270), 270);
        assert_eq!(normalize_cursor_rotation_deg(360), 0);
        assert_eq!(normalize_cursor_rotation_deg(450), 90);
        assert_eq!(normalize_cursor_rotation_deg(-90), 270);
        assert_eq!(normalize_cursor_rotation_deg(-180), 180);
        assert_eq!(normalize_cursor_rotation_deg(-270), 90);
        assert_eq!(normalize_cursor_rotation_deg(89), 90);
        assert_eq!(normalize_cursor_rotation_deg(44), 0);
        assert_eq!(normalize_cursor_rotation_deg(359), 0);
        assert_eq!(
            normalize_cursor_rotation_deg(i32::MAX),
            normalize_cursor_rotation_deg(i32::MAX % 360)
        );
        assert_eq!(
            normalize_cursor_rotation_deg(i32::MIN),
            normalize_cursor_rotation_deg(i32::MIN % 360 + 360)
        );
    }

    #[test]
    fn rotate_unrotate_exact_inverse_all_rotations() {
        let pts = [
            (0.0f32, 0.0f32),
            (1.0, 0.0),
            (0.0, 1.0),
            (1.0, 1.0),
            (0.25, 0.75),
            (0.5, 0.125),
        ];
        for rot in [0u16, 90, 180, 270] {
            for (u, v) in pts {
                let (bx, by) = rotate_normalized_point(u, v, rot);
                assert!((0.0..=1.0).contains(&bx) && (0.0..=1.0).contains(&by));
                assert!(
                    close(unrotate_normalized_point(bx, by, rot), (u, v)),
                    "rot {rot}"
                );
                let (ux, uy) = unrotate_normalized_point(u, v, rot);
                assert!(
                    close(rotate_normalized_point(ux, uy, rot), (u, v)),
                    "rot {rot}"
                );
            }
        }
        // Explicit expected values.
        assert_eq!(rotate_normalized_point(0.25, 0.75, 0), (0.25, 0.75));
        assert_eq!(rotate_normalized_point(0.25, 0.75, 90), (0.75, 0.75));
        assert_eq!(rotate_normalized_point(0.25, 0.75, 180), (0.75, 0.25));
        assert_eq!(rotate_normalized_point(0.25, 0.75, 270), (0.25, 0.25));
        // Four 90° rotations compose to identity; 90 then 270 cancels.
        let mut p = (0.2f32, 0.6f32);
        for _ in 0..4 {
            p = rotate_normalized_point(p.0, p.1, 90);
        }
        assert!(close(p, (0.2, 0.6)));
        let q = rotate_normalized_point(0.2, 0.6, 90);
        assert!(close(rotate_normalized_point(q.0, q.1, 270), (0.2, 0.6)));
    }

    #[test]
    fn rotate_hotspot_all_rotations() {
        let (w, h) = (16.0, 24.0);
        assert_eq!(rotate_hotspot_logical(4.0, 9.0, w, h, 0), (4.0, 9.0));
        assert_eq!(rotate_hotspot_logical(4.0, 9.0, w, h, 90), (9.0, 12.0));
        assert_eq!(rotate_hotspot_logical(4.0, 9.0, w, h, 180), (12.0, 15.0));
        assert_eq!(rotate_hotspot_logical(4.0, 9.0, w, h, 270), (15.0, 4.0));
        // Hotspot outside the image clamps to zero instead of going negative.
        assert_eq!(rotate_hotspot_logical(20.0, 30.0, w, h, 180), (0.0, 0.0));
        // Hotspot rotation agrees with point rotation in normalised image space.
        for rot in [0u16, 90, 180, 270] {
            let (rx, ry) = rotate_hotspot_logical(4.0, 9.0, w, h, rot);
            let (rw, rh) = if rot % 180 == 0 { (w, h) } else { (h, w) };
            let (nx, ny) = rotate_normalized_point(4.0 / w, 9.0 / h, rot);
            assert!(close((rx / rw, ry / rh), (nx, ny)), "rot {rot}");
        }
    }

    #[test]
    fn rotated_secondary_display_mapping_upright_and_raw() {
        // Portrait secondary display (1080x1920 logical) right of a 2560-wide primary.
        let origin = (2560.0, -300.0);
        let size = (1080.0, 1920.0);
        let cursor = (2560.0 + 270.0, -300.0 + 1440.0); // u = 0.25, v = 0.75
        let hotspot = (4.0f32, 9.0f32);
        let cursor_size = (16.0f32, 24.0f32);

        for rot in [0u16, 90, 180, 270] {
            // Upright capture (ScreenCaptureKit / Wayland logical): no rotation applied.
            let g = geom(origin, size, 2.0, rot, true);
            let s = map_cursor_to_display(
                cursor.0,
                cursor.1,
                true,
                CursorShape::IBeam,
                2,
                hotspot,
                cursor_size,
                &g,
            );
            assert!(s.visible);
            assert!(
                close((s.norm_x, s.norm_y), (0.25, 0.75)),
                "upright rot {rot}"
            );
            assert!(close((s.hotspot_x, s.hotspot_y), hotspot));

            // Raw scanout: point + hotspot rotated into buffer space, and invertible.
            let g = geom(origin, size, 2.0, rot, false);
            let s = map_cursor_to_display(
                cursor.0,
                cursor.1,
                true,
                CursorShape::IBeam,
                2,
                hotspot,
                cursor_size,
                &g,
            );
            assert!(s.visible);
            let expected = rotate_normalized_point(0.25, 0.75, rot);
            assert!(close((s.norm_x, s.norm_y), expected), "raw rot {rot}");
            assert!(close(
                unrotate_normalized_point(s.norm_x, s.norm_y, rot),
                (0.25, 0.75)
            ));
            assert!(close(
                (s.hotspot_x, s.hotspot_y),
                rotate_hotspot_logical(hotspot.0, hotspot.1, cursor_size.0, cursor_size.1, rot)
            ));
            assert_eq!(s.backing_scale, 2.0);
        }

        // Out-of-bounds cursor stays hidden on a rotated display.
        let g = geom(origin, size, 1.0, 90, false);
        let s = map_cursor_to_display(
            100.0,
            100.0,
            true,
            CursorShape::Arrow,
            1,
            (0.0, 0.0),
            (16.0, 16.0),
            &g,
        );
        assert!(!s.visible);
    }
}
