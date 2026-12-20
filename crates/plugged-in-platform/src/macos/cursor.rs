//! Native macOS `PICR` hardware-cursor sampler.
//!
//! Clean-room, derived only from Apple's public documentation:
//! - `CoreGraphics`: `CGMainDisplayID`, `CGGetOnlineDisplayList`, `CGDisplayBounds`,
//!   `CGDisplayRotation`, `CGDisplayCopyDisplayMode` / `CGDisplayModeGet{,Pixel}{Width,Height}`,
//!   `CGCursorIsVisible`, `CGEventGetLocation`.
//! - `AppKit`: `+[NSCursor currentSystemCursor]`, `-[NSCursor hotSpot]`, `-[NSCursor image]`,
//!   the standard `NSCursor` class constructors, `-[NSImage size]`,
//!   `-[NSImage TIFFRepresentation]`, `-[NSData bytes]` / `-[NSData length]`.
//!
//! Steady-state polling with an unchanged cursor performs zero `AppKit` calls: the cursor
//! shape is cached and refreshed only when the WindowServer cursor seed changes (or every
//! [`SHAPE_REFRESH_INTERVAL`] when the seed is unavailable).

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use objc2::rc::autoreleasepool;
use objc2::runtime::{AnyClass, AnyObject, MessageReceiver, Sel};
use objc2::{Encode, Encoding, msg_send, sel};
use plugged_in_protocol::{
    CapturedDisplayGeometry, CursorShape, HostCursorSample, map_cursor_to_display,
    normalize_cursor_rotation_deg,
};

use crate::cursor::HostCursorSampler;
use crate::macos::ffi::{
    CGDirectDisplayID, CGDisplayBounds, CGDisplayCopyDisplayMode, CGDisplayModeGetPixelWidth,
    CGDisplayModeGetWidth, CGDisplayModeRef, CGDisplayModeRelease,
    CGDisplayRegisterReconfigurationCallback, CGDisplayRotation, CGGetOnlineDisplayList,
    CGMainDisplayID, current_cursor_seed, is_cursor_visible,
};
use crate::macos::inject::current_cursor_pos;

/// Shape refresh cadence when `CGSCurrentCursorSeed` is unavailable.
pub const SHAPE_REFRESH_INTERVAL: Duration = Duration::from_millis(50);

/// Low-frequency fallback refresh cadence for cached display geometry in case a worker
/// thread has no active CoreGraphics run loop to pump reconfiguration callbacks.
pub const GEOMETRY_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// Monotonic generation bumped by CoreGraphics display reconfiguration callbacks.
static DISPLAY_RECONFIG_GEN: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" fn on_display_reconfigured(
    _display: CGDirectDisplayID,
    _flags: u32,
    _user_info: *mut c_void,
) {
    DISPLAY_RECONFIG_GEN.fetch_add(1, Ordering::Release);
}

fn ensure_display_reconfig_callback() {
    static REGISTERED: OnceLock<()> = OnceLock::new();
    REGISTERED.get_or_init(|| {
        // SAFETY: `on_display_reconfigured` is a valid process-lifetime C callback that only
        // performs a lock-free atomic increment and never touches `user_info`.
        let _ = unsafe {
            CGDisplayRegisterReconfigurationCallback(on_display_reconfigured, std::ptr::null_mut())
        };
    });
}

/// Minimum delay between rebuilds of an incomplete standard-cursor table.
const STANDARD_TABLE_RETRY: Duration = Duration::from_secs(5);

/// Fallback when `NSCursor` is unavailable (no `AppKit`, no Aqua session).
const FALLBACK_SHAPE: CursorShapeInfo = CursorShapeInfo {
    shape: CursorShape::Arrow,
    shape_id: 1,
    hotspot_logical: (0.0, 0.0),
    cursor_size_logical: (16.0, 16.0),
};

/// `NSPoint` / `CGPoint` (64-bit: two `CGFloat` = `f64`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct NsPoint {
    x: f64,
    y: f64,
}

// SAFETY: `#[repr(C)]` struct of two `f64`, matching the 64-bit `CGPoint` (`NSPoint`) layout and
// its Objective-C type encoding `{CGPoint=dd}`.
unsafe impl Encode for NsPoint {
    const ENCODING: Encoding = Encoding::Struct("CGPoint", &[f64::ENCODING, f64::ENCODING]);
}

/// `NSSize` / `CGSize` (64-bit: two `CGFloat` = `f64`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct NsSize {
    width: f64,
    height: f64,
}

// SAFETY: `#[repr(C)]` struct of two `f64`, matching the 64-bit `CGSize` (`NSSize`) layout and
// its Objective-C type encoding `{CGSize=dd}`.
unsafe impl Encode for NsSize {
    const ENCODING: Encoding = Encoding::Struct("CGSize", &[f64::ENCODING, f64::ENCODING]);
}

/// Releases a `CGDisplayModeRef` on drop (including early returns).
struct DisplayModeGuard(CGDisplayModeRef);

impl Drop for DisplayModeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a non-null +1 mode from `CGDisplayCopyDisplayMode`, released once.
            unsafe { CGDisplayModeRelease(self.0) };
        }
    }
}

/// True per-display backing scale (`pixel width / logical width`), `1.0` on any failure.
fn display_mode_backing_scale(display: CGDirectDisplayID) -> f32 {
    // SAFETY: Returns a +1 `CGDisplayModeRef` (or null) for any display id.
    let mode = DisplayModeGuard(unsafe { CGDisplayCopyDisplayMode(display) });
    if mode.0.is_null() {
        return 1.0;
    }
    // SAFETY: `mode.0` is a valid, non-null `CGDisplayModeRef` kept alive by the guard.
    let (logical_w, pixel_w) = unsafe {
        (
            CGDisplayModeGetWidth(mode.0),
            CGDisplayModeGetPixelWidth(mode.0),
        )
    };
    if logical_w == 0 || pixel_w == 0 {
        return 1.0;
    }
    let scale = pixel_w as f64 / logical_w as f64;
    if scale.is_finite() && scale > 0.0 {
        scale as f32
    } else {
        1.0
    }
}

/// Geometry of `display_id` (`None` = main display) in global logical desktop points.
///
/// Returns `None` for an unknown/offline display (zero-sized bounds).
#[must_use]
pub fn display_geometry_for_id(display_id: Option<u32>) -> Option<CapturedDisplayGeometry> {
    // SAFETY: Read-only CoreGraphics query with no arguments.
    let target_id = display_id.unwrap_or_else(|| unsafe { CGMainDisplayID() });
    // SAFETY: Read-only query; unknown ids return `CGRectZero`.
    let bounds = unsafe { CGDisplayBounds(target_id) };
    let (width, height) = (bounds.size.width, bounds.size.height);
    if !(width > 0.0 && height > 0.0) {
        return None;
    }
    // SAFETY: Read-only query; unknown ids return `0.0`.
    let rotation = unsafe { CGDisplayRotation(target_id) };
    let rotation_deg = if rotation.is_finite() {
        normalize_cursor_rotation_deg(rotation.round() as i32)
    } else {
        0
    };
    Some(CapturedDisplayGeometry {
        origin_x: bounds.origin.x,
        origin_y: bounds.origin.y,
        logical_width: width,
        logical_height: height,
        backing_scale: display_mode_backing_scale(target_id),
        rotation_deg,
        capture_is_upright: true,
    })
}

/// Backing scale of `display_id` (`None` = main display); `1.0` when unknown.
#[must_use]
pub fn display_backing_scale(display_id: Option<u32>) -> f32 {
    display_geometry_for_id(display_id).map_or(1.0, |g| g.backing_scale)
}

/// Every online `CGDirectDisplayID` in `CGGetOnlineDisplayList` order (empty on failure).
#[must_use]
pub fn online_display_ids() -> Vec<u32> {
    // SAFETY: Read-only query; ensures the CoreGraphics session is initialised first.
    let _ = unsafe { CGMainDisplayID() };
    let mut ids = [0u32; 32];
    let mut count = 0u32;
    // SAFETY: Valid writable buffer of `ids.len()` display ids and a valid count pointer.
    let err = unsafe { CGGetOnlineDisplayList(ids.len() as u32, ids.as_mut_ptr(), &raw mut count) };
    if err != 0 {
        return Vec::new();
    }
    ids[..(count as usize).min(ids.len())].to_vec()
}

/// Resolved cursor shape for the `PICR` sample.
#[derive(Clone, Copy, Debug, PartialEq)]
struct CursorShapeInfo {
    shape: CursorShape,
    shape_id: u32,
    hotspot_logical: (f32, f32),
    cursor_size_logical: (f32, f32),
}

/// Raw `NSCursor` description: image hash, hotspot and image size (logical points).
#[derive(Clone, Copy, Debug, PartialEq)]
struct CursorDescriptor {
    image_hash: u64,
    hotspot: (f64, f64),
    size: (f64, f64),
}

struct StandardCursorEntry {
    shape: CursorShape,
    descriptor: CursorDescriptor,
}

/// Standard `NSCursor` class constructors and the canonical shape each maps to.
const STANDARD_CURSORS: &[(&std::ffi::CStr, CursorShape)] = &[
    (c"arrowCursor", CursorShape::Arrow),
    (c"IBeamCursor", CursorShape::IBeam),
    (c"pointingHandCursor", CursorShape::PointingHand),
    (c"openHandCursor", CursorShape::OpenHand),
    (c"closedHandCursor", CursorShape::ClosedHand),
    (c"crosshairCursor", CursorShape::Crosshair),
    (c"resizeLeftRightCursor", CursorShape::ResizeLeftRight),
    (c"resizeLeftCursor", CursorShape::ResizeLeftRight),
    (c"resizeRightCursor", CursorShape::ResizeLeftRight),
    (c"resizeUpDownCursor", CursorShape::ResizeUpDown),
    (c"resizeUpCursor", CursorShape::ResizeUpDown),
    (c"resizeDownCursor", CursorShape::ResizeUpDown),
    (c"operationNotAllowedCursor", CursorShape::NotAllowed),
    (c"dragCopyCursor", CursorShape::Copy),
    (c"contextualMenuCursor", CursorShape::ContextMenu),
    (c"dragLinkCursor", CursorShape::Alias),
];

/// 64-bit FNV-1a.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    bytes
        .iter()
        .fold(OFFSET, |h, &b| (h ^ u64::from(b)).wrapping_mul(PRIME))
}

/// Deterministic non-colliding custom `shape_id` (`>= 0x0001_0000`) from an image hash.
const fn custom_shape_id(hash: u64) -> u32 {
    0x0001_0000 | ((hash as u32) & 0x7FFF_FFFF)
}

/// `true` when instances of `obj`'s class respond to `sel` (never throws).
fn responds(obj: &AnyObject, sel: Sel) -> bool {
    obj.class().responds_to(sel)
}

/// Sends a no-argument message returning an object pointer, if the receiver responds to it.
///
/// The returned pointer is autoreleased (non-owning) and only valid inside the caller's
/// autorelease pool.
fn object_getter(obj: &AnyObject, sel: Sel) -> *mut AnyObject {
    if !responds(obj, sel) {
        return std::ptr::null_mut();
    }
    // SAFETY: `obj` responds to `sel`; every selector passed here (`image`,
    // `TIFFRepresentation`) is a documented no-argument getter returning an autoreleased object
    // pointer (or nil), which we do not retain or release.
    unsafe { obj.send_message::<(), *mut AnyObject>(sel, ()) }
}

/// Describe an `NSCursor`: hotspot, image size and FNV-1a hash of its TIFF representation.
///
/// Must be called inside an autorelease pool.
fn describe_cursor(cursor: &AnyObject) -> CursorDescriptor {
    let hotspot = if responds(cursor, sel!(hotSpot)) {
        // SAFETY: `-[NSCursor hotSpot]` takes no arguments and returns an `NSPoint` by value.
        let p: NsPoint = unsafe { msg_send![cursor, hotSpot] };
        (p.x, p.y)
    } else {
        (0.0, 0.0)
    };

    let mut size = (0.0, 0.0);
    let mut image_hash = 0;
    let image = object_getter(cursor, sel!(image));
    // SAFETY: `image` is null or a valid autoreleased `NSImage *` alive for this pool.
    if let Some(image) = unsafe { image.as_ref() } {
        if responds(image, sel!(size)) {
            // SAFETY: `-[NSImage size]` takes no arguments and returns an `NSSize` by value.
            let s: NsSize = unsafe { msg_send![image, size] };
            size = (s.width, s.height);
        }
        let tiff = object_getter(image, sel!(TIFFRepresentation));
        // SAFETY: `tiff` is null or a valid autoreleased `NSData *` alive for this pool.
        if let Some(data) = unsafe { tiff.as_ref() } {
            // SAFETY: `-[NSData length]` / `-[NSData bytes]` are no-argument getters; `bytes`
            // points at `length` readable bytes owned by `data`, which outlives this slice.
            image_hash = unsafe {
                let len: usize = msg_send![data, length];
                let ptr: *const c_void = msg_send![data, bytes];
                if ptr.is_null() || len == 0 {
                    0
                } else {
                    fnv1a_64(std::slice::from_raw_parts(ptr.cast::<u8>(), len))
                }
            };
        }
    }

    CursorDescriptor {
        image_hash,
        hotspot,
        size,
    }
}

fn nscursor_class() -> Option<&'static AnyClass> {
    AnyClass::get(c"NSCursor")
}

/// Build descriptors of the standard `NSCursor` constructors. The flag is `false` when an
/// available constructor returned nil or an image without a TIFF representation (for example
/// `arrowCursor` / `IBeamCursor` before `NSApplication` is initialised).
fn build_standard_cursors(cls: &AnyClass) -> (Vec<StandardCursorEntry>, bool) {
    autoreleasepool(|_| {
        let mut complete = true;
        let mut entries = Vec::with_capacity(STANDARD_CURSORS.len());
        for &(name, shape) in STANDARD_CURSORS {
            let sel = Sel::register(name);
            // Optional selectors may be missing on some macOS versions; skip, never throw.
            if cls.class_method(sel).is_none() {
                continue;
            }
            // SAFETY: `NSCursor` has a class method `sel`; every entry is a documented
            // no-argument constructor returning a shared autoreleased `NSCursor *` (or nil).
            let ptr: *mut AnyObject = unsafe { cls.send_message(sel, ()) };
            // SAFETY: `ptr` is null or a valid `NSCursor *` alive for this pool.
            let descriptor = unsafe { ptr.as_ref() }.map(describe_cursor);
            match descriptor {
                Some(descriptor) if descriptor.image_hash != 0 => {
                    entries.push(StandardCursorEntry { shape, descriptor });
                }
                _ => complete = false,
            }
        }
        (entries, complete)
    })
}

/// Lazily-built descriptors of the standard `NSCursor` constructors.
///
/// A complete table is built once (`OnceLock`). An incomplete one is reused and rebuilt at most
/// every [`STANDARD_TABLE_RETRY`], so `AppKit` cursors that appear later are still classified
/// without re-encoding every standard cursor on each shape refresh.
fn standard_cursors() -> Arc<[StandardCursorEntry]> {
    static COMPLETE: OnceLock<Arc<[StandardCursorEntry]>> = OnceLock::new();
    static PARTIAL: Mutex<Option<(Instant, Arc<[StandardCursorEntry]>)>> = Mutex::new(None);

    if let Some(table) = COMPLETE.get() {
        return Arc::clone(table);
    }
    let Some(cls) = nscursor_class() else {
        return Arc::from(Vec::new());
    };
    let mut partial = PARTIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((built_at, table)) = partial.as_ref()
        && built_at.elapsed() < STANDARD_TABLE_RETRY
    {
        return Arc::clone(table);
    }
    let (entries, complete) = build_standard_cursors(cls);
    let table: Arc<[StandardCursorEntry]> = Arc::from(entries);
    if complete {
        *partial = None;
        return Arc::clone(COMPLETE.get_or_init(|| table));
    }
    *partial = Some((Instant::now(), Arc::clone(&table)));
    table
}

fn classify(desc: &CursorDescriptor) -> CursorShapeInfo {
    let hotspot_logical = (desc.hotspot.0 as f32, desc.hotspot.1 as f32);
    let cursor_size_logical = (desc.size.0 as f32, desc.size.1 as f32);
    let table = if desc.image_hash == 0 {
        None
    } else {
        Some(standard_cursors())
    };
    let matched = table.as_deref().and_then(|t| {
        t.iter().find(|e| {
            e.descriptor.image_hash == desc.image_hash && e.descriptor.hotspot == desc.hotspot
        })
    });
    match matched {
        Some(entry) => CursorShapeInfo {
            shape: entry.shape,
            shape_id: entry.shape.as_shape_id(),
            hotspot_logical,
            cursor_size_logical,
        },
        None => CursorShapeInfo {
            shape: CursorShape::Custom,
            shape_id: custom_shape_id(desc.image_hash),
            hotspot_logical,
            cursor_size_logical,
        },
    }
}

/// Read and classify the current system cursor via `AppKit`.
fn read_system_cursor_shape() -> CursorShapeInfo {
    let Some(cls) = nscursor_class() else {
        return FALLBACK_SHAPE;
    };
    if cls.class_method(sel!(currentSystemCursor)).is_none() {
        return FALLBACK_SHAPE;
    }
    autoreleasepool(|_| {
        // SAFETY: `+[NSCursor currentSystemCursor]` takes no arguments and returns an
        // autoreleased `NSCursor *` or nil (e.g. without an Aqua session); never released here.
        let ptr: *mut AnyObject = unsafe { msg_send![cls, currentSystemCursor] };
        // SAFETY: `ptr` is null or a valid `NSCursor *` alive for this pool.
        match unsafe { ptr.as_ref() } {
            Some(cursor) => classify(&describe_cursor(cursor)),
            None => FALLBACK_SHAPE,
        }
    })
}

#[derive(Debug)]
struct CachedCursorShape {
    seed: Option<i32>,
    refreshed_at: Option<Instant>,
    info: CursorShapeInfo,
}

#[derive(Debug, Default)]
struct DisplayGeometryCache {
    generation: u64,
    main_display: Option<(u32, Instant)>,
    entries: HashMap<u32, (CapturedDisplayGeometry, Instant)>,
}

impl DisplayGeometryCache {
    fn sync_generation(&mut self, current_gen: u64) {
        if self.generation != current_gen {
            self.generation = current_gen;
            self.main_display = None;
            self.entries.clear();
        }
    }

    fn cached_main_display(&self, now: Instant) -> Option<u32> {
        self.main_display
            .and_then(|(id, at)| (now.duration_since(at) < GEOMETRY_REFRESH_INTERVAL).then_some(id))
    }

    fn cached_geometry(&self, display_id: u32, now: Instant) -> Option<CapturedDisplayGeometry> {
        self.entries.get(&display_id).and_then(|(geom, at)| {
            (now.duration_since(*at) < GEOMETRY_REFRESH_INTERVAL).then_some(*geom)
        })
    }
}

/// Live macOS [`HostCursorSampler`] (`CoreGraphics` position/visibility + `NSCursor` shape).
#[derive(Debug)]
pub struct MacCursorSampler {
    cache: Mutex<CachedCursorShape>,
    geometry_cache: Mutex<DisplayGeometryCache>,
}

impl Default for MacCursorSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl MacCursorSampler {
    #[must_use]
    pub fn new() -> Self {
        ensure_display_reconfig_callback();
        Self {
            cache: Mutex::new(CachedCursorShape {
                seed: None,
                refreshed_at: None,
                info: FALLBACK_SHAPE,
            }),
            geometry_cache: Mutex::new(DisplayGeometryCache {
                generation: DISPLAY_RECONFIG_GEN.load(Ordering::Acquire),
                main_display: None,
                entries: HashMap::new(),
            }),
        }
    }

    /// Cached display geometry keyed by `display_id`, invalidated on CoreGraphics
    /// display reconfiguration callbacks or after [`GEOMETRY_REFRESH_INTERVAL`].
    fn cached_display_geometry(
        &self,
        target_display_id: Option<u32>,
    ) -> Option<CapturedDisplayGeometry> {
        let now = Instant::now();
        let current_gen = DISPLAY_RECONFIG_GEN.load(Ordering::Acquire);
        let (resolved_id, cached_geom) = {
            let mut cache = self
                .geometry_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.sync_generation(current_gen);
            let id = target_display_id.or_else(|| cache.cached_main_display(now));
            let geom = id.and_then(|d| cache.cached_geometry(d, now));
            (id, geom)
        };
        if let Some(geom) = cached_geom {
            return Some(geom);
        }
        // Retry once if a display reconfiguration raced with the CoreGraphics query so stale
        // geometry is never cached under the new generation.
        let mut last_geom = None;
        for attempt in 0..2 {
            let gen_before = DISPLAY_RECONFIG_GEN.load(Ordering::Acquire);
            let display_id = if attempt == 0 {
                resolved_id.unwrap_or_else(|| {
                    // SAFETY: Read-only CoreGraphics query with no arguments.
                    unsafe { CGMainDisplayID() }
                })
            } else {
                target_display_id.unwrap_or_else(|| {
                    // SAFETY: Read-only CoreGraphics query with no arguments.
                    unsafe { CGMainDisplayID() }
                })
            };
            let geom = display_geometry_for_id(Some(display_id))?;
            last_geom = Some(geom);
            if DISPLAY_RECONFIG_GEN.load(Ordering::Acquire) != gen_before {
                continue;
            }
            let mut cache = self
                .geometry_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if DISPLAY_RECONFIG_GEN.load(Ordering::Acquire) == gen_before {
                cache.sync_generation(gen_before);
                if target_display_id.is_none() {
                    cache.main_display = Some((display_id, now));
                }
                cache.entries.insert(display_id, (geom, now));
            }
            return Some(geom);
        }
        last_geom
    }

    /// Cached shape, refreshed only when the cursor seed changes (or the fallback interval
    /// elapses when the seed is unavailable).
    fn current_shape(&self) -> CursorShapeInfo {
        let seed = current_cursor_seed();
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stale = match (cache.refreshed_at, seed) {
            (None, _) => true,
            (Some(_), Some(s)) => cache.seed != Some(s),
            (Some(at), None) => at.elapsed() >= SHAPE_REFRESH_INTERVAL,
        };
        if stale {
            cache.info = read_system_cursor_shape();
            cache.seed = seed;
            cache.refreshed_at = Some(Instant::now());
        }
        cache.info
    }
}

impl HostCursorSampler for MacCursorSampler {
    fn sample(&self, target_display_id: Option<u32>) -> Option<HostCursorSample> {
        let geom = self.cached_display_geometry(target_display_id)?;
        let (x, y) = current_cursor_pos()?;
        let visible = is_cursor_visible();
        let info = self.current_shape();
        Some(map_cursor_to_display(
            x,
            y,
            visible,
            info.shape,
            info.shape_id,
            info.hotspot_logical,
            info.cursor_size_logical,
            &geom,
        ))
    }
}

#[cfg(test)]
mod tests {
    use plugged_in_protocol::CursorOwner;

    use super::*;

    fn assert_valid_sample(s: &HostCursorSample) {
        assert!(
            s.norm_x.is_finite() && (0.0..=1.0).contains(&s.norm_x),
            "{s:?}"
        );
        assert!(
            s.norm_y.is_finite() && (0.0..=1.0).contains(&s.norm_y),
            "{s:?}"
        );
        assert!(s.hotspot_x.is_finite() && s.hotspot_y.is_finite(), "{s:?}");
        assert!(
            s.backing_scale.is_finite() && s.backing_scale >= 1.0,
            "{s:?}"
        );
        assert_eq!(s.owner, CursorOwner::PicrOverlay);
        if s.shape == CursorShape::Custom {
            assert!(s.shape_id >= 0x0001_0000, "{s:?}");
        } else {
            assert_eq!(s.shape_id, s.shape.as_shape_id(), "{s:?}");
        }
    }

    #[test]
    fn nspoint_nssize_encodings_match_objc() {
        assert_eq!(NsPoint::ENCODING.to_string(), "{CGPoint=dd}");
        assert_eq!(NsSize::ENCODING.to_string(), "{CGSize=dd}");
    }

    #[test]
    fn custom_shape_ids_never_collide_with_builtins() {
        for hash in [
            0u64,
            1,
            15,
            0xFFFF,
            u64::MAX,
            0x8000_0000,
            0xdead_beef_cafe_f00d,
        ] {
            let id = custom_shape_id(hash);
            assert!(id >= 0x0001_0000);
            assert_eq!(CursorShape::from_shape_id(id), CursorShape::Custom);
        }
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
    }

    #[test]
    fn standard_cursors_classify_as_builtin_shapes() {
        let table = standard_cursors();
        for entry in table.iter() {
            let info = classify(&entry.descriptor);
            assert_ne!(info.shape, CursorShape::Custom, "{:?}", entry.shape);
            assert_eq!(info.shape_id, info.shape.as_shape_id());
            assert!(info.cursor_size_logical.0 > 0.0 && info.cursor_size_logical.1 > 0.0);
        }
        // Unknown images always classify as `Custom` with a non-colliding id.
        let unknown = classify(&CursorDescriptor {
            image_hash: 0x1234_5678_9abc_def0,
            hotspot: (3.0, 4.0),
            size: (20.0, 20.0),
        });
        assert_eq!(unknown.shape, CursorShape::Custom);
        assert!(unknown.shape_id >= 0x0001_0000);
        assert_eq!(unknown.hotspot_logical, (3.0, 4.0));
    }

    #[test]
    fn main_display_geometry_is_valid() {
        let g = display_geometry_for_id(None).expect("main display geometry");
        assert!(g.logical_width > 0.0 && g.logical_height > 0.0, "{g:?}");
        assert!([0, 90, 180, 270].contains(&g.rotation_deg), "{g:?}");
        assert!(
            g.backing_scale.is_finite() && g.backing_scale >= 1.0,
            "{g:?}"
        );
        assert!(g.capture_is_upright);
        assert_eq!(display_backing_scale(None), g.backing_scale);
    }

    #[test]
    fn every_online_display_has_valid_geometry() {
        for id in online_display_ids() {
            let g = display_geometry_for_id(Some(id)).expect("online display geometry");
            assert!(g.backing_scale >= 1.0, "display {id}: {g:?}");
            assert_eq!(display_backing_scale(Some(id)), g.backing_scale);
        }
        assert!(display_geometry_for_id(Some(0xFFFF_FFF0)).is_none());
        assert_eq!(display_backing_scale(Some(0xFFFF_FFF0)), 1.0);
    }

    #[test]
    fn live_sample_on_test_and_background_threads() {
        let sampler = MacCursorSampler::new();
        assert!(sampler.supports_picr());
        let s = sampler.sample(None).expect("main-display cursor sample");
        assert_valid_sample(&s);

        let bg = std::thread::spawn(|| {
            let sampler = MacCursorSampler::new();
            let s = sampler
                .sample(None)
                .expect("background-thread cursor sample");
            assert_valid_sample(&s);
            s
        })
        .join()
        .expect("background sampler thread must not panic");
        assert_valid_sample(&bg);
    }

    #[test]
    fn repeated_samples_use_seed_cache() {
        let sampler = MacCursorSampler::new();
        let first = sampler.sample(None).expect("sample");
        assert_valid_sample(&first);
        for _ in 0..20 {
            let s = sampler.sample(None).expect("sample");
            assert_valid_sample(&s);
        }
        // With a stable seed the cached shape must not be re-read.
        if current_cursor_seed().is_some() {
            let snapshot = || {
                let c = sampler.cache.lock().expect("cache lock");
                (c.seed, c.refreshed_at)
            };
            let (seed_before, at_before) = snapshot();
            assert!(at_before.is_some());
            let _ = sampler.current_shape();
            let (seed_after, at_after) = snapshot();
            if seed_after == seed_before {
                assert_eq!(at_after, at_before, "unchanged seed must hit the cache");
            }
        }
    }
}
