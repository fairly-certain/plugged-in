//! macOS Quartz (`CGEventPost`) input injector with self-injection tagging.

use std::collections::{HashMap, HashSet};
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
#[cfg(not(test))]
use std::time::Duration;
use std::time::Instant;

use plugged_in_protocol::key_state::MacModifierFlagsState;
use plugged_in_protocol::{InputEvent, InputKind, MouseAccumulator, ScrollPhase};

use crate::click_state::MouseClickStateTracker;
use crate::keymap::{ModifierPolicy, plan_macos_key_event};
use crate::macos::ffi::*;
use crate::text_commit::{MacTextStep, plan_macos_text_steps};
use crate::traits::{
    CapturedDisplayGeometry, DisplayBounds, InputInjector, PLUGGED_IN_SELF_TAG, PlatformError,
};

/// Convert protocol [`ScrollPhase`] to Apple `kCGScrollWheelEventScrollPhase` bitmask.
pub(crate) const fn protocol_scroll_phase_to_cg(phase: ScrollPhase) -> i64 {
    match phase {
        ScrollPhase::None => 0,
        ScrollPhase::MayBegin => kCGScrollPhaseMayBegin,
        ScrollPhase::Began => kCGScrollPhaseBegan,
        ScrollPhase::Changed => kCGScrollPhaseChanged,
        ScrollPhase::Ended => kCGScrollPhaseEnded,
        ScrollPhase::Cancelled => kCGScrollPhaseCancelled,
    }
}

/// Convert protocol [`ScrollPhase`] to Apple `kCGScrollWheelEventMomentumPhase` enum value.
pub(crate) const fn protocol_momentum_phase_to_cg(phase: ScrollPhase) -> i64 {
    match phase {
        ScrollPhase::Began => kCGMomentumScrollPhaseBegin,
        ScrollPhase::Changed => kCGMomentumScrollPhaseContinue,
        ScrollPhase::Ended => kCGMomentumScrollPhaseEnd,
        ScrollPhase::None | ScrollPhase::MayBegin | ScrollPhase::Cancelled => {
            kCGMomentumScrollPhaseNone
        }
    }
}

/// Returns `true` if this process currently has macOS Accessibility (TCC) trust.
/// Checks both `AXIsProcessTrusted()` and `CGPreflightPostEventAccess()` so live TCC toggles in
/// System Settings take effect immediately without waiting on an `HIServices` cache refresh.
pub fn has_accessibility_permission() -> bool {
    // SAFETY: Both functions are pure read-only macOS TCC status queries.
    unsafe { AXIsProcessTrusted() || CGPreflightPostEventAccess() }
}

/// Queries the real OS cursor location in logical desktop points via CoreGraphics.
pub fn current_cursor_pos() -> Option<(f64, f64)> {
    // SAFETY: `CGEventCreate` with null source returns a fresh event containing current cursor pos.
    let ev = unsafe { CGEventCreate(ptr::null_mut()) };
    if ev.is_null() {
        return None;
    }
    // SAFETY: `ev` is non-null; release immediately after reading location.
    let pt = unsafe {
        let p = CGEventGetLocation(ev);
        CFRelease(ev.cast());
        p
    };
    Some((pt.x, pt.y))
}

/// Query a display's backing pixel dimensions via `CGDisplayCopyDisplayMode`.
/// Uses `CGMainDisplayID()` when `display_id` is `None` or `Some(0)`, falling back to logical
/// dimensions if CoreGraphics reports `0` backing pixels.
pub fn query_display_pixel_size(display_id: Option<u32>) -> Option<(u32, u32)> {
    let id = match display_id {
        Some(id) if id != 0 => id,
        _ => {
            // SAFETY: `CGMainDisplayID` is a pure read-only CoreGraphics query.
            unsafe { CGMainDisplayID() }
        }
    };
    if id == 0 {
        return None;
    }
    // SAFETY: Returns a +1 `CGDisplayModeRef` (or null), always released via `CGDisplayModeRelease`.
    let mode = unsafe { CGDisplayCopyDisplayMode(id) };
    if mode.is_null() {
        return None;
    }
    // SAFETY: `mode` is non-null; read its dimensions and release immediately.
    let (logical_w, logical_h, pixel_w, pixel_h) = unsafe {
        let lw = CGDisplayModeGetWidth(mode);
        let lh = CGDisplayModeGetHeight(mode);
        let pw = CGDisplayModeGetPixelWidth(mode);
        let ph = CGDisplayModeGetPixelHeight(mode);
        CGDisplayModeRelease(mode);
        (lw, lh, pw, ph)
    };
    let (w, h) = if pixel_w > 0 && pixel_h > 0 {
        (pixel_w, pixel_h)
    } else if logical_w > 0 && logical_h > 0 {
        (logical_w, logical_h)
    } else {
        return None;
    };
    Some((
        u32::try_from(w).unwrap_or(u32::MAX),
        u32::try_from(h).unwrap_or(u32::MAX),
    ))
}

/// Query a display's logical dimensions and HiDPI scale factor via `CGDisplayCopyDisplayMode`.
/// Uses `CGMainDisplayID()` when `display_id` is `None` or `Some(0)`.
pub fn query_display_geometry(display_id: Option<u32>) -> Option<CapturedDisplayGeometry> {
    let id = match display_id {
        Some(id) if id != 0 => id,
        _ => {
            // SAFETY: `CGMainDisplayID` is a pure read-only CoreGraphics query.
            unsafe { CGMainDisplayID() }
        }
    };
    if id == 0 {
        return None;
    }
    // SAFETY: Returns a +1 `CGDisplayModeRef` (or null), always released via `CGDisplayModeRelease`.
    let mode = unsafe { CGDisplayCopyDisplayMode(id) };
    if mode.is_null() {
        return None;
    }
    // SAFETY: `mode` is non-null; read its dimensions and release immediately.
    let (logical_w, logical_h, pixel_w) = unsafe {
        let lw = CGDisplayModeGetWidth(mode);
        let lh = CGDisplayModeGetHeight(mode);
        let pw = CGDisplayModeGetPixelWidth(mode);
        let _ph = CGDisplayModeGetPixelHeight(mode);
        CGDisplayModeRelease(mode);
        (lw, lh, pw)
    };
    if logical_w == 0 || logical_h == 0 {
        return None;
    }
    let scale_milli = if pixel_w > 0 {
        (((pixel_w as u64) * 1000 + (logical_w as u64) / 2) / (logical_w as u64)).clamp(500, 4000)
            as u32
    } else {
        1000
    };
    Some(CapturedDisplayGeometry {
        display_id: id,
        logical_w: u32::try_from(logical_w).unwrap_or(u32::MAX),
        logical_h: u32::try_from(logical_h).unwrap_or(u32::MAX),
        scale_milli,
    })
}

const PLUGGED_IN_VIRTUAL_DISPLAY_VENDOR_ID: u32 = 0x1E6D;
const PLUGGED_IN_VIRTUAL_DISPLAY_PRODUCT_ID: u32 = 0x5049;

pub(crate) const MAX_ONLINE_DISPLAYS: usize = 32;

const ZERO_DISPLAY_BOUNDS: DisplayBounds = DisplayBounds {
    x: 0.0,
    y: 0.0,
    width: 0.0,
    height: 0.0,
};

type OnlineDisplayEntry = (u32, DisplayBounds, bool);

/// Stack-allocated fixed-capacity list of display rectangles so live physical topology polling on
/// the macOS inject thread performs zero Rust heap allocations (R44 L8).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PhysicalRectList {
    rects: [DisplayBounds; MAX_ONLINE_DISPLAYS],
    len: usize,
}

impl PhysicalRectList {
    pub(crate) const fn new() -> Self {
        Self {
            rects: [ZERO_DISPLAY_BOUNDS; MAX_ONLINE_DISPLAYS],
            len: 0,
        }
    }

    pub(crate) fn as_slice(&self) -> &[DisplayBounds] {
        &self.rects[..self.len]
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn clear(&mut self) {
        self.rects[..self.len].fill(ZERO_DISPLAY_BOUNDS);
        self.len = 0;
    }

    pub(crate) fn push(&mut self, rect: DisplayBounds) {
        if self.len < MAX_ONLINE_DISPLAYS {
            self.rects[self.len] = rect;
            self.len += 1;
        }
    }

    pub(crate) fn push_evicting_oldest(&mut self, rect: DisplayBounds) {
        if self.len < MAX_ONLINE_DISPLAYS {
            self.rects[self.len] = rect;
            self.len += 1;
        } else {
            self.rects.copy_within(1..MAX_ONLINE_DISPLAYS, 0);
            self.rects[MAX_ONLINE_DISPLAYS - 1] = rect;
        }
    }

    pub(crate) fn iter(&self) -> std::slice::Iter<'_, DisplayBounds> {
        self.as_slice().iter()
    }
}

impl Default for PhysicalRectList {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for PhysicalRectList {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

fn is_plugged_in_virtual_display(id: u32) -> bool {
    if id == 0 {
        return false;
    }
    // SAFETY: `id` is a valid `CGDirectDisplayID` queried from CoreGraphics.
    let (vendor, model) = unsafe { (CGDisplayVendorNumber(id), CGDisplayModelNumber(id)) };
    vendor == PLUGGED_IN_VIRTUAL_DISPLAY_VENDOR_ID && model == PLUGGED_IN_VIRTUAL_DISPLAY_PRODUCT_ID
}

fn is_excluded_online_display(
    id: u32,
    bounds: DisplayBounds,
    is_virtual: bool,
    excluded_ids: &[u32],
    excluded_bounds: Option<DisplayBounds>,
) -> bool {
    is_virtual
        || (id != 0 && excluded_ids.contains(&id))
        || excluded_bounds.is_some_and(|ex| bounds_bits_key(bounds) == bounds_bits_key(ex))
}

fn partition_online_display_rects_with_main(
    online: &[OnlineDisplayEntry],
    excluded_ids: &[u32],
    excluded_bounds: Option<DisplayBounds>,
    main_fallback: DisplayBounds,
    main_fallback_id: u32,
    main_fallback_is_virtual: bool,
) -> (PhysicalRectList, PhysicalRectList) {
    let mut physical = PhysicalRectList::new();
    let mut excluded = PhysicalRectList::new();
    if online.is_empty() {
        if is_excluded_online_display(
            main_fallback_id,
            main_fallback,
            main_fallback_is_virtual,
            excluded_ids,
            excluded_bounds,
        ) {
            excluded.push(main_fallback);
        } else {
            physical.push(main_fallback);
        }
        return (physical, excluded);
    }
    for &(id, r, is_virtual) in online {
        if is_excluded_online_display(id, r, is_virtual, excluded_ids, excluded_bounds) {
            excluded.push(r);
        } else {
            physical.push(r);
        }
    }
    (physical, excluded)
}

#[cfg(test)]
fn partition_online_display_rects(
    online: &[OnlineDisplayEntry],
    excluded_ids: &[u32],
    excluded_bounds: Option<DisplayBounds>,
    main_fallback: DisplayBounds,
) -> (PhysicalRectList, PhysicalRectList) {
    partition_online_display_rects_with_main(
        online,
        excluded_ids,
        excluded_bounds,
        main_fallback,
        0,
        false,
    )
}

/// Pure helper returning the individual online **physical** display rectangles, excluding any
/// virtual display matched by Plugged-In EDID vendor/product ID (`is_virtual`), an active
/// [`VirtualDisplayBoundsGuard`] display ID (`excluded_ids`), or currently published virtual
/// display geometry (`excluded_bounds`). Falls back to `[main_fallback]` only when `online` is
/// empty (display-list query failed / unavailable) and `main_fallback` is not excluded; when
/// every online display (or the empty-list fallback) is excluded (virtual-only topology), returns
/// an empty [`PhysicalRectList`] so physical injectors fail closed (R43 H6, R44 L8, R46 H4).
#[cfg(test)]
pub(crate) fn physical_display_rects_from_online(
    online: &[OnlineDisplayEntry],
    excluded_ids: &[u32],
    excluded_bounds: Option<DisplayBounds>,
    main_fallback: DisplayBounds,
) -> PhysicalRectList {
    partition_online_display_rects(online, excluded_ids, excluded_bounds, main_fallback).0
}

fn intersect_bounds(a: DisplayBounds, b: DisplayBounds) -> Option<DisplayBounds> {
    let ax1 = a.x + a.width;
    let ay1 = a.y + a.height;
    let bx1 = b.x + b.width;
    let by1 = b.y + b.height;
    let ix0 = a.x.max(b.x);
    let iy0 = a.y.max(b.y);
    let ix1 = ax1.min(bx1);
    let iy1 = ay1.min(by1);
    if ix1 > ix0 && iy1 > iy0 {
        if ix0 == a.x && iy0 == a.y && ix1 == ax1 && iy1 == ay1 {
            return Some(a);
        }
        if ix0 == b.x && iy0 == b.y && ix1 == bx1 && iy1 == by1 {
            return Some(b);
        }
        Some(DisplayBounds {
            x: ix0,
            y: iy0,
            width: ix1 - ix0,
            height: iy1 - iy0,
        })
    } else {
        None
    }
}

fn filter_bounds_against_physical_topology(
    requested: DisplayBounds,
    live_physical: &PhysicalRectList,
    excluded_rects: &PhysicalRectList,
) -> (PhysicalRectList, Option<DisplayBounds>) {
    if live_physical.is_empty() {
        return (PhysicalRectList::new(), None);
    }

    let mut filtered = PhysicalRectList::new();
    for &r in live_physical.iter() {
        if let Some(inter) = intersect_bounds(r, requested) {
            filtered.push(inter);
        }
    }

    let overlaps_excluded = excluded_rects
        .iter()
        .any(|&ex| intersect_bounds(ex, requested).is_some());

    if !filtered.is_empty() {
        let union = union_display_rects(filtered.as_slice(), requested);
        return (filtered, Some(union));
    }

    if overlaps_excluded {
        return (PhysicalRectList::new(), None);
    }

    // `requested` does not overlap any live physical display or any excluded online virtual
    // display (for example synthetic off-screen bounds in unit tests without
    // `TEST_ONLINE_DISPLAYS`). Admit `[requested]` without admitting any excluded virtual display.
    let mut single = PhysicalRectList::new();
    single.push(requested);
    (single, Some(requested))
}

fn union_display_rects(rects: &[DisplayBounds], fallback: DisplayBounds) -> DisplayBounds {
    if rects.is_empty() {
        return fallback;
    }
    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for r in rects {
        min_x = min_x.min(r.x);
        min_y = min_y.min(r.y);
        max_x = max_x.max(r.x + r.width);
        max_y = max_y.max(r.y + r.height);
    }
    DisplayBounds {
        x: min_x,
        y: min_y,
        width: (max_x - min_x).max(1.0),
        height: (max_y - min_y).max(1.0),
    }
}

/// Returns `true` when `(x, y)` lies strictly inside at least one display rectangle in `rects`.
pub(crate) fn point_in_any_rect(rects: &[DisplayBounds], x: f64, y: f64) -> bool {
    if !x.is_finite() || !y.is_finite() {
        return false;
    }
    rects.iter().any(|r| {
        let max_x = r.x + (r.width - 1.0).max(0.0);
        let max_y = r.y + (r.height - 1.0).max(0.0);
        x >= r.x && x <= max_x && y >= r.y && y <= max_y
    })
}

/// Clamp `(x, y)` onto the nearest point contained within one of the physical display rectangles
/// in `rects`, preventing physical input from landing in an inter-monitor gap occupied by an
/// excluded virtual display (R42 #4).
pub(crate) fn clamp_point_to_physical_rects(rects: &[DisplayBounds], x: f64, y: f64) -> (f64, f64) {
    if rects.is_empty() {
        return (x, y);
    }
    if point_in_any_rect(rects, x, y) {
        return (x, y);
    }
    let mut best = (
        rects[0].x + rects[0].width / 2.0,
        rects[0].y + rects[0].height / 2.0,
    );
    let mut best_dist_sq = f64::INFINITY;
    for r in rects {
        let max_x = r.x + (r.width - 1.0).max(0.0);
        let max_y = r.y + (r.height - 1.0).max(0.0);
        let cx = x.clamp(r.x, max_x);
        let cy = y.clamp(r.y, max_y);
        let dx = x - cx;
        let dy = y - cy;
        let dist_sq = dx * dx + dy * dy;
        if dist_sq < best_dist_sq {
            best_dist_sq = dist_sq;
            best = (cx, cy);
        }
    }
    best
}

/// Keep a cursor position inside one of the actual physical display rectangles in `rects`,
/// re-centering onto the primary physical display (`rects[0]`) when it falls outside or inside an
/// excluded virtual-display gap between physical displays (R42 #4).
pub(crate) fn recenter_cursor_in_physical_rects(
    rects: &[DisplayBounds],
    fallback: DisplayBounds,
    x: f64,
    y: f64,
) -> (f64, f64) {
    if rects.is_empty() {
        return recenter_cursor_if_outside(fallback, x, y);
    }
    if point_in_any_rect(rects, x, y) {
        (x, y)
    } else {
        let primary = rects[0];
        (
            primary.x + primary.width / 2.0,
            primary.y + primary.height / 2.0,
        )
    }
}

#[derive(Clone, Copy, Debug)]
struct VirtualExclusionsSnapshot {
    excluded_bounds: Option<DisplayBounds>,
    excluded_ids: [u32; MAX_ONLINE_DISPLAYS],
    excluded_ids_len: usize,
    vd_gen: u64,
    ex_gen: u64,
}

impl VirtualExclusionsSnapshot {
    fn excluded_ids(&self) -> &[u32] {
        &self.excluded_ids[..self.excluded_ids_len]
    }
}

fn snapshot_virtual_exclusions() -> VirtualExclusionsSnapshot {
    let guard = VIRTUAL_DISPLAY_BOUNDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let excluded_bounds = match *guard {
        PublishedVirtualDisplayBounds::Ready(_, b) => Some(b),
        PublishedVirtualDisplayBounds::Inactive | PublishedVirtualDisplayBounds::Awaiting(_) => {
            None
        }
    };
    let mut excluded_ids = [0u32; MAX_ONLINE_DISPLAYS];
    let mut excluded_ids_len = 0usize;
    {
        let active_ids = ACTIVE_VD_DISPLAY_IDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for &id in active_ids.iter() {
            if excluded_ids_len >= MAX_ONLINE_DISPLAYS {
                break;
            }
            excluded_ids[excluded_ids_len] = id;
            excluded_ids_len += 1;
        }
    }
    let vd_gen = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);
    let ex_gen = EXCLUDED_DISPLAY_IDS_GEN.load(Ordering::Acquire);
    VirtualExclusionsSnapshot {
        excluded_bounds,
        excluded_ids,
        excluded_ids_len,
        vd_gen,
        ex_gen,
    }
}

struct OnlineDisplaysSnapshot {
    entries: [OnlineDisplayEntry; MAX_ONLINE_DISPLAYS],
    len: usize,
    fallback: DisplayBounds,
    main_fallback_id: u32,
    main_fallback_is_virtual: bool,
}

impl OnlineDisplaysSnapshot {
    fn as_slice(&self) -> &[OnlineDisplayEntry] {
        &self.entries[..self.len]
    }
}

fn snapshot_online_displays() -> OnlineDisplaysSnapshot {
    #[cfg(test)]
    {
        let guard = TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((online_vec, fallback)) = guard.as_ref() {
            let mut entries = [(0u32, ZERO_DISPLAY_BOUNDS, false); MAX_ONLINE_DISPLAYS];
            let len = online_vec.len().min(MAX_ONLINE_DISPLAYS);
            entries[..len].copy_from_slice(&online_vec[..len]);
            return OnlineDisplaysSnapshot {
                entries,
                len,
                fallback: *fallback,
                main_fallback_id: 0,
                main_fallback_is_virtual: false,
            };
        }
    }
    let mut ids = [0u32; MAX_ONLINE_DISPLAYS];
    let mut count = 0u32;
    // SAFETY: `ids` has capacity `MAX_ONLINE_DISPLAYS` and `count` is a valid out-pointer.
    let err =
        unsafe { CGGetOnlineDisplayList(MAX_ONLINE_DISPLAYS as u32, ids.as_mut_ptr(), &mut count) };
    // SAFETY: `CGMainDisplayID` is a thread-safe CoreGraphics value query.
    let main_id = unsafe { CGMainDisplayID() };
    // SAFETY: `CGDisplayBounds` takes a `CGDirectDisplayID` by value and returns a POD `CGRect`.
    let main_rect = unsafe { CGDisplayBounds(main_id) };
    let main_fallback = DisplayBounds {
        x: main_rect.origin.x,
        y: main_rect.origin.y,
        width: main_rect.size.width.max(1.0),
        height: main_rect.size.height.max(1.0),
    };
    let mut entries = [(0u32, ZERO_DISPLAY_BOUNDS, false); MAX_ONLINE_DISPLAYS];
    if err == 0 && count > 0 {
        let len = (count as usize).min(MAX_ONLINE_DISPLAYS);
        let mut main_fallback_is_virtual = false;
        for (slot, &id) in entries[..len].iter_mut().zip(&ids[..len]) {
            // SAFETY: `id` is a valid online `CGDirectDisplayID`.
            let r = unsafe { CGDisplayBounds(id) };
            let is_virtual = is_plugged_in_virtual_display(id);
            if id == main_id {
                main_fallback_is_virtual = is_virtual;
            }
            *slot = (
                id,
                DisplayBounds {
                    x: r.origin.x,
                    y: r.origin.y,
                    width: r.size.width.max(1.0),
                    height: r.size.height.max(1.0),
                },
                is_virtual,
            );
        }
        return OnlineDisplaysSnapshot {
            entries,
            len,
            fallback: main_fallback,
            main_fallback_id: main_id,
            main_fallback_is_virtual,
        };
    }
    let main_fallback_is_virtual = is_plugged_in_virtual_display(main_id);
    OnlineDisplaysSnapshot {
        entries,
        len: 0,
        fallback: main_fallback,
        main_fallback_id: main_id,
        main_fallback_is_virtual,
    }
}

#[derive(Clone, Copy, Debug)]
struct OnlinePhysicalTopology {
    physical_rects: PhysicalRectList,
    excluded_rects: PhysicalRectList,
    desktop: DisplayBounds,
    main_fallback: DisplayBounds,
    online_was_empty: bool,
    vd_gen: u64,
    ex_gen: u64,
}

fn online_physical_display_topology() -> OnlinePhysicalTopology {
    let exclusions = snapshot_virtual_exclusions();
    let online = snapshot_online_displays();
    let (physical_rects, excluded_rects) = partition_online_display_rects_with_main(
        online.as_slice(),
        exclusions.excluded_ids(),
        exclusions.excluded_bounds,
        online.fallback,
        online.main_fallback_id,
        online.main_fallback_is_virtual,
    );
    let desktop = union_display_rects(physical_rects.as_slice(), online.fallback);
    OnlinePhysicalTopology {
        physical_rects,
        excluded_rects,
        desktop,
        main_fallback: online.fallback,
        online_was_empty: online.len == 0,
        vd_gen: exclusions.vd_gen,
        ex_gen: exclusions.ex_gen,
    }
}

fn online_physical_display_rects_with_gens() -> (PhysicalRectList, DisplayBounds, u64, u64) {
    let topology = online_physical_display_topology();
    (
        topology.physical_rects,
        topology.desktop,
        topology.vd_gen,
        topology.ex_gen,
    )
}

fn online_physical_display_rects() -> (PhysicalRectList, DisplayBounds) {
    let (rects, union, _, _) = online_physical_display_rects_with_gens();
    (rects, union)
}

/// Returns the union logical desktop bounds across all online **physical** macOS displays
/// (excluding Plugged-In / active virtual displays so physical-mode input never maps onto an
/// adjacent virtual display, R41 H5).
pub fn main_display_bounds() -> DisplayBounds {
    online_physical_display_rects().1
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum PublishedVirtualDisplayBounds {
    Inactive,
    Awaiting(u64),
    Ready(u64, DisplayBounds),
}

impl PublishedVirtualDisplayBounds {
    const fn owner(self) -> Option<u64> {
        match self {
            Self::Inactive => None,
            Self::Awaiting(token) | Self::Ready(token, _) => Some(token),
        }
    }
}

type BoundsBitsKey = (u64, u64, u64, u64);

const MAX_PUBLISHED_GEN_OWNERS: usize = 4096;
#[cfg(not(test))]
const PHYSICAL_TOPOLOGY_POLL_INTERVAL: Duration = Duration::from_millis(50);

static VIRTUAL_DISPLAY_BOUNDS_NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);
static VIRTUAL_DISPLAY_BOUNDS_GEN: AtomicU64 = AtomicU64::new(0);
static EXCLUDED_DISPLAY_IDS_GEN: AtomicU64 = AtomicU64::new(0);
static VIRTUAL_DISPLAY_BOUNDS: Mutex<PublishedVirtualDisplayBounds> =
    Mutex::new(PublishedVirtualDisplayBounds::Inactive);
// Always locked strictly after `VIRTUAL_DISPLAY_BOUNDS`.
static RETIRED_VD_BOUNDS: LazyLock<Mutex<HashSet<BoundsBitsKey>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
// Always locked strictly after `VIRTUAL_DISPLAY_BOUNDS`: maps stamped publication generation ->
// owner token so stale generations from superseded session A bind to A and fail closed (R41 H4).
static PUBLISHED_GEN_OWNERS: LazyLock<Mutex<HashMap<u64, u64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
// Always locked strictly after `VIRTUAL_DISPLAY_BOUNDS`: live `CGDirectDisplayID`s of active
// virtual displays excluded from physical desktop bounds (R41 H5).
static ACTIVE_VD_DISPLAY_IDS: LazyLock<Mutex<HashSet<u32>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
#[cfg(test)]
type TestOnlineDisplaysOverride = (Vec<(u32, DisplayBounds, bool)>, DisplayBounds);
#[cfg(test)]
static TEST_ONLINE_DISPLAYS: LazyLock<Mutex<Option<TestOnlineDisplaysOverride>>> =
    LazyLock::new(|| Mutex::new(None));

/// Returns the current monotonic virtual-display bounds publication generation.
pub fn virtual_display_bounds_generation() -> u64 {
    VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire)
}

fn bounds_bits_key(b: DisplayBounds) -> BoundsBitsKey {
    let canon = |v: f64| {
        if v == 0.0 {
            0.0f64.to_bits()
        } else {
            v.to_bits()
        }
    };
    (canon(b.x), canon(b.y), canon(b.width), canon(b.height))
}

fn record_retired_vd_bounds_locked(bounds: DisplayBounds) {
    RETIRED_VD_BOUNDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(bounds_bits_key(bounds));
}

fn remove_retired_vd_bounds_locked(bounds: DisplayBounds) {
    RETIRED_VD_BOUNDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&bounds_bits_key(bounds));
}

fn record_published_gen_owner_locked(pub_gen: u64, owner: u64) {
    let mut owners = PUBLISHED_GEN_OWNERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    owners.insert(pub_gen, owner);
    if owners.len() > MAX_PUBLISHED_GEN_OWNERS {
        let newest = VIRTUAL_DISPLAY_BOUNDS_GEN
            .load(Ordering::Acquire)
            .max(pub_gen);
        let cutoff = newest.saturating_sub(MAX_PUBLISHED_GEN_OWNERS as u64);
        owners.retain(|&g, _| g > cutoff || g == pub_gen);
    }
}

/// Apply a virtual-display bounds transition while holding `VIRTUAL_DISPLAY_BOUNDS`,
/// recording any replaced `Ready` geometry in `RETIRED_VD_BOUNDS`, removing newly live
/// `Ready` geometry while active, and returning the newly stamped generation.
fn transition_vd_bounds_locked(
    guard: &mut PublishedVirtualDisplayBounds,
    next: PublishedVirtualDisplayBounds,
) -> u64 {
    if let PublishedVirtualDisplayBounds::Ready(_, old_b) = *guard {
        let stays_same_ready =
            matches!(next, PublishedVirtualDisplayBounds::Ready(_, new_b) if new_b == old_b);
        if !stays_same_ready {
            record_retired_vd_bounds_locked(old_b);
        }
    }
    if let PublishedVirtualDisplayBounds::Ready(_, new_b) = next {
        remove_retired_vd_bounds_locked(new_b);
    }
    *guard = next;
    let new_gen = VIRTUAL_DISPLAY_BOUNDS_GEN
        .fetch_add(1, Ordering::Release)
        .wrapping_add(1);
    if let Some(owner) = next.owner()
        && owner != 0
    {
        record_published_gen_owner_locked(new_gen, owner);
    }
    new_gen
}

#[cfg(test)]
fn clear_retired_vd_bounds_for_test() {
    let _guard = VIRTUAL_DISPLAY_BOUNDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    RETIRED_VD_BOUNDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    PUBLISHED_GEN_OWNERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    ACTIVE_VD_DISPLAY_IDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    *TEST_ONLINE_DISPLAYS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

fn next_virtual_display_bounds_token() -> u64 {
    loop {
        let token = VIRTUAL_DISPLAY_BOUNDS_NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        if token != 0 {
            return token;
        }
    }
}

/// RAII owner token scoping process-global virtual display bounds publication to a virtual
/// display's lifetime. Dropping the guard clears the global state back to `Inactive` if and
/// only if this guard is still the active owner.
#[derive(Debug)]
pub struct VirtualDisplayBoundsGuard {
    token: u64,
    awaiting_gen: AtomicU64,
    display_id: AtomicU32,
}

impl VirtualDisplayBoundsGuard {
    /// Mark the process virtual display as awaiting valid WindowServer bounds and take
    /// ownership under a unique non-zero token.
    #[must_use]
    pub fn awaiting() -> Self {
        let token = next_virtual_display_bounds_token();
        let mut guard = VIRTUAL_DISPLAY_BOUNDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let awaiting_gen =
            transition_vd_bounds_locked(&mut guard, PublishedVirtualDisplayBounds::Awaiting(token));
        EXCLUDED_DISPLAY_IDS_GEN.fetch_add(1, Ordering::Release);
        Self {
            token,
            awaiting_gen: AtomicU64::new(awaiting_gen),
            display_id: AtomicU32::new(0),
        }
    }

    /// Return the latest stamped publication generation created when this guard entered `Awaiting`,
    /// so the owning session can bind its [`MacInputInjector`] immediately during initialisation
    /// or stamped invalidation before valid display bounds arrive (R42 #3, R43 H5).
    #[must_use]
    pub fn awaiting_gen(&self) -> u64 {
        self.awaiting_gen.load(Ordering::Acquire)
    }

    /// Register the live `CGDirectDisplayID` created for this virtual display so physical
    /// desktop bounds exclude it even before WindowServer publishes bounds or across unpin
    /// (R41 H5, R43 H6).
    pub fn set_display_id(&self, display_id: u32) {
        let prev = self.display_id.swap(display_id, Ordering::AcqRel);
        if prev == display_id {
            return;
        }
        let _guard = VIRTUAL_DISPLAY_BOUNDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut ids = ACTIVE_VD_DISPLAY_IDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if prev != 0 {
            ids.remove(&prev);
        }
        if display_id != 0 {
            ids.insert(display_id);
        }
        EXCLUDED_DISPLAY_IDS_GEN.fetch_add(1, Ordering::Release);
    }

    /// Transition this owner back to the awaiting state if it is still the active owner,
    /// returning the generation stamped to this guard's owner token (R43 H5).
    pub fn set_awaiting(&self) -> u64 {
        let mut guard = VIRTUAL_DISPLAY_BOUNDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.owner() == Some(self.token) {
            let new_gen = transition_vd_bounds_locked(
                &mut guard,
                PublishedVirtualDisplayBounds::Awaiting(self.token),
            );
            self.awaiting_gen.store(new_gen, Ordering::Release);
            return new_gen;
        }
        // Superseded by another owner: preserve the newer owner's global state while ensuring
        // our stamped awaiting generation remains mapped to `self.token`.
        let existing_gen = self.awaiting_gen.load(Ordering::Acquire);
        record_published_gen_owner_locked(existing_gen, self.token);
        existing_gen
    }

    /// Publish updated virtual display logical bounds if this guard is still the active owner.
    /// Invalid bounds transition this owner back to `Awaiting`.
    pub fn publish(&self, bounds: DisplayBounds) {
        let _ = self.publish_returning_gen(bounds);
    }

    /// Publish updated virtual display logical bounds if this guard is still the active owner,
    /// returning the exact generation stamped for a `Ready` publication (or `None` if invalid
    /// or superseded by another owner).
    pub fn publish_returning_gen(&self, bounds: DisplayBounds) -> Option<u64> {
        let next = match validate_display_bounds(bounds.x, bounds.y, bounds.width, bounds.height) {
            Some(valid) => PublishedVirtualDisplayBounds::Ready(self.token, valid),
            None => PublishedVirtualDisplayBounds::Awaiting(self.token),
        };
        let mut guard = VIRTUAL_DISPLAY_BOUNDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.owner() == Some(self.token) {
            let new_gen = transition_vd_bounds_locked(&mut guard, next);
            if matches!(next, PublishedVirtualDisplayBounds::Awaiting(_)) {
                self.awaiting_gen.store(new_gen, Ordering::Release);
            }
            return matches!(next, PublishedVirtualDisplayBounds::Ready(_, _)).then_some(new_gen);
        }
        None
    }
}

impl Drop for VirtualDisplayBoundsGuard {
    fn drop(&mut self) {
        let mut guard = VIRTUAL_DISPLAY_BOUNDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev_id = self.display_id.swap(0, Ordering::AcqRel);
        if prev_id != 0 {
            ACTIVE_VD_DISPLAY_IDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&prev_id);
            EXCLUDED_DISPLAY_IDS_GEN.fetch_add(1, Ordering::Release);
        }
        if guard.owner() == Some(self.token) {
            let _ =
                transition_vd_bounds_locked(&mut guard, PublishedVirtualDisplayBounds::Inactive);
        }
    }
}

/// Mark the active process virtual display as awaiting valid WindowServer bounds so live
/// [`MacInputInjector`] instances refuse pointer injection onto the physical desktop until
/// [`publish_virtual_display_bounds`] supplies valid geometry.
pub fn set_virtual_display_bounds_awaiting() {
    let mut guard = VIRTUAL_DISPLAY_BOUNDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = transition_vd_bounds_locked(&mut guard, PublishedVirtualDisplayBounds::Awaiting(0));
}

/// Publish updated virtual display logical bounds for live [`MacInputInjector`] instances.
/// Invalid bounds fall back to [`PublishedVirtualDisplayBounds::Awaiting`] (never bogus origins).
pub fn publish_virtual_display_bounds(bounds: DisplayBounds) {
    let next = match validate_display_bounds(bounds.x, bounds.y, bounds.width, bounds.height) {
        Some(valid) => PublishedVirtualDisplayBounds::Ready(0, valid),
        None => PublishedVirtualDisplayBounds::Awaiting(0),
    };
    let mut guard = VIRTUAL_DISPLAY_BOUNDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = transition_vd_bounds_locked(&mut guard, next);
}

/// Clear the process virtual display bounds override when the virtual display is detached.
pub fn clear_virtual_display_bounds() {
    let mut guard = VIRTUAL_DISPLAY_BOUNDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = transition_vd_bounds_locked(&mut guard, PublishedVirtualDisplayBounds::Inactive);
}

fn check_pointer_bounds_state(
    state: &DisplayBoundsState,
    kind: InputKind,
) -> Result<DisplayBounds, PlatformError> {
    state.active_bounds().ok_or_else(|| {
        PlatformError::Unavailable(format!(
            "virtual display bounds unavailable; refusing {kind:?}"
        ))
    })
}

/// Explicit bounds tracking state for [`MacInputInjector`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DisplayBoundsState {
    bounds: DisplayBounds,
    require_explicit_bounds: bool,
    has_explicit_bounds: bool,
}

impl DisplayBoundsState {
    #[must_use]
    pub const fn new(initial_bounds: DisplayBounds) -> Self {
        Self {
            bounds: initial_bounds,
            require_explicit_bounds: false,
            has_explicit_bounds: false,
        }
    }

    pub fn set_require_explicit_bounds(&mut self, required: bool) {
        self.require_explicit_bounds = required;
    }

    pub fn invalidate(&mut self) {
        self.require_explicit_bounds = true;
        self.has_explicit_bounds = false;
    }

    pub fn reset_to_desktop(&mut self, desktop: DisplayBounds) {
        self.bounds = desktop;
        self.require_explicit_bounds = false;
        self.has_explicit_bounds = false;
    }

    pub fn set_bounds(&mut self, x: f64, y: f64, width: f64, height: f64) -> Option<DisplayBounds> {
        let valid = validate_display_bounds(x, y, width, height)?;
        self.bounds = valid;
        self.has_explicit_bounds = true;
        Some(valid)
    }

    #[must_use]
    pub const fn active_bounds(&self) -> Option<DisplayBounds> {
        if self.require_explicit_bounds && !self.has_explicit_bounds {
            None
        } else {
            Some(self.bounds)
        }
    }

    #[must_use]
    pub fn resolve_mouse_abs_point(&self, val_a: i32, val_b: i32) -> Option<(f64, f64)> {
        let bounds = self.active_bounds()?;
        Some(map_normalized_point_in_bounds(
            bounds,
            val_a as f64 / 65_535.0,
            val_b as f64 / 65_535.0,
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BoundVdOwner {
    Unbound,
    Owner(u64),
    Rejected,
}

pub struct MacInputInjector {
    source: CGEventSourceRef,
    policy: ModifierPolicy,
    cursor: CGPoint,
    bounds_state: DisplayBoundsState,
    physical_rects: PhysicalRectList,
    explicit_physical_bounds: Option<DisplayBounds>,
    explicit_bounds_matched_physical: bool,
    last_online_physical_rects: Option<PhysicalRectList>,
    last_online_excluded_rects: Option<PhysicalRectList>,
    retired_physical_rects: PhysicalRectList,
    seen_vd_bounds_gen: u64,
    seen_physical_vd_gen: u64,
    seen_excluded_ids_gen: u64,
    #[cfg(not(test))]
    last_physical_topology_check: Option<Instant>,
    needs_vd_resync: bool,
    has_seen_published_vd: bool,
    explicit_bounds_pinned: bool,
    bound_vd_owner: BoundVdOwner,
    modifier_state: MacModifierFlagsState,
    buttons_down: u16,
    mouse_acc: MouseAccumulator,
    click_state: MouseClickStateTracker,
    epoch: Instant,
    #[cfg(test)]
    skip_os_post_for_test: bool,
    #[cfg(test)]
    test_button_events: Vec<(u16, bool, CGPoint)>,
}

// SAFETY: `CGEventSourceRef` is an immutable CoreFoundation reference owned exclusively
// by `MacInputInjector` and only accessed via `&mut self` on the dedicated inject thread.
unsafe impl Send for MacInputInjector {}

impl Drop for MacInputInjector {
    fn drop(&mut self) {
        if !self.source.is_null() {
            // SAFETY: `self.source` was created via `CGEventSourceCreate` and is non-null.
            unsafe { CFRelease(self.source.cast()) };
        }
    }
}

impl MacInputInjector {
    pub fn new(policy: ModifierPolicy) -> Result<Self, PlatformError> {
        if !has_accessibility_permission() {
            return Err(PlatformError::PermissionDenied(
                "macOS Accessibility permission required (System Settings -> Privacy & Security -> Accessibility)".into(),
            ));
        }
        // SAFETY: `CGEventSourceCreate` returns a retained `CGEventSourceRef` or null.
        let source = unsafe { CGEventSourceCreate(kCGEventSourceStateHIDSystemState) };
        if source.is_null() {
            return Err(PlatformError::Unavailable(
                "CGEventSourceCreate returned null".into(),
            ));
        }
        // SAFETY: Disables Apple's default 0.25s post-event local suppression interval on our source.
        unsafe {
            CGEventSourceSetLocalEventsSuppressionInterval(source, 0.0);
        }
        let topology = online_physical_display_topology();
        let physical_rects = topology.physical_rects;
        let bounds = topology.desktop;
        // Query current cursor location via an empty `CGEventCreate`.
        let cursor = {
            // SAFETY: `CGEventCreate` with null source returns a fresh event containing current cursor pos.
            let ev = unsafe { CGEventCreate(ptr::null_mut()) };
            if ev.is_null() {
                let (cx, cy) = recenter_cursor_in_physical_rects(
                    physical_rects.as_slice(),
                    bounds,
                    f64::NAN,
                    f64::NAN,
                );
                CGPoint { x: cx, y: cy }
            } else {
                // SAFETY: `ev` is non-null; release immediately after reading location.
                unsafe {
                    let p = CGEventGetLocation(ev);
                    CFRelease(ev.cast());
                    let (cx, cy) = recenter_cursor_in_physical_rects(
                        physical_rects.as_slice(),
                        bounds,
                        p.x,
                        p.y,
                    );
                    CGPoint { x: cx, y: cy }
                }
            }
        };
        let mut bounds_state = DisplayBoundsState::new(bounds);
        if physical_rects.is_empty() {
            bounds_state.invalidate();
        }
        let mut injector = Self {
            source,
            policy,
            cursor,
            bounds_state,
            physical_rects,
            explicit_physical_bounds: None,
            explicit_bounds_matched_physical: false,
            last_online_physical_rects: Some(topology.physical_rects),
            last_online_excluded_rects: Some(topology.excluded_rects),
            retired_physical_rects: PhysicalRectList::new(),
            seen_vd_bounds_gen: 0,
            seen_physical_vd_gen: topology.vd_gen,
            seen_excluded_ids_gen: topology.ex_gen,
            #[cfg(not(test))]
            last_physical_topology_check: Some(Instant::now()),
            needs_vd_resync: false,
            has_seen_published_vd: false,
            explicit_bounds_pinned: false,
            bound_vd_owner: BoundVdOwner::Unbound,
            modifier_state: MacModifierFlagsState::new(),
            buttons_down: 0,
            mouse_acc: MouseAccumulator::new(),
            click_state: MouseClickStateTracker::default(),
            epoch: Instant::now(),
            #[cfg(test)]
            skip_os_post_for_test: false,
            #[cfg(test)]
            test_button_events: Vec::new(),
        };
        injector.sync_published_virtual_display_bounds();
        Ok(injector)
    }

    fn apply_physical_display_rects_inner(&mut self, rects: PhysicalRectList) {
        if rects.is_empty() {
            self.physical_rects.clear();
            self.bounds_state.invalidate();
            return;
        }
        let desktop = union_display_rects(rects.as_slice(), rects.as_slice()[0]);
        self.physical_rects = rects;
        self.bounds_state.reset_to_desktop(desktop);
        if !point_in_any_rect(self.physical_rects.as_slice(), self.cursor.x, self.cursor.y) {
            let (cx, cy) = recenter_cursor_in_physical_rects(
                self.physical_rects.as_slice(),
                desktop,
                self.cursor.x,
                self.cursor.y,
            );
            self.cursor = CGPoint { x: cx, y: cy };
        }
    }

    fn reconcile_empty_online_fallback(
        &self,
        mut topology: OnlinePhysicalTopology,
    ) -> OnlinePhysicalTopology {
        if !topology.online_was_empty || topology.physical_rects.is_empty() {
            return topology;
        }
        let fallback_key = bounds_bits_key(topology.main_fallback);
        let fallback_was_excluded = self
            .last_online_excluded_rects
            .as_ref()
            .is_some_and(|prev_ex| prev_ex.iter().any(|&r| bounds_bits_key(r) == fallback_key));
        let was_virtual_only = self
            .last_online_physical_rects
            .as_ref()
            .is_some_and(PhysicalRectList::is_empty)
            && self
                .last_online_excluded_rects
                .as_ref()
                .is_some_and(|prev_ex| !prev_ex.is_empty());
        if fallback_was_excluded || was_virtual_only {
            topology.physical_rects.clear();
            if !topology
                .excluded_rects
                .iter()
                .any(|&r| bounds_bits_key(r) == fallback_key)
            {
                topology.excluded_rects.push(topology.main_fallback);
            }
        }
        topology
    }

    fn update_retired_physical_rects(
        &mut self,
        prev_online_physical: Option<PhysicalRectList>,
        cur_online_physical: &PhysicalRectList,
    ) {
        if let Some(prev_phys) = prev_online_physical {
            for &old_r in prev_phys.iter() {
                let still_online = cur_online_physical
                    .iter()
                    .any(|&cur_r| bounds_bits_key(cur_r) == bounds_bits_key(old_r));
                if !still_online
                    && !self
                        .retired_physical_rects
                        .iter()
                        .any(|&ret| bounds_bits_key(ret) == bounds_bits_key(old_r))
                {
                    self.retired_physical_rects.push_evicting_oldest(old_r);
                }
            }
        }
        if !self.retired_physical_rects.is_empty() {
            let mut kept = PhysicalRectList::new();
            for &ret in self.retired_physical_rects.iter() {
                let back_online = cur_online_physical
                    .iter()
                    .any(|&cur_r| bounds_bits_key(cur_r) == bounds_bits_key(ret));
                if !back_online {
                    kept.push(ret);
                }
            }
            self.retired_physical_rects = kept;
        }
    }

    fn record_online_topology(&mut self, topology: &OnlinePhysicalTopology) {
        let prev = self.last_online_physical_rects;
        self.update_retired_physical_rects(prev, &topology.physical_rects);
        self.seen_physical_vd_gen = topology.vd_gen;
        self.seen_excluded_ids_gen = topology.ex_gen;
        #[cfg(not(test))]
        {
            self.last_physical_topology_check = Some(Instant::now());
        }
        self.last_online_physical_rects = Some(topology.physical_rects);
        self.last_online_excluded_rects = Some(topology.excluded_rects);
    }

    fn apply_filtered_physical_bounds(
        &mut self,
        requested: DisplayBounds,
        topology: &OnlinePhysicalTopology,
        preserve_matched_physical: bool,
    ) {
        let topology = self.reconcile_empty_online_fallback(*topology);
        self.record_online_topology(&topology);
        // R47 M3 / R48 M6: Reject republished bounds targeting a previously removed physical
        // monitor when they have zero intersection with the remaining online physical displays.
        // Preserve any already-selected live monitor instead of broadening back to all monitors.
        let matched_live_physical = topology
            .physical_rects
            .iter()
            .any(|&r| intersect_bounds(r, requested).is_some());
        let overlaps_retired_physical = self
            .retired_physical_rects
            .iter()
            .any(|&ret| intersect_bounds(ret, requested).is_some());
        if !matched_live_physical && overlaps_retired_physical {
            if let Some(existing) = self.explicit_physical_bounds {
                let existing_matches_live = topology
                    .physical_rects
                    .iter()
                    .any(|&r| intersect_bounds(r, existing).is_some());
                if existing_matches_live {
                    let (filtered, applied_opt) = filter_bounds_against_physical_topology(
                        existing,
                        &topology.physical_rects,
                        &topology.excluded_rects,
                    );
                    if !filtered.is_empty()
                        && let Some(applied) = applied_opt
                            .and_then(|b| self.bounds_state.set_bounds(b.x, b.y, b.width, b.height))
                    {
                        self.physical_rects = filtered;
                        self.needs_vd_resync = false;
                        if !point_in_any_rect(
                            self.physical_rects.as_slice(),
                            self.cursor.x,
                            self.cursor.y,
                        ) {
                            let (cx, cy) = recenter_cursor_in_physical_rects(
                                self.physical_rects.as_slice(),
                                applied,
                                self.cursor.x,
                                self.cursor.y,
                            );
                            self.cursor = CGPoint { x: cx, y: cy };
                        }
                        return;
                    }
                }
            }
            self.explicit_physical_bounds = None;
            self.explicit_bounds_matched_physical = false;
            self.apply_physical_display_rects_inner(topology.physical_rects);
            return;
        }
        self.explicit_physical_bounds = Some(requested);
        let (filtered, applied_opt) = filter_bounds_against_physical_topology(
            requested,
            &topology.physical_rects,
            &topology.excluded_rects,
        );
        if preserve_matched_physical {
            self.explicit_bounds_matched_physical |= matched_live_physical;
        } else {
            self.explicit_bounds_matched_physical = matched_live_physical;
        }
        if filtered.is_empty() {
            self.physical_rects.clear();
            self.bounds_state.invalidate();
            self.needs_vd_resync = false;
            return;
        }
        let Some(applied) =
            applied_opt.and_then(|b| self.bounds_state.set_bounds(b.x, b.y, b.width, b.height))
        else {
            self.physical_rects.clear();
            self.bounds_state.invalidate();
            self.needs_vd_resync = false;
            return;
        };
        self.physical_rects = filtered;
        self.needs_vd_resync = false;
        if !point_in_any_rect(self.physical_rects.as_slice(), self.cursor.x, self.cursor.y) {
            let (cx, cy) = recenter_cursor_in_physical_rects(
                self.physical_rects.as_slice(),
                applied,
                self.cursor.x,
                self.cursor.y,
            );
            self.cursor = CGPoint { x: cx, y: cy };
        }
    }

    /// Update the active physical display rectangles for an unpinned injector, invalidating bounds
    /// (failing closed) when `rects` is empty (virtual-only topology) and re-centering the cursor
    /// strictly inside a remaining physical rectangle when it falls outside (R43 H6).
    #[cfg(test)]
    pub(crate) fn apply_physical_display_rects(&mut self, rects: PhysicalRectList) {
        self.seen_physical_vd_gen = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);
        self.seen_excluded_ids_gen = EXCLUDED_DISPLAY_IDS_GEN.load(Ordering::Acquire);
        #[cfg(not(test))]
        {
            self.last_physical_topology_check = Some(Instant::now());
        }
        self.explicit_physical_bounds = None;
        self.explicit_bounds_matched_physical = false;
        self.last_online_physical_rects = Some(rects);
        self.last_online_excluded_rects = Some(PhysicalRectList::new());
        self.apply_physical_display_rects_inner(rects);
    }

    /// Refresh an unpinned physical injector's topology from a supplied online display list while
    /// honouring live `ACTIVE_VD_DISPLAY_IDS` and `VIRTUAL_DISPLAY_BOUNDS` exclusions (R43 H6).
    #[cfg(test)]
    pub(crate) fn refresh_physical_topology_from_online(
        &mut self,
        online: &[OnlineDisplayEntry],
        main_fallback: DisplayBounds,
    ) {
        if self.explicit_bounds_pinned {
            return;
        }
        let exclusions = snapshot_virtual_exclusions();
        let (physical_rects, excluded_rects) = partition_online_display_rects(
            online,
            exclusions.excluded_ids(),
            exclusions.excluded_bounds,
            main_fallback,
        );
        let desktop = union_display_rects(physical_rects.as_slice(), main_fallback);
        let topology = self.reconcile_empty_online_fallback(OnlinePhysicalTopology {
            physical_rects,
            excluded_rects,
            desktop,
            main_fallback,
            online_was_empty: online.is_empty(),
            vd_gen: exclusions.vd_gen,
            ex_gen: exclusions.ex_gen,
        });
        self.explicit_physical_bounds = None;
        self.explicit_bounds_matched_physical = false;
        self.record_online_topology(&topology);
        self.apply_physical_display_rects_inner(topology.physical_rects);
    }

    fn sync_physical_display_topology(
        &mut self,
        #[cfg_attr(test, allow(unused_variables))] force_live_check: bool,
    ) {
        if self.explicit_bounds_pinned {
            return;
        }
        let cur_vd_gen = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);
        let cur_ex_gen = EXCLUDED_DISPLAY_IDS_GEN.load(Ordering::Acquire);
        let gen_changed =
            cur_vd_gen != self.seen_physical_vd_gen || cur_ex_gen != self.seen_excluded_ids_gen;
        #[cfg(test)]
        let has_test_override = TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        #[cfg(test)]
        let should_refresh = gen_changed || has_test_override;
        #[cfg(not(test))]
        let should_refresh = gen_changed
            || force_live_check
            || self
                .last_physical_topology_check
                .is_none_or(|t| t.elapsed() >= PHYSICAL_TOPOLOGY_POLL_INTERVAL);
        if !should_refresh {
            return;
        }
        let topology = self.reconcile_empty_online_fallback(online_physical_display_topology());
        self.seen_physical_vd_gen = topology.vd_gen;
        self.seen_excluded_ids_gen = topology.ex_gen;
        #[cfg(not(test))]
        {
            self.last_physical_topology_check = Some(Instant::now());
        }
        let prev_online_physical = self.last_online_physical_rects;
        let topology_changed = topology.physical_rects.is_empty()
            || self.last_online_physical_rects.as_ref() != Some(&topology.physical_rects)
            || self.last_online_excluded_rects.as_ref() != Some(&topology.excluded_rects);
        if topology_changed {
            // R47 M3: Track removed physical monitors (stack-only, zero heap allocations) and
            // un-retire any monitor that reappears online.
            self.update_retired_physical_rects(prev_online_physical, &topology.physical_rects);
            self.last_online_physical_rects = Some(topology.physical_rects);
            self.last_online_excluded_rects = Some(topology.excluded_rects);
            if let Some(requested) = self.explicit_physical_bounds {
                let intersects_current = topology
                    .physical_rects
                    .iter()
                    .any(|&r| intersect_bounds(r, requested).is_some());
                let overlaps_excluded = topology
                    .excluded_rects
                    .iter()
                    .any(|&ex| intersect_bounds(ex, requested).is_some());
                let previously_matched_physical = self.explicit_bounds_matched_physical
                    || prev_online_physical.as_ref().is_some_and(|prev| {
                        prev.iter()
                            .any(|&r| intersect_bounds(r, requested).is_some())
                    });
                if !intersects_current && !overlaps_excluded && previously_matched_physical {
                    self.explicit_physical_bounds = None;
                    self.explicit_bounds_matched_physical = false;
                    self.apply_physical_display_rects_inner(topology.physical_rects);
                } else {
                    self.apply_filtered_physical_bounds(requested, &topology, true);
                }
            } else {
                self.apply_physical_display_rects_inner(topology.physical_rects);
            }
        }
    }

    fn apply_authoritative_bounds(&mut self, pub_bounds: DisplayBounds, cur_gen: u64) {
        if let Some(applied) = self.bounds_state.set_bounds(
            pub_bounds.x,
            pub_bounds.y,
            pub_bounds.width,
            pub_bounds.height,
        ) {
            self.needs_vd_resync = false;
            self.seen_vd_bounds_gen = cur_gen;
            self.has_seen_published_vd = true;
            let (cx, cy) = recenter_cursor_if_outside(applied, self.cursor.x, self.cursor.y);
            self.cursor = CGPoint { x: cx, y: cy };
        }
    }

    fn apply_published_for_pinned(
        &mut self,
        published: PublishedVirtualDisplayBounds,
        cur_gen: u64,
    ) {
        let gen_advanced = cur_gen != self.seen_vd_bounds_gen;
        self.needs_vd_resync = false;
        self.seen_vd_bounds_gen = cur_gen;
        match published {
            PublishedVirtualDisplayBounds::Inactive => {
                if self.has_seen_published_vd
                    || gen_advanced
                    || self.bound_vd_owner != BoundVdOwner::Unbound
                {
                    self.bounds_state.invalidate();
                    self.has_seen_published_vd = false;
                    // Keep `self.bound_vd_owner` sticky across `Inactive` until explicit unpin
                    // so session A's injector cannot later adopt session C (R41 H4).
                }
            }
            PublishedVirtualDisplayBounds::Awaiting(owner) => {
                match self.bound_vd_owner {
                    BoundVdOwner::Owner(bound_owner) if bound_owner != owner => {
                        self.bounds_state.invalidate();
                        return;
                    }
                    BoundVdOwner::Rejected => {
                        self.bounds_state.invalidate();
                        return;
                    }
                    BoundVdOwner::Unbound => {
                        self.bound_vd_owner = BoundVdOwner::Owner(owner);
                    }
                    BoundVdOwner::Owner(_) => {}
                }
                self.has_seen_published_vd = true;
                self.bounds_state.invalidate();
            }
            PublishedVirtualDisplayBounds::Ready(owner, pub_bounds) => {
                // Fail closed if a different virtual-display owner replaced our bound capture
                // session's owner (R40/R41 H4, R43 H5), rather than redirecting input onto
                // another host's virtual display.
                match self.bound_vd_owner {
                    BoundVdOwner::Owner(bound_owner) if bound_owner != owner => {
                        self.bounds_state.invalidate();
                        return;
                    }
                    BoundVdOwner::Rejected => {
                        self.bounds_state.invalidate();
                        return;
                    }
                    BoundVdOwner::Unbound => {
                        self.bound_vd_owner = BoundVdOwner::Owner(owner);
                    }
                    BoundVdOwner::Owner(_) => {}
                }
                self.apply_authoritative_bounds(pub_bounds, cur_gen);
            }
        }
    }

    fn sync_published_virtual_display_bounds(&mut self) {
        // Physical-display injectors (`!self.explicit_bounds_pinned`) MUST NEVER adopt
        // process-global virtual display bounds (R39 H5), so an active physical-display host
        // cannot be redirected onto a separately attached Sidecar / virtual display.
        if !self.explicit_bounds_pinned {
            return;
        }
        let cur = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);
        if cur == self.seen_vd_bounds_gen && !self.needs_vd_resync {
            return;
        }
        let published = *VIRTUAL_DISPLAY_BOUNDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.apply_published_for_pinned(published, cur);
    }

    fn post_tagged(&self, ev: CGEventRef) {
        if ev.is_null() {
            return;
        }
        // SAFETY: `ev` is a valid non-null `CGEventRef` created by CoreGraphics; tag & release it.
        unsafe {
            CGEventSetIntegerValueField(ev, kCGEventSourceUserData, PLUGGED_IN_SELF_TAG);
            CGEventPost(kCGHIDEventTap, ev);
            CFRelease(ev.cast());
        }
    }

    fn post_mouse_move(
        &self,
        next_cursor: CGPoint,
        dx: i64,
        dy: i64,
        context: &str,
    ) -> Result<(), PlatformError> {
        #[cfg(test)]
        if self.skip_os_post_for_test {
            let _ = (next_cursor, dx, dy, context);
            return Ok(());
        }
        let ev_type = if (self.buttons_down & 1) != 0 {
            kCGEventLeftMouseDragged
        } else if (self.buttons_down & 2) != 0 {
            kCGEventRightMouseDragged
        } else if self.buttons_down != 0 {
            kCGEventOtherMouseDragged
        } else {
            kCGEventMouseMoved
        };
        // SAFETY: `self.source` is valid; creates and posts a tagged mouse move/drag event.
        unsafe {
            let ev = CGEventCreateMouseEvent(self.source, ev_type, next_cursor, kCGMouseButtonLeft);
            if ev.is_null() {
                return Err(PlatformError::Unavailable(format!(
                    "CGEventCreateMouseEvent returned null for {context}"
                )));
            }
            CGEventSetIntegerValueField(ev, kCGMouseEventDeltaX, dx);
            CGEventSetIntegerValueField(ev, kCGMouseEventDeltaY, dy);
            if self.buttons_down != 0 {
                let drag_btn = if (self.buttons_down & 1) != 0 {
                    0
                } else if (self.buttons_down & 2) != 0 {
                    1
                } else {
                    2
                };
                CGEventSetIntegerValueField(
                    ev,
                    kCGMouseEventClickState,
                    self.click_state.current_click_state(drag_btn),
                );
            }
            self.post_tagged(ev);
        }
        Ok(())
    }
}

/// Validate display bounds before applying them to absolute pointer mapping.
/// Rejects non-finite coordinates or non-positive sizes.
pub fn validate_display_bounds(x: f64, y: f64, width: f64, height: f64) -> Option<DisplayBounds> {
    if x.is_finite()
        && y.is_finite()
        && width.is_finite()
        && height.is_finite()
        && width > 0.0
        && height > 0.0
    {
        Some(DisplayBounds {
            x,
            y,
            width,
            height,
        })
    } else {
        None
    }
}

/// Map a normalized `[0.0, 1.0]` pointer position into global logical desktop points within
/// `bounds` so secondary displays with non-zero origins never collapse onto `(0, 0)`.
pub fn map_normalized_point_in_bounds(
    bounds: DisplayBounds,
    norm_x: f64,
    norm_y: f64,
) -> (f64, f64) {
    let nx = norm_x.clamp(0.0, 1.0);
    let ny = norm_y.clamp(0.0, 1.0);
    let span_x = (bounds.width - 1.0).max(0.0);
    let span_y = (bounds.height - 1.0).max(0.0);
    (bounds.x + nx * span_x, bounds.y + ny * span_y)
}

/// Keep a cursor position inside `bounds`, re-centering it when it falls outside after a display
/// bounds update (for example when attaching a secondary virtual display).
pub fn recenter_cursor_if_outside(bounds: DisplayBounds, x: f64, y: f64) -> (f64, f64) {
    let max_x = bounds.x + (bounds.width - 1.0).max(0.0);
    let max_y = bounds.y + (bounds.height - 1.0).max(0.0);
    if !x.is_finite() || !y.is_finite() || x < bounds.x || x > max_x || y < bounds.y || y > max_y {
        (
            bounds.x + bounds.width / 2.0,
            bounds.y + bounds.height / 2.0,
        )
    } else {
        (x, y)
    }
}

impl InputInjector for MacInputInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError> {
        match event.kind {
            InputKind::MouseAbs => {
                self.sync_published_virtual_display_bounds();
                self.sync_physical_display_topology(false);
                if !self.explicit_bounds_pinned && self.physical_rects.is_empty() {
                    return Err(PlatformError::Unavailable(
                        "no physical displays available; refusing MouseAbs".into(),
                    ));
                }
                let bounds = check_pointer_bounds_state(&self.bounds_state, InputKind::MouseAbs)?;
                let (mut px, mut py) = map_normalized_point_in_bounds(
                    bounds,
                    event.val_a as f64 / 65_535.0,
                    event.val_b as f64 / 65_535.0,
                );
                if !self.explicit_bounds_pinned {
                    (px, py) =
                        clamp_point_to_physical_rects(self.physical_rects.as_slice(), px, py);
                }
                let next_cursor = CGPoint { x: px, y: py };
                let dx = (next_cursor.x - self.cursor.x).round() as i64;
                let dy = (next_cursor.y - self.cursor.y).round() as i64;
                self.post_mouse_move(next_cursor, dx, dy, "MouseAbs")?;
                self.cursor = next_cursor;
            }
            InputKind::MouseAccum => {
                self.sync_published_virtual_display_bounds();
                self.sync_physical_display_topology(false);
                if !self.explicit_bounds_pinned && self.physical_rects.is_empty() {
                    return Err(PlatformError::Unavailable(
                        "no physical displays available; refusing MouseAccum".into(),
                    ));
                }
                let bounds = check_pointer_bounds_state(&self.bounds_state, InputKind::MouseAccum)?;
                let Some((dx, dy)) =
                    self.mouse_acc
                        .apply_remote(event.seq, event.val_a, event.val_b)
                else {
                    return Ok(());
                };
                if !self.explicit_bounds_pinned
                    && !point_in_any_rect(
                        self.physical_rects.as_slice(),
                        self.cursor.x,
                        self.cursor.y,
                    )
                {
                    let (cx, cy) = clamp_point_to_physical_rects(
                        self.physical_rects.as_slice(),
                        self.cursor.x,
                        self.cursor.y,
                    );
                    self.cursor = CGPoint { x: cx, y: cy };
                }
                let (mut nx, mut ny) = (
                    (self.cursor.x + dx as f64)
                        .clamp(bounds.x, bounds.x + (bounds.width - 1.0).max(0.0)),
                    (self.cursor.y + dy as f64)
                        .clamp(bounds.y, bounds.y + (bounds.height - 1.0).max(0.0)),
                );
                if !self.explicit_bounds_pinned {
                    (nx, ny) =
                        clamp_point_to_physical_rects(self.physical_rects.as_slice(), nx, ny);
                }
                let next_cursor = CGPoint { x: nx, y: ny };
                self.post_mouse_move(next_cursor, dx as i64, dy as i64, "MouseAccum")?;
                self.cursor = next_cursor;
            }
            InputKind::MouseButton => {
                self.sync_published_virtual_display_bounds();
                let down = event.val_a != 0;
                if down {
                    self.sync_physical_display_topology(true);
                    if !self.explicit_bounds_pinned && self.physical_rects.is_empty() {
                        return Err(PlatformError::Unavailable(
                            "no physical displays available; refusing MouseButton".into(),
                        ));
                    }
                    let _bounds =
                        check_pointer_bounds_state(&self.bounds_state, InputKind::MouseButton)?;
                    if !self.explicit_bounds_pinned
                        && !point_in_any_rect(
                            self.physical_rects.as_slice(),
                            self.cursor.x,
                            self.cursor.y,
                        )
                    {
                        let (cx, cy) = clamp_point_to_physical_rects(
                            self.physical_rects.as_slice(),
                            self.cursor.x,
                            self.cursor.y,
                        );
                        self.cursor = CGPoint { x: cx, y: cy };
                    }
                }
                let btn_bit = 1u16.checked_shl(event.code as u32).unwrap_or(0);
                let (ev_type, btn) = match (event.code, down) {
                    (0, true) => (kCGEventLeftMouseDown, kCGMouseButtonLeft),
                    (0, false) => (kCGEventLeftMouseUp, kCGMouseButtonLeft),
                    (1, true) => (kCGEventRightMouseDown, kCGMouseButtonRight),
                    (1, false) => (kCGEventRightMouseUp, kCGMouseButtonRight),
                    (_, true) => (kCGEventOtherMouseDown, kCGMouseButtonCenter),
                    (_, false) => (kCGEventOtherMouseUp, kCGMouseButtonCenter),
                };
                let now_us = self.epoch.elapsed().as_micros() as u64;
                let click_count = if down {
                    self.click_state
                        .preview_down(event.code, self.cursor.x, self.cursor.y, now_us)
                } else {
                    self.click_state.current_click_state(event.code)
                };
                #[cfg(test)]
                if self.skip_os_post_for_test {
                    self.test_button_events
                        .push((event.code, down, self.cursor));
                } else {
                    // SAFETY: `self.source` is valid; creates and posts a tagged button event
                    // before committing local `click_state` and `buttons_down` (OS-before-logical).
                    unsafe {
                        let ev = CGEventCreateMouseEvent(self.source, ev_type, self.cursor, btn);
                        if ev.is_null() {
                            return Err(PlatformError::Unavailable(
                                "CGEventCreateMouseEvent returned null".into(),
                            ));
                        }
                        CGEventSetIntegerValueField(ev, kCGMouseEventClickState, click_count);
                        CGEventSetIntegerValueField(
                            ev,
                            kCGMouseEventButtonNumber,
                            event.code as i64,
                        );
                        CGEventSetFlags(ev, self.modifier_state.cg_event_flags());
                        self.post_tagged(ev);
                    }
                }
                #[cfg(not(test))]
                // SAFETY: `self.source` is valid; creates and posts a tagged button event
                // before committing local `click_state` and `buttons_down` (OS-before-logical).
                unsafe {
                    let ev = CGEventCreateMouseEvent(self.source, ev_type, self.cursor, btn);
                    if ev.is_null() {
                        return Err(PlatformError::Unavailable(
                            "CGEventCreateMouseEvent returned null".into(),
                        ));
                    }
                    CGEventSetIntegerValueField(ev, kCGMouseEventClickState, click_count);
                    CGEventSetIntegerValueField(ev, kCGMouseEventButtonNumber, event.code as i64);
                    CGEventSetFlags(ev, self.modifier_state.cg_event_flags());
                    self.post_tagged(ev);
                }
                if down {
                    self.click_state.commit_down(
                        event.code,
                        self.cursor.x,
                        self.cursor.y,
                        now_us,
                        click_count,
                    );
                    self.buttons_down |= btn_bit;
                } else {
                    let _ = self.click_state.on_up(event.code);
                    self.buttons_down &= !btn_bit;
                }
            }
            InputKind::KeyDown | InputKind::KeyUp => {
                let down = event.kind == InputKind::KeyDown;
                if let Some(plan) =
                    plan_macos_key_event(self.modifier_state, self.policy, event.code as u8, down)
                {
                    #[cfg(test)]
                    if !self.skip_os_post_for_test {
                        // SAFETY: `self.source` is valid; creates and posts a tagged keyboard
                        // event before committing `modifier_state` (OS-before-logical).
                        unsafe {
                            let ev =
                                CGEventCreateKeyboardEvent(self.source, plan.virtual_key, down);
                            if ev.is_null() {
                                return Err(PlatformError::Unavailable(
                                    "CGEventCreateKeyboardEvent returned null".into(),
                                ));
                            }
                            CGEventSetFlags(ev, plan.cg_flags);
                            self.post_tagged(ev);
                        }
                    }
                    #[cfg(not(test))]
                    // SAFETY: `self.source` is valid; creates and posts a tagged keyboard event
                    // before committing `modifier_state` (OS-before-logical).
                    unsafe {
                        let ev = CGEventCreateKeyboardEvent(self.source, plan.virtual_key, down);
                        if ev.is_null() {
                            return Err(PlatformError::Unavailable(
                                "CGEventCreateKeyboardEvent returned null".into(),
                            ));
                        }
                        CGEventSetFlags(ev, plan.cg_flags);
                        self.post_tagged(ev);
                    }
                    self.modifier_state = plan.next_modifiers;
                }
            }
            InputKind::ScrollContinuous => {
                // Wire units are 1/256 px -> convert back to integer pixel delta.
                let dy_px = event.val_b / 256;
                let dx_px = event.val_a / 256;
                let (scroll_phase, momentum_phase) = ScrollPhase::unpack(event.code);
                let cg_scroll_phase = protocol_scroll_phase_to_cg(scroll_phase);
                let cg_momentum_phase = protocol_momentum_phase_to_cg(momentum_phase);
                // SAFETY: `self.source` is valid; creates and posts a tagged pixel scroll event
                // preserving continuous scroll and momentum phases for native macOS rubber-banding.
                unsafe {
                    let ev = CGEventCreateScrollWheelEvent(
                        self.source,
                        kCGScrollEventUnitPixel,
                        2,
                        dy_px,
                        dx_px,
                    );
                    if ev.is_null() {
                        return Err(PlatformError::Unavailable(
                            "CGEventCreateScrollWheelEvent returned null for ScrollContinuous"
                                .into(),
                        ));
                    }
                    CGEventSetIntegerValueField(ev, kCGScrollWheelEventIsContinuous, 1);
                    if cg_scroll_phase != 0 {
                        CGEventSetIntegerValueField(
                            ev,
                            kCGScrollWheelEventScrollPhase,
                            cg_scroll_phase,
                        );
                    }
                    if cg_momentum_phase != 0 {
                        CGEventSetIntegerValueField(
                            ev,
                            kCGScrollWheelEventMomentumPhase,
                            cg_momentum_phase,
                        );
                    }
                    self.post_tagged(ev);
                }
            }
            InputKind::ScrollDiscrete => {
                // Wire units are v120 (120 = 1 detent).
                let dy_lines = event.val_b / 120;
                let dx_lines = event.val_a / 120;
                // SAFETY: `self.source` is valid; creates and posts a tagged line scroll event.
                unsafe {
                    let ev = CGEventCreateScrollWheelEvent(
                        self.source,
                        kCGScrollEventUnitLine,
                        2,
                        dy_lines,
                        dx_lines,
                    );
                    if ev.is_null() {
                        return Err(PlatformError::Unavailable(
                            "CGEventCreateScrollWheelEvent returned null for ScrollDiscrete".into(),
                        ));
                    }
                    self.post_tagged(ev);
                }
            }
            InputKind::ReleaseAll => {
                self.modifier_state.clear();
                self.buttons_down = 0;
                self.click_state.reset();
            }
            InputKind::GesturePinch | InputKind::GestureSwipe => {
                return Err(PlatformError::Unavailable(format!(
                    "{:?} injection is not supported on macOS",
                    event.kind
                )));
            }
            _ => {}
        }
        Ok(())
    }

    fn warp_normalized(&mut self, norm_x: f64, norm_y: f64) -> Result<(), PlatformError> {
        self.sync_published_virtual_display_bounds();
        self.sync_physical_display_topology(true);
        if !self.explicit_bounds_pinned && self.physical_rects.is_empty() {
            return Err(PlatformError::Unavailable(
                "no physical displays available; refusing warp_normalized".into(),
            ));
        }
        let Some(bounds) = self.bounds_state.active_bounds() else {
            return Err(PlatformError::Unavailable(
                "virtual display bounds unavailable; refusing warp_normalized".into(),
            ));
        };
        let (mut px, mut py) = map_normalized_point_in_bounds(bounds, norm_x, norm_y);
        if !self.explicit_bounds_pinned {
            (px, py) = clamp_point_to_physical_rects(self.physical_rects.as_slice(), px, py);
        }
        self.cursor = CGPoint { x: px, y: py };
        #[cfg(test)]
        if !self.skip_os_post_for_test {
            // SAFETY: `CGWarpMouseCursorPosition` takes a POD `CGPoint`.
            unsafe {
                CGWarpMouseCursorPosition(self.cursor);
            }
        }
        #[cfg(not(test))]
        // SAFETY: `CGWarpMouseCursorPosition` takes a POD `CGPoint`.
        unsafe {
            CGWarpMouseCursorPosition(self.cursor);
        }
        Ok(())
    }

    fn reset_mouse_accumulator(&mut self) {
        self.mouse_acc.reset();
    }

    fn set_display_bounds(&mut self, x: f64, y: f64, width: f64, height: f64) {
        if x == 0.0 && y == 0.0 && width == 0.0 && height == 0.0 {
            self.invalidate_display_bounds();
            return;
        }
        let requested_opt = validate_display_bounds(x, y, width, height);
        let (cur_gen, published, is_retired_vd) = {
            let guard = VIRTUAL_DISPLAY_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let published = *guard;
            let is_retired_vd = if !self.explicit_bounds_pinned {
                requested_opt.is_some_and(|req| {
                    RETIRED_VD_BOUNDS
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains(&bounds_bits_key(req))
                })
            } else {
                false
            };
            (
                VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire),
                published,
                is_retired_vd,
            )
        };
        if self.explicit_bounds_pinned {
            if matches!(published, PublishedVirtualDisplayBounds::Ready(_, _))
                && requested_opt.is_none()
            {
                return;
            }
            self.apply_published_for_pinned(published, cur_gen);
            return;
        }
        let Some(requested) = requested_opt else {
            return;
        };
        // Unpinned (physical-display) injectors ignore unstamped virtual-display geometry (both
        // live and retired) so a physical host can never be redirected onto a virtual display
        // (R39 H5), while preserving live filtered physical display rectangles so excluded virtual
        // displays between or matching requested bounds are never re-admitted (R44 H3).
        let topology = self.reconcile_empty_online_fallback(online_physical_display_topology());
        if topology.physical_rects.is_empty() {
            // R48 M7: Record disappeared physical monitors before switching to empty/virtual-only
            // topology so returning online without a removed monitor still retires its bounds.
            self.record_online_topology(&topology);
            self.apply_physical_display_rects_inner(PhysicalRectList::new());
            return;
        }
        if requested != topology.desktop {
            if is_retired_vd {
                return;
            }
            if let PublishedVirtualDisplayBounds::Ready(_, pub_bounds) = published
                && requested == pub_bounds
            {
                return;
            }
        }
        self.apply_filtered_physical_bounds(requested, &topology, false);
    }

    fn set_display_bounds_with_generation(
        &mut self,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        publication_gen: Option<u64>,
    ) {
        if x == 0.0 && y == 0.0 && width == 0.0 && height == 0.0 {
            // If an explicit virtual `awaiting_gen` accompanies the `(0, 0, 0, 0)` invalidation,
            // bind this pinned injector to the originating session's owner immediately so a
            // superseding session B cannot be adopted on the first pointer sync (R42 #3, R43 H5).
            if self.explicit_bounds_pinned
                && let Some(pub_gen) = publication_gen
            {
                let (cur_gen, pub_owner) = {
                    let _guard = VIRTUAL_DISPLAY_BOUNDS
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let pub_owner = PUBLISHED_GEN_OWNERS
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&pub_gen)
                        .copied();
                    (
                        VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire),
                        pub_owner,
                    )
                };
                if let Some(owner) = pub_owner {
                    if self.bound_vd_owner == BoundVdOwner::Unbound {
                        self.bound_vd_owner = BoundVdOwner::Owner(owner);
                    }
                } else if pub_gen != cur_gen && self.bound_vd_owner == BoundVdOwner::Unbound {
                    // Unknown stale awaiting generation: fail closed without adopting another owner.
                    self.bound_vd_owner = BoundVdOwner::Rejected;
                    self.seen_vd_bounds_gen = cur_gen;
                }
            }
            self.invalidate_display_bounds();
            return;
        }
        let Some(pub_gen) = publication_gen else {
            let Some(requested) = validate_display_bounds(x, y, width, height) else {
                return;
            };
            if self.explicit_bounds_pinned {
                let (cur_gen, published) = {
                    let guard = VIRTUAL_DISPLAY_BOUNDS
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    (VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire), *guard)
                };
                self.apply_published_for_pinned(published, cur_gen);
                return;
            }
            // Explicit physical-display geometry (`publication_gen == None`) filters against the
            // live online physical display topology so excluded virtual displays sandwiched
            // between physical monitors or targeted by stale bounds are never admitted (R44 H3).
            let topology = self.reconcile_empty_online_fallback(online_physical_display_topology());
            self.apply_filtered_physical_bounds(requested, &topology, false);
            return;
        };
        // Virtual-display publication (`publication_gen == Some(_)`) is strictly ignored by
        // unpinned physical-display injectors (R39 H5).
        if !self.explicit_bounds_pinned {
            return;
        }
        if validate_display_bounds(x, y, width, height).is_none() {
            return;
        }
        let (cur_gen, published, pub_owner) = {
            let guard = VIRTUAL_DISPLAY_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let pub_owner = PUBLISHED_GEN_OWNERS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&pub_gen)
                .copied();
            (
                VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire),
                *guard,
                pub_owner,
            )
        };
        // Bind to the capture owner that produced `pub_gen` before inspecting `published`, so a
        // fresh pinned injector receiving session A's stale generation after B supersedes never
        // adopts B (R41 H4, R43 H5).
        if let Some(owner) = pub_owner {
            match self.bound_vd_owner {
                BoundVdOwner::Owner(bound_owner) if bound_owner != owner => {
                    self.bounds_state.invalidate();
                    self.seen_vd_bounds_gen = cur_gen;
                    self.needs_vd_resync = false;
                    return;
                }
                BoundVdOwner::Rejected => {
                    self.bounds_state.invalidate();
                    self.seen_vd_bounds_gen = cur_gen;
                    self.needs_vd_resync = false;
                    return;
                }
                BoundVdOwner::Unbound => {
                    self.bound_vd_owner = BoundVdOwner::Owner(owner);
                }
                BoundVdOwner::Owner(_) => {}
            }
        } else if pub_gen != cur_gen {
            if self.bound_vd_owner == BoundVdOwner::Unbound {
                self.bound_vd_owner = BoundVdOwner::Rejected;
            }
            self.bounds_state.invalidate();
            self.seen_vd_bounds_gen = cur_gen;
            self.needs_vd_resync = false;
            return;
        }
        if pub_gen == cur_gen
            && let PublishedVirtualDisplayBounds::Ready(owner, pub_bounds) = published
        {
            match self.bound_vd_owner {
                BoundVdOwner::Owner(bound_owner) if bound_owner != owner => {
                    self.bounds_state.invalidate();
                    self.seen_vd_bounds_gen = cur_gen;
                    self.needs_vd_resync = false;
                    return;
                }
                BoundVdOwner::Rejected => {
                    self.bounds_state.invalidate();
                    self.seen_vd_bounds_gen = cur_gen;
                    self.needs_vd_resync = false;
                    return;
                }
                BoundVdOwner::Unbound => {
                    self.bound_vd_owner = BoundVdOwner::Owner(owner);
                }
                BoundVdOwner::Owner(_) => {}
            }
            self.apply_authoritative_bounds(pub_bounds, cur_gen);
            return;
        }
        self.apply_published_for_pinned(published, cur_gen);
    }

    fn set_require_explicit_display_bounds(&mut self, required: bool) {
        let was_pinned = self.explicit_bounds_pinned;
        self.explicit_bounds_pinned = required;
        self.bounds_state.set_require_explicit_bounds(required);
        self.explicit_physical_bounds = None;
        self.explicit_bounds_matched_physical = false;
        if !required {
            self.bound_vd_owner = BoundVdOwner::Unbound;
            if was_pinned || self.has_seen_published_vd {
                let topology =
                    self.reconcile_empty_online_fallback(online_physical_display_topology());
                // R48 M7: Record any physical monitors removed while explicit bounds were pinned
                // so unpinning + republishing the removed monitor's bounds still rejects them.
                self.record_online_topology(&topology);
                self.apply_physical_display_rects_inner(topology.physical_rects);
                self.has_seen_published_vd = false;
                self.needs_vd_resync = false;
            }
        } else if !was_pinned {
            self.bound_vd_owner = BoundVdOwner::Unbound;
            self.physical_rects.clear();
            self.needs_vd_resync = true;
        }
    }

    fn invalidate_display_bounds(&mut self) {
        self.explicit_physical_bounds = None;
        self.explicit_bounds_matched_physical = false;
        self.bounds_state.invalidate();
        self.needs_vd_resync = true;
    }

    fn supports_text_commit(&self) -> bool {
        true
    }

    fn inject_text(&mut self, text: &str) -> Result<bool, PlatformError> {
        const KVK_RETURN: CGKeyCode = 0x24;
        const KVK_TAB: CGKeyCode = 0x30;
        const KVK_DELETE: CGKeyCode = 0x33;
        const KVK_FORWARD_DELETE: CGKeyCode = 0x75;

        let steps = plan_macos_text_steps(text);
        if steps.is_empty() {
            return Ok(true);
        }

        let post_virtual_key = |vk: CGKeyCode| -> Result<(), PlatformError> {
            for down in [true, false] {
                // SAFETY: `self.source` is valid; creates and posts a tagged keyboard event.
                unsafe {
                    let ev = CGEventCreateKeyboardEvent(self.source, vk, down);
                    if ev.is_null() {
                        return Err(PlatformError::Unavailable(
                            "CGEventCreateKeyboardEvent returned null during inject_text".into(),
                        ));
                    }
                    CGEventSetFlags(ev, 0);
                    self.post_tagged(ev);
                }
            }
            Ok(())
        };

        for step in steps {
            match step {
                MacTextStep::Return => post_virtual_key(KVK_RETURN)?,
                MacTextStep::Tab => post_virtual_key(KVK_TAB)?,
                MacTextStep::Backspace => post_virtual_key(KVK_DELETE)?,
                MacTextStep::ForwardDelete => post_virtual_key(KVK_FORWARD_DELETE)?,
                MacTextStep::UnicodeChunk(units) => {
                    for down in [true, false] {
                        // SAFETY: `self.source` is valid and `units` remains alive across
                        // `CGEventKeyboardSetUnicodeString`.
                        unsafe {
                            let ev = CGEventCreateKeyboardEvent(self.source, 0, down);
                            if ev.is_null() {
                                return Err(PlatformError::Unavailable(
                                    "CGEventCreateKeyboardEvent returned null during inject_text"
                                        .into(),
                                ));
                            }
                            CGEventSetFlags(ev, 0);
                            CGEventKeyboardSetUnicodeString(ev, units.len(), units.as_ptr());
                            self.post_tagged(ev);
                        }
                    }
                }
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_protocol::hid;

    #[test]
    fn mac_modifier_flags_constants_match_quartz_ffi_and_preserve_opposite_side() {
        assert_eq!(
            MacModifierFlagsState::CG_FLAG_ALPHA_SHIFT,
            kCGEventFlagMaskAlphaShift
        );
        assert_eq!(MacModifierFlagsState::CG_FLAG_SHIFT, kCGEventFlagMaskShift);
        assert_eq!(
            MacModifierFlagsState::CG_FLAG_CONTROL,
            kCGEventFlagMaskControl
        );
        assert_eq!(
            MacModifierFlagsState::CG_FLAG_ALTERNATE,
            kCGEventFlagMaskAlternate
        );
        assert_eq!(
            MacModifierFlagsState::CG_FLAG_COMMAND,
            kCGEventFlagMaskCommand
        );
        assert_eq!(MacModifierFlagsState::NX_DEVICE_LCTL, NX_DEVICELCTLKEYMASK);
        assert_eq!(MacModifierFlagsState::NX_DEVICE_RCTL, NX_DEVICERCTLKEYMASK);
        assert_eq!(
            MacModifierFlagsState::NX_DEVICE_LSHIFT,
            NX_DEVICELSHIFTKEYMASK
        );
        assert_eq!(
            MacModifierFlagsState::NX_DEVICE_RSHIFT,
            NX_DEVICERSHIFTKEYMASK
        );
        assert_eq!(MacModifierFlagsState::NX_DEVICE_LALT, NX_DEVICELALTKEYMASK);
        assert_eq!(MacModifierFlagsState::NX_DEVICE_RALT, NX_DEVICERALTKEYMASK);
        assert_eq!(MacModifierFlagsState::NX_DEVICE_LCMD, NX_DEVICELCMDKEYMASK);
        assert_eq!(MacModifierFlagsState::NX_DEVICE_RCMD, NX_DEVICERCMDKEYMASK);

        let mut st = MacModifierFlagsState::new();
        st = st.preview(hid::KEY_LEFT_SHIFT, true);
        st = st.preview(hid::KEY_RIGHT_SHIFT, true);
        st = st.preview(hid::KEY_LEFT_SHIFT, false);
        assert_eq!(
            st.cg_event_flags(),
            kCGEventFlagMaskShift | NX_DEVICERSHIFTKEYMASK
        );
        st.clear();
        assert_eq!(st.cg_event_flags(), 0);
    }

    #[test]
    fn mac_ctrl_arrow_plan_preserves_numeric_pad_and_secondary_fn() {
        use crate::keymap::{MACOS_CG_FLAG_NUMERIC_PAD, MACOS_CG_FLAG_SECONDARY_FN};

        let mut mods = MacModifierFlagsState::new();
        let ctrl_down =
            plan_macos_key_event(mods, ModifierPolicy::Physical, hid::KEY_LEFT_CTRL, true).unwrap();
        assert_eq!(
            ctrl_down.cg_flags,
            kCGEventFlagMaskControl | NX_DEVICELCTLKEYMASK
        );
        mods = ctrl_down.next_modifiers;

        for &(arrow_hid, expected_vk) in &[
            (hid::KEY_LEFT_ARROW, 123u16),
            (hid::KEY_RIGHT_ARROW, 124u16),
            (hid::KEY_DOWN_ARROW, 125u16),
            (hid::KEY_UP_ARROW, 126u16),
        ] {
            let down =
                plan_macos_key_event(mods, ModifierPolicy::Physical, arrow_hid, true).unwrap();
            assert_eq!(down.virtual_key, expected_vk);
            assert_eq!(
                down.cg_flags,
                kCGEventFlagMaskControl
                    | NX_DEVICELCTLKEYMASK
                    | MACOS_CG_FLAG_NUMERIC_PAD
                    | MACOS_CG_FLAG_SECONDARY_FN
            );
            let up =
                plan_macos_key_event(mods, ModifierPolicy::Physical, arrow_hid, false).unwrap();
            assert_eq!(up.cg_flags, down.cg_flags);
        }

        let ctrl_c =
            plan_macos_key_event(mods, ModifierPolicy::Physical, hid::KEY_C, true).unwrap();
        assert_eq!(
            ctrl_c.cg_flags,
            kCGEventFlagMaskControl | NX_DEVICELCTLKEYMASK
        );
    }

    #[test]
    fn scroll_and_momentum_phase_conversion_round_trips_with_viewer_tap() {
        use crate::macos::viewer_tap::{
            cg_momentum_phase_to_protocol, cg_scroll_phase_to_protocol,
        };

        for phase in [
            ScrollPhase::None,
            ScrollPhase::MayBegin,
            ScrollPhase::Began,
            ScrollPhase::Changed,
            ScrollPhase::Ended,
            ScrollPhase::Cancelled,
        ] {
            let cg = protocol_scroll_phase_to_cg(phase);
            assert_eq!(cg_scroll_phase_to_protocol(cg), phase);
        }

        for phase in [
            ScrollPhase::None,
            ScrollPhase::Began,
            ScrollPhase::Changed,
            ScrollPhase::Ended,
        ] {
            let cg = protocol_momentum_phase_to_cg(phase);
            assert_eq!(cg_momentum_phase_to_protocol(cg), phase);
        }
        assert_eq!(
            protocol_momentum_phase_to_cg(ScrollPhase::Cancelled),
            kCGMomentumScrollPhaseNone
        );
        assert_eq!(
            protocol_momentum_phase_to_cg(ScrollPhase::MayBegin),
            kCGMomentumScrollPhaseNone
        );
    }

    #[test]
    fn secure_event_input_query_succeeds() {
        let _active = is_secure_event_input_enabled();
    }

    #[test]
    fn normalized_mapping_pins_to_secondary_virtual_display_origin() {
        let vd = validate_display_bounds(3440.0, 0.0, 1080.0, 810.0)
            .expect("secondary virtual display bounds must be valid");
        assert_eq!(map_normalized_point_in_bounds(vd, 0.0, 0.0), (3440.0, 0.0));
        assert_eq!(
            map_normalized_point_in_bounds(vd, 1.0, 1.0),
            (4519.0, 809.0)
        );
        assert_eq!(
            map_normalized_point_in_bounds(vd, -0.5, 2.0),
            (3440.0, 809.0)
        );

        let left_vd = validate_display_bounds(-1080.0, -200.0, 1080.0, 810.0)
            .expect("negative-origin virtual display bounds must be valid");
        assert_eq!(
            map_normalized_point_in_bounds(left_vd, 0.0, 0.0),
            (-1080.0, -200.0)
        );
        assert_eq!(
            map_normalized_point_in_bounds(left_vd, 1.0, 1.0),
            (-1.0, 609.0)
        );

        // Cursor on physical desktop `(500, 400)` re-centers onto virtual display.
        assert_eq!(
            recenter_cursor_if_outside(vd, 500.0, 400.0),
            (3980.0, 405.0)
        );
        // Cursor already inside virtual display stays put.
        assert_eq!(
            recenter_cursor_if_outside(vd, 3500.0, 100.0),
            (3500.0, 100.0)
        );

        // Non-finite or non-positive bounds are rejected.
        assert!(validate_display_bounds(f64::NAN, 0.0, 1080.0, 810.0).is_none());
        assert!(validate_display_bounds(0.0, f64::INFINITY, 1080.0, 810.0).is_none());
        assert!(validate_display_bounds(0.0, 0.0, 0.0, 810.0).is_none());
        assert!(validate_display_bounds(0.0, 0.0, 1080.0, -5.0).is_none());
    }

    #[test]
    fn virtual_display_bounds_gate_blocks_mouse_abs_until_published_and_tracks_reconfigure() {
        let physical = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 3440.0,
            height: 1440.0,
        };
        let mut state = DisplayBoundsState::new(physical);
        // Physical display mode allows immediate mapping against desktop bounds.
        assert_eq!(state.resolve_mouse_abs_point(0, 0), Some((0.0, 0.0)));

        // Virtual display mode refuses MouseAbs until valid explicit bounds are published.
        state.set_require_explicit_bounds(true);
        assert_eq!(state.active_bounds(), None);
        assert_eq!(state.resolve_mouse_abs_point(0, 0), None);
        assert_eq!(state.resolve_mouse_abs_point(32_768, 32_768), None);

        // Initial virtual display bounds `(3440, 0, 1080, 810)`.
        let initial = state
            .set_bounds(3440.0, 0.0, 1080.0, 810.0)
            .expect("initial virtual display bounds must be valid");
        assert_eq!(state.active_bounds(), Some(initial));
        assert_eq!(state.resolve_mouse_abs_point(0, 0), Some((3440.0, 0.0)));
        assert_eq!(
            state.resolve_mouse_abs_point(65_535, 65_535),
            Some((4519.0, 809.0))
        );

        // Reconfigure / move virtual display to `(1920, -200, 1366, 1024)`.
        let moved = state
            .set_bounds(1920.0, -200.0, 1366.0, 1024.0)
            .expect("reconfigured virtual display bounds must be valid");
        assert_eq!(state.active_bounds(), Some(moved));
        assert_eq!(state.resolve_mouse_abs_point(0, 0), Some((1920.0, -200.0)));
        assert_eq!(
            state.resolve_mouse_abs_point(65_535, 65_535),
            Some((3285.0, 823.0))
        );
        assert_eq!(
            recenter_cursor_if_outside(moved, 4000.0, 400.0),
            (2603.0, 312.0)
        );

        // Invalidating during recreate blocks MouseAbs again until new geometry arrives.
        state.invalidate();
        assert_eq!(state.active_bounds(), None);
        assert_eq!(state.resolve_mouse_abs_point(0, 0), None);
    }

    static TEST_VD_BOUNDS_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn mouse_button_rejected_while_awaiting_explicit_bounds() {
        let physical = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 3440.0,
            height: 1440.0,
        };
        let mut state = DisplayBoundsState::new(physical);
        assert_eq!(
            check_pointer_bounds_state(&state, InputKind::MouseButton).unwrap(),
            physical
        );

        state.set_require_explicit_bounds(true);
        for kind in [
            InputKind::MouseAbs,
            InputKind::MouseAccum,
            InputKind::MouseButton,
        ] {
            let err = check_pointer_bounds_state(&state, kind)
                .expect_err("pointer injection must be rejected while awaiting explicit bounds");
            assert!(
                matches!(err, PlatformError::Unavailable(_)),
                "unexpected error for {kind:?}: {err:?}"
            );
        }

        let vd = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let valid = state.set_bounds(vd.x, vd.y, vd.width, vd.height).unwrap();
        assert_eq!(
            check_pointer_bounds_state(&state, InputKind::MouseButton).unwrap(),
            valid
        );

        state.invalidate();
        assert!(matches!(
            check_pointer_bounds_state(&state, InputKind::MouseButton),
            Err(PlatformError::Unavailable(_))
        ));
    }

    #[test]
    fn virtual_display_bounds_guard_clears_global_state_on_drop() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };

        {
            let guard = VirtualDisplayBoundsGuard::awaiting();
            assert_ne!(guard.token, 0);
            assert_eq!(
                *VIRTUAL_DISPLAY_BOUNDS
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                PublishedVirtualDisplayBounds::Awaiting(guard.token)
            );
            guard.publish(vd);
            assert_eq!(
                *VIRTUAL_DISPLAY_BOUNDS
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                PublishedVirtualDisplayBounds::Ready(guard.token, vd)
            );
        }

        assert_eq!(
            *VIRTUAL_DISPLAY_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            PublishedVirtualDisplayBounds::Inactive
        );
    }

    #[test]
    fn dropping_older_virtual_display_bounds_guard_preserves_newer_owner() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd1 = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let vd2 = DisplayBounds {
            x: 1920.0,
            y: -200.0,
            width: 1366.0,
            height: 1024.0,
        };

        let guard1 = VirtualDisplayBoundsGuard::awaiting();
        guard1.publish(vd1);
        let guard2 = VirtualDisplayBoundsGuard::awaiting();
        assert_ne!(guard1.token, guard2.token);
        assert_eq!(
            *VIRTUAL_DISPLAY_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            PublishedVirtualDisplayBounds::Awaiting(guard2.token)
        );

        // Stale owner cannot overwrite or clear the newer owner's state.
        guard1.publish(vd1);
        guard2.publish(vd2);
        guard1.set_awaiting();
        assert_eq!(
            *VIRTUAL_DISPLAY_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            PublishedVirtualDisplayBounds::Ready(guard2.token, vd2)
        );
        drop(guard1);
        assert_eq!(
            *VIRTUAL_DISPLAY_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            PublishedVirtualDisplayBounds::Ready(guard2.token, vd2)
        );

        drop(guard2);
        assert_eq!(
            *VIRTUAL_DISPLAY_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            PublishedVirtualDisplayBounds::Inactive
        );
    }

    fn test_injector() -> MacInputInjector {
        let physical = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 3440.0,
            height: 1440.0,
        };
        let mut physical_rects = PhysicalRectList::new();
        physical_rects.push(physical);
        MacInputInjector {
            source: ptr::null_mut(),
            policy: ModifierPolicy::Physical,
            cursor: CGPoint { x: 0.0, y: 0.0 },
            bounds_state: DisplayBoundsState::new(physical),
            physical_rects,
            explicit_physical_bounds: None,
            explicit_bounds_matched_physical: false,
            last_online_physical_rects: None,
            last_online_excluded_rects: None,
            retired_physical_rects: PhysicalRectList::new(),
            seen_vd_bounds_gen: 0,
            seen_physical_vd_gen: VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire),
            seen_excluded_ids_gen: EXCLUDED_DISPLAY_IDS_GEN.load(Ordering::Acquire),
            needs_vd_resync: false,
            has_seen_published_vd: false,
            explicit_bounds_pinned: false,
            bound_vd_owner: BoundVdOwner::Unbound,
            modifier_state: MacModifierFlagsState::new(),
            buttons_down: 0,
            mouse_acc: MouseAccumulator::new(),
            click_state: MouseClickStateTracker::default(),
            epoch: Instant::now(),
            skip_os_post_for_test: true,
            test_button_events: Vec::new(),
        }
    }

    #[test]
    fn dropping_virtual_display_bounds_guard_preserves_explicit_requirement() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd);

        let mut pinned = test_injector();
        pinned.set_require_explicit_display_bounds(true);
        pinned.sync_published_virtual_display_bounds();
        assert_eq!(pinned.bounds_state.active_bounds(), Some(vd));

        // Physical-display (unpinned) injector MUST NOT adopt virtual display bounds (R39 H5).
        let mut unpinned = test_injector();
        let initial_desktop = unpinned.bounds_state.active_bounds();
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), initial_desktop);

        drop(guard);

        let abs_ev = InputEvent {
            seq: 1,
            ts_us: 0,
            kind: InputKind::MouseAbs,
            flags: 0,
            code: 0,
            val_a: 32_768,
            val_b: 32_768,
            epoch: 0,
        };
        let btn_ev = InputEvent {
            seq: 2,
            ts_us: 0,
            kind: InputKind::MouseButton,
            flags: 0,
            code: 0,
            val_a: 1,
            val_b: 0,
            epoch: 0,
        };
        assert!(matches!(
            pinned.inject(&abs_ev),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            pinned.inject(&btn_ev),
            Err(PlatformError::Unavailable(_))
        ));
        assert_eq!(pinned.bounds_state.active_bounds(), None);
        assert!(pinned.bounds_state.require_explicit_bounds);

        // Unpinned physical injector remains unaffected on physical desktop bounds.
        unpinned.sync_published_virtual_display_bounds();
        assert!(!unpinned.bounds_state.require_explicit_bounds);
        assert_eq!(unpinned.bounds_state.active_bounds(), initial_desktop);
    }

    #[test]
    fn invalidate_display_bounds_resets_cached_gen_for_unchanged_published_bounds() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd);

        let mut injector = test_injector();
        injector.set_require_explicit_display_bounds(true);
        injector.sync_published_virtual_display_bounds();
        assert_eq!(injector.bounds_state.active_bounds(), Some(vd));
        let gen_before = injector.seen_vd_bounds_gen;
        assert_ne!(gen_before, 0);

        injector.invalidate_display_bounds();
        assert_eq!(injector.seen_vd_bounds_gen, gen_before);
        assert!(injector.needs_vd_resync);
        assert_eq!(injector.bounds_state.active_bounds(), None);

        // Unchanged global generation must still rebind immediately after recovery invalidation.
        assert_eq!(
            VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire),
            gen_before
        );
        injector.sync_published_virtual_display_bounds();
        assert_eq!(injector.seen_vd_bounds_gen, gen_before);
        assert!(!injector.needs_vd_resync);
        assert_eq!(injector.bounds_state.active_bounds(), Some(vd));

        drop(guard);
        injector.sync_published_virtual_display_bounds();
        assert_eq!(injector.bounds_state.active_bounds(), None);
    }

    #[test]
    fn recovery_set_display_bounds_does_not_suppress_guard_drop_invalidation() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd);

        let mut injector = test_injector();
        injector.set_require_explicit_display_bounds(true);
        injector.sync_published_virtual_display_bounds();
        assert_eq!(injector.bounds_state.active_bounds(), Some(vd));

        // Simulate recovery rebind: invalidate, then re-apply explicit virtual display bounds.
        injector.invalidate_display_bounds();
        injector.set_display_bounds(3440.0, 0.0, 1920.0, 1080.0);
        assert_eq!(injector.bounds_state.active_bounds(), Some(vd));
        assert!(!injector.needs_vd_resync);

        // Dropping the guard before the next pointer event must still invalidate retired bounds.
        drop(guard);

        let abs_ev = InputEvent {
            seq: 1,
            ts_us: 0,
            kind: InputKind::MouseAbs,
            flags: 0,
            code: 0,
            val_a: 32_768,
            val_b: 32_768,
            epoch: 0,
        };
        let btn_press = InputEvent {
            seq: 2,
            ts_us: 0,
            kind: InputKind::MouseButton,
            flags: 0,
            code: 0,
            val_a: 1,
            val_b: 0,
            epoch: 0,
        };
        assert!(matches!(
            injector.inject(&abs_ev),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            injector.inject(&btn_press),
            Err(PlatformError::Unavailable(_))
        ));
        assert_eq!(injector.bounds_state.active_bounds(), None);
        assert!(injector.bounds_state.require_explicit_bounds);
    }

    #[test]
    fn guard_drop_blocks_mouse_press_but_allows_release_all_and_explicit_button_up() {
        use plugged_in_protocol::ReceiverKeyState;

        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd);

        let mut injector = test_injector();
        injector.set_require_explicit_display_bounds(true);
        injector.sync_published_virtual_display_bounds();
        let vd_cursor = CGPoint {
            x: 4000.0,
            y: 500.0,
        };
        injector.cursor = vd_cursor;

        let btn_press = InputEvent {
            seq: 1,
            ts_us: 0,
            kind: InputKind::MouseButton,
            flags: 0,
            code: 0,
            val_a: 1,
            val_b: 0,
            epoch: 0,
        };
        let btn_release = InputEvent {
            seq: 2,
            ts_us: 0,
            kind: InputKind::MouseButton,
            flags: 0,
            code: 0,
            val_a: 0,
            val_b: 0,
            epoch: 0,
        };
        let mut key_state = ReceiverKeyState::new();
        assert!(key_state.on_button(0, true, 0).is_some());
        injector.inject(&btn_press).expect("press on live vd");
        assert_eq!(injector.buttons_down, 1);

        // Tear down virtual display while button 0 is held.
        drop(guard);

        assert!(matches!(
            injector.inject(&btn_press),
            Err(PlatformError::Unavailable(_))
        ));
        assert_eq!(injector.bounds_state.active_bounds(), None);
        assert_eq!(injector.buttons_down, 1);
        assert_eq!(injector.test_button_events.len(), 1);

        // `release_all` must succeed and release at the last virtual display cursor position.
        injector
            .release_all(&mut key_state)
            .expect("release_all must succeed after display teardown");
        assert_eq!(injector.buttons_down, 0);
        assert_eq!(key_state.pressed_buttons(), 0);
        assert_eq!(key_state.dirty_release_buttons(), 0);
        let (_, down, pos) = injector.test_button_events[1];
        assert!(!down);
        assert_eq!((pos.x, pos.y), (vd_cursor.x, vd_cursor.y));

        // Explicit button release must also succeed while invalidated and clear `buttons_down`.
        injector.buttons_down = 1;
        injector
            .inject(&btn_release)
            .expect("explicit button release must succeed after display teardown");
        assert_eq!(injector.buttons_down, 0);
        let (_, down, pos) = injector.test_button_events[2];
        assert!(!down);
        assert_eq!((pos.x, pos.y), (vd_cursor.x, vd_cursor.y));
    }

    #[test]
    fn set_display_bounds_rejects_stale_cached_bounds_after_guard_drop() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd);
        let cached = vd;

        let mut injector = test_injector();
        injector.set_require_explicit_display_bounds(true);
        injector.sync_published_virtual_display_bounds();
        assert_eq!(injector.bounds_state.active_bounds(), Some(vd));

        // Guard drops between reading cached bounds and calling `set_display_bounds`.
        drop(guard);
        let inactive_gen = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);
        assert!(inactive_gen > 0);

        injector.set_display_bounds(cached.x, cached.y, cached.width, cached.height);
        assert_eq!(injector.bounds_state.active_bounds(), None);
        assert_eq!(injector.seen_vd_bounds_gen, inactive_gen);
        assert!(!injector.needs_vd_resync);
        assert!(!injector.has_seen_published_vd);

        let abs_ev = InputEvent {
            seq: 1,
            ts_us: 0,
            kind: InputKind::MouseAbs,
            flags: 0,
            code: 0,
            val_a: 32_768,
            val_b: 32_768,
            epoch: 0,
        };
        let btn_press = InputEvent {
            seq: 2,
            ts_us: 0,
            kind: InputKind::MouseButton,
            flags: 0,
            code: 0,
            val_a: 1,
            val_b: 0,
            epoch: 0,
        };
        assert!(matches!(
            injector.inject(&abs_ev),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            injector.inject(&btn_press),
            Err(PlatformError::Unavailable(_))
        ));
    }

    #[test]
    fn set_display_bounds_does_not_overwrite_newer_ready_publication() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd_a = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let vd_b = DisplayBounds {
            x: 1920.0,
            y: -200.0,
            width: 1366.0,
            height: 1024.0,
        };

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd_a);
        let gen_a = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);

        let mut pinned_holding_a = test_injector();
        pinned_holding_a.set_require_explicit_display_bounds(true);
        pinned_holding_a.sync_published_virtual_display_bounds();
        pinned_holding_a.cursor = CGPoint {
            x: 4000.0,
            y: 500.0,
        };
        assert_eq!(pinned_holding_a.bounds_state.active_bounds(), Some(vd_a));

        let mut fresh_pinned = test_injector();
        fresh_pinned.set_require_explicit_display_bounds(true);

        let mut physical_unpinned = test_injector();
        let initial_physical = physical_unpinned.bounds_state.active_bounds();

        // Advance live publication from A to B before stale cached A arrives.
        guard.publish(vd_b);
        let gen_b = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);
        assert!(gen_b > gen_a);

        // Pinned injector already holding A immediately adopts B and recenters cursor.
        pinned_holding_a.set_display_bounds(vd_a.x, vd_a.y, vd_a.width, vd_a.height);
        assert_eq!(pinned_holding_a.bounds_state.active_bounds(), Some(vd_b));
        assert_eq!(pinned_holding_a.seen_vd_bounds_gen, gen_b);
        assert!(!pinned_holding_a.needs_vd_resync);
        assert!(pinned_holding_a.has_seen_published_vd);
        assert_eq!(
            (pinned_holding_a.cursor.x, pinned_holding_a.cursor.y),
            (2603.0, 312.0)
        );
        assert_eq!(
            pinned_holding_a.bounds_state.resolve_mouse_abs_point(0, 0),
            Some((1920.0, -200.0))
        );
        assert_eq!(
            pinned_holding_a
                .bounds_state
                .resolve_mouse_abs_point(65_535, 65_535),
            Some((3285.0, 823.0))
        );
        pinned_holding_a.sync_published_virtual_display_bounds();
        assert_eq!(pinned_holding_a.bounds_state.active_bounds(), Some(vd_b));
        assert_eq!(
            pinned_holding_a.bounds_state.resolve_mouse_abs_point(0, 0),
            Some((1920.0, -200.0))
        );

        // Fresh pinned injector also refuses stale A and adopts B directly.
        fresh_pinned.set_display_bounds(vd_a.x, vd_a.y, vd_a.width, vd_a.height);
        assert_eq!(fresh_pinned.bounds_state.active_bounds(), Some(vd_b));
        assert_eq!(fresh_pinned.seen_vd_bounds_gen, gen_b);
        assert!(!fresh_pinned.needs_vd_resync);
        assert!(fresh_pinned.has_seen_published_vd);
        fresh_pinned.sync_published_virtual_display_bounds();
        assert_eq!(fresh_pinned.bounds_state.active_bounds(), Some(vd_b));

        // Physical (unpinned) injector stays on physical desktop throughout A and B (R39 H5).
        physical_unpinned.sync_published_virtual_display_bounds();
        assert_eq!(
            physical_unpinned.bounds_state.active_bounds(),
            initial_physical
        );
        physical_unpinned.set_display_bounds(vd_a.x, vd_a.y, vd_a.width, vd_a.height);
        physical_unpinned.set_display_bounds(vd_b.x, vd_b.y, vd_b.width, vd_b.height);
        assert_eq!(
            physical_unpinned.bounds_state.active_bounds(),
            initial_physical
        );
        assert_eq!(physical_unpinned.seen_vd_bounds_gen, 0);
        assert!(!physical_unpinned.has_seen_published_vd);

        // Unpinning a previously pinned virtual injector cleanly resets it back to desktop bounds.
        fresh_pinned.set_require_explicit_display_bounds(false);
        assert_eq!(
            fresh_pinned.bounds_state.active_bounds(),
            Some(main_display_bounds())
        );
        assert!(!fresh_pinned.has_seen_published_vd);

        // Dropping the guard still invalidates pinned injectors.
        drop(guard);
        pinned_holding_a.sync_published_virtual_display_bounds();
        assert_eq!(pinned_holding_a.bounds_state.active_bounds(), None);
        assert!(pinned_holding_a.bounds_state.require_explicit_bounds);
    }

    #[test]
    fn set_display_bounds_invalid_args_do_not_mark_ready_gen_seen() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd_a = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let vd_b = DisplayBounds {
            x: 1920.0,
            y: -200.0,
            width: 1366.0,
            height: 1024.0,
        };

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd_a);
        let gen_a = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);

        let mut pinned_holding_a = test_injector();
        pinned_holding_a.set_require_explicit_display_bounds(true);
        pinned_holding_a.sync_published_virtual_display_bounds();

        let mut fresh_pinned = test_injector();
        fresh_pinned.set_require_explicit_display_bounds(true);

        guard.publish(vd_b);
        let gen_b = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);
        assert!(gen_b > gen_a);

        for (x, y, w, h) in [
            (f64::NAN, 0.0, 1920.0, 1080.0),
            (0.0, f64::INFINITY, 1920.0, 1080.0),
            (10.0, 20.0, 0.0, 1080.0),
            (10.0, 20.0, 1920.0, -5.0),
        ] {
            fresh_pinned.set_display_bounds(x, y, w, h);
            assert_eq!(fresh_pinned.bounds_state.active_bounds(), None);
            assert_eq!(fresh_pinned.seen_vd_bounds_gen, 0);
            assert!(!fresh_pinned.has_seen_published_vd);

            pinned_holding_a.set_display_bounds(x, y, w, h);
            assert_eq!(pinned_holding_a.bounds_state.active_bounds(), Some(vd_a));
            assert_eq!(pinned_holding_a.seen_vd_bounds_gen, gen_a);
        }

        // Next sync must still observe B's generation on both pinned injectors.
        fresh_pinned.sync_published_virtual_display_bounds();
        pinned_holding_a.sync_published_virtual_display_bounds();
        for injector in [&fresh_pinned, &pinned_holding_a] {
            assert_eq!(injector.bounds_state.active_bounds(), Some(vd_b));
            assert_eq!(injector.seen_vd_bounds_gen, gen_b);
            assert!(!injector.needs_vd_resync);
        }
    }

    #[test]
    fn unpinned_set_display_bounds_rejects_repeated_stale_bounds_after_desktop_resync() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let desktop = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, desktop, false)], desktop));
        let vd_a = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let vd_b = DisplayBounds {
            x: 1920.0,
            y: -200.0,
            width: 1366.0,
            height: 1024.0,
        };
        let physical_update = DisplayBounds {
            x: 100.0,
            y: 100.0,
            width: 640.0,
            height: 480.0,
        };
        assert_ne!(vd_a, desktop);
        assert_ne!(vd_b, desktop);
        assert_ne!(physical_update, desktop);

        // Part 1: Ready(A) -> drop -> unpinned physical injector never adopts A and rejects stale A.
        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd_a);
        let gen_a = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);

        let mut unpinned = test_injector();
        let unpinned_initial = unpinned.bounds_state.active_bounds();
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        assert!(!unpinned.has_seen_published_vd);

        // Live virtual bounds are ignored on unpinned physical injectors (R39 H5).
        unpinned.set_display_bounds(vd_a.x, vd_a.y, vd_a.width, vd_a.height);
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        drop(guard);
        let inactive_gen = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);
        assert!(inactive_gen > gen_a);
        assert!(
            RETIRED_VD_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&bounds_bits_key(vd_a))
        );

        // Repeated stale updates must not overwrite physical desktop bounds.
        for _ in 0..2 {
            unpinned.set_display_bounds(vd_a.x, vd_a.y, vd_a.width, vd_a.height);
            assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
            assert!(!unpinned.needs_vd_resync);
        }

        // Part 2: Ready(A) -> Ready(B) -> drop -> rejects both A and B, accepts physical P.
        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd_a);
        let mut multi = test_injector();
        let multi_initial = multi.bounds_state.active_bounds();
        multi.sync_published_virtual_display_bounds();
        assert_eq!(multi.bounds_state.active_bounds(), multi_initial);

        guard.publish(vd_b);
        multi.sync_published_virtual_display_bounds();
        assert_eq!(multi.bounds_state.active_bounds(), multi_initial);

        drop(guard);
        let inactive_gen2 = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);
        {
            let retired = RETIRED_VD_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(retired.contains(&bounds_bits_key(vd_a)));
            assert!(retired.contains(&bounds_bits_key(vd_b)));
        }

        let mut never_synced = test_injector();
        let never_synced_initial = never_synced.bounds_state.active_bounds();

        for stale in [vd_a, vd_b, vd_a, vd_b] {
            multi.set_display_bounds(stale.x, stale.y, stale.width, stale.height);
            assert_eq!(multi.bounds_state.active_bounds(), multi_initial);
            assert!(!multi.needs_vd_resync);
        }

        // A fresh unpinned injector also rejects retired B.
        never_synced.set_display_bounds(vd_b.x, vd_b.y, vd_b.width, vd_b.height);
        assert_eq!(
            never_synced.bounds_state.active_bounds(),
            never_synced_initial
        );
        assert!(!never_synced.needs_vd_resync);

        // Genuine physical display resize with distinct bounds is still accepted.
        multi.set_display_bounds(
            physical_update.x,
            physical_update.y,
            physical_update.width,
            physical_update.height,
        );
        assert_eq!(multi.bounds_state.active_bounds(), Some(physical_update));
        assert!(!multi.needs_vd_resync);

        // Stale A and B still cannot clobber the accepted physical resize.
        for stale in [vd_a, vd_b] {
            multi.set_display_bounds(stale.x, stale.y, stale.width, stale.height);
            assert_eq!(multi.bounds_state.active_bounds(), Some(physical_update));
        }

        // Fresh injector also accepts the distinct physical display update.
        never_synced.set_display_bounds(
            physical_update.x,
            physical_update.y,
            physical_update.width,
            physical_update.height,
        );
        assert_eq!(
            never_synced.bounds_state.active_bounds(),
            Some(physical_update)
        );

        // Starting a new virtual display preserves retired bounds across `awaiting()` and
        // never redirects the unpinned physical injector.
        let guard = VirtualDisplayBoundsGuard::awaiting();
        {
            let retired = RETIRED_VD_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(retired.contains(&bounds_bits_key(vd_a)));
            assert!(retired.contains(&bounds_bits_key(vd_b)));
        }
        guard.publish(vd_a);
        let gen_new = VIRTUAL_DISPLAY_BOUNDS_GEN.load(Ordering::Acquire);
        assert!(gen_new > inactive_gen2);
        {
            let retired = RETIRED_VD_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(!retired.contains(&bounds_bits_key(vd_a)));
            assert!(retired.contains(&bounds_bits_key(vd_b)));
        }
        multi.set_display_bounds(vd_a.x, vd_a.y, vd_a.width, vd_a.height);
        assert_eq!(multi.bounds_state.active_bounds(), Some(physical_update));
        assert!(!multi.has_seen_published_vd);

        drop(guard);
        clear_virtual_display_bounds();
    }

    #[test]
    fn unpinned_rejects_retired_vd_bounds_beyond_four_distinct_publications() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let desktop = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, desktop, false)], desktop));
        let vds = [
            DisplayBounds {
                x: 3440.0,
                y: 0.0,
                width: 1280.0,
                height: 720.0,
            },
            DisplayBounds {
                x: 3440.0,
                y: 0.0,
                width: 1440.0,
                height: 900.0,
            },
            DisplayBounds {
                x: 3440.0,
                y: 0.0,
                width: 1600.0,
                height: 1000.0,
            },
            DisplayBounds {
                x: 3440.0,
                y: 0.0,
                width: 1920.0,
                height: 1080.0,
            },
            DisplayBounds {
                x: 3440.0,
                y: 0.0,
                width: 2048.0,
                height: 1152.0,
            },
        ];
        for vd in vds {
            assert_ne!(vd, desktop);
        }

        let mut unpinned = test_injector();
        let unpinned_initial = unpinned.bounds_state.active_bounds();
        let guard = VirtualDisplayBoundsGuard::awaiting();
        for vd in vds {
            guard.publish(vd);
            unpinned.sync_published_virtual_display_bounds();
            assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        }
        drop(guard);
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        let mut fresh = test_injector();
        let fresh_initial = fresh.bounds_state.active_bounds();

        // Astra Probe #1: replaying earliest A (evicted by the old 4-slot ring) stays rejected.
        for vd in vds {
            unpinned.set_display_bounds(vd.x, vd.y, vd.width, vd.height);
            assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
            assert!(!unpinned.needs_vd_resync);

            fresh.set_display_bounds(vd.x, vd.y, vd.width, vd.height);
            assert_eq!(fresh.bounds_state.active_bounds(), fresh_initial);
            assert!(!fresh.needs_vd_resync);
        }
    }

    #[test]
    fn unpinned_rejects_missed_intermediate_vd_bound_after_retirement() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let desktop = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, desktop, false)], desktop));
        let vd_a = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1280.0,
            height: 720.0,
        };
        let vd_b = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1512.0,
            height: 982.0,
        };
        let vd_c = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        for vd in [vd_a, vd_b, vd_c] {
            assert_ne!(vd, desktop);
        }

        // Astra Probe #2: A -> B -> C where injector misses B, then drop, then replay B.
        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd_a);
        let mut unpinned = test_injector();
        let unpinned_initial = unpinned.bounds_state.active_bounds();
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        guard.publish(vd_b);
        guard.publish(vd_c);
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        drop(guard);
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        unpinned.set_display_bounds(vd_b.x, vd_b.y, vd_b.width, vd_b.height);
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        assert!(!unpinned.needs_vd_resync);

        let mut fresh = test_injector();
        let fresh_initial = fresh.bounds_state.active_bounds();
        fresh.set_display_bounds(vd_b.x, vd_b.y, vd_b.width, vd_b.height);
        assert_eq!(fresh.bounds_state.active_bounds(), fresh_initial);
        assert!(!fresh.needs_vd_resync);
    }

    #[test]
    fn unpinned_rejects_missed_vd_bound_after_set_awaiting_and_drop() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let desktop = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, desktop, false)], desktop));
        let vd_a = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1280.0,
            height: 720.0,
        };
        let vd_b = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1728.0,
            height: 1117.0,
        };
        assert_ne!(vd_a, desktop);
        assert_ne!(vd_b, desktop);

        // Astra Probe #3: injector misses B before `set_awaiting()` and guard drop, then replays B.
        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd_a);
        let mut unpinned = test_injector();
        let unpinned_initial = unpinned.bounds_state.active_bounds();
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        guard.publish(vd_b);
        guard.set_awaiting();
        drop(guard);

        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        for stale in [vd_a, vd_b] {
            unpinned.set_display_bounds(stale.x, stale.y, stale.width, stale.height);
            assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
            assert!(!unpinned.needs_vd_resync);
        }

        let mut fresh = test_injector();
        let fresh_initial = fresh.bounds_state.active_bounds();
        fresh.set_display_bounds(vd_b.x, vd_b.y, vd_b.width, vd_b.height);
        assert_eq!(fresh.bounds_state.active_bounds(), fresh_initial);
        assert!(!fresh.needs_vd_resync);
    }

    #[test]
    fn unpinned_rejects_retired_vd_bound_after_repeated_clear_virtual_display_bounds() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let desktop = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, desktop, false)], desktop));
        let vd_a = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let physical_p = DisplayBounds {
            x: 120.0,
            y: 80.0,
            width: 640.0,
            height: 480.0,
        };
        assert_ne!(vd_a, desktop);
        assert_ne!(physical_p, desktop);

        // Astra Probe #4: repeated `clear_virtual_display_bounds()` after desktop resync.
        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd_a);
        let mut unpinned = test_injector();
        let unpinned_initial = unpinned.bounds_state.active_bounds();
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        drop(guard);
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        clear_virtual_display_bounds();
        clear_virtual_display_bounds();

        unpinned.set_display_bounds(vd_a.x, vd_a.y, vd_a.width, vd_a.height);
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        assert!(!unpinned.needs_vd_resync);

        let mut fresh = test_injector();
        let fresh_initial = fresh.bounds_state.active_bounds();
        fresh.set_display_bounds(vd_a.x, vd_a.y, vd_a.width, vd_a.height);
        assert_eq!(fresh.bounds_state.active_bounds(), fresh_initial);
        assert!(!fresh.needs_vd_resync);

        // Genuine distinct physical display update is still accepted.
        unpinned.set_display_bounds(
            physical_p.x,
            physical_p.y,
            physical_p.width,
            physical_p.height,
        );
        assert_eq!(unpinned.bounds_state.active_bounds(), Some(physical_p));
    }

    #[test]
    fn set_display_bounds_with_generation_enforces_exact_publication_identity() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let vd_a = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let vd_b = DisplayBounds {
            x: 1920.0,
            y: -200.0,
            width: 1366.0,
            height: 1024.0,
        };
        let physical_p = DisplayBounds {
            x: 120.0,
            y: 80.0,
            width: 640.0,
            height: 480.0,
        };

        let guard = VirtualDisplayBoundsGuard::awaiting();
        let gen_a = guard
            .publish_returning_gen(vd_a)
            .expect("valid Ready publication returns generation");
        assert_eq!(gen_a, virtual_display_bounds_generation());

        let mut pinned = test_injector();
        pinned.set_require_explicit_display_bounds(true);
        let mut unpinned = test_injector();
        let unpinned_initial = unpinned.bounds_state.active_bounds();
        unpinned.cursor = CGPoint { x: 10.0, y: 10.0 };

        // Exact matching generation applies on pinned virtual injector, while unpinned physical
        // injector strictly ignores `Some(pub_gen)` virtual publications (R39 H5).
        pinned.set_display_bounds_with_generation(
            vd_a.x,
            vd_a.y,
            vd_a.width,
            vd_a.height,
            Some(gen_a),
        );
        unpinned.set_display_bounds_with_generation(
            vd_a.x,
            vd_a.y,
            vd_a.width,
            vd_a.height,
            Some(gen_a),
        );
        assert_eq!(pinned.bounds_state.active_bounds(), Some(vd_a));
        assert_eq!(pinned.seen_vd_bounds_gen, gen_a);
        assert!(pinned.has_seen_published_vd);
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        assert_eq!(unpinned.seen_vd_bounds_gen, 0);
        assert!(!unpinned.has_seen_published_vd);
        assert_eq!((unpinned.cursor.x, unpinned.cursor.y), (10.0, 10.0));

        // Invalid args with a newer generation must not advance `seen_vd_bounds_gen`.
        let gen_b = guard
            .publish_returning_gen(vd_b)
            .expect("valid Ready B returns generation");
        assert!(gen_b > gen_a);
        pinned.set_display_bounds_with_generation(f64::NAN, 0.0, 1920.0, 1080.0, Some(gen_b));
        assert_eq!(pinned.seen_vd_bounds_gen, gen_a);
        assert_eq!(pinned.bounds_state.active_bounds(), Some(vd_a));

        // Stale gen_a causes pinned to adopt authoritative B; unpinned ignores virtual gen_a/gen_b.
        pinned.set_display_bounds_with_generation(
            vd_a.x,
            vd_a.y,
            vd_a.width,
            vd_a.height,
            Some(gen_a),
        );
        assert_eq!(pinned.bounds_state.active_bounds(), Some(vd_b));
        assert_eq!(pinned.seen_vd_bounds_gen, gen_b);

        unpinned.set_display_bounds_with_generation(
            vd_b.x,
            vd_b.y,
            vd_b.width,
            vd_b.height,
            Some(gen_b),
        );
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        assert_eq!(unpinned.seen_vd_bounds_gen, 0);
        assert!(!unpinned.needs_vd_resync);

        // Republishing identical coordinates B advances generation; old gen_b is ignored on unpinned.
        let gen_b2 = guard
            .publish_returning_gen(vd_b)
            .expect("republishing Ready B returns newer generation");
        assert!(gen_b2 > gen_b);
        let mut fresh_unpinned = test_injector();
        let fresh_initial = fresh_unpinned.bounds_state.active_bounds();
        fresh_unpinned.set_display_bounds_with_generation(
            vd_b.x,
            vd_b.y,
            vd_b.width,
            vd_b.height,
            Some(gen_b),
        );
        assert_eq!(fresh_unpinned.bounds_state.active_bounds(), fresh_initial);
        assert!(!fresh_unpinned.needs_vd_resync);

        // Zero bounds invalidate regardless of generation.
        pinned.set_display_bounds_with_generation(0.0, 0.0, 0.0, 0.0, Some(gen_b2));
        assert_eq!(pinned.bounds_state.active_bounds(), None);
        assert!(pinned.needs_vd_resync);

        // While Awaiting, stale gen_b2 invalidates pinned; unpinned remains unaffected.
        guard.set_awaiting();
        pinned.set_display_bounds_with_generation(
            vd_b.x,
            vd_b.y,
            vd_b.width,
            vd_b.height,
            Some(gen_b2),
        );
        assert_eq!(pinned.bounds_state.active_bounds(), None);
        assert!(pinned.has_seen_published_vd);
        assert!(!pinned.needs_vd_resync);

        fresh_unpinned.set_display_bounds_with_generation(
            vd_b.x,
            vd_b.y,
            vd_b.width,
            vd_b.height,
            Some(gen_b2),
        );
        assert_eq!(fresh_unpinned.bounds_state.active_bounds(), fresh_initial);
        assert!(!fresh_unpinned.needs_vd_resync);

        // After drop + repeated clear, stale gen_b2 stays rejected on both pinned and unpinned.
        drop(guard);
        clear_virtual_display_bounds();
        clear_virtual_display_bounds();

        let inactive_gen = virtual_display_bounds_generation();
        pinned.set_display_bounds_with_generation(
            vd_b.x,
            vd_b.y,
            vd_b.width,
            vd_b.height,
            Some(gen_b2),
        );
        assert_eq!(pinned.bounds_state.active_bounds(), None);
        assert_eq!(pinned.seen_vd_bounds_gen, inactive_gen);
        assert!(!pinned.has_seen_published_vd);

        unpinned.set_display_bounds_with_generation(
            vd_b.x,
            vd_b.y,
            vd_b.width,
            vd_b.height,
            Some(gen_b2),
        );
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        assert!(!unpinned.needs_vd_resync);

        // Genuine physical update (`None` generation) is still accepted cleanly.
        unpinned.set_display_bounds_with_generation(
            physical_p.x,
            physical_p.y,
            physical_p.width,
            physical_p.height,
            None,
        );
        assert_eq!(unpinned.bounds_state.active_bounds(), Some(physical_p));

        // A stale guard returns None from `publish_returning_gen`.
        let g1 = VirtualDisplayBoundsGuard::awaiting();
        let g2 = VirtualDisplayBoundsGuard::awaiting();
        assert_eq!(g1.publish_returning_gen(vd_a), None);
        assert!(g2.publish_returning_gen(vd_a).is_some());
        assert_eq!(
            g2.publish_returning_gen(DisplayBounds {
                x: 0.0,
                y: 0.0,
                width: 0.0,
                height: 0.0,
            }),
            None
        );
        drop(g1);
        drop(g2);
        clear_virtual_display_bounds();
    }

    #[test]
    fn unpinned_rejects_retired_vd_bounds_after_1025_distinct_publications() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let desktop = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, desktop, false)], desktop));
        let first = DisplayBounds {
            x: 10_000.0,
            y: 0.0,
            width: 1280.0,
            height: 720.0,
        };

        let mut unpinned = test_injector();
        let unpinned_initial = unpinned.bounds_state.active_bounds();
        let guard = VirtualDisplayBoundsGuard::awaiting();
        for i in 0..1025usize {
            let vd = DisplayBounds {
                x: first.x + i as f64,
                y: first.y,
                width: first.width,
                height: first.height,
            };
            assert_ne!(vd, desktop);
            guard.publish(vd);
            unpinned.sync_published_virtual_display_bounds();
            assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        }

        drop(guard);
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        assert_eq!(
            RETIRED_VD_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            1025
        );
        assert!(
            RETIRED_VD_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&bounds_bits_key(first))
        );

        // Replaying the 1st retired geometry (including signed `-0.0` zero) stays rejected.
        unpinned.set_display_bounds(first.x, first.y, first.width, first.height);
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        assert!(!unpinned.needs_vd_resync);

        unpinned.set_display_bounds(first.x, -0.0, first.width, first.height);
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        assert!(!unpinned.needs_vd_resync);

        let mut fresh = test_injector();
        let fresh_initial = fresh.bounds_state.active_bounds();
        fresh.set_display_bounds(first.x, first.y, first.width, first.height);
        assert_eq!(fresh.bounds_state.active_bounds(), fresh_initial);
        assert!(!fresh.needs_vd_resync);
    }

    #[test]
    fn explicit_physical_bounds_with_none_generation_accepted_even_matching_retired_vd() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let desktop = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, desktop, false)], desktop));
        let vd = DisplayBounds {
            x: 2880.0,
            y: 0.0,
            width: 1280.0,
            height: 720.0,
        };
        let other_vd = DisplayBounds {
            x: 4200.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        assert_ne!(vd, desktop);
        assert_ne!(other_vd, vd);

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd);

        let mut unpinned = test_injector();
        let unpinned_initial = unpinned.bounds_state.active_bounds();
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        let mut pinned = test_injector();
        pinned.set_require_explicit_display_bounds(true);
        pinned.sync_published_virtual_display_bounds();
        assert_eq!(pinned.bounds_state.active_bounds(), Some(vd));

        drop(guard);
        let inactive_gen = virtual_display_bounds_generation();
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);

        // Legacy unstamped update matching the retired virtual display stays rejected.
        unpinned.set_display_bounds(vd.x, vd.y, vd.width, vd.height);
        assert_eq!(unpinned.bounds_state.active_bounds(), unpinned_initial);
        assert!(!unpinned.needs_vd_resync);

        // Explicit physical update (`None` generation) matching retired virtual bounds succeeds.
        unpinned.set_display_bounds_with_generation(vd.x, vd.y, vd.width, vd.height, None);
        assert_eq!(unpinned.bounds_state.active_bounds(), Some(vd));
        assert!(!unpinned.needs_vd_resync);
        assert!(!unpinned.has_seen_published_vd);

        // A fresh unpinned injector also rejects legacy replay and accepts explicit physical None.
        let mut fresh = test_injector();
        let fresh_initial = fresh.bounds_state.active_bounds();
        fresh.set_display_bounds(vd.x, vd.y, vd.width, vd.height);
        assert_eq!(fresh.bounds_state.active_bounds(), fresh_initial);
        fresh.set_display_bounds_with_generation(vd.x, vd.y, vd.width, vd.height, None);
        assert_eq!(fresh.bounds_state.active_bounds(), Some(vd));
        assert!(!fresh.has_seen_published_vd);

        // Pinned injectors still refuse `None` generation updates while inactive.
        pinned.set_display_bounds_with_generation(vd.x, vd.y, vd.width, vd.height, None);
        assert_eq!(pinned.bounds_state.active_bounds(), None);
        assert_eq!(pinned.seen_vd_bounds_gen, inactive_gen);
        assert!(!pinned.has_seen_published_vd);

        // While another virtual display is awaiting or ready, unpinned physical injector stays on
        // its physical display and never redirects onto the virtual display (R39 H5).
        let guard2 = VirtualDisplayBoundsGuard::awaiting();
        unpinned.set_display_bounds_with_generation(vd.x, vd.y, vd.width, vd.height, None);
        assert!(!unpinned.needs_vd_resync);
        assert_eq!(unpinned.bounds_state.active_bounds(), Some(vd));

        guard2.publish(other_vd);
        unpinned.sync_published_virtual_display_bounds();
        assert_eq!(unpinned.bounds_state.active_bounds(), Some(vd));
        unpinned.set_display_bounds_with_generation(vd.x, vd.y, vd.width, vd.height, None);
        assert_eq!(unpinned.bounds_state.active_bounds(), Some(vd));
        assert!(!unpinned.has_seen_published_vd);

        // Even explicit `None` matching `other_vd` stays physical (does not mark VD seen).
        fresh.set_display_bounds_with_generation(
            other_vd.x,
            other_vd.y,
            other_vd.width,
            other_vd.height,
            None,
        );
        assert_eq!(fresh.bounds_state.active_bounds(), Some(other_vd));
        assert!(!fresh.needs_vd_resync);
        assert!(!fresh.has_seen_published_vd);

        drop(guard2);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn cold_start_pinned_injector_rejects_physical_none_generation_at_gen_zero() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let saved_gen = {
            let mut guard = VIRTUAL_DISPLAY_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = PublishedVirtualDisplayBounds::Inactive;
            VIRTUAL_DISPLAY_BOUNDS_GEN.swap(0, Ordering::AcqRel)
        };
        assert_eq!(virtual_display_bounds_generation(), 0);

        let mut pinned = test_injector();
        pinned.set_require_explicit_display_bounds(true);
        pinned.invalidate_display_bounds();
        // Both legacy `set_display_bounds` and `set_display_bounds_with_generation(..., None)`
        // must reject physical geometry while pinned and Inactive at cold-start gen 0.
        pinned.set_display_bounds(0.0, 0.0, 1440.0, 900.0);
        assert_eq!(
            pinned.bounds_state.active_bounds(),
            None,
            "cold-start pinned injector must reject legacy set_display_bounds while Inactive at gen 0"
        );
        pinned.set_display_bounds_with_generation(0.0, 0.0, 1440.0, 900.0, None);
        assert_eq!(
            pinned.bounds_state.active_bounds(),
            None,
            "cold-start pinned injector must reject physical None-gen bounds while Inactive at gen 0"
        );
        let btn = InputEvent::new(1, 10, InputKind::MouseButton, 0, 1, 0);
        assert!(
            matches!(pinned.inject(&btn), Err(PlatformError::Unavailable(_))),
            "cold-start pinned injector must keep blocking MouseButton press after rejected physical bounds"
        );

        {
            let mut guard = VIRTUAL_DISPLAY_BOUNDS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = PublishedVirtualDisplayBounds::Inactive;
            VIRTUAL_DISPLAY_BOUNDS_GEN.store(saved_gen.saturating_add(1), Ordering::Release);
        }
    }

    #[test]
    fn unpin_after_virtual_display_detach_restores_desktop_bounds() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd);
        let mut inj = test_injector();
        inj.set_require_explicit_display_bounds(true);
        inj.sync_published_virtual_display_bounds();
        assert_eq!(inj.bounds_state.active_bounds(), Some(vd));
        drop(guard);
        inj.sync_published_virtual_display_bounds();
        assert_eq!(inj.bounds_state.active_bounds(), None);
        inj.set_require_explicit_display_bounds(false);
        assert_eq!(
            inj.bounds_state.active_bounds(),
            Some(main_display_bounds())
        );
    }

    #[test]
    fn repinning_same_generation_resyncs_live_virtual_display_bounds() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(vd);
        let mut inj = test_injector();
        inj.set_require_explicit_display_bounds(true);
        inj.sync_published_virtual_display_bounds();
        assert_eq!(inj.bounds_state.active_bounds(), Some(vd));
        inj.set_require_explicit_display_bounds(false);
        assert_eq!(
            inj.bounds_state.active_bounds(),
            Some(main_display_bounds())
        );
        inj.set_require_explicit_display_bounds(true);
        inj.sync_published_virtual_display_bounds();
        assert_eq!(inj.bounds_state.active_bounds(), Some(vd));
    }

    #[test]
    fn overlapping_virtual_display_owner_does_not_redirect_bound_injector() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        let vd = DisplayBounds {
            x: 3440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let guard = VirtualDisplayBoundsGuard::awaiting();
        let gen_a = guard.publish_returning_gen(vd);
        let mut inj = test_injector();
        inj.set_require_explicit_display_bounds(true);
        inj.set_display_bounds_with_generation(vd.x, vd.y, vd.width, vd.height, gen_a);
        assert_eq!(inj.bounds_state.active_bounds(), Some(vd));

        let other = VirtualDisplayBoundsGuard::awaiting();
        let vd2 = DisplayBounds { x: 5360.0, ..vd };
        other.publish(vd2);
        inj.sync_published_virtual_display_bounds();
        assert_ne!(inj.bounds_state.active_bounds(), Some(vd2));
        assert_eq!(inj.bounds_state.active_bounds(), None);

        drop(other);
        drop(guard);
        clear_virtual_display_bounds();
    }

    #[test]
    fn r41_h4_stale_generation_and_inactive_never_cross_virtual_display_sessions() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let vd_a = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let vd_b = DisplayBounds {
            x: 3840.0,
            y: 0.0,
            width: 1600.0,
            height: 900.0,
        };
        let vd_c = DisplayBounds {
            x: 5440.0,
            y: 0.0,
            width: 1280.0,
            height: 720.0,
        };

        // Part 1: A publishes (`gen_a`), B supersedes (`gen_b`), then A's fresh pinned injector
        // receives A's stale `Some(gen_a)`. Must bind to A and fail closed (never adopt B).
        let guard_a = VirtualDisplayBoundsGuard::awaiting();
        let gen_a = guard_a.publish_returning_gen(vd_a).expect("gen_a");
        let guard_b = VirtualDisplayBoundsGuard::awaiting();
        let _gen_b = guard_b.publish_returning_gen(vd_b).expect("gen_b");

        let mut fresh_a = test_injector();
        fresh_a.set_require_explicit_display_bounds(true);
        fresh_a.set_display_bounds_with_generation(
            vd_a.x,
            vd_a.y,
            vd_a.width,
            vd_a.height,
            Some(gen_a),
        );
        assert_eq!(
            fresh_a.bounds_state.active_bounds(),
            None,
            "R41 H4: fresh pinned injector receiving session A's stale gen must never adopt session B"
        );
        fresh_a.sync_published_virtual_display_bounds();
        assert_eq!(fresh_a.bounds_state.active_bounds(), None);

        drop(guard_b);
        drop(guard_a);

        // Part 2: Established binding on A must survive an intervening `Inactive` publication
        // and refuse to adopt a subsequent session C until explicitly unpinned.
        let guard_a2 = VirtualDisplayBoundsGuard::awaiting();
        let gen_a2 = guard_a2.publish_returning_gen(vd_a).expect("gen_a2");
        let mut bound_a = test_injector();
        bound_a.set_require_explicit_display_bounds(true);
        bound_a.set_display_bounds_with_generation(
            vd_a.x,
            vd_a.y,
            vd_a.width,
            vd_a.height,
            Some(gen_a2),
        );
        assert_eq!(bound_a.bounds_state.active_bounds(), Some(vd_a));

        drop(guard_a2);
        bound_a.sync_published_virtual_display_bounds();
        assert_eq!(bound_a.bounds_state.active_bounds(), None);

        let guard_c = VirtualDisplayBoundsGuard::awaiting();
        let _gen_c = guard_c.publish_returning_gen(vd_c).expect("gen_c");
        bound_a.sync_published_virtual_display_bounds();
        assert_eq!(
            bound_a.bounds_state.active_bounds(),
            None,
            "R41 H4: intervening Inactive must not clear owner binding and let A adopt C"
        );

        // Explicit unpin + repin is allowed to bind the new session C.
        bound_a.set_require_explicit_display_bounds(false);
        bound_a.set_require_explicit_display_bounds(true);
        bound_a.sync_published_virtual_display_bounds();
        assert_eq!(bound_a.bounds_state.active_bounds(), Some(vd_c));

        drop(guard_c);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r41_h5_unpin_excludes_adjacent_virtual_display_and_recenters_cursor() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
        let physical = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let virtual_disp = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((
            vec![(1, physical, false), (2, virtual_disp, true)],
            physical,
        ));

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.set_display_id(2);
        let gen_v = guard.publish_returning_gen(virtual_disp).expect("gen_v");

        // `main_display_bounds()` must exclude the adjacent virtual display (NOT 3840x1080 union).
        assert_eq!(main_display_bounds(), physical);

        let mut inj = test_injector();
        inj.set_require_explicit_display_bounds(true);
        inj.set_display_bounds_with_generation(
            virtual_disp.x,
            virtual_disp.y,
            virtual_disp.width,
            virtual_disp.height,
            Some(gen_v),
        );
        assert_eq!(inj.bounds_state.active_bounds(), Some(virtual_disp));

        // Move cursor onto the virtual display (`x ≈ 2879`), then unpin while virtual display is
        // still online.
        inj.cursor = CGPoint {
            x: 2879.0,
            y: 540.0,
        };
        inj.set_require_explicit_display_bounds(false);
        assert_eq!(
            inj.bounds_state.active_bounds(),
            Some(physical),
            "R41 H5: unpinning must restore physical-only desktop bounds, excluding adjacent virtual display"
        );
        assert!(
            inj.cursor.x < physical.width && inj.cursor.x >= physical.x,
            "R41 H5: cursor on virtual display must be recentered onto physical display (got {})",
            inj.cursor.x
        );
        let (px, _py) = inj
            .bounds_state
            .resolve_mouse_abs_point(49_151, 32_768)
            .expect("resolved physical point");
        assert!(
            px < physical.width,
            "R41 H5: 75% X pointer must land on physical display (< 1920), got {px}"
        );

        drop(guard);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r42_h3_awaiting_owner_binding_blocks_superseding_session_before_first_publication() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let vd_b = DisplayBounds {
            x: 3840.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };

        // Session A starts awaiting geometry, binding its pinned injector via `awaiting_gen`
        // before any valid bounds are published.
        let guard_a = VirtualDisplayBoundsGuard::awaiting();
        let awaiting_a = guard_a.awaiting_gen();

        // Session B supersedes A and publishes valid geometry BEFORE Session A's injector ever
        // receives its first valid publication or pointer event.
        let guard_b = VirtualDisplayBoundsGuard::awaiting();
        let _gen_b = guard_b.publish_returning_gen(vd_b).expect("gen_b");

        let mut inj_a = test_injector();
        inj_a.set_require_explicit_display_bounds(true);
        inj_a.set_display_bounds_with_generation(0.0, 0.0, 0.0, 0.0, Some(awaiting_a));

        // First pointer sync on Session A must fail closed and NEVER adopt Session B.
        inj_a.sync_published_virtual_display_bounds();
        assert_eq!(
            inj_a.bounds_state.active_bounds(),
            None,
            "R42 H3: Session A injector bound via awaiting_gen must never adopt superseding Session B"
        );
        let abs_ev = InputEvent::new(1, 100, InputKind::MouseAbs, 0, 32_768, 32_768);
        assert!(matches!(
            inj_a.inject(&abs_ev),
            Err(PlatformError::Unavailable(_))
        ));

        drop(guard_b);
        drop(guard_a);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r42_h4_virtual_display_between_two_physical_displays_excluded_for_cursor_and_input() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let phys_left = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let virtual_mid = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let phys_right = DisplayBounds {
            x: 3840.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let physical_rects = vec![phys_left, phys_right];
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((
            vec![
                (1, phys_left, false),
                (2, virtual_mid, true),
                (3, phys_right, false),
            ],
            phys_left,
        ));

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.set_display_id(2);
        let gen_v = guard.publish_returning_gen(virtual_mid).expect("gen_v");

        let mut inj = test_injector();
        inj.set_require_explicit_display_bounds(true);
        inj.set_display_bounds_with_generation(
            virtual_mid.x,
            virtual_mid.y,
            virtual_mid.width,
            virtual_mid.height,
            Some(gen_v),
        );
        assert_eq!(inj.bounds_state.active_bounds(), Some(virtual_mid));

        // Cursor sits inside the excluded virtual display (`x = 2879`) sandwiched between x=0 and
        // x=3840 physical monitors. Unpinning must recenter strictly onto a physical rect.
        inj.cursor = CGPoint {
            x: 2879.0,
            y: 540.0,
        };
        inj.set_require_explicit_display_bounds(false);
        assert!(
            point_in_any_rect(&physical_rects, inj.cursor.x, inj.cursor.y),
            "R42 H4: unpinned cursor ({}, {}) must land inside a physical monitor, not the virtual gap",
            inj.cursor.x,
            inj.cursor.y
        );

        // 50% X normalized point lies in the middle of the union bounding box (`x ≈ 2880`, on the
        // excluded virtual display): clamping against individual physical rects must project it
        // onto a physical display, NEVER into `[1920..3840)`.
        let bounds = inj.bounds_state.active_bounds().expect("physical bounds");
        let (raw_x, raw_y) = map_normalized_point_in_bounds(bounds, 0.5, 0.5);
        assert!((1920.0..3840.0).contains(&raw_x));
        let (clamped_x, clamped_y) =
            clamp_point_to_physical_rects(inj.physical_rects.as_slice(), raw_x, raw_y);
        assert!(
            point_in_any_rect(&physical_rects, clamped_x, clamped_y),
            "R42 H4: clamped 50% X point ({clamped_x}, {clamped_y}) must stay inside physical rects"
        );
        assert!(
            !(1920.0..3840.0).contains(&clamped_x),
            "R42 H4: clamped point must not land inside virtual display [1920..3840), got {clamped_x}"
        );

        drop(guard);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r43_h5_set_awaiting_stamped_invalidation_and_unbound_guard_block_session_b() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let vd_a = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let vd_b = DisplayBounds {
            x: 4800.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let abs_ev = InputEvent::new(1, 100, InputKind::MouseAbs, 0, 32_768, 32_768);
        let btn_down = InputEvent::new(2, 200, InputKind::MouseButton, 0, 1, 0);

        // Part 1: Session A binds via `awaiting_gen()`, publishes `vd_a`, then transitions back
        // to awaiting via `set_awaiting()` returning a stamped generation. Session B supersedes
        // and publishes `x = 4800`.
        let guard_a = VirtualDisplayBoundsGuard::awaiting();
        let initial_awaiting_a = guard_a.awaiting_gen();

        // An injector bound to Session A via its initial `awaiting_gen()` adopts A, then
        // survives stamped `set_awaiting()` invalidation + `invalidate_display_bounds()` without
        // adopting Session B (`x = 4800`).
        let mut inj_a_live = test_injector();
        inj_a_live.set_require_explicit_display_bounds(true);
        inj_a_live.set_display_bounds_with_generation(0.0, 0.0, 0.0, 0.0, Some(initial_awaiting_a));

        let gen_a = guard_a.publish_returning_gen(vd_a).expect("gen_a");
        inj_a_live.sync_published_virtual_display_bounds();
        assert_eq!(inj_a_live.bounds_state.active_bounds(), Some(vd_a));

        let stamped_awaiting_a = guard_a.set_awaiting();
        assert!(stamped_awaiting_a > gen_a);
        assert_ne!(stamped_awaiting_a, initial_awaiting_a);
        assert_eq!(guard_a.awaiting_gen(), stamped_awaiting_a);

        inj_a_live.set_display_bounds_with_generation(0.0, 0.0, 0.0, 0.0, Some(stamped_awaiting_a));
        inj_a_live.invalidate_display_bounds();

        let guard_b = VirtualDisplayBoundsGuard::awaiting();
        let _gen_b = guard_b.publish_returning_gen(vd_b).expect("gen_b");

        // Fresh Session A injector receiving ONLY the stamped `set_awaiting()` invalidation after
        // Session B already published must bind to A and never adopt B (`x = 4800`).
        let mut inj_a_from_set_awaiting = test_injector();
        inj_a_from_set_awaiting.set_require_explicit_display_bounds(true);
        inj_a_from_set_awaiting.set_display_bounds_with_generation(
            0.0,
            0.0,
            0.0,
            0.0,
            Some(stamped_awaiting_a),
        );
        inj_a_from_set_awaiting.invalidate_display_bounds();

        // Calling `set_awaiting()` on superseded `guard_a` must not disturb Session B's global
        // publication and still yields a generation bound to Session A.
        let stale_awaiting_a = guard_a.set_awaiting();
        assert_eq!(stale_awaiting_a, stamped_awaiting_a);
        let mut inj_a_post_supersede = test_injector();
        inj_a_post_supersede.set_require_explicit_display_bounds(true);
        inj_a_post_supersede.set_display_bounds_with_generation(
            0.0,
            0.0,
            0.0,
            0.0,
            Some(stale_awaiting_a),
        );

        for inj in [
            &mut inj_a_live,
            &mut inj_a_from_set_awaiting,
            &mut inj_a_post_supersede,
        ] {
            inj.sync_published_virtual_display_bounds();
            assert_eq!(
                inj.bounds_state.active_bounds(),
                None,
                "R43 H5: Session A injector must never adopt superseding Session B (x=4800)"
            );
            assert!(matches!(
                inj.inject(&abs_ev),
                Err(PlatformError::Unavailable(_))
            ));
            assert!(matches!(
                inj.inject(&btn_down),
                Err(PlatformError::Unavailable(_))
            ));
            assert!(matches!(
                inj.warp_normalized(0.5, 0.5),
                Err(PlatformError::Unavailable(_))
            ));
        }

        // Part 2: Ordinary host_streamer-style binding (`set_require_explicit_display_bounds(true)`
        // + `set_display_bounds_with_generation(0, 0, 0, 0, Some(awaiting_gen))`) before Session B
        // supersedes rejects Session B (`x = 4800`) even after `invalidate_display_bounds()`.
        let guard_host_a = VirtualDisplayBoundsGuard::awaiting();
        let host_awaiting_a = guard_host_a.awaiting_gen();
        let guard_host_b = VirtualDisplayBoundsGuard::awaiting();
        let _gen_host_b = guard_host_b
            .publish_returning_gen(vd_b)
            .expect("gen_host_b");

        let mut host_inj_a = test_injector();
        host_inj_a.set_require_explicit_display_bounds(true);
        host_inj_a.set_display_bounds_with_generation(0.0, 0.0, 0.0, 0.0, Some(host_awaiting_a));
        host_inj_a.invalidate_display_bounds();
        host_inj_a.sync_published_virtual_display_bounds();
        assert_eq!(
            host_inj_a.bounds_state.active_bounds(),
            None,
            "R43 H5: host_streamer-bound injector must reject superseding Session B (x=4800)"
        );
        assert!(matches!(
            host_inj_a.inject(&abs_ev),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            host_inj_a.inject(&btn_down),
            Err(PlatformError::Unavailable(_))
        ));

        drop(guard_host_b);
        drop(guard_host_a);
        drop(guard_b);
        drop(guard_a);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r43_h6_physical_topology_replacement_and_virtual_only_fail_closed() {
        use plugged_in_protocol::ReceiverKeyState;

        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let phys1 = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let phys2 = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let virt2 = phys2;

        // Part 1: Two physical monitors (`[0..1920]` and `[1920..3840]`) -> monitor 2 is replaced
        // by a virtual display at `[1920..3840]` while the cursor sits at `x = 2300`.
        let mut inj = test_injector();
        inj.refresh_physical_topology_from_online(&[(1, phys1, false), (2, phys2, false)], phys1);
        assert_eq!(inj.physical_rects.as_slice(), &[phys1, phys2]);
        assert_eq!(
            inj.bounds_state.active_bounds(),
            Some(DisplayBounds {
                x: 0.0,
                y: 0.0,
                width: 3840.0,
                height: 1080.0,
            })
        );
        inj.cursor = CGPoint {
            x: 2300.0,
            y: 540.0,
        };

        // Monitor 2 is replaced by an EDID-marked virtual display at `[1920..3840]`.
        inj.refresh_physical_topology_from_online(&[(1, phys1, false), (3, virt2, true)], phys1);
        assert_eq!(
            inj.physical_rects.as_slice(),
            &[phys1],
            "R43 H6: replacing monitor 2 with a virtual display must drop [1920..3840]"
        );
        assert_eq!(inj.bounds_state.active_bounds(), Some(phys1));
        assert!(
            point_in_any_rect(&[phys1], inj.cursor.x, inj.cursor.y) && inj.cursor.x < 1920.0,
            "R43 H6: cursor at x=2300 must be recentered inside [0..1920], got ({}, {})",
            inj.cursor.x,
            inj.cursor.y
        );

        // Pointer move, relative move, warp, and click must all stay strictly inside `[0..1920]`.
        let abs_right = InputEvent::new(1, 100, InputKind::MouseAbs, 0, 65_535, 32_768);
        inj.inject(&abs_right)
            .expect("MouseAbs on remaining physical monitor");
        assert!(point_in_any_rect(&[phys1], inj.cursor.x, inj.cursor.y));
        assert!(inj.cursor.x < 1920.0);

        let accum_right = InputEvent::new(2, 110, InputKind::MouseAccum, 0, 5_000, 0);
        inj.inject(&accum_right)
            .expect("MouseAccum on remaining physical monitor");
        assert!(point_in_any_rect(&[phys1], inj.cursor.x, inj.cursor.y));
        assert!(inj.cursor.x < 1920.0);

        inj.warp_normalized(1.0, 0.5)
            .expect("warp_normalized on remaining physical monitor");
        assert!(point_in_any_rect(&[phys1], inj.cursor.x, inj.cursor.y));
        assert!(inj.cursor.x < 1920.0);

        // Even if the live topology transitions from two physical monitors (`[0..1920]` +
        // `[1920..3840]`) to monitor 2 replaced by an excluded virtual display via
        // `VirtualDisplayBoundsGuard::set_display_id` right before a click while the cursor sat
        // at `x = 2300`, `MouseButton(down)` catches it, drops `[1920..3840]`, and never clicks
        // at `x = 2300`.
        inj.refresh_physical_topology_from_online(&[(1, phys1, false), (2, phys2, false)], phys1);
        assert_eq!(inj.physical_rects.as_slice(), &[phys1, phys2]);
        inj.cursor = CGPoint {
            x: 2300.0,
            y: 540.0,
        };
        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.set_display_id(3);
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (3, virt2, false)], phys1));
        let btn_down = InputEvent::new(3, 120, InputKind::MouseButton, 0, 1, 0);
        inj.inject(&btn_down)
            .expect("MouseButton(down) refreshes topology and clicks strictly inside [0..1920]");
        assert_eq!(inj.physical_rects.as_slice(), &[phys1]);
        let (_, pressed, click_pos) = inj.test_button_events.last().copied().expect("click event");
        assert!(pressed);
        assert!(
            point_in_any_rect(&[phys1], click_pos.x, click_pos.y) && click_pos.x < 1920.0,
            "R43 H6: click must never land inside excluded virtual display [1920..3840], got ({}, {})",
            click_pos.x,
            click_pos.y
        );
        assert_ne!(click_pos.x, 2300.0);

        // Clear the test override and release the guard before Part 2.
        drop(guard);
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;

        // Part 2: Virtual-only topology -> `physical_display_rects_from_online` returns empty
        // `PhysicalRectList` (while empty online query still falls back to `[main_fallback]`).
        assert_eq!(
            physical_display_rects_from_online(&[], &[], None, phys1).as_slice(),
            &[phys1],
            "empty display list query must retain main_fallback"
        );
        assert!(
            physical_display_rects_from_online(&[(10, virt2, true)], &[], None, virt2).is_empty(),
            "R43 H6: virtual-only online topology (is_virtual=true) must return empty list"
        );
        assert!(
            physical_display_rects_from_online(&[(10, virt2, false)], &[10], None, virt2)
                .is_empty(),
            "R43 H6: virtual-only online topology (excluded_ids) must return empty list"
        );
        assert!(
            physical_display_rects_from_online(&[(10, virt2, false)], &[], Some(virt2), virt2)
                .is_empty(),
            "R43 H6: virtual-only online topology (excluded_bounds) must return empty list"
        );

        // Applying empty physical rects invalidates bounds: pointer move / accum / warp / button
        // down fail closed with `PlatformError::Unavailable`, while `MouseButton(up)`, `KeyUp`,
        // and `ReleaseAll` still succeed.
        let mut key_state = ReceiverKeyState::new();
        assert!(key_state.on_button(0, true, 0).is_some());
        inj.buttons_down = 1;
        inj.apply_physical_display_rects(PhysicalRectList::new());
        assert!(inj.physical_rects.is_empty());
        assert_eq!(inj.bounds_state.active_bounds(), None);

        let abs_mid = InputEvent::new(4, 200, InputKind::MouseAbs, 0, 32_768, 32_768);
        let accum_move = InputEvent::new(5, 210, InputKind::MouseAccum, 0, 20, 10);
        let btn_down2 = InputEvent::new(6, 220, InputKind::MouseButton, 0, 1, 0);
        let btn_up = InputEvent::new(7, 230, InputKind::MouseButton, 0, 0, 0);
        let key_up = InputEvent::new(8, 240, InputKind::KeyUp, hid::KEY_A as u16, 0, 0);

        assert!(matches!(
            inj.inject(&abs_mid),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            inj.inject(&accum_move),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            inj.warp_normalized(0.5, 0.5),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            inj.inject(&btn_down2),
            Err(PlatformError::Unavailable(_))
        ));
        assert_eq!(inj.buttons_down, 1);

        inj.inject(&btn_up)
            .expect("R43 H6: explicit MouseButton(up) must still succeed in virtual-only topology");
        assert_eq!(inj.buttons_down, 0);

        inj.inject(&key_up)
            .expect("R43 H6: explicit KeyUp must still succeed in virtual-only topology");

        inj.buttons_down = 1;
        inj.release_all(&mut key_state)
            .expect("R43 H6: ReleaseAll must still succeed in virtual-only topology");
        assert_eq!(inj.buttons_down, 0);
        assert_eq!(key_state.pressed_buttons(), 0);

        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r44_h3_bounds_setters_preserve_filtered_physical_rects_and_reject_virtual_geometry() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let phys_left = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let virt_mid = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let phys_right = DisplayBounds {
            x: 3840.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let union_all = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 5760.0,
            height: 1080.0,
        };
        let expected_physical = [phys_left, phys_right];
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((
            vec![
                (1, phys_left, false),
                (2, virt_mid, true),
                (3, phys_right, false),
            ],
            phys_left,
        ));

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.set_display_id(2);
        let _gen_v = guard.publish_returning_gen(virt_mid).expect("gen_v");

        let btn_down = InputEvent::new(1, 100, InputKind::MouseButton, 0, 1, 0);
        let abs_mid = InputEvent::new(2, 110, InputKind::MouseAbs, 0, 32_768, 32_768);

        // Part 1a: `set_display_bounds(0, 0, 5760, 1080)` must intersect against live physical
        // rects, preserving `[0..1920]` + `[3840..5760]` and never admitting `[1920..3840)`.
        let mut inj = test_injector();
        inj.cursor = CGPoint {
            x: 2879.5,
            y: 539.5,
        };
        inj.set_display_bounds(union_all.x, union_all.y, union_all.width, union_all.height);
        assert_eq!(inj.physical_rects.as_slice(), &expected_physical);
        assert_eq!(inj.bounds_state.active_bounds(), Some(union_all));
        assert!(
            point_in_any_rect(&expected_physical, inj.cursor.x, inj.cursor.y)
                && !(1920.0..3840.0).contains(&inj.cursor.x),
            "R44 H3: set_display_bounds must recenter cursor off excluded virtual display, got ({}, {})",
            inj.cursor.x,
            inj.cursor.y
        );
        inj.warp_normalized(0.5, 0.5)
            .expect("R44 H3: centre warp clamps onto physical display");
        assert!(
            point_in_any_rect(&expected_physical, inj.cursor.x, inj.cursor.y)
                && !(1920.0..3840.0).contains(&inj.cursor.x),
            "R44 H3: centre warp after set_display_bounds landed inside virtual display: ({}, {})",
            inj.cursor.x,
            inj.cursor.y
        );
        inj.inject(&btn_down)
            .expect("R44 H3: MouseButton(down) clicks strictly on physical display");
        let (_, pressed, click_pos) = inj.test_button_events.last().copied().expect("click 1");
        assert!(pressed);
        assert!(
            point_in_any_rect(&expected_physical, click_pos.x, click_pos.y)
                && !(1920.0..3840.0).contains(&click_pos.x),
            "R44 H3: click after set_display_bounds landed inside virtual display: ({}, {})",
            click_pos.x,
            click_pos.y
        );

        // Part 1b: `set_display_bounds_with_generation(0, 0, 5760, 1080, None)` must likewise
        // preserve filtered physical rects so centre warp & click never land in `[1920..3840)`.
        inj.cursor = CGPoint {
            x: 2879.5,
            y: 539.5,
        };
        inj.set_display_bounds_with_generation(
            union_all.x,
            union_all.y,
            union_all.width,
            union_all.height,
            None,
        );
        assert_eq!(inj.physical_rects.as_slice(), &expected_physical);
        assert_eq!(inj.bounds_state.active_bounds(), Some(union_all));
        assert!(
            point_in_any_rect(&expected_physical, inj.cursor.x, inj.cursor.y)
                && !(1920.0..3840.0).contains(&inj.cursor.x),
            "R44 H3: set_display_bounds_with_generation must recenter cursor off virtual display"
        );
        inj.warp_normalized(0.5, 0.5)
            .expect("R44 H3: centre warp clamps onto physical display");
        assert!(
            point_in_any_rect(&expected_physical, inj.cursor.x, inj.cursor.y)
                && !(1920.0..3840.0).contains(&inj.cursor.x),
            "R44 H3: centre warp after set_display_bounds_with_generation landed in virtual display: ({}, {})",
            inj.cursor.x,
            inj.cursor.y
        );
        inj.inject(&btn_down)
            .expect("R44 H3: MouseButton(down) clicks strictly on physical display");
        let (_, pressed2, click_pos2) = inj.test_button_events.last().copied().expect("click 2");
        assert!(pressed2);
        assert!(
            point_in_any_rect(&expected_physical, click_pos2.x, click_pos2.y)
                && !(1920.0..3840.0).contains(&click_pos2.x),
            "R44 H3: click after set_display_bounds_with_generation landed in virtual display: ({}, {})",
            click_pos2.x,
            click_pos2.y
        );

        // Partial overlap spanning `[1000..3000]` clips strictly to physical `[1000..1920]`.
        inj.set_display_bounds_with_generation(1000.0, 0.0, 2000.0, 1080.0, None);
        let expected_clipped = DisplayBounds {
            x: 1000.0,
            y: 0.0,
            width: 920.0,
            height: 1080.0,
        };
        assert_eq!(inj.physical_rects.as_slice(), &[expected_clipped]);
        assert_eq!(inj.bounds_state.active_bounds(), Some(expected_clipped));

        // Valid single physical monitor `[0..1920]` matches 1:1.
        inj.set_display_bounds_with_generation(
            phys_left.x,
            phys_left.y,
            phys_left.width,
            phys_left.height,
            None,
        );
        assert_eq!(inj.physical_rects.as_slice(), &[phys_left]);
        assert_eq!(inj.bounds_state.active_bounds(), Some(phys_left));

        // Part 2: Stale explicit physical bounds `(1920, 0, 1920, 1080)` targeting the excluded
        // virtual display via `set_display_bounds_with_generation(..., None)` must fail closed,
        // invalidating bounds and rejecting `warp_normalized` and `MouseButton(down)`.
        let clicks_before = inj.test_button_events.len();
        inj.set_display_bounds_with_generation(
            virt_mid.x,
            virt_mid.y,
            virt_mid.width,
            virt_mid.height,
            None,
        );
        assert!(inj.physical_rects.is_empty());
        assert_eq!(inj.bounds_state.active_bounds(), None);
        assert!(matches!(
            inj.warp_normalized(0.5, 0.5),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            inj.inject(&btn_down),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            inj.inject(&abs_mid),
            Err(PlatformError::Unavailable(_))
        ));
        assert_eq!(
            inj.test_button_events.len(),
            clicks_before,
            "R44 H3: no button click may be posted after stale virtual-display bounds fail closed"
        );

        drop(guard);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r44_l8_live_topology_query_zero_heap_allocations() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let phys_left = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let virt_mid = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let phys_right = DisplayBounds {
            x: 3840.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let union_all = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 5760.0,
            height: 1080.0,
        };

        // Verify `PhysicalRectList` stack-allocated fixed-capacity operations and `Copy` + `PartialEq`.
        let mut list = PhysicalRectList::new();
        assert!(list.is_empty());
        assert_eq!(list.len(), 0);
        for i in 0..(MAX_ONLINE_DISPLAYS + 4) {
            list.push(DisplayBounds {
                x: (i as f64) * 100.0,
                y: 0.0,
                width: 100.0,
                height: 100.0,
            });
        }
        assert_eq!(list.len(), MAX_ONLINE_DISPLAYS);
        assert_eq!(list.iter().count(), MAX_ONLINE_DISPLAYS);
        let copied = list;
        assert_eq!(copied, list);
        list.clear();
        assert!(list.is_empty());
        assert_eq!(list, PhysicalRectList::new());

        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((
            vec![
                (1, phys_left, false),
                (2, virt_mid, false),
                (3, phys_right, false),
            ],
            phys_left,
        ));
        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.set_display_id(2);
        guard.publish(virt_mid);

        let (rects0, union0, vd_gen0, ex_gen0) = online_physical_display_rects_with_gens();
        assert_eq!(rects0.as_slice(), &[phys_left, phys_right]);
        assert_eq!(union0, union_all);

        let mut inj = test_injector();
        inj.sync_physical_display_topology(true);
        assert_eq!(inj.physical_rects, rects0);
        assert_eq!(inj.last_online_physical_rects, Some(rects0));
        assert_eq!(inj.bounds_state.active_bounds(), Some(union_all));
        let settled_cursor = inj.cursor;

        // Exercise 200 back-to-back live topology polls and verify deterministic unchanged state
        // across the stack-only polling path (`PhysicalRectList` + stack exclusion/online arrays).
        for _ in 0..200 {
            let (rects, union, vd_gen, ex_gen) = online_physical_display_rects_with_gens();
            assert_eq!(rects, rects0);
            assert_eq!(union, union0);
            assert_eq!(vd_gen, vd_gen0);
            assert_eq!(ex_gen, ex_gen0);

            inj.sync_physical_display_topology(true);
            assert_eq!(inj.physical_rects, rects0);
            assert_eq!(inj.last_online_physical_rects, Some(rects0));
            assert_eq!(inj.bounds_state.active_bounds(), Some(union_all));
            assert_eq!(
                (inj.cursor.x, inj.cursor.y),
                (settled_cursor.x, settled_cursor.y)
            );
        }

        drop(guard);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r45_h1_exclusion_only_change_clips_explicit_bounds_and_physical_add_preserves_selection() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let phys1 = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let virt2 = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let phys2 = virt2;
        let wide_bounds = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 3840.0,
            height: 1080.0,
        };
        let btn_down = InputEvent::new(1, 100, InputKind::MouseButton, 0, 1, 0);

        // Scenario A1 (exclusion-only change via EDID):
        // 1) Explicit `3840x1080` while only physical `[0..1920]` is online is clipped immediately
        //    to `[0..1920]` (R46 M9) and stays `[0..1920]` when excluded `[1920..3840]` appears.
        // 2) Off-screen explicit bounds `[1920..3840]` admitted before any excluded virtual display
        //    appears fail closed immediately once `[1920..3840]` comes online as an excluded
        //    virtual display without changing `live_physical` (R45 H1).
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false)], phys1));

        let mut inj = test_injector();
        inj.set_display_bounds(
            wide_bounds.x,
            wide_bounds.y,
            wide_bounds.width,
            wide_bounds.height,
        );
        assert_eq!(inj.explicit_physical_bounds, Some(wide_bounds));
        assert_eq!(inj.physical_rects.as_slice(), &[phys1]);
        assert_eq!(inj.bounds_state.active_bounds(), Some(phys1));
        assert_eq!(
            inj.last_online_excluded_rects,
            Some(PhysicalRectList::new())
        );

        let mut inj_offscreen = test_injector();
        inj_offscreen.set_display_bounds(virt2.x, virt2.y, virt2.width, virt2.height);
        assert_eq!(inj_offscreen.explicit_physical_bounds, Some(virt2));
        assert_eq!(inj_offscreen.bounds_state.active_bounds(), Some(virt2));
        inj_offscreen
            .warp_normalized(0.5, 0.5)
            .expect("warp before virtual display appears");
        assert!(inj_offscreen.cursor.x >= 1920.0);

        // Now add excluded virtual display `[1920..3840]`; `live_physical` stays `[phys1]`,
        // while `excluded_rects` changes from `[]` to `[virt2]`.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (2, virt2, true)], phys1));

        // Direct click on `inj_offscreen` must catch the exclusion-only change and fail closed.
        assert!(matches!(
            inj_offscreen.inject(&btn_down),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(inj_offscreen.physical_rects.is_empty());
        assert_eq!(inj_offscreen.bounds_state.active_bounds(), None);

        // Direct click and warp on `inj` stay strictly inside `[0..1920]` and refresh exclusions.
        inj.inject(&btn_down)
            .expect("R45 H1: click catches exclusion-only change and stays on physical [0..1920]");
        assert_eq!(inj.physical_rects.as_slice(), &[phys1]);
        assert_eq!(inj.bounds_state.active_bounds(), Some(phys1));
        assert_eq!(
            inj.last_online_excluded_rects
                .as_ref()
                .map(PhysicalRectList::as_slice),
            Some(&[virt2][..])
        );
        let (_, pressed0, click0) = inj.test_button_events.last().copied().expect("click0");
        assert!(pressed0);
        assert!(
            point_in_any_rect(&[phys1], click0.x, click0.y) && click0.x < 1920.0,
            "R45 H1: click landed inside newly excluded virtual display: ({}, {})",
            click0.x,
            click0.y
        );

        // Subsequent `warp_normalized(0.75, 0.5)` + `MouseButton(down)` must also land strictly
        // inside `[0..1920]` (never `(2879.25, 539.5)` inside the virtual display).
        inj.warp_normalized(0.75, 0.5)
            .expect("R45 H1: warp after exclusion-only change stays in [0..1920]");
        assert!(
            point_in_any_rect(&[phys1], inj.cursor.x, inj.cursor.y) && inj.cursor.x < 1920.0,
            "R45 H1: warp_normalized(0.75, 0.5) landed at ({}, {}) outside [0..1920]",
            inj.cursor.x,
            inj.cursor.y
        );
        inj.inject(&btn_down)
            .expect("R45 H1: click after warp lands in [0..1920]");
        let (_, pressed1, click1) = inj.test_button_events.last().copied().expect("click1");
        assert!(pressed1);
        assert!(
            point_in_any_rect(&[phys1], click1.x, click1.y) && click1.x < 1920.0,
            "R45 H1: click after warp landed at ({}, {}) outside [0..1920]",
            click1.x,
            click1.y
        );

        // Scenario A2 (exclusion-only change via VirtualDisplayBoundsGuard + `None` generation).
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false)], phys1));
        let mut inj_gen = test_injector();
        inj_gen.set_display_bounds_with_generation(
            wide_bounds.x,
            wide_bounds.y,
            wide_bounds.width,
            wide_bounds.height,
            None,
        );
        assert_eq!(inj_gen.explicit_physical_bounds, Some(wide_bounds));
        assert_eq!(inj_gen.bounds_state.active_bounds(), Some(phys1));

        let mut inj_gen_offscreen = test_injector();
        inj_gen_offscreen.set_display_bounds_with_generation(
            virt2.x,
            virt2.y,
            virt2.width,
            virt2.height,
            None,
        );
        assert_eq!(inj_gen_offscreen.bounds_state.active_bounds(), Some(virt2));

        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.set_display_id(2);
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (2, virt2, false)], phys1));

        assert!(matches!(
            inj_gen_offscreen.warp_normalized(0.5, 0.5),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(matches!(
            inj_gen_offscreen.inject(&btn_down),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(inj_gen_offscreen.physical_rects.is_empty());
        assert_eq!(inj_gen_offscreen.bounds_state.active_bounds(), None);

        inj_gen
            .warp_normalized(0.75, 0.5)
            .expect("R45 H1: guard exclusion-only warp clips to [0..1920]");
        assert_eq!(inj_gen.physical_rects.as_slice(), &[phys1]);
        assert_eq!(inj_gen.bounds_state.active_bounds(), Some(phys1));
        assert!(
            point_in_any_rect(&[phys1], inj_gen.cursor.x, inj_gen.cursor.y)
                && inj_gen.cursor.x < 1920.0,
            "R45 H1: guard exclusion-only warp landed at ({}, {})",
            inj_gen.cursor.x,
            inj_gen.cursor.y
        );
        inj_gen
            .inject(&btn_down)
            .expect("R45 H1: guard exclusion-only click clips to [0..1920]");
        let (_, pressed2, click2) = inj_gen.test_button_events.last().copied().expect("click2");
        assert!(pressed2);
        assert!(
            point_in_any_rect(&[phys1], click2.x, click2.y) && click2.x < 1920.0,
            "R45 H1: guard exclusion-only click landed at ({}, {})",
            click2.x,
            click2.y
        );
        drop(guard);

        // Scenario B (adding a physical monitor while explicit bounds selected): caller selects
        // Monitor 1 `[0..1920]`, then physical Monitor 2 `[1920..3840]` is added. Active bounds
        // and `physical_rects` must stay `[0..1920]`, never overwritten to `[0..3840]`.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false)], phys1));

        let mut inj_sel = test_injector();
        inj_sel.set_display_bounds_with_generation(
            phys1.x,
            phys1.y,
            phys1.width,
            phys1.height,
            None,
        );
        assert_eq!(inj_sel.explicit_physical_bounds, Some(phys1));
        assert_eq!(inj_sel.physical_rects.as_slice(), &[phys1]);
        assert_eq!(inj_sel.bounds_state.active_bounds(), Some(phys1));

        // Add second physical monitor `[1920..3840]`.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (2, phys2, false)], phys1));

        inj_sel
            .warp_normalized(1.0, 0.5)
            .expect("R45 H1: warp after adding monitor 2 preserves monitor 1 selection");
        assert_eq!(
            inj_sel.physical_rects.as_slice(),
            &[phys1],
            "R45 H1: adding physical monitor 2 must preserve explicit monitor 1 physical_rects"
        );
        assert_eq!(
            inj_sel.bounds_state.active_bounds(),
            Some(phys1),
            "R45 H1: adding physical monitor 2 must preserve explicit monitor 1 bounds"
        );
        assert!(
            point_in_any_rect(&[phys1], inj_sel.cursor.x, inj_sel.cursor.y)
                && inj_sel.cursor.x < 1920.0,
            "R45 H1: warp(1.0, 0.5) on explicit monitor 1 landed at ({}, {})",
            inj_sel.cursor.x,
            inj_sel.cursor.y
        );
        inj_sel
            .inject(&btn_down)
            .expect("R45 H1: click after adding monitor 2 stays on monitor 1");
        let (_, pressed3, click3) = inj_sel.test_button_events.last().copied().expect("click3");
        assert!(pressed3);
        assert!(
            point_in_any_rect(&[phys1], click3.x, click3.y) && click3.x < 1920.0,
            "R45 H1: click on explicit monitor 1 landed at ({}, {})",
            click3.x,
            click3.y
        );

        // Clear sentinel `(0, 0, 0, 0)` clears `explicit_physical_bounds`.
        inj_sel.set_display_bounds(0.0, 0.0, 0.0, 0.0);
        assert_eq!(inj_sel.explicit_physical_bounds, None);

        // Pin + unpin clears `explicit_physical_bounds` and restores full physical desktop.
        inj_sel.set_display_bounds(phys1.x, phys1.y, phys1.width, phys1.height);
        assert_eq!(inj_sel.explicit_physical_bounds, Some(phys1));
        inj_sel.set_require_explicit_display_bounds(true);
        assert_eq!(inj_sel.explicit_physical_bounds, None);
        inj_sel.set_require_explicit_display_bounds(false);
        assert_eq!(inj_sel.explicit_physical_bounds, None);
        assert_eq!(inj_sel.physical_rects.as_slice(), &[phys1, phys2]);
        assert_eq!(inj_sel.bounds_state.active_bounds(), Some(wide_bounds));

        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r46_h4_empty_online_enumeration_keeps_excluded_virtual_fallback_fail_closed() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let virt_main = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let phys1 = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1728.0,
            height: 1117.0,
        };
        let btn_down = InputEvent::new(1, 100, InputKind::MouseButton, 0, 1, 0);
        let abs_mid = InputEvent::new(2, 110, InputKind::MouseAbs, 0, 32_768, 32_768);

        // Pure helper: empty online list excludes `main_fallback` when matched by
        // `excluded_bounds`, `excluded_ids`, or `main_fallback_is_virtual`.
        let (phys, ex) = partition_online_display_rects(&[], &[], Some(virt_main), virt_main);
        assert!(phys.is_empty());
        assert_eq!(ex.as_slice(), &[virt_main]);

        let (phys, ex) =
            partition_online_display_rects_with_main(&[], &[10], None, virt_main, 10, false);
        assert!(phys.is_empty());
        assert_eq!(ex.as_slice(), &[virt_main]);

        let (phys, ex) =
            partition_online_display_rects_with_main(&[], &[], None, virt_main, 10, true);
        assert!(phys.is_empty());
        assert_eq!(ex.as_slice(), &[virt_main]);

        let (phys, ex) = partition_online_display_rects_with_main(&[], &[], None, phys1, 1, false);
        assert_eq!(phys.as_slice(), &[phys1]);
        assert!(ex.is_empty());

        // Part 1 (Astra synthetic reproduction): virtual-only EDID main display rejects mouse-down;
        // switching to an empty online list with the same fallback must STAY fail-closed across
        // repeated polls, warps, and bounds updates (via `last_online_excluded_rects` memory).
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(10, virt_main, true)], virt_main));

        let mut inj = test_injector();
        assert!(matches!(
            inj.inject(&btn_down),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(inj.physical_rects.is_empty());
        assert_eq!(inj.bounds_state.active_bounds(), None);

        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((vec![], virt_main));

        for _ in 0..3 {
            assert!(matches!(
                inj.inject(&btn_down),
                Err(PlatformError::Unavailable(_))
            ));
            assert!(matches!(
                inj.inject(&abs_mid),
                Err(PlatformError::Unavailable(_))
            ));
            assert!(matches!(
                inj.warp_normalized(0.5, 0.5),
                Err(PlatformError::Unavailable(_))
            ));
            assert!(inj.physical_rects.is_empty());
            assert_eq!(inj.bounds_state.active_bounds(), None);
        }
        inj.set_display_bounds_with_generation(
            virt_main.x,
            virt_main.y,
            virt_main.width,
            virt_main.height,
            None,
        );
        assert!(inj.physical_rects.is_empty());
        assert_eq!(inj.bounds_state.active_bounds(), None);
        assert!(matches!(
            inj.inject(&btn_down),
            Err(PlatformError::Unavailable(_))
        ));

        // Part 2: Fresh injector with `excluded_bounds` published via `VirtualDisplayBoundsGuard`
        // also stays fail-closed on an empty online list matching the virtual fallback.
        let guard = VirtualDisplayBoundsGuard::awaiting();
        guard.publish(virt_main);
        let mut fresh = test_injector();
        assert!(matches!(
            fresh.inject(&btn_down),
            Err(PlatformError::Unavailable(_))
        ));
        assert!(fresh.physical_rects.is_empty());
        assert_eq!(fresh.bounds_state.active_bounds(), None);
        drop(guard);

        // Part 3: Once a genuine physical display comes back online, the injector recovers cleanly.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false)], phys1));
        inj.set_display_bounds(0.0, 0.0, 0.0, 0.0);
        inj.inject(&btn_down)
            .expect("R46 H4: injector recovers once a genuine physical display returns online");
        assert_eq!(inj.physical_rects.as_slice(), &[phys1]);
        assert_eq!(inj.bounds_state.active_bounds(), Some(phys1));

        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r46_m9_monitor_removal_clips_explicit_bounds_and_rejects_removed_coords() {
        let _serial = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let phys1 = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let phys2 = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let wide_bounds = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 3840.0,
            height: 1080.0,
        };
        let btn_down = InputEvent::new(1, 100, InputKind::MouseButton, 0, 1, 0);

        // Case 1: Two physical monitors `[0..1920]` + `[1920..3840]` with explicit `3840x1080` ->
        // remove Monitor 2 leaving `[0..1920]`. Active bounds and cursor must clip strictly inside
        // `[0..1920]` (never accepting `x = 2879.25`).
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (2, phys2, false)], phys1));

        let mut inj = test_injector();
        inj.set_display_bounds_with_generation(
            wide_bounds.x,
            wide_bounds.y,
            wide_bounds.width,
            wide_bounds.height,
            None,
        );
        assert_eq!(inj.physical_rects.as_slice(), &[phys1, phys2]);
        assert_eq!(inj.bounds_state.active_bounds(), Some(wide_bounds));
        inj.warp_normalized(0.75, 0.5)
            .expect("warp across dual-monitor desktop");
        assert!(
            (inj.cursor.x - 2879.25).abs() < 0.01,
            "expected x ≈ 2879.25 before removal, got {}",
            inj.cursor.x
        );

        // Remove Monitor 2, leaving only `[0..1920]`.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false)], phys1));

        // Direct click while cursor sat at `x = 2879.25` must clip and click inside `[0..1920]`.
        inj.inject(&btn_down)
            .expect("R46 M9: click after monitor removal stays on remaining monitor");
        assert_eq!(inj.physical_rects.as_slice(), &[phys1]);
        assert_eq!(inj.bounds_state.active_bounds(), Some(phys1));
        let (_, pressed0, click0) = inj.test_button_events.last().copied().expect("click0");
        assert!(pressed0);
        assert!(
            point_in_any_rect(&[phys1], click0.x, click0.y) && click0.x < 1920.0,
            "R46 M9: click after monitor removal landed on dead monitor coords ({}, {})",
            click0.x,
            click0.y
        );

        // `warp_normalized(0.75, 0.5)` and `MouseButton(down)` must clamp strictly inside
        // `[0..1920]` (never `2879.25`).
        inj.warp_normalized(0.75, 0.5)
            .expect("R46 M9: warp_normalized(0.75, 0.5) clips inside [0..1920]");
        assert!(
            point_in_any_rect(&[phys1], inj.cursor.x, inj.cursor.y) && inj.cursor.x < 1920.0,
            "R46 M9: warp landed outside remaining monitor [0..1920]: ({}, {})",
            inj.cursor.x,
            inj.cursor.y
        );
        inj.inject(&btn_down)
            .expect("R46 M9: click after warp stays inside [0..1920]");
        let (_, pressed1, click1) = inj.test_button_events.last().copied().expect("click1");
        assert!(pressed1);
        assert!(
            point_in_any_rect(&[phys1], click1.x, click1.y) && click1.x < 1920.0,
            "R46 M9: click after warp landed outside remaining monitor [0..1920]: ({}, {})",
            click1.x,
            click1.y
        );

        // Case 2: Explicit Monitor 2 `[1920..3840]` -> Monitor 2 removed leaving only `[0..1920]`:
        // dead explicit bounds must be cleared and fall back to `[0..1920]`.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (2, phys2, false)], phys1));
        let mut inj_m2 = test_injector();
        inj_m2.set_display_bounds_with_generation(
            phys2.x,
            phys2.y,
            phys2.width,
            phys2.height,
            None,
        );
        assert_eq!(inj_m2.explicit_physical_bounds, Some(phys2));
        assert_eq!(inj_m2.physical_rects.as_slice(), &[phys2]);
        assert_eq!(inj_m2.bounds_state.active_bounds(), Some(phys2));
        inj_m2
            .warp_normalized(0.5, 0.5)
            .expect("warp onto explicit monitor 2");
        assert!(inj_m2.cursor.x >= 1920.0);

        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false)], phys1));
        inj_m2
            .warp_normalized(0.5, 0.5)
            .expect("R46 M9: removed explicit monitor 2 falls back cleanly to monitor 1");
        assert_eq!(inj_m2.explicit_physical_bounds, None);
        assert_eq!(inj_m2.physical_rects.as_slice(), &[phys1]);
        assert_eq!(inj_m2.bounds_state.active_bounds(), Some(phys1));
        assert!(
            point_in_any_rect(&[phys1], inj_m2.cursor.x, inj_m2.cursor.y)
                && inj_m2.cursor.x < 1920.0,
            "R46 M9: cursor after removing explicit monitor 2 landed at ({}, {})",
            inj_m2.cursor.x,
            inj_m2.cursor.y
        );
        inj_m2
            .inject(&btn_down)
            .expect("R46 M9: click after removing explicit monitor 2 lands on monitor 1");
        let (_, pressed2, click2) = inj_m2.test_button_events.last().copied().expect("click2");
        assert!(pressed2);
        assert!(
            point_in_any_rect(&[phys1], click2.x, click2.y) && click2.x < 1920.0,
            "R46 M9: click after removing explicit monitor 2 landed at ({}, {})",
            click2.x,
            click2.y
        );

        // Case 3: Synthetic off-screen bounds `(1920, 0, 1440, 900)` on single-display Mac
        // `(0, 0, 1728, 1117)` remain admitted when never overlapping physical or excluded rects.
        let mac_single = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1728.0,
            height: 1117.0,
        };
        let offscreen = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1440.0,
            height: 900.0,
        };
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, mac_single, false)], mac_single));
        let mut inj_synth = test_injector();
        inj_synth.set_display_bounds(offscreen.x, offscreen.y, offscreen.width, offscreen.height);
        assert_eq!(inj_synth.bounds_state.active_bounds(), Some(offscreen));
        assert_eq!(inj_synth.physical_rects.as_slice(), &[offscreen]);

        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r47_m3_removed_monitor_republished_bounds_rejected_and_stays_on_remaining_monitor() {
        let _guard = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let phys1 = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let phys2 = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let btn_down = InputEvent {
            seq: 1,
            ts_us: 1000,
            kind: InputKind::MouseButton,
            code: 0,
            val_a: 1,
            val_b: 0,
            epoch: 0,
            flags: 0,
        };

        // Start with Monitor 1 `[0..1920]` + Monitor 2 `[1920..3840]` online.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (2, phys2, false)], phys1));

        let mut inj = test_injector();
        inj.set_display_bounds_with_generation(phys2.x, phys2.y, phys2.width, phys2.height, None);
        assert_eq!(inj.bounds_state.active_bounds(), Some(phys2));
        assert_eq!(inj.physical_rects.as_slice(), &[phys2]);

        // Unplug Monitor 2 leaving only `[0..1920]`, then trigger fallback via warp.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false)], phys1));
        inj.warp_normalized(0.5, 0.5)
            .expect("R47 M3: warp after monitor 2 removal falls back to monitor 1");
        assert_eq!(inj.bounds_state.active_bounds(), Some(phys1));
        assert_eq!(inj.physical_rects.as_slice(), &[phys1]);

        // Now a stale capture loop republishes Monitor 2's old bounds `(1920, 0, 1920, 1080)`:
        // must be rejected so bounds and clicks stay strictly inside `[0..1920]`.
        inj.set_display_bounds_with_generation(phys2.x, phys2.y, phys2.width, phys2.height, None);
        assert_eq!(inj.explicit_physical_bounds, None);
        assert_eq!(inj.bounds_state.active_bounds(), Some(phys1));
        assert_eq!(inj.physical_rects.as_slice(), &[phys1]);

        inj.warp_normalized(0.5, 0.5)
            .expect("R47 M3: warp after stale republish stays on monitor 1");
        assert!(
            point_in_any_rect(&[phys1], inj.cursor.x, inj.cursor.y) && inj.cursor.x < 1920.0,
            "R47 M3: cursor leaked to removed monitor after stale republish: ({}, {})",
            inj.cursor.x,
            inj.cursor.y
        );
        inj.inject(&btn_down)
            .expect("R47 M3: click after stale republish lands on monitor 1");
        let (_, pressed, click) = inj.test_button_events.last().copied().expect("click");
        assert!(pressed);
        assert!(
            point_in_any_rect(&[phys1], click.x, click.y) && click.x < 1920.0,
            "R47 M3: click landed on removed monitor after stale republish: ({}, {})",
            click.x,
            click.y
        );

        // Case 2: Unplug Monitor 2 and immediately republish its bounds BEFORE any warp/inject.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (2, phys2, false)], phys1));
        let mut inj_immediate = test_injector();
        inj_immediate.set_display_bounds_with_generation(
            phys2.x,
            phys2.y,
            phys2.width,
            phys2.height,
            None,
        );
        assert_eq!(inj_immediate.bounds_state.active_bounds(), Some(phys2));

        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false)], phys1));
        inj_immediate.set_display_bounds_with_generation(
            phys2.x,
            phys2.y,
            phys2.width,
            phys2.height,
            None,
        );
        assert_eq!(inj_immediate.explicit_physical_bounds, None);
        assert_eq!(inj_immediate.bounds_state.active_bounds(), Some(phys1));
        assert_eq!(inj_immediate.physical_rects.as_slice(), &[phys1]);

        // Case 3: Re-plugging Monitor 2 un-retires it so selecting Monitor 2 works again.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (2, phys2, false)], phys1));
        inj.set_display_bounds_with_generation(phys2.x, phys2.y, phys2.width, phys2.height, None);
        assert_eq!(inj.bounds_state.active_bounds(), Some(phys2));
        assert_eq!(inj.physical_rects.as_slice(), &[phys2]);

        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r48_m6_rejected_retired_monitor_preserves_selected_live_monitor() {
        let _guard = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let left = DisplayBounds {
            x: -1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let centre = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let right = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let btn_down = InputEvent {
            seq: 1,
            ts_us: 1000,
            kind: InputKind::MouseButton,
            code: 0,
            val_a: 1,
            val_b: 0,
            epoch: 0,
            flags: 0,
        };

        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((
            vec![(1, left, false), (2, centre, false), (3, right, false)],
            centre,
        ));
        let mut inj = test_injector();
        inj.set_display_bounds_with_generation(
            centre.x,
            centre.y,
            centre.width,
            centre.height,
            None,
        );

        // Remove right monitor, re-select centre, then republish removed right monitor bounds.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, left, false), (2, centre, false)], centre));
        inj.set_display_bounds_with_generation(
            centre.x,
            centre.y,
            centre.width,
            centre.height,
            None,
        );
        inj.set_display_bounds_with_generation(right.x, right.y, right.width, right.height, None);

        // Selected centre monitor must stay active, not broaden to Left + Centre.
        assert_eq!(inj.explicit_physical_bounds, Some(centre));
        assert_eq!(inj.bounds_state.active_bounds(), Some(centre));
        assert_eq!(inj.physical_rects.as_slice(), &[centre]);

        inj.warp_normalized(0.25, 0.5)
            .expect("R48 M6: warp stays on centre monitor");
        inj.inject(&btn_down)
            .expect("R48 M6: click stays on centre monitor");
        let (_, pressed, click) = inj.test_button_events.last().copied().expect("click");
        assert!(pressed);
        assert!(
            (click.x - 479.75).abs() < 0.05,
            "R48 M6: click at (0.25, 0.5) must land on centre (~479.75), got {}",
            click.x
        );

        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }

    #[test]
    fn r48_m7_unpin_and_virtual_only_transitions_retire_removed_monitor() {
        let _guard = TEST_VD_BOUNDS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();

        let phys1 = DisplayBounds {
            x: 0.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let phys2 = DisplayBounds {
            x: 1920.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let vd = DisplayBounds {
            x: 3840.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        let btn_down = InputEvent {
            seq: 1,
            ts_us: 1000,
            kind: InputKind::MouseButton,
            code: 0,
            val_a: 1,
            val_b: 0,
            epoch: 0,
            flags: 0,
        };

        // Path A: Remove right monitor while explicit bounds are pinned, then unpin and republish.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (2, phys2, false)], phys1));
        let mut inj_a = test_injector();
        inj_a.set_display_bounds_with_generation(phys2.x, phys2.y, phys2.width, phys2.height, None);
        inj_a.set_require_explicit_display_bounds(true);
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false)], phys1));
        inj_a.set_require_explicit_display_bounds(false);
        inj_a.set_display_bounds_with_generation(phys2.x, phys2.y, phys2.width, phys2.height, None);
        assert_eq!(inj_a.bounds_state.active_bounds(), Some(phys1));
        assert_eq!(inj_a.physical_rects.as_slice(), &[phys1]);
        inj_a.warp_normalized(0.25, 0.5).expect("warp on phys1");
        inj_a.inject(&btn_down).expect("click on phys1");
        let (_, _, click_a) = inj_a.test_button_events.last().copied().expect("click_a");
        assert!(
            click_a.x < 1920.0,
            "R48 M7(A): click leaked to removed right monitor at {}",
            click_a.x
        );

        // Path B: Transition through virtual-only topology via legacy `set_display_bounds`, then
        // return with only phys1 online and republish removed phys2.
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false), (2, phys2, false)], phys1));
        let mut inj_b = test_injector();
        inj_b.set_display_bounds(phys2.x, phys2.y, phys2.width, phys2.height);
        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((vec![(99, vd, true)], vd));
        inj_b.set_display_bounds(phys2.x, phys2.y, phys2.width, phys2.height);
        assert_eq!(inj_b.bounds_state.active_bounds(), None);

        *TEST_ONLINE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((vec![(1, phys1, false)], phys1));
        inj_b.set_display_bounds(phys2.x, phys2.y, phys2.width, phys2.height);
        assert_eq!(inj_b.bounds_state.active_bounds(), Some(phys1));
        assert_eq!(inj_b.physical_rects.as_slice(), &[phys1]);
        inj_b.warp_normalized(0.25, 0.5).expect("warp on phys1");
        inj_b.inject(&btn_down).expect("click on phys1");
        let (_, _, click_b) = inj_b.test_button_events.last().copied().expect("click_b");
        assert!(
            click_b.x < 1920.0,
            "R48 M7(B): click leaked to removed right monitor at {}",
            click_b.x
        );

        clear_virtual_display_bounds();
        clear_retired_vd_bounds_for_test();
    }
}
