//! Dedicated RT `CGEventTap` capture thread on macOS with:
//! - Single-owner serialized [`CursorActor`] (zero WindowServer calls in tap callback,
//!   zero corner-park warp, strict `warp -> associate(1) -> show -> Local` return order)
//! - Monotonic `focus_epoch: u32` stamped directly onto every 32B [`InputEvent`]
//! - Source-owned unified desktop trajectory (0 ms network RTT on Linux -> Mac return,
//!   exact 2D seam intersection & momentum carry)
//! - Proximity pre-warm (`InputKind::PreWarm`) within 240px of the seam
//! - Live `CGDisplayRegisterReconfigurationCallback` display geometry tracking
//! - Real-HID feel telemetry (`last_return_dead_us`) measuring hardware cursor responsiveness

use std::ffi::c_void;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use plugged_in_protocol::{
    Edge, EdgeBarrier, EdgeBarrierConfig, InputEvent, InputKind, MouseAccumulator, hid,
};
use rtrb::Producer;

use crate::keymap::macos_to_hid;
use crate::macos::cursor_actor::{CursorActor, CursorReturnResult};
use crate::macos::ffi::*;
use crate::macos::inject::{has_accessibility_permission, main_display_bounds};
use crate::now_monotonic_us;
use crate::power::LatencyCriticalGuard;
use crate::traits::{DisplayBounds, PLUGGED_IN_PROBE_TAG, PLUGGED_IN_SELF_TAG, PlatformError};

/// Returns all online macOS display rectangles in logical desktop points.
pub fn online_display_rects() -> Vec<DisplayBounds> {
    let mut ids = [0u32; 16];
    let mut count = 0u32;
    // SAFETY: Read-only CoreGraphics display enumeration.
    let err = unsafe { CGGetOnlineDisplayList(16, ids.as_mut_ptr(), &mut count) };
    if err == 0 && count > 0 {
        return ids[..(count as usize).min(16)]
            .iter()
            .map(|&id| {
                // SAFETY: `id` is an online `CGDirectDisplayID`.
                let r = unsafe { CGDisplayBounds(id) };
                DisplayBounds {
                    x: r.origin.x,
                    y: r.origin.y,
                    width: r.size.width.max(1.0),
                    height: r.size.height.max(1.0),
                }
            })
            .collect();
    }
    vec![main_display_bounds()]
}

/// Returns the logical bounds of the specific online display touching `edge`
/// (e.g. leftmost display for `Edge::Left`, rightmost for `Edge::Right`).
/// Used consistently for BOTH capture edge normalization AND return denormalization.
pub fn edge_display_bounds(edge: Edge) -> DisplayBounds {
    let rects = online_display_rects();
    let mut best: Option<DisplayBounds> = None;
    for r in rects {
        let better = match best {
            None => true,
            Some(b) => match edge {
                Edge::Left => r.x < b.x,
                Edge::Right => (r.x + r.width) > (b.x + b.width),
                Edge::Top => r.y < b.y,
                Edge::Bottom => (r.y + r.height) > (b.y + b.height),
            },
        };
        if better {
            best = Some(r);
        }
    }
    best.unwrap_or_else(main_display_bounds)
}

/// Minimum interval between `IsSecureEventInputEnabled()` checks in the RT tap callback (`250 ms`).
const SECURE_INPUT_POLL_INTERVAL_US: u64 = 250_000;
/// Minimum cooldown between repeated Secure Input warning logs so flapping never spams (`5 s`).
const SECURE_INPUT_LOG_COOLDOWN_US: u64 = 5_000_000;

/// Diagnostic log transition emitted when macOS Secure Keyboard Entry changes state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecureInputLogAction {
    None,
    WarnEnabled,
    InfoCleared,
}

/// Lock-free, rate-limited tracker for macOS Secure Keyboard Entry (`IsSecureEventInputEnabled`).
struct SecureInputMonitor {
    active: AtomicBool,
    warned_active: AtomicBool,
    last_poll_us: AtomicU64,
    last_warn_log_us: AtomicU64,
    transitions: AtomicU64,
}

impl SecureInputMonitor {
    const fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            warned_active: AtomicBool::new(false),
            last_poll_us: AtomicU64::new(0),
            last_warn_log_us: AtomicU64::new(0),
            transitions: AtomicU64::new(0),
        }
    }

    #[inline]
    fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    fn transitions(&self) -> u64 {
        self.transitions.load(Ordering::Relaxed)
    }

    #[inline]
    fn should_poll(&self, now_us: u64) -> bool {
        let stamp = now_us.max(1);
        let prev = self.last_poll_us.load(Ordering::Relaxed);
        if prev != 0 && stamp.saturating_sub(prev) < SECURE_INPUT_POLL_INTERVAL_US {
            return false;
        }
        self.last_poll_us
            .compare_exchange(prev, stamp, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }

    fn record_sample(&self, next_active: bool, now_us: u64) -> (bool, SecureInputLogAction) {
        let stamp = now_us.max(1);
        let prev = self.active.swap(next_active, Ordering::AcqRel);
        if prev == next_active {
            return (false, SecureInputLogAction::None);
        }
        self.transitions.fetch_add(1, Ordering::Relaxed);
        if next_active {
            let last_warn = self.last_warn_log_us.load(Ordering::Relaxed);
            if last_warn == 0 || stamp.saturating_sub(last_warn) >= SECURE_INPUT_LOG_COOLDOWN_US {
                self.last_warn_log_us.store(stamp, Ordering::Relaxed);
                self.warned_active.store(true, Ordering::Release);
                return (true, SecureInputLogAction::WarnEnabled);
            }
            (true, SecureInputLogAction::None)
        } else if self.warned_active.swap(false, Ordering::AcqRel) {
            (true, SecureInputLogAction::InfoCleared)
        } else {
            (true, SecureInputLogAction::None)
        }
    }

    fn emit_log(action: SecureInputLogAction) {
        match action {
            SecureInputLogAction::None => {}
            SecureInputLogAction::WarnEnabled => {
                eprintln!(
                    "plugged-in macOS capture: Secure Keyboard Entry is active; CGEventTap cannot observe keyboard events until the secure input holder exits"
                );
            }
            SecureInputLogAction::InfoCleared => {
                eprintln!(
                    "plugged-in macOS capture: Secure Keyboard Entry cleared; CGEventTap keyboard capture resumed"
                );
            }
        }
    }
}

/// Shared control state between the async engine and the macOS RT `CGEventTap` thread.
pub struct CaptureControl {
    /// When `true`, local mouse/keyboard events are swallowed and forwarded to the remote peer.
    pub streaming_remote: AtomicBool,
    /// Guards the in-flight `CursorActor` return sequence (`warp -> associate -> show`) so no
    /// duplicate return warp or post-`FocusLeave` remote event can fire during that <1ms window.
    returning_to_local: AtomicBool,
    /// Must be `true` for edge-barrier breakout or `Ctrl+Opt+Shift+S` to engage remote streaming.
    pub peer_connected: AtomicBool,
    /// Monotonic focus epoch fencing all motion/key/button events to their owning transition.
    pub focus_epoch: AtomicU32,
    /// When `true`, the physical seat (Mac) integrates the remote desktop trajectory locally
    /// and emits `InputKind::MouseAbs`, detecting Linux -> Mac return with 0 ms network RTT!
    pub source_owned_trajectory: AtomicBool,
    /// Remote display width/height in logical pixels (updated live by `TopologyUpdate`).
    pub remote_width: AtomicU32,
    pub remote_height: AtomicU32,
    /// Set by `CGDisplayRegisterReconfigurationCallback` when macOS displays change.
    pub displays_dirty: AtomicBool,
    /// Signals `TapContext` to reset its cumulative `MouseAccumulator` on the next streamed delta.
    mouse_acc_reset_pending: AtomicBool,
    /// Normalized `[0.0, 1.0]` coordinate along the trigger edge for the latest crossing.
    pub edge_crossed_norm_bits: AtomicU64,
    /// Set to `true` if `CGEventTapDisabledByTimeout` occurred (signals `ReleaseAll`).
    pub tap_timeout_triggered: AtomicBool,
    /// When `true`, `PLUGGED_IN_PROBE_TAG` events flow normally while physical human input aborts.
    pub probe_mode: AtomicBool,
    /// Set to `true` immediately when physical human input arrives during `probe_mode`.
    pub human_override: AtomicBool,
    /// Packed diagnostic `(event_type << 32) | (tag & 0xffff_ffff)` for human override.
    pub human_override_info: AtomicU64,
    /// Monotonic microsecond timestamp written by `MacSyntheticDriver` right before `CGEventPost`.
    pub probe_post_us: AtomicU64,
    /// Latest measured `CGEventPost -> CGEventTap` callback latency in microseconds.
    pub last_tap_overhead_us: AtomicU64,
    /// Count of huge OS glitch deltas (`|d| > 1000`) suppressed by the sanity guard.
    pub warp_spikes_suppressed: AtomicU64,
    /// Monotonic deadline suppressing probe-driver `warp_abs` human-override false triggers.
    warp_suppress_until_us: AtomicU64,
    /// Monotonic deadline identifying our own `pin_hidden_anchor` `CGWarpMouseCursorPosition`
    /// echo at `hidden_anchor` so it never injects a reverse delta or trips `human_override`.
    pin_warp_until_us: AtomicU64,
    /// Spatial/time guard preventing instant double-crossing on return (`80 ms`).
    reentry_cooldown_until_us: AtomicU64,
    /// Real-HID feel telemetry: timestamp when `CursorActor` finished `return_to_local`.
    pub last_return_done_us: AtomicU64,
    /// Landing `(x, y)` of the last return warp (to measure first real hardware movement off it).
    last_return_x_bits: AtomicU64,
    last_return_y_bits: AtomicU64,
    /// Pending flag cleared on the first local mouse move that leaves the landing point.
    awaiting_first_local_move: AtomicBool,
    /// Measured real-HID `return_dead_us` (from return completion to first moved local event).
    pub last_return_dead_us: AtomicU64,
    /// Measured `CursorActor` WindowServer return transaction duration (`warp -> assoc -> show`).
    pub last_return_actor_us: AtomicU64,
    /// Last non-zero `CGError` observed by `CursorActor` (0 = clean).
    pub last_cursor_cg_error: AtomicI32,
    /// Rate-limited Secure Keyboard Entry (`IsSecureEventInputEnabled`) diagnostic state.
    secure_input: SecureInputMonitor,
    /// Cached edge display bounds (wait-free, updated on startup and display reconfig) so
    /// `return_to_local_with_carry` performs ZERO synchronous WindowServer IPC in the RT callback.
    cached_edge_x_bits: AtomicU64,
    cached_edge_y_bits: AtomicU64,
    cached_edge_w_bits: AtomicU64,
    cached_edge_h_bits: AtomicU64,
    /// Single-owner serialized Quartz cursor actor.
    cursor_actor: CursorActor,
    /// Zero-alloc wake hook invoked on every pushed event / focus transition.
    on_wake: Option<Arc<dyn Fn() + Send + Sync>>,
}

fn safe_seam_anchor(edge: Edge, b: DisplayBounds, norm: f64) -> (f64, f64) {
    let t = norm.clamp(0.05, 0.95);
    let min_y = (b.y + 64.0).min(b.y + b.height * 0.5);
    let max_y = (b.y + b.height - 96.0).max(min_y);
    let min_x = (b.x + 12.0).min(b.x + b.width * 0.5);
    let max_x = (b.x + b.width - 13.0).max(min_x);
    match edge {
        Edge::Left => (min_x, (b.y + t * (b.height - 1.0)).clamp(min_y, max_y)),
        Edge::Right => (max_x, (b.y + t * (b.height - 1.0)).clamp(min_y, max_y)),
        Edge::Top => ((b.x + t * (b.width - 1.0)).clamp(min_x, max_x), min_y),
        Edge::Bottom => ((b.x + t * (b.width - 1.0)).clamp(min_x, max_x), max_y),
    }
}

impl CaptureControl {
    pub fn new(on_wake: Option<Arc<dyn Fn() + Send + Sync>>) -> Arc<Self> {
        let init_bounds = main_display_bounds();
        Arc::new(Self {
            streaming_remote: AtomicBool::new(false),
            returning_to_local: AtomicBool::new(false),
            peer_connected: AtomicBool::new(true),
            focus_epoch: AtomicU32::new(0),
            source_owned_trajectory: AtomicBool::new(true),
            remote_width: AtomicU32::new(1920),
            remote_height: AtomicU32::new(1080),
            displays_dirty: AtomicBool::new(false),
            mouse_acc_reset_pending: AtomicBool::new(false),
            edge_crossed_norm_bits: AtomicU64::new(0.5f64.to_bits()),
            tap_timeout_triggered: AtomicBool::new(false),
            probe_mode: AtomicBool::new(false),
            human_override: AtomicBool::new(false),
            human_override_info: AtomicU64::new(0),
            probe_post_us: AtomicU64::new(0),
            last_tap_overhead_us: AtomicU64::new(0),
            warp_spikes_suppressed: AtomicU64::new(0),
            warp_suppress_until_us: AtomicU64::new(0),
            pin_warp_until_us: AtomicU64::new(0),
            reentry_cooldown_until_us: AtomicU64::new(0),
            last_return_done_us: AtomicU64::new(0),
            last_return_x_bits: AtomicU64::new(0),
            last_return_y_bits: AtomicU64::new(0),
            awaiting_first_local_move: AtomicBool::new(false),
            last_return_dead_us: AtomicU64::new(0),
            last_return_actor_us: AtomicU64::new(0),
            last_cursor_cg_error: AtomicI32::new(0),
            secure_input: SecureInputMonitor::new(),
            cached_edge_x_bits: AtomicU64::new(init_bounds.x.to_bits()),
            cached_edge_y_bits: AtomicU64::new(init_bounds.y.to_bits()),
            cached_edge_w_bits: AtomicU64::new(init_bounds.width.to_bits()),
            cached_edge_h_bits: AtomicU64::new(init_bounds.height.to_bits()),
            cursor_actor: CursorActor::spawn_quartz(),
            on_wake,
        })
    }

    pub fn update_cached_edge_bounds(&self, b: DisplayBounds) {
        self.cached_edge_x_bits
            .store(b.x.to_bits(), Ordering::Relaxed);
        self.cached_edge_y_bits
            .store(b.y.to_bits(), Ordering::Relaxed);
        self.cached_edge_w_bits
            .store(b.width.to_bits(), Ordering::Relaxed);
        self.cached_edge_h_bits
            .store(b.height.to_bits(), Ordering::Relaxed);
    }

    #[inline]
    pub fn cached_edge_bounds(&self) -> DisplayBounds {
        DisplayBounds {
            x: f64::from_bits(self.cached_edge_x_bits.load(Ordering::Relaxed)),
            y: f64::from_bits(self.cached_edge_y_bits.load(Ordering::Relaxed)),
            width: f64::from_bits(self.cached_edge_w_bits.load(Ordering::Relaxed)).max(1.0),
            height: f64::from_bits(self.cached_edge_h_bits.load(Ordering::Relaxed)).max(1.0),
        }
    }

    /// Re-pin the still-hidden cursor to `(ax, ay)` on `CursorActor` (non-blocking).
    #[inline]
    pub fn pin_hidden_anchor(&self, ax: f64, ay: f64) {
        let deadline = now_monotonic_us() + 40_000;
        self.warp_suppress_until_us
            .store(deadline, Ordering::SeqCst);
        self.pin_warp_until_us.store(deadline, Ordering::SeqCst);
        self.cursor_actor.pin_hidden_anchor(ax, ay);
    }

    #[inline]
    pub fn wake(&self) {
        if let Some(ref f) = self.on_wake {
            f();
        }
    }

    /// Returns the cached macOS Secure Keyboard Entry state observed by capture diagnostics.
    #[inline]
    #[must_use]
    pub fn is_secure_input_active(&self) -> bool {
        self.secure_input.is_active()
    }

    /// Number of Secure Keyboard Entry state transitions observed since capture started.
    #[inline]
    #[must_use]
    pub fn secure_input_transition_count(&self) -> u64 {
        self.secure_input.transitions()
    }

    /// Query `IsSecureEventInputEnabled()` immediately, update cached state and rate-limited
    /// transition diagnostics, and return whether local Secure Input is active right now.
    pub fn refresh_secure_input_status(&self) -> bool {
        let now_us = now_monotonic_us();
        self.secure_input
            .last_poll_us
            .store(now_us.max(1), Ordering::Release);
        let active = is_secure_event_input_enabled();
        let (changed, action) = self.secure_input.record_sample(active, now_us);
        if changed {
            SecureInputMonitor::emit_log(action);
            self.wake();
        }
        active
    }

    #[inline]
    fn poll_secure_input_if_due(&self, now_us: u64) {
        if !self.secure_input.should_poll(now_us) {
            return;
        }
        let active = is_secure_event_input_enabled();
        let (changed, action) = self.secure_input.record_sample(active, now_us);
        if changed {
            SecureInputMonitor::emit_log(action);
            self.wake();
        }
    }

    /// Update remote screen logical dimensions (from `ControlMessage::TopologyUpdate`).
    pub fn set_remote_dimensions(&self, width: u32, height: u32) {
        if width > 0 && height > 0 {
            self.remote_width.store(width, Ordering::Relaxed);
            self.remote_height.store(height, Ordering::Relaxed);
        }
    }

    /// Enable or disable source-owned unified trajectory (default `true`).
    pub fn set_source_owned_trajectory(&self, enabled: bool) {
        self.source_owned_trajectory
            .store(enabled, Ordering::Relaxed);
    }

    /// Advance and return the next monotonic focus epoch (`>= 1`).
    #[inline]
    pub fn next_epoch(&self) -> u32 {
        let prev = self.focus_epoch.fetch_add(1, Ordering::AcqRel);
        prev.wrapping_add(1).max(1)
    }

    #[inline]
    pub fn current_epoch(&self) -> u32 {
        self.focus_epoch.load(Ordering::Acquire)
    }

    /// Suppress probe-driver `warp_abs` notifications from tripping `human_override`.
    pub fn suppress_warp_for_ms(&self, ms: u64) {
        self.warp_suppress_until_us
            .store(now_monotonic_us() + ms * 1_000, Ordering::SeqCst);
    }

    /// Enter or exit remote streaming. On departure, hides & dissociates **at a safe seam anchor**
    /// via [`CursorActor`] (zero corner-park warp, never touching Menu Bar/Dock/Hot Corners).
    pub fn set_streaming_remote(self: &Arc<Self>, active: bool) {
        self.set_streaming_remote_opts(active, true, None);
    }

    fn set_streaming_remote_opts(
        self: &Arc<Self>,
        active: bool,
        reset_mouse_acc: bool,
        anchor: Option<(f64, f64)>,
    ) {
        if active {
            self.returning_to_local.store(false, Ordering::SeqCst);
            let was_active = self.streaming_remote.swap(true, Ordering::SeqCst);
            if !was_active {
                if reset_mouse_acc {
                    self.mouse_acc_reset_pending.store(true, Ordering::Release);
                }
                self.wake();
                if anchor.is_some() {
                    let deadline = now_monotonic_us() + 40_000;
                    self.warp_suppress_until_us
                        .store(deadline, Ordering::SeqCst);
                    self.pin_warp_until_us.store(deadline, Ordering::SeqCst);
                }
                self.cursor_actor.enter_remote_at_anchor(anchor);
            }
        } else if self.streaming_remote.load(Ordering::Acquire)
            && !self.returning_to_local.swap(true, Ordering::SeqCst)
        {
            let ctrl = self.clone();
            self.cursor_actor.return_to_local(None, move |res| {
                ctrl.finish_return(None, res);
            });
        }
    }

    /// Mark peer connectivity state; when transitioning to disconnected, immediately restores
    /// local cursor/keyboard control via [`CursorActor`].
    pub fn set_peer_connected(self: &Arc<Self>, connected: bool) {
        self.peer_connected.store(connected, Ordering::SeqCst);
        if !connected {
            self.set_streaming_remote(false);
        }
    }

    /// Return control to Mac and place the **still-hidden, dissociated** cursor at
    /// `edge_point(edge, norm) + (carry_dx, carry_dy)` before associating and showing it.
    pub fn return_to_local_with_carry(
        self: &Arc<Self>,
        edge: Edge,
        norm: f64,
        carry_dx: f64,
        carry_dy: f64,
    ) {
        if !self.streaming_remote.load(Ordering::Acquire) {
            return;
        }
        if self.returning_to_local.swap(true, Ordering::SeqCst) {
            // Return already in flight on CursorActor: never issue a double-warp!
            return;
        }
        let b = self.cached_edge_bounds();
        let t = norm.clamp(0.02, 0.98);
        let (base_x, base_y) = match edge {
            Edge::Left => (b.x + 2.0, b.y + t * (b.height - 1.0)),
            Edge::Right => (b.x + b.width - 3.0, b.y + t * (b.height - 1.0)),
            Edge::Top => (b.x + t * (b.width - 1.0), b.y + 2.0),
            Edge::Bottom => (b.x + t * (b.width - 1.0), b.y + b.height - 3.0),
        };
        // Ensure at least a 4px inset if carry is zero so we don't immediately re-hit `dist <= 2`.
        let (min_dx, min_dy) = if carry_dx.abs() < 4.0 && carry_dy.abs() < 4.0 {
            match edge {
                Edge::Left => (8.0, 0.0),
                Edge::Right => (-8.0, 0.0),
                Edge::Top => (0.0, 8.0),
                Edge::Bottom => (0.0, -8.0),
            }
        } else {
            (0.0, 0.0)
        };
        let x = (base_x + carry_dx + min_dx).clamp(b.x + 2.0, b.x + b.width - 3.0);
        let y = (base_y + carry_dy + min_dy).clamp(b.y + 2.0, b.y + b.height - 3.0);

        let ctrl = self.clone();
        self.cursor_actor.return_to_local(Some((x, y)), move |res| {
            ctrl.finish_return(Some((x, y)), res);
        });
    }

    /// Convenience wrapper with zero carry.
    pub fn return_to_local(self: &Arc<Self>, edge: Edge, norm: f64) {
        self.return_to_local_with_carry(edge, norm, 0.0, 0.0);
    }

    fn finish_return(&self, landing: Option<(f64, f64)>, res: CursorReturnResult) {
        let first_err = if res.warp_err != 0 {
            res.warp_err
        } else if res.associate_err != 0 {
            res.associate_err
        } else {
            res.show_err
        };
        if first_err != 0 {
            self.last_cursor_cg_error
                .store(first_err, Ordering::Relaxed);
        }
        self.last_return_actor_us
            .store(res.actor_us, Ordering::Relaxed);
        let now = now_monotonic_us();
        self.reentry_cooldown_until_us
            .store(now + 80_000, Ordering::SeqCst);
        self.last_return_done_us.store(now, Ordering::Relaxed);
        if let Some((lx, ly)) = landing {
            self.last_return_x_bits
                .store(lx.to_bits(), Ordering::Relaxed);
            self.last_return_y_bits
                .store(ly.to_bits(), Ordering::Relaxed);
            self.awaiting_first_local_move
                .store(true, Ordering::Release);
        }
        // Flip streaming_remote = false ONLY AFTER warp -> associate(1) -> show have completed!
        self.streaming_remote.store(false, Ordering::SeqCst);
        self.returning_to_local.store(false, Ordering::SeqCst);
        self.wake();
    }
}

unsafe extern "C" fn display_reconfig_callback(
    _display: CGDirectDisplayID,
    _flags: u32,
    user_info: *mut c_void,
) {
    if user_info.is_null() {
        return;
    }
    // SAFETY: `user_info` points to `CaptureControl` retained by `MacInputCapture` until
    // `CGDisplayRemoveReconfigurationCallback` is called in `Drop`.
    let ctrl = unsafe { &*(user_info as *const CaptureControl) };
    ctrl.displays_dirty.store(true, Ordering::Release);
}

struct TapContext {
    producer: Producer<InputEvent>,
    control: Arc<CaptureControl>,
    tap_port: CFMachPortRef,
    origin: Instant,
    seq: u64,
    /// Bounds of the specific online display touching `trigger_edge` (matches `return_to_local`).
    edge_bounds: DisplayBounds,
    trigger_edge: Edge,
    barrier: EdgeBarrier,
    return_barrier: EdgeBarrier,
    prev_flags: u64,
    mouse_acc: MouseAccumulator,
    last_prewarm_us: u64,
    /// Safe seam anchor where the hidden Mac cursor is kept pinned while remote.
    hidden_anchor: (f64, f64),
    /// Last timestamp we dispatched a background `pin_hidden_anchor` warp (rate-limits IPC).
    last_pin_us: u64,
    /// Source-owned fractional logical coordinates on the remote display.
    remote_x: f64,
    remote_y: f64,
    remote_w: f64,
    remote_h: f64,
}

impl TapContext {
    #[inline]
    fn push(&mut self, kind: InputKind, code: u16, val_a: i32, val_b: i32) {
        self.seq = self.seq.wrapping_add(1);
        let ts_us = now_monotonic_us();
        let epoch = self.control.current_epoch();
        let _ = self
            .producer
            .push(InputEvent::new(self.seq, ts_us, kind, code, val_a, val_b).with_epoch(epoch));
        self.control.wake();
    }

    #[inline]
    fn push_in_epoch(&mut self, epoch: u32, kind: InputKind, code: u16, val_a: i32, val_b: i32) {
        self.seq = self.seq.wrapping_add(1);
        let ts_us = now_monotonic_us();
        let _ = self
            .producer
            .push(InputEvent::new(self.seq, ts_us, kind, code, val_a, val_b).with_epoch(epoch));
        self.control.wake();
    }

    fn init_remote_cursor(&mut self, norm_t: f64) {
        let w = (self.control.remote_width.load(Ordering::Relaxed) as f64).max(1.0);
        let h = (self.control.remote_height.load(Ordering::Relaxed) as f64).max(1.0);
        self.remote_w = w;
        self.remote_h = h;
        let t = norm_t.clamp(0.02, 0.98);
        // Remote entry edge is opposite of our trigger_edge!
        match self.trigger_edge {
            Edge::Left => {
                // Entering Linux Right edge
                self.remote_x = (w - 4.0).max(0.0);
                self.remote_y = t * (h - 1.0);
            }
            Edge::Right => {
                // Entering Linux Left edge
                self.remote_x = 4.0_f64.min(w - 1.0);
                self.remote_y = t * (h - 1.0);
            }
            Edge::Top => {
                // Entering Linux Bottom edge
                self.remote_x = t * (w - 1.0);
                self.remote_y = (h - 4.0).max(0.0);
            }
            Edge::Bottom => {
                // Entering Linux Top edge
                self.remote_x = t * (w - 1.0);
                self.remote_y = 4.0_f64.min(h - 1.0);
            }
        }
        self.return_barrier.reset();
    }

    /// Advance the source-owned remote trajectory by `(dx, dy)`.
    /// Returns `Some((return_norm, carry_dx, carry_dy))` if the cursor crossed back into Mac!
    fn step_remote_trajectory(&mut self, dx: f64, dy: f64, now_us: u64) -> Option<(f64, f64, f64)> {
        let next_x = self.remote_x + dx;
        let next_y = self.remote_y + dy;
        let max_x = (self.remote_w - 1.0).max(1.0);
        let max_y = (self.remote_h - 1.0).max(1.0);

        // Compute exact 2D seam intersection & remainder when crossing back through remote return edge.
        let (outward, intersect_pos, edge_len, carry_dx, carry_dy) = match self.trigger_edge {
            Edge::Left => {
                // Remote return edge is Right (`x > max_x`)
                if next_x > max_x {
                    let over_x = next_x - max_x;
                    let frac = if dx.abs() > 1e-6 {
                        ((max_x - self.remote_x) / dx).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let hit_y = (self.remote_y + dy * frac).clamp(0.0, max_y);
                    (over_x, hit_y, self.remote_h, over_x, dy * (1.0 - frac))
                } else {
                    (0.0, self.remote_y, self.remote_h, 0.0, 0.0)
                }
            }
            Edge::Right => {
                // Remote return edge is Left (`x < 0.0`)
                if next_x < 0.0 {
                    let over_x = -next_x;
                    let frac = if dx.abs() > 1e-6 {
                        (self.remote_x / -dx).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let hit_y = (self.remote_y + dy * frac).clamp(0.0, max_y);
                    (over_x, hit_y, self.remote_h, -over_x, dy * (1.0 - frac))
                } else {
                    (0.0, self.remote_y, self.remote_h, 0.0, 0.0)
                }
            }
            Edge::Top => {
                // Remote return edge is Bottom (`y > max_y`)
                if next_y > max_y {
                    let over_y = next_y - max_y;
                    let frac = if dy.abs() > 1e-6 {
                        ((max_y - self.remote_y) / dy).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let hit_x = (self.remote_x + dx * frac).clamp(0.0, max_x);
                    (over_y, hit_x, self.remote_w, dx * (1.0 - frac), over_y)
                } else {
                    (0.0, self.remote_x, self.remote_w, 0.0, 0.0)
                }
            }
            Edge::Bottom => {
                // Remote return edge is Top (`y < 0.0`)
                if next_y < 0.0 {
                    let over_y = -next_y;
                    let frac = if dy.abs() > 1e-6 {
                        (self.remote_y / -dy).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let hit_x = (self.remote_x + dx * frac).clamp(0.0, max_x);
                    (over_y, hit_x, self.remote_w, dx * (1.0 - frac), -over_y)
                } else {
                    (0.0, self.remote_x, self.remote_w, 0.0, 0.0)
                }
            }
        };

        self.remote_x = next_x.clamp(0.0, max_x);
        self.remote_y = next_y.clamp(0.0, max_y);

        if outward > 0.0
            && let Some(norm) = self
                .return_barrier
                .push(outward, intersect_pos, edge_len, now_us)
        {
            return Some((norm, carry_dx, carry_dy));
        }
        None
    }

    #[inline]
    fn remote_abs_wire(&self) -> (i32, i32) {
        let max_x = (self.remote_w - 1.0).max(1.0);
        let max_y = (self.remote_h - 1.0).max(1.0);
        let ax = ((self.remote_x / max_x).clamp(0.0, 1.0) * 65_535.0).round() as i32;
        let ay = ((self.remote_y / max_y).clamp(0.0, 1.0) * 65_535.0).round() as i32;
        (ax, ay)
    }

    fn emit_modifier_diff(&mut self, new_flags: u64) {
        const MODS: &[(u64, u8)] = &[
            (NX_DEVICELSHIFTKEYMASK, hid::KEY_LEFT_SHIFT),
            (NX_DEVICERSHIFTKEYMASK, hid::KEY_RIGHT_SHIFT),
            (NX_DEVICELCTLKEYMASK, hid::KEY_LEFT_CTRL),
            (NX_DEVICERCTLKEYMASK, hid::KEY_RIGHT_CTRL),
            (NX_DEVICELALTKEYMASK, hid::KEY_LEFT_ALT),
            (NX_DEVICERALTKEYMASK, hid::KEY_RIGHT_ALT),
            (NX_DEVICELCMDKEYMASK, hid::KEY_LEFT_GUI),
            (NX_DEVICERCMDKEYMASK, hid::KEY_RIGHT_GUI),
            (kCGEventFlagMaskAlphaShift, hid::KEY_CAPS_LOCK),
        ];
        let diff = self.prev_flags ^ new_flags;
        self.prev_flags = new_flags;
        for &(mask, hid_key) in MODS {
            if (diff & mask) != 0 {
                let kind = if (new_flags & mask) != 0 {
                    InputKind::KeyDown
                } else {
                    InputKind::KeyUp
                };
                self.push(kind, hid_key as u16, 0, 0);
            }
        }
    }
}

#[allow(non_upper_case_globals)]
unsafe extern "C" fn event_tap_callback(
    _proxy: CGEventTapProxy,
    event_type: u32,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef {
    if user_info.is_null() {
        return event;
    }
    // SAFETY: `user_info` points to the pinned `Box<TapContext>` owned by the runloop thread
    // for the entire lifetime of the tap.
    let ctx = unsafe { &mut *(user_info as *mut TapContext) };

    if event_type == kCGEventTapDisabledByTimeout || event_type == kCGEventTapDisabledByUserInput {
        if !ctx.control.tap_timeout_triggered.load(Ordering::Relaxed) {
            ctx.control
                .tap_timeout_triggered
                .store(true, Ordering::SeqCst);
            ctx.control.wake();
        }
        // SAFETY: Re-enables our own non-null `CFMachPortRef` immediately.
        unsafe {
            CGEventTapEnable(ctx.tap_port, true);
        }
        return event;
    }

    if ctx.control.displays_dirty.swap(false, Ordering::AcqRel) {
        ctx.edge_bounds = edge_display_bounds(ctx.trigger_edge);
        ctx.control.update_cached_edge_bounds(ctx.edge_bounds);
    }

    // Ignore events injected by `plugged-in` itself to prevent feedback loops.
    // SAFETY: `event` is a valid non-null `CGEventRef` supplied by CoreGraphics.
    let tag = unsafe { CGEventGetIntegerValueField(event, kCGEventSourceUserData) };
    if tag == PLUGGED_IN_SELF_TAG {
        return event;
    }

    ctx.control.poll_secure_input_if_due(now_monotonic_us());

    // Filter out our own untagged `CGWarpMouseCursorPosition(hidden_anchor)` echo while remote
    // so it NEVER feeds a snap-back delta into `step_remote_trajectory` or trips `human_override`.
    if tag == 0
        && (event_type == kCGEventMouseMoved
            || event_type == kCGEventLeftMouseDragged
            || event_type == kCGEventRightMouseDragged
            || event_type == kCGEventOtherMouseDragged)
        && ctx.control.streaming_remote.load(Ordering::Acquire)
    {
        let pin_until = ctx.control.pin_warp_until_us.load(Ordering::Relaxed);
        if pin_until != 0 && now_monotonic_us() < pin_until {
            // SAFETY: `event` is valid.
            let loc = unsafe { CGEventGetLocation(event) };
            if (loc.x - ctx.hidden_anchor.0).abs() <= 2.0
                && (loc.y - ctx.hidden_anchor.1).abs() <= 2.0
            {
                return ptr::null_mut();
            }
        }
    }

    if tag == PLUGGED_IN_PROBE_TAG {
        let post_us = ctx.control.probe_post_us.load(Ordering::Relaxed);
        if post_us != 0 {
            let delta = now_monotonic_us().saturating_sub(post_us);
            ctx.control
                .last_tap_overhead_us
                .store(delta, Ordering::Relaxed);
        }
    } else if ctx.control.probe_mode.load(Ordering::Relaxed) {
        let is_human_input = match event_type {
            kCGEventKeyDown
            | kCGEventLeftMouseDown
            | kCGEventRightMouseDown
            | kCGEventOtherMouseDown => true,
            kCGEventMouseMoved
            | kCGEventLeftMouseDragged
            | kCGEventRightMouseDragged
            | kCGEventOtherMouseDragged => {
                let sup = ctx.control.warp_suppress_until_us.load(Ordering::Relaxed);
                if sup != 0 && now_monotonic_us() < sup {
                    false
                } else {
                    // SAFETY: `event` is valid.
                    let (dx, dy) = unsafe {
                        (
                            CGEventGetIntegerValueField(event, kCGMouseEventDeltaX),
                            CGEventGetIntegerValueField(event, kCGMouseEventDeltaY),
                        )
                    };
                    dx.abs() >= 25 || dy.abs() >= 25
                }
            }
            _ => false,
        };
        if is_human_input {
            let info = ((event_type as u64) << 32) | ((tag as u64) & 0xFFFF_FFFF);
            ctx.control
                .human_override_info
                .store(info, Ordering::Relaxed);
            ctx.control.human_override.store(true, Ordering::SeqCst);
            ctx.control.probe_mode.store(false, Ordering::SeqCst);
            ctx.control.set_streaming_remote(false);
            ctx.control.wake();
            return event;
        }
    }

    let streaming = ctx.control.streaming_remote.load(Ordering::Acquire);

    if !streaming {
        // Real-HID feel telemetry: measure exact microseconds from return completion to first
        // local mouse event whose `CGEventGetLocation` actually moves off the landing point!
        if ctx
            .control
            .awaiting_first_local_move
            .load(Ordering::Relaxed)
            && (event_type == kCGEventMouseMoved
                || event_type == kCGEventLeftMouseDragged
                || event_type == kCGEventRightMouseDragged)
        {
            // SAFETY: `event` is valid.
            let loc = unsafe { CGEventGetLocation(event) };
            let lx = f64::from_bits(ctx.control.last_return_x_bits.load(Ordering::Relaxed));
            let ly = f64::from_bits(ctx.control.last_return_y_bits.load(Ordering::Relaxed));
            if (loc.x - lx).abs() >= 1.0 || (loc.y - ly).abs() >= 1.0 {
                ctx.control
                    .awaiting_first_local_move
                    .store(false, Ordering::Release);
                let done_us = ctx.control.last_return_done_us.load(Ordering::Relaxed);
                if done_us != 0 {
                    let dead = now_monotonic_us().saturating_sub(done_us);
                    ctx.control
                        .last_return_dead_us
                        .store(dead, Ordering::Relaxed);
                }
            }
        }

        // Never trap local input when no remote peer is connected!
        if !ctx.control.peer_connected.load(Ordering::Relaxed) {
            return event;
        }

        // Hotkey toggle: Ctrl+Opt+Shift+S (kVK_ANSI_S = 0x01) immediately starts streaming to remote.
        if event_type == kCGEventKeyDown {
            // SAFETY: `event` is valid.
            let (vk, flags) = unsafe {
                (
                    CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode) as u16,
                    CGEventGetFlags(event),
                )
            };
            if vk == 0x01
                && (flags & kCGEventFlagMaskControl) != 0
                && (flags & kCGEventFlagMaskAlternate) != 0
                && (flags & kCGEventFlagMaskShift) != 0
            {
                let epoch = ctx.control.next_epoch();
                ctx.control
                    .edge_crossed_norm_bits
                    .store(0.5f64.to_bits(), Ordering::SeqCst);
                ctx.mouse_acc.reset();
                ctx.init_remote_cursor(0.5);
                let anchor = safe_seam_anchor(ctx.trigger_edge, ctx.edge_bounds, 0.5);
                ctx.hidden_anchor = anchor;
                ctx.push_in_epoch(epoch, InputKind::FocusEnter, 0, 500_000, 0);
                ctx.control
                    .set_streaming_remote_opts(true, false, Some(anchor));
                return ptr::null_mut();
            }
        }

        let cooldown = ctx
            .control
            .reentry_cooldown_until_us
            .load(Ordering::Relaxed);
        let cooldown_active = if cooldown == 0 {
            false
        } else if now_monotonic_us() >= cooldown {
            ctx.control
                .reentry_cooldown_until_us
                .store(0, Ordering::Relaxed);
            false
        } else {
            true
        };
        if !cooldown_active
            && (event_type == kCGEventMouseMoved
                || event_type == kCGEventLeftMouseDragged
                || event_type == kCGEventRightMouseDragged)
        {
            // SAFETY: `event` is valid; reads pointer location and delta.
            let (loc, dx, dy) = unsafe {
                (
                    CGEventGetLocation(event),
                    CGEventGetIntegerValueField(event, kCGMouseEventDeltaX) as f64,
                    CGEventGetIntegerValueField(event, kCGMouseEventDeltaY) as f64,
                )
            };
            let b = ctx.edge_bounds;
            let (dist_to_edge, outward, pos, len) = match ctx.trigger_edge {
                Edge::Right => (
                    (b.x + b.width - 1.0 - loc.x).max(0.0),
                    dx,
                    loc.y - b.y,
                    b.height,
                ),
                Edge::Left => ((loc.x - b.x).max(0.0), -dx, loc.y - b.y, b.height),
                Edge::Top => ((loc.y - b.y).max(0.0), -dy, loc.x - b.x, b.width),
                Edge::Bottom => (
                    (b.y + b.height - 1.0 - loc.y).max(0.0),
                    dy,
                    loc.x - b.x,
                    b.width,
                ),
            };
            let at_edge = dist_to_edge <= 2.0;
            // Proximity pre-warm within 240px when gliding toward the seam (max 12.5 Hz).
            if !at_edge && dist_to_edge <= 240.0 && outward > 0.0 && len > 0.0 {
                let now_mono = now_monotonic_us();
                if now_mono.saturating_sub(ctx.last_prewarm_us) >= 80_000 {
                    ctx.last_prewarm_us = now_mono;
                    let norm_micros = ((pos / len).clamp(0.0, 1.0) * 1_000_000.0).round() as i32;
                    ctx.push(InputKind::PreWarm, 0, norm_micros, 0);
                }
            }
            if at_edge && outward > 0.0 {
                let now_us = ctx.origin.elapsed().as_micros() as u64;
                if let Some(norm_t) = ctx.barrier.push(outward, pos, len, now_us) {
                    let epoch = ctx.control.next_epoch();
                    ctx.control
                        .edge_crossed_norm_bits
                        .store(norm_t.to_bits(), Ordering::SeqCst);
                    ctx.mouse_acc.reset();
                    ctx.init_remote_cursor(norm_t);
                    let norm_micros = (norm_t.clamp(0.0, 1.0) * 1_000_000.0).round() as i32;
                    ctx.push_in_epoch(epoch, InputKind::FocusEnter, 0, norm_micros, 0);
                    let ov_dx = dx.round() as i32;
                    let ov_dy = dy.round() as i32;
                    if (ov_dx != 0 || ov_dy != 0) && ov_dx.abs() <= 400 && ov_dy.abs() <= 400 {
                        if ctx.control.source_owned_trajectory.load(Ordering::Relaxed) {
                            let _ = ctx.step_remote_trajectory(dx, dy, now_us);
                            let (ax, ay) = ctx.remote_abs_wire();
                            ctx.push_in_epoch(epoch, InputKind::MouseAbs, 0, ax, ay);
                        } else {
                            let (ax, ay) = ctx.mouse_acc.push_delta(ov_dx, ov_dy);
                            ctx.push_in_epoch(epoch, InputKind::MouseAccum, 0, ax, ay);
                        }
                    }
                    let anchor = safe_seam_anchor(ctx.trigger_edge, ctx.edge_bounds, norm_t);
                    ctx.hidden_anchor = anchor;
                    ctx.control
                        .set_streaming_remote_opts(true, false, Some(anchor));
                    return ptr::null_mut();
                }
            }
        }
        return event;
    }

    // Streaming to remote peer: if CursorActor is already executing the <1ms return
    // sequence (`warp -> associate(1) -> show`), swallow without emitting post-Leave events.
    if ctx.control.returning_to_local.load(Ordering::Acquire) {
        return ptr::null_mut();
    }

    // Streaming to remote peer: translate event onto wait-free ring and swallow locally.
    match event_type {
        kCGEventMouseMoved
        | kCGEventLeftMouseDragged
        | kCGEventRightMouseDragged
        | kCGEventOtherMouseDragged => {
            // SAFETY: `event` is valid.
            let (loc, dx, dy) = unsafe {
                (
                    CGEventGetLocation(event),
                    CGEventGetIntegerValueField(event, kCGMouseEventDeltaX) as i32,
                    CGEventGetIntegerValueField(event, kCGMouseEventDeltaY) as i32,
                )
            };
            // Defensive sanity guard against rogue OS jumps (>1000px in a single HID tick).
            if dx.abs() > 1000 || dy.abs() > 1000 {
                ctx.control
                    .warp_spikes_suppressed
                    .fetch_add(1, Ordering::Relaxed);
                return ptr::null_mut();
            }
            // If macOS ignored background `CGAssociateMouseAndMouseCursorPosition(0)` and let
            // the hidden cursor drift away from our safe seam anchor, re-pin it on CursorActor
            // so it never wanders across Mac apps, Dock, Menu Bar, or Hot Corners.
            let drift_x = (loc.x - ctx.hidden_anchor.0).abs();
            let drift_y = (loc.y - ctx.hidden_anchor.1).abs();
            if drift_x > 4.0 || drift_y > 4.0 {
                let now_mono = now_monotonic_us();
                if drift_x > 24.0
                    || drift_y > 24.0
                    || now_mono.saturating_sub(ctx.last_pin_us) >= 8_000
                {
                    ctx.last_pin_us = now_mono;
                    ctx.control
                        .pin_hidden_anchor(ctx.hidden_anchor.0, ctx.hidden_anchor.1);
                }
            }
            if dx != 0 || dy != 0 {
                if ctx
                    .control
                    .mouse_acc_reset_pending
                    .swap(false, Ordering::AcqRel)
                {
                    ctx.mouse_acc.reset();
                    let norm =
                        f64::from_bits(ctx.control.edge_crossed_norm_bits.load(Ordering::Relaxed));
                    let norm_clamped = if norm.is_finite() { norm } else { 0.5 };
                    ctx.init_remote_cursor(norm_clamped);
                    ctx.hidden_anchor =
                        safe_seam_anchor(ctx.trigger_edge, ctx.edge_bounds, norm_clamped);
                    ctx.control
                        .pin_hidden_anchor(ctx.hidden_anchor.0, ctx.hidden_anchor.1);
                }
                if ctx.control.source_owned_trajectory.load(Ordering::Relaxed) {
                    let now_us = ctx.origin.elapsed().as_micros() as u64;
                    if let Some((ret_norm, carry_dx, carry_dy)) =
                        ctx.step_remote_trajectory(dx as f64, dy as f64, now_us)
                    {
                        // 0-RTT LOCAL RETURN! Physical seat detected Linux -> Mac return on the
                        // exact crossing sample: notify Linux to release keys & restore Mac
                        // cursor with exact 2D carry via serialized CursorActor!
                        let epoch = ctx.control.current_epoch();
                        let norm_micros = (ret_norm.clamp(0.0, 1.0) * 1_000_000.0).round() as i32;
                        ctx.push_in_epoch(epoch, InputKind::FocusLeave, 0, norm_micros, 0);
                        ctx.control
                            .edge_crossed_norm_bits
                            .store(ret_norm.to_bits(), Ordering::SeqCst);
                        ctx.control.return_to_local_with_carry(
                            ctx.trigger_edge,
                            ret_norm,
                            carry_dx,
                            carry_dy,
                        );
                        return ptr::null_mut();
                    }
                    let (ax, ay) = ctx.remote_abs_wire();
                    ctx.push(InputKind::MouseAbs, 0, ax, ay);
                } else {
                    let (ax, ay) = ctx.mouse_acc.push_delta(dx, dy);
                    ctx.push(InputKind::MouseAccum, 0, ax, ay);
                }
            }
        }
        kCGEventLeftMouseDown => ctx.push(InputKind::MouseButton, 0, 1, 0),
        kCGEventLeftMouseUp => ctx.push(InputKind::MouseButton, 0, 0, 0),
        kCGEventRightMouseDown => ctx.push(InputKind::MouseButton, 1, 1, 0),
        kCGEventRightMouseUp => ctx.push(InputKind::MouseButton, 1, 0, 0),
        kCGEventOtherMouseDown | kCGEventOtherMouseUp => {
            // SAFETY: `event` is valid.
            let btn =
                unsafe { CGEventGetIntegerValueField(event, kCGMouseEventButtonNumber) as u16 };
            let pressed = if event_type == kCGEventOtherMouseDown {
                1
            } else {
                0
            };
            ctx.push(InputKind::MouseButton, btn, pressed, 0);
        }
        kCGEventKeyDown | kCGEventKeyUp => {
            // SAFETY: `event` is valid.
            let (vk, flags) = unsafe {
                (
                    CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode) as u16,
                    CGEventGetFlags(event),
                )
            };
            // Emergency local-release escape hatch: Ctrl+Alt+Shift+Esc always returns control to Mac.
            if event_type == kCGEventKeyDown
                && vk == 0x35
                && (flags & kCGEventFlagMaskControl) != 0
                && (flags & kCGEventFlagMaskAlternate) != 0
                && (flags & kCGEventFlagMaskShift) != 0
            {
                let epoch = ctx.control.current_epoch();
                ctx.push_in_epoch(epoch, InputKind::FocusLeave, 0, 500_000, 0);
                ctx.control.set_streaming_remote(false);
                return ptr::null_mut();
            }
            if let Some(hid_key) = macos_to_hid(vk) {
                let kind = if event_type == kCGEventKeyDown {
                    InputKind::KeyDown
                } else {
                    InputKind::KeyUp
                };
                ctx.push(kind, hid_key as u16, 0, 0);
            }
        }
        kCGEventFlagsChanged => {
            // SAFETY: `event` is valid.
            let flags = unsafe { CGEventGetFlags(event) };
            ctx.emit_modifier_diff(flags);
        }
        kCGEventScrollWheel => {
            // SAFETY: `event` is valid.
            let (is_cont, packed_phase, dx, dy) = unsafe {
                let cont = CGEventGetIntegerValueField(event, kCGScrollWheelEventIsContinuous) != 0;
                if cont {
                    let scroll = crate::macos::viewer_tap::cg_scroll_phase_to_protocol(
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventScrollPhase),
                    );
                    let momentum = crate::macos::viewer_tap::cg_momentum_phase_to_protocol(
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventMomentumPhase),
                    );
                    (
                        true,
                        plugged_in_protocol::ScrollPhase::pack(scroll, momentum),
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventPointDeltaAxis2)
                            as i32,
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventPointDeltaAxis1)
                            as i32,
                    )
                } else {
                    (
                        false,
                        0,
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventDeltaAxis2) as i32,
                        CGEventGetIntegerValueField(event, kCGScrollWheelEventDeltaAxis1) as i32,
                    )
                }
            };
            if is_cont {
                ctx.push(
                    InputKind::ScrollContinuous,
                    packed_phase,
                    dx * 256,
                    dy * 256,
                );
            } else {
                ctx.push(InputKind::ScrollDiscrete, 0, dx * 120, dy * 120);
            }
        }
        _ => {}
    }

    ptr::null_mut()
}

pub struct MacInputCapture {
    pub control: Arc<CaptureControl>,
    run_loop: usize,
    reconfig_user_info: usize,
    _latency_guard: LatencyCriticalGuard,
    handle: Option<JoinHandle<()>>,
}

impl MacInputCapture {
    pub fn start(
        producer: Producer<InputEvent>,
        trigger_edge: Edge,
        barrier_cfg: EdgeBarrierConfig,
        on_wake: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, PlatformError> {
        if !has_accessibility_permission() {
            return Err(PlatformError::PermissionDenied(
                "macOS Accessibility permission required for CGEventTap".into(),
            ));
        }

        let control = CaptureControl::new(on_wake);
        let init_edge_bounds = edge_display_bounds(trigger_edge);
        control.update_cached_edge_bounds(init_edge_bounds);
        let _ = control.refresh_secure_input_status();
        let init_anchor = safe_seam_anchor(trigger_edge, init_edge_bounds, 0.5);
        let latency_guard = LatencyCriticalGuard::acquire();
        let control_thread = control.clone();
        let (tx, rx) = std::sync::mpsc::channel::<Result<usize, PlatformError>>();

        let handle = thread::Builder::new()
            .name("plugged-in-macos-tap".into())
            .spawn(move || {
                // SAFETY: Pure pthread QoS hint elevating the tap runloop to interactive priority.
                unsafe {
                    let _ = pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
                }
                let mut ctx = Box::new(TapContext {
                    producer,
                    control: control_thread,
                    tap_port: ptr::null_mut(),
                    origin: Instant::now(),
                    seq: 0,
                    edge_bounds: init_edge_bounds,
                    trigger_edge,
                    barrier: EdgeBarrier::new(barrier_cfg),
                    return_barrier: EdgeBarrier::new(barrier_cfg),
                    prev_flags: 0,
                    mouse_acc: MouseAccumulator::new(),
                    last_prewarm_us: 0,
                    hidden_anchor: init_anchor,
                    last_pin_us: 0,
                    remote_x: 960.0,
                    remote_y: 540.0,
                    remote_w: 1920.0,
                    remote_h: 1080.0,
                });

                let mask: CGEventMask = (1 << kCGEventLeftMouseDown)
                    | (1 << kCGEventLeftMouseUp)
                    | (1 << kCGEventRightMouseDown)
                    | (1 << kCGEventRightMouseUp)
                    | (1 << kCGEventMouseMoved)
                    | (1 << kCGEventLeftMouseDragged)
                    | (1 << kCGEventRightMouseDragged)
                    | (1 << kCGEventOtherMouseDown)
                    | (1 << kCGEventOtherMouseUp)
                    | (1 << kCGEventOtherMouseDragged)
                    | (1 << kCGEventKeyDown)
                    | (1 << kCGEventKeyUp)
                    | (1 << kCGEventFlagsChanged)
                    | (1 << kCGEventScrollWheel);

                let ctx_ptr: *mut c_void = (&mut *ctx as *mut TapContext).cast();
                // SAFETY: `ctx_ptr` remains valid for the entire `CFRunLoopRun` lifetime, and
                // `CGEventTapCreate` returns a +1 owned `CFMachPortRef` (or null) with no other
                // owner.
                let Some(port) = (unsafe {
                    CfMachPort::new(CGEventTapCreate(
                        kCGHIDEventTap,
                        kCGHeadInsertEventTap,
                        kCGEventTapOptionDefault,
                        mask,
                        event_tap_callback,
                        ctx_ptr,
                    ))
                }) else {
                    let _ = tx.send(Err(PlatformError::PermissionDenied(
                        "CGEventTapCreate returned null (grant Accessibility permission)".into(),
                    )));
                    return;
                };
                ctx.tap_port = port.as_raw();

                // SAFETY: `port` is non-null; `CFMachPortCreateRunLoopSource` returns a +1 owned
                // run-loop source (or null) with no other owner.
                let Some(source) = (unsafe {
                    CfRunLoopSource::new(CFMachPortCreateRunLoopSource(
                        ptr::null(),
                        port.as_raw(),
                        0,
                    ))
                }) else {
                    let _ = tx.send(Err(PlatformError::Unavailable(
                        "CFMachPortCreateRunLoopSource returned null".into(),
                    )));
                    return;
                };

                // SAFETY: `port` and `source` are non-null; attach to current thread's
                // `CFRunLoop` and run until stopped.
                unsafe {
                    let rl = CFRunLoopGetCurrent();
                    CFRunLoopAddSource(rl, source.as_raw(), kCFRunLoopCommonModes);
                    CGEventTapEnable(port.as_raw(), true);
                    let _ = tx.send(Ok(rl as usize));
                    CFRunLoopRun();
                }
                drop(source);
                drop(port);
                drop(ctx);
            })
            .map_err(PlatformError::Io)?;

        let run_loop = rx
            .recv()
            .map_err(|_| PlatformError::Unavailable("capture thread exited early".into()))??;

        let reconfig_ptr = Arc::as_ptr(&control) as *mut c_void;
        // SAFETY: Registered only after `CGEventTapCreate` and thread startup succeed;
        // `reconfig_ptr` stays valid while `self.control` is alive and is always unregistered in `Drop`.
        unsafe {
            let _ =
                CGDisplayRegisterReconfigurationCallback(display_reconfig_callback, reconfig_ptr);
        }

        Ok(Self {
            control,
            run_loop,
            reconfig_user_info: reconfig_ptr as usize,
            _latency_guard: latency_guard,
            handle: Some(handle),
        })
    }

    /// Returns whether macOS Secure Keyboard Entry was active on the last capture diagnostic check.
    #[inline]
    #[must_use]
    pub fn is_secure_input_active(&self) -> bool {
        self.control.is_secure_input_active()
    }

    /// Query macOS Secure Keyboard Entry live and update rate-limited transition diagnostics.
    pub fn refresh_secure_input_status(&self) -> bool {
        self.control.refresh_secure_input_status()
    }
}

impl Drop for MacInputCapture {
    fn drop(&mut self) {
        self.control.set_streaming_remote(false);
        if self.reconfig_user_info != 0 {
            // SAFETY: Matches the exact `(callback, user_info)` registered in `start`.
            unsafe {
                let _ = CGDisplayRemoveReconfigurationCallback(
                    display_reconfig_callback,
                    self.reconfig_user_info as *mut c_void,
                );
            }
        }
        if self.run_loop != 0 {
            // SAFETY: `CFRunLoopStop` is thread-safe per Apple documentation.
            unsafe {
                CFRunLoopStop(self.run_loop as CFRunLoopRef);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_input_monitor_rate_limits_transitions_and_ignores_steady_state() {
        let mon = SecureInputMonitor::new();
        assert!(!mon.is_active());
        assert_eq!(mon.transitions(), 0);

        // Steady false emits nothing.
        assert_eq!(
            mon.record_sample(false, 0),
            (false, SecureInputLogAction::None)
        );
        assert_eq!(mon.transitions(), 0);

        // Initial false -> true warns immediately.
        assert_eq!(
            mon.record_sample(true, 100),
            (true, SecureInputLogAction::WarnEnabled)
        );
        assert!(mon.is_active());
        assert_eq!(mon.transitions(), 1);

        // Steady true never spams logs.
        assert_eq!(
            mon.record_sample(true, 200),
            (false, SecureInputLogAction::None)
        );
        assert_eq!(mon.transitions(), 1);

        // Clearing emits matching InfoCleared.
        assert_eq!(
            mon.record_sample(false, 500),
            (true, SecureInputLogAction::InfoCleared)
        );
        assert!(!mon.is_active());
        assert_eq!(mon.transitions(), 2);

        // Re-enabling within cooldown suppresses duplicate warning log but still updates state.
        assert_eq!(
            mon.record_sample(true, 1_000),
            (true, SecureInputLogAction::None)
        );
        assert!(mon.is_active());
        assert_eq!(mon.transitions(), 3);

        // Clearing after an unlogged warning emits nothing.
        assert_eq!(
            mon.record_sample(false, 2_000),
            (true, SecureInputLogAction::None)
        );
        assert_eq!(mon.transitions(), 4);

        // After cooldown expires, re-enabling warns again.
        assert_eq!(
            mon.record_sample(true, 100 + SECURE_INPUT_LOG_COOLDOWN_US),
            (true, SecureInputLogAction::WarnEnabled)
        );
        assert_eq!(mon.transitions(), 5);
    }

    #[test]
    fn secure_input_monitor_poll_interval_gates_hot_path() {
        let mon = SecureInputMonitor::new();
        assert!(mon.should_poll(0));
        assert!(!mon.should_poll(1));
        assert!(!mon.should_poll(SECURE_INPUT_POLL_INTERVAL_US - 1));
        assert!(mon.should_poll(1 + SECURE_INPUT_POLL_INTERVAL_US));
    }
}
