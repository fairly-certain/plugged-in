//! Symmetric focus handoff, pure epoch-fenced [`FocusStateMachine`], and virtual cursor
//! return-edge tracker (`#![forbid(unsafe_code)]`).

use plugged_in_protocol::{Edge, EdgeBarrier, EdgeBarrierConfig, MouseAccumulator};

/// Which side currently owns interactive mouse/keyboard focus.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FocusOwner {
    Local,
    Remote { edge_normalized: f32 },
}

/// Returns the opposite display edge (e.g., Mac `Right` <-> Linux `Left`).
pub const fn opposite_edge(edge: Edge) -> Edge {
    match edge {
        Edge::Left => Edge::Right,
        Edge::Right => Edge::Left,
        Edge::Top => Edge::Bottom,
        Edge::Bottom => Edge::Top,
    }
}

/// Receiver-side virtual cursor tracker that detects when the user pushes back
/// through the entry edge to hand focus symmetrically back to the sender.
#[derive(Clone, Copy, Debug)]
pub struct RemoteCursorTracker {
    width: f64,
    height: f64,
    return_edge: Edge,
    x: f64,
    y: f64,
    active: bool,
    barrier: EdgeBarrier,
}

impl RemoteCursorTracker {
    pub const fn new(width: f64, height: f64, return_edge: Edge, cfg: EdgeBarrierConfig) -> Self {
        Self {
            width,
            height,
            return_edge,
            x: width * 0.5,
            y: height * 0.5,
            active: false,
            barrier: EdgeBarrier::new(cfg),
        }
    }

    pub fn set_dimensions(&mut self, width: f64, height: f64) {
        if width >= 1.0 && height >= 1.0 {
            self.width = width;
            self.height = height;
            self.x = self.x.clamp(0.0, (width - 1.0).max(0.0));
            self.y = self.y.clamp(0.0, (height - 1.0).max(0.0));
        }
    }

    /// Enter the receiver screen at `edge_normalized` (`[0.0, 1.0]`) along `return_edge`,
    /// nudged 12px inside so the cursor emerges right at the bezel without bouncing back.
    pub fn enter(&mut self, edge_normalized: f32) {
        let t = (edge_normalized as f64).clamp(0.02, 0.98);
        match self.return_edge {
            Edge::Left => {
                self.x = 12.0;
                self.y = t * (self.height - 1.0);
            }
            Edge::Right => {
                self.x = (self.width - 13.0).max(0.0);
                self.y = t * (self.height - 1.0);
            }
            Edge::Top => {
                self.x = t * (self.width - 1.0);
                self.y = 12.0;
            }
            Edge::Bottom => {
                self.x = t * (self.width - 1.0);
                self.y = (self.height - 13.0).max(0.0);
            }
        }
        self.barrier.reset();
        self.active = true;
    }

    pub fn leave(&mut self) {
        self.active = false;
        self.barrier.reset();
    }

    pub const fn is_active(&self) -> bool {
        self.active
    }

    pub const fn pos(&self) -> (f64, f64) {
        (self.x, self.y)
    }

    /// Update tracker coordinates directly from an absolute normalized `[0.0, 1.0]` point.
    pub fn set_normalized(&mut self, nx: f64, ny: f64) {
        let w = (self.width - 1.0).max(1.0);
        let h = (self.height - 1.0).max(1.0);
        self.x = nx.clamp(0.0, 1.0) * w;
        self.y = ny.clamp(0.0, 1.0) * h;
    }

    pub fn normalized_pos(&self) -> (f64, f64) {
        let w = (self.width - 1.0).max(1.0);
        let h = (self.height - 1.0).max(1.0);
        ((self.x / w).clamp(0.0, 1.0), (self.y / h).clamp(0.0, 1.0))
    }

    /// Feed a relative mouse delta `(dx, dy)`. Returns `Some(return_norm)` in `[0.0, 1.0]`
    /// when the user breaks back through `return_edge` to return focus to the sender.
    pub fn apply_delta(&mut self, dx: i32, dy: i32, now_us: u64) -> Option<f32> {
        if !self.active {
            return None;
        }
        let next_x = self.x + dx as f64;
        let next_y = self.y + dy as f64;

        let (outward, pos, len) = match self.return_edge {
            Edge::Left => (
                if next_x < 0.0 { -next_x } else { 0.0 },
                self.y,
                self.height,
            ),
            Edge::Right => (
                if next_x > self.width - 1.0 {
                    next_x - (self.width - 1.0)
                } else {
                    0.0
                },
                self.y,
                self.height,
            ),
            Edge::Top => (if next_y < 0.0 { -next_y } else { 0.0 }, self.x, self.width),
            Edge::Bottom => (
                if next_y > self.height - 1.0 {
                    next_y - (self.height - 1.0)
                } else {
                    0.0
                },
                self.x,
                self.width,
            ),
        };

        self.x = next_x.clamp(0.0, (self.width - 1.0).max(0.0));
        self.y = next_y.clamp(0.0, (self.height - 1.0).max(0.0));

        if outward > 0.0
            && let Some(norm) = self.barrier.push(outward, pos, len, now_us)
        {
            self.active = false;
            return Some(norm as f32);
        }
        None
    }
}

/// Pure, epoch-fenced receiver focus state machine owning the per-epoch `MouseAccumulator`
/// and [`RemoteCursorTracker`].
///
/// Guarantees:
/// - Stale or closed epochs NEVER touch the accumulator or OS injector (`phantom_jump == 0`).
/// - Delayed duplicate `FocusEnter` (stream after datagram, or after `FocusLeave`) NEVER
///   double-warps or resurrects a closed epoch.
/// - `FocusLeave` is idempotent and cleanly closes the epoch.
#[derive(Clone, Debug)]
pub struct FocusStateMachine {
    active_epoch: u32,
    last_closed_epoch: u32,
    tracker: RemoteCursorTracker,
    mouse_acc: MouseAccumulator,
    last_applied_acc: (i32, i32),
    last_mouse_abs_seq: u64,
    stale_dropped: u64,
}

impl FocusStateMachine {
    pub const fn new(width: f64, height: f64, return_edge: Edge, cfg: EdgeBarrierConfig) -> Self {
        Self {
            active_epoch: 0,
            last_closed_epoch: 0,
            tracker: RemoteCursorTracker::new(width, height, return_edge, cfg),
            mouse_acc: MouseAccumulator::new(),
            last_applied_acc: (0, 0),
            last_mouse_abs_seq: 0,
            stale_dropped: 0,
        }
    }

    pub const fn active_epoch(&self) -> u32 {
        self.active_epoch
    }

    pub const fn is_active(&self) -> bool {
        self.tracker.is_active()
    }

    pub const fn stale_dropped(&self) -> u64 {
        self.stale_dropped
    }

    pub const fn last_applied_acc(&self) -> (i32, i32) {
        self.last_applied_acc
    }

    pub const fn tracker(&self) -> &RemoteCursorTracker {
        &self.tracker
    }

    pub fn tracker_mut(&mut self) -> &mut RemoteCursorTracker {
        &mut self.tracker
    }

    /// Commit an incoming `FocusEnter(epoch, edge_norm)` (from either datagram or stream).
    /// Returns `true` ONLY when this transition is newly committed (first arrival wins!).
    pub fn commit_enter(&mut self, epoch: u32, edge_norm: f32) -> bool {
        // Legacy `epoch == 0` is only permitted before any non-zero epoch has been observed.
        let epoch_fenced = self.active_epoch != 0 || self.last_closed_epoch != 0;
        if epoch == 0 && epoch_fenced {
            self.stale_dropped += 1;
            return false;
        }
        // Reject already-closed epochs and any epoch older than the active epoch
        // (prevents delayed stream/datagram Enter(old) from regressing focus when
        // 0-RTT Enter(new) arrived before Leave(old)).
        if epoch != 0 && (epoch <= self.last_closed_epoch || epoch < self.active_epoch) {
            self.stale_dropped += 1;
            return false;
        }
        // Reject duplicate Enter for the already-active epoch (prevents double-warp!).
        if self.tracker.is_active() && epoch == self.active_epoch {
            return false;
        }
        if self.active_epoch != 0 && epoch > self.active_epoch {
            self.last_closed_epoch = self.last_closed_epoch.max(self.active_epoch);
        }
        self.active_epoch = epoch;
        self.mouse_acc.reset();
        self.last_applied_acc = (0, 0);
        self.last_mouse_abs_seq = 0;
        self.tracker.enter(edge_norm);
        true
    }

    /// Commit a `FocusLeave(epoch)` (from either remote peer or local return-edge breakout).
    /// Returns `true` if focus was active and transitioned to inactive.
    pub fn commit_leave(&mut self, epoch: u32) -> bool {
        if epoch != 0 && epoch < self.active_epoch {
            self.stale_dropped += 1;
            return false;
        }
        if epoch != 0 {
            self.last_closed_epoch = self.last_closed_epoch.max(epoch);
        } else if self.active_epoch != 0 {
            self.last_closed_epoch = self.last_closed_epoch.max(self.active_epoch);
        }
        let was_active = self.tracker.is_active();
        self.tracker.leave();
        self.mouse_acc.reset();
        self.last_mouse_abs_seq = 0;
        was_active
    }

    /// Strictly gate EVERY motion/key/button event to the active epoch.
    #[inline]
    pub fn accepts_event(&mut self, epoch: u32) -> bool {
        if !self.tracker.is_active() {
            self.stale_dropped += 1;
            return false;
        }
        if self.active_epoch != 0 && epoch != self.active_epoch {
            self.stale_dropped += 1;
            return false;
        }
        true
    }

    /// Apply an epoch-fenced relative `MouseAccum` event.
    /// Returns `Some((dx, dy, optional_return_norm))` when accepted; `None` when stale/duplicate.
    pub fn apply_mouse_accum(
        &mut self,
        epoch: u32,
        seq: u64,
        val_a: i32,
        val_b: i32,
        now_us: u64,
    ) -> Option<(i32, i32, Option<f32>)> {
        if !self.accepts_event(epoch) {
            return None;
        }
        let (dx, dy) = self.mouse_acc.apply_remote(seq, val_a, val_b)?;
        self.last_applied_acc = (val_a, val_b);
        let ret = self.tracker.apply_delta(dx, dy, now_us);
        if ret.is_some() {
            if self.active_epoch != 0 {
                self.last_closed_epoch = self.last_closed_epoch.max(self.active_epoch);
            }
            self.mouse_acc.reset();
        }
        Some((dx, dy, ret))
    }

    /// Apply an epoch-fenced, strictly monotonic absolute `MouseAbs` event (`0..=65535`).
    /// Rejects out-of-order delayed packets (`seq <= last_mouse_abs_seq`) so Wi-Fi reordering
    /// can NEVER snap the cursor backwards in time!
    pub fn apply_mouse_abs(
        &mut self,
        epoch: u32,
        seq: u64,
        val_a: i32,
        val_b: i32,
    ) -> Option<(f64, f64)> {
        if !self.accepts_event(epoch) {
            return None;
        }
        if seq != 0 && seq <= self.last_mouse_abs_seq {
            self.stale_dropped += 1;
            return None;
        }
        self.last_mouse_abs_seq = seq;
        let nx = (val_a as f64 / 65_535.0).clamp(0.0, 1.0);
        let ny = (val_b as f64 / 65_535.0).clamp(0.0, 1.0);
        self.tracker.set_normalized(nx, ny);
        Some(self.tracker.pos())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_return_edge_hands_focus_back_without_bounce() {
        let mut tracker = RemoteCursorTracker::new(
            1920.0,
            1080.0,
            Edge::Left,
            EdgeBarrierConfig::sticky_resistance(),
        );
        tracker.enter(0.5);
        assert_eq!(tracker.apply_delta(200, 0, 1_000), None);
        assert_eq!(tracker.apply_delta(-190, 0, 2_000), None);
        assert_eq!(tracker.apply_delta(-30, 0, 3_000), None);
        let ret = tracker
            .apply_delta(-40, 0, 5_000)
            .expect("should return focus");
        assert!((ret - 0.5).abs() < 0.05);
        assert!(!tracker.is_active());

        let mut seamless =
            RemoteCursorTracker::new(1920.0, 1080.0, Edge::Left, EdgeBarrierConfig::default());
        seamless.enter(0.5);
        assert_eq!(seamless.apply_delta(20, 0, 1_000), None);
        let ret2 = seamless
            .apply_delta(-40, 0, 2_000)
            .expect("seamless return");
        assert!((ret2 - 0.5).abs() < 0.05);
    }

    #[test]
    fn focus_state_machine_fences_stale_epochs_and_prevents_phantom_jumps() {
        let mut fsm =
            FocusStateMachine::new(1920.0, 1080.0, Edge::Right, EdgeBarrierConfig::default());

        // Enter epoch 1 (fast datagram) -> duplicate stream Enter(1) MUST NOT double-warp!
        assert!(fsm.commit_enter(1, 0.5));
        assert!(!fsm.commit_enter(1, 0.5));

        // Move cleanly in epoch 1
        let (dx, dy, ret) = fsm.apply_mouse_accum(1, 10, -200, 100, 1_000).unwrap();
        assert_eq!((dx, dy, ret), (-200, 100, None));

        // Close epoch 1 via Leave(1)
        assert!(fsm.commit_leave(1));
        assert!(!fsm.is_active());

        // Late in-flight packet from epoch 1 arrives AFTER leave -> MUST be rejected!
        // (Previously caused a giant (-210, +110) phantom replay jump!)
        assert_eq!(fsm.apply_mouse_accum(1, 11, -210, 110, 2_000), None);
        assert!(!fsm.accepts_event(1));

        // Delayed stream Enter(1) arrives AFTER Leave(1) -> MUST NOT resurrect closed epoch!
        assert!(!fsm.commit_enter(1, 0.5));
        assert!(!fsm.is_active());

        // Fresh epoch 2 enters cleanly with zero phantom jump!
        assert!(fsm.commit_enter(2, 0.4));
        assert_eq!(fsm.apply_mouse_accum(1, 12, -500, 500, 3_000), None);
        let (dx2, dy2, _) = fsm.apply_mouse_accum(2, 13, -15, 5, 4_000).unwrap();
        assert_eq!((dx2, dy2), (-15, 5));
        assert!(fsm.stale_dropped() >= 4);
    }

    #[test]
    fn mouse_abs_rejects_out_of_order_reordered_packets() {
        let mut fsm =
            FocusStateMachine::new(1920.0, 1080.0, Edge::Right, EdgeBarrierConfig::default());
        assert!(fsm.commit_enter(1, 0.5));
        // Newer seq 105 arrives first at x ~ 1000
        let p1 = fsm.apply_mouse_abs(1, 105, 34_000, 32_768).unwrap();
        // Delayed older seq 103 arrives after -> MUST be dropped (no backward snap!)
        assert_eq!(fsm.apply_mouse_abs(1, 103, 20_000, 32_768), None);
        assert_eq!(fsm.tracker().pos(), p1);
        // Newer seq 106 advances smoothly
        assert!(fsm.apply_mouse_abs(1, 106, 35_000, 32_768).is_some());
    }

    #[test]
    fn commit_enter_rejects_older_epoch_when_new_epoch_arrives_before_leave() {
        let mut fsm =
            FocusStateMachine::new(1920.0, 1080.0, Edge::Right, EdgeBarrierConfig::default());
        assert!(fsm.commit_enter(1, 0.5));
        // 0-RTT datagram Enter(2) arrives BEFORE Leave(1)
        assert!(fsm.commit_enter(2, 0.4));
        assert_eq!(fsm.active_epoch(), 2);
        // Delayed Leave(1), delayed Enter(1), and legacy Enter(0) MUST ALL be rejected!
        assert!(!fsm.commit_leave(1));
        assert!(!fsm.commit_enter(1, 0.5));
        assert!(!fsm.commit_enter(0, 0.5));
        assert!(fsm.is_active());
        assert_eq!(fsm.active_epoch(), 2);
        assert_eq!(fsm.apply_mouse_accum(1, 10, 100, 100, 1_000), None);
        assert_eq!(
            fsm.apply_mouse_accum(2, 11, -12, 8, 2_000),
            Some((-12, 8, None))
        );
    }

    #[test]
    fn opposite_edge_is_involution() {
        for e in [Edge::Left, Edge::Right, Edge::Top, Edge::Bottom] {
            assert_eq!(opposite_edge(opposite_edge(e)), e);
        }
    }
}
