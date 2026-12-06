//! Symmetric focus handoff & virtual cursor return-edge tracker (`#![forbid(unsafe_code)]`).

use plugged_in_protocol::{Edge, EdgeBarrier, EdgeBarrierConfig};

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

    /// Enter the receiver screen at `edge_normalized` (`[0.0, 1.0]`) along `return_edge`,
    /// nudged 24px inside so the initial entry never immediately bounces back.
    pub fn enter(&mut self, edge_normalized: f32) {
        let t = (edge_normalized as f64).clamp(0.05, 0.95);
        match self.return_edge {
            Edge::Left => {
                self.x = 24.0;
                self.y = t * (self.height - 1.0);
            }
            Edge::Right => {
                self.x = (self.width - 25.0).max(0.0);
                self.y = t * (self.height - 1.0);
            }
            Edge::Top => {
                self.x = t * (self.width - 1.0);
                self.y = 24.0;
            }
            Edge::Bottom => {
                self.x = t * (self.width - 1.0);
                self.y = (self.height - 25.0).max(0.0);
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
            Edge::Left => (if next_x < 0.0 { -next_x } else { 0.0 }, self.y, self.height),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_return_edge_hands_focus_back_without_bounce() {
        let mut tracker =
            RemoteCursorTracker::new(1920.0, 1080.0, Edge::Left, EdgeBarrierConfig::default());
        tracker.enter(0.5);
        // Move into the Linux display.
        assert_eq!(tracker.apply_delta(200, 0, 1_000), None);
        // Move back toward left edge, stopping short.
        assert_eq!(tracker.apply_delta(-190, 0, 2_000), None);
        // Small bump past left edge doesn't immediately bounce.
        assert_eq!(tracker.apply_delta(-30, 0, 3_000), None);
        // Sustained push past barrier hands focus back near normalized 0.5!
        let ret = tracker.apply_delta(-40, 0, 5_000).expect("should return focus");
        assert!((ret - 0.5).abs() < 0.05);
        assert!(!tracker.is_active());
    }

    #[test]
    fn opposite_edge_is_involution() {
        for e in [Edge::Left, Edge::Right, Edge::Top, Edge::Bottom] {
            assert_eq!(opposite_edge(opposite_edge(e)), e);
        }
    }
}
