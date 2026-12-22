//! Multi-click state tracker for OS injectors that require an explicit click count
//! (for example macOS Quartz `kCGMouseEventClickState`).

/// Default double-click interval in microseconds (500 ms, matching standard macOS default).
pub const DEFAULT_MULTI_CLICK_INTERVAL_US: u64 = 500_000;
/// Maximum pointer travel between consecutive clicks in logical points.
pub const DEFAULT_MULTI_CLICK_RADIUS_PT: f64 = 6.0;
/// Maximum tracked click state (1 = single, 2 = double, 3 = triple).
pub const MAX_CLICK_STATE: i64 = 3;

/// Tracks consecutive rapid clicks on the same mouse button near the same location so
/// `MouseDown`, `MouseDragged`, and `MouseUp` carry accurate `clickState` values.
#[derive(Clone, Debug)]
pub struct MouseClickStateTracker {
    interval_us: u64,
    radius_sq: f64,
    last_button: Option<u16>,
    last_down_us: u64,
    last_x: f64,
    last_y: f64,
    click_state: i64,
}

impl Default for MouseClickStateTracker {
    fn default() -> Self {
        Self::new(
            DEFAULT_MULTI_CLICK_INTERVAL_US,
            DEFAULT_MULTI_CLICK_RADIUS_PT,
        )
    }
}

impl MouseClickStateTracker {
    #[must_use]
    pub const fn new(interval_us: u64, radius_pt: f64) -> Self {
        Self {
            interval_us,
            radius_sq: radius_pt * radius_pt,
            last_button: None,
            last_down_us: 0,
            last_x: 0.0,
            last_y: 0.0,
            click_state: 1,
        }
    }

    /// Record a mouse button press at `(x, y)` and return the `clickState` (`1..=3`) to attach.
    pub fn on_down(&mut self, button: u16, x: f64, y: f64, now_us: u64) -> i64 {
        let same_button = self.last_button == Some(button);
        let within_time =
            now_us >= self.last_down_us && (now_us - self.last_down_us) <= self.interval_us;
        let dx = x - self.last_x;
        let dy = y - self.last_y;
        let within_radius = (dx * dx + dy * dy) <= self.radius_sq;

        if same_button && within_time && within_radius {
            self.click_state = (self.click_state + 1).min(MAX_CLICK_STATE);
        } else {
            self.click_state = 1;
        }
        self.last_button = Some(button);
        self.last_down_us = now_us;
        self.last_x = x;
        self.last_y = y;
        self.click_state
    }

    /// Return the `clickState` to attach to the matching button release or active drag event.
    #[must_use]
    pub const fn current_click_state(&self, button: u16) -> i64 {
        match self.last_button {
            Some(last) if last == button => self.click_state,
            _ => 1,
        }
    }

    /// Reset click history (for example on `ReleaseAll` or focus loss).
    pub fn reset(&mut self) {
        self.last_button = None;
        self.last_down_us = 0;
        self.click_state = 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_and_triple_click_increment_within_window_and_radius() {
        let mut tracker = MouseClickStateTracker::default();
        assert_eq!(tracker.on_down(0, 100.0, 200.0, 1_000_000), 1);
        assert_eq!(tracker.current_click_state(0), 1);

        assert_eq!(tracker.on_down(0, 102.0, 201.0, 1_250_000), 2);
        assert_eq!(tracker.current_click_state(0), 2);

        assert_eq!(tracker.on_down(0, 101.0, 202.0, 1_500_000), 3);
        assert_eq!(tracker.current_click_state(0), 3);

        // Capped at triple-click.
        assert_eq!(tracker.on_down(0, 101.0, 202.0, 1_700_000), 3);
    }

    #[test]
    fn resets_on_timeout_distance_button_change_or_reset() {
        let mut tracker = MouseClickStateTracker::default();
        assert_eq!(tracker.on_down(0, 100.0, 100.0, 1_000_000), 1);
        // Past 500 ms -> resets to 1.
        assert_eq!(tracker.on_down(0, 100.0, 100.0, 1_600_000), 1);
        // Moved too far -> resets to 1.
        assert_eq!(tracker.on_down(0, 120.0, 100.0, 1_700_000), 1);
        // Different button -> resets to 1.
        assert_eq!(tracker.on_down(1, 120.0, 100.0, 1_800_000), 1);
        assert_eq!(tracker.current_click_state(0), 1);
        // Explicit reset.
        assert_eq!(tracker.on_down(1, 120.0, 100.0, 1_900_000), 2);
        tracker.reset();
        assert_eq!(tracker.on_down(1, 120.0, 100.0, 1_950_000), 1);
    }
}
