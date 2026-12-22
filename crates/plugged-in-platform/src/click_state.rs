//! Multi-click state tracker for OS injectors that require an explicit click count
//! (for example macOS Quartz `kCGMouseEventClickState`).

/// Default double-click interval in microseconds (500 ms, matching standard macOS default).
pub const DEFAULT_MULTI_CLICK_INTERVAL_US: u64 = 500_000;
/// Maximum pointer travel between consecutive clicks in logical points.
pub const DEFAULT_MULTI_CLICK_RADIUS_PT: f64 = 6.0;
/// Maximum tracked click state (1 = single, 2 = double, 3 = triple).
pub const MAX_CLICK_STATE: i64 = 3;

/// Number of mouse buttons tracked independently for active multi-click drags.
const TRACKED_BUTTONS: usize = 16;

/// Tracks consecutive rapid clicks on the same mouse button near the same location so
/// `MouseDown`, `MouseDragged`, and `MouseUp` carry accurate `clickState` values.
///
/// Active press click counts are tracked per button so pressing a second button during a
/// multi-click drag does not clobber the first button's drag/release click count.
#[derive(Clone, Debug)]
pub struct MouseClickStateTracker {
    interval_us: u64,
    radius_sq: f64,
    last_button: Option<u16>,
    last_down_us: u64,
    last_x: f64,
    last_y: f64,
    last_click_state: i64,
    active_click_state: [Option<i64>; TRACKED_BUTTONS],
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
            last_click_state: 1,
            active_click_state: [None; TRACKED_BUTTONS],
        }
    }

    /// Compute the `clickState` (`1..=3`) for a pending press without mutating tracker state.
    /// Call [`Self::commit_down`] only after the OS mouse event is successfully created/posted.
    #[must_use]
    pub fn preview_down(&self, button: u16, x: f64, y: f64, now_us: u64) -> i64 {
        let same_button = self.last_button == Some(button);
        let within_time =
            now_us >= self.last_down_us && (now_us - self.last_down_us) <= self.interval_us;
        let dx = x - self.last_x;
        let dy = y - self.last_y;
        let within_radius = (dx * dx + dy * dy) <= self.radius_sq;

        if same_button && within_time && within_radius {
            (self.last_click_state + 1).min(MAX_CLICK_STATE)
        } else {
            1
        }
    }

    /// Commit a previously previewed mouse button press after OS event creation succeeds.
    pub fn commit_down(&mut self, button: u16, x: f64, y: f64, now_us: u64, click_state: i64) {
        let clamped = click_state.clamp(1, MAX_CLICK_STATE);
        self.last_button = Some(button);
        self.last_down_us = now_us;
        self.last_x = x;
        self.last_y = y;
        self.last_click_state = clamped;
        if let Some(slot) = self.active_click_state.get_mut(button as usize) {
            *slot = Some(clamped);
        }
    }

    /// Record a mouse button press at `(x, y)` and return the `clickState` (`1..=3`) to attach.
    pub fn on_down(&mut self, button: u16, x: f64, y: f64, now_us: u64) -> i64 {
        let click_state = self.preview_down(button, x, y, now_us);
        self.commit_down(button, x, y, now_us, click_state);
        click_state
    }

    /// Clear the active click count for `button` on release and return the count that was active.
    pub fn on_up(&mut self, button: u16) -> i64 {
        let count = self.current_click_state(button);
        if let Some(slot) = self.active_click_state.get_mut(button as usize) {
            *slot = None;
        }
        count
    }

    /// Return the `clickState` to attach to the matching button release or active drag event.
    #[must_use]
    pub fn current_click_state(&self, button: u16) -> i64 {
        if let Some(Some(active)) = self.active_click_state.get(button as usize) {
            return *active;
        }
        match self.last_button {
            Some(last) if last == button => self.last_click_state,
            _ => 1,
        }
    }

    /// Reset click history (for example on `ReleaseAll` or focus loss).
    pub fn reset(&mut self) {
        self.last_button = None;
        self.last_down_us = 0;
        self.last_click_state = 1;
        self.active_click_state = [None; TRACKED_BUTTONS];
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

    #[test]
    fn interleaved_button_press_does_not_clobber_active_multi_click_drag() {
        let mut tracker = MouseClickStateTracker::default();
        // Double-click button 0 and hold it down (click_state == 2).
        assert_eq!(tracker.on_down(0, 100.0, 100.0, 1_000_000), 1);
        assert_eq!(tracker.on_up(0), 1);
        assert_eq!(tracker.on_down(0, 101.0, 101.0, 1_150_000), 2);
        assert_eq!(tracker.current_click_state(0), 2);

        // Press and release button 1 while button 0 stays held.
        assert_eq!(tracker.on_down(1, 101.0, 101.0, 1_200_000), 1);
        assert_eq!(tracker.current_click_state(1), 1);
        assert_eq!(
            tracker.current_click_state(0),
            2,
            "second button press must not clobber active button 0 click count"
        );
        assert_eq!(tracker.on_up(1), 1);
        assert_eq!(tracker.current_click_state(0), 2);

        // Releasing button 0 still reports click_state 2 and clears its active slot.
        assert_eq!(tracker.on_up(0), 2);
        assert_eq!(tracker.current_click_state(0), 1);
    }

    #[test]
    fn preview_down_does_not_mutate_until_commit_down() {
        let mut tracker = MouseClickStateTracker::default();
        let c1 = tracker.preview_down(0, 50.0, 50.0, 1_000_000);
        assert_eq!(c1, 1);
        assert_eq!(tracker.current_click_state(0), 1);
        // Without commit_down, previewing again stays at 1.
        assert_eq!(tracker.preview_down(0, 50.0, 50.0, 1_100_000), 1);

        tracker.commit_down(0, 50.0, 50.0, 1_000_000, c1);
        let c2 = tracker.preview_down(0, 50.0, 50.0, 1_150_000);
        assert_eq!(c2, 2);
    }
}
