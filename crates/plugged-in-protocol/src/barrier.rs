//! Universal Control-style edge barrier resistance, dead-corner exclusion,
//! and HiDPI logical coordinate normalization.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Edge {
    Left,
    #[default]
    Right,
    Top,
    Bottom,
}

#[derive(Clone, Copy, Debug)]
pub struct EdgeBarrierConfig {
    /// Outward logical-pixel pressure required to break through the barrier.
    pub pressure_threshold: f64,
    /// Single-frame flick velocity that immediately crosses the barrier.
    pub flick_velocity_px: f64,
    /// Dead-corner margin in logical pixels at both ends of an edge.
    pub dead_corner_px: f64,
    /// Pressure decay rate in logical pixels per millisecond when not pushing.
    pub decay_per_ms: f64,
}

impl EdgeBarrierConfig {
    /// Apple Universal Control-style sticky barrier preset (requires a deliberate 48px push).
    pub const fn sticky_resistance() -> Self {
        Self {
            pressure_threshold: 48.0,
            flick_velocity_px: 36.0,
            dead_corner_px: 40.0,
            decay_per_ms: 0.35,
        }
    }
}

impl Default for EdgeBarrierConfig {
    /// Seamless connected-screen defaults: feels like moving across two monitors on the
    /// same computer (0ms barrier delay on any normal glide >= 4px, smooth slow glides,
    /// while still protecting macOS/GNOME hot corners with a 24px dead-corner margin).
    fn default() -> Self {
        Self {
            pressure_threshold: 4.0,
            flick_velocity_px: 4.0,
            dead_corner_px: 24.0,
            decay_per_ms: 0.05,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EdgeBarrier {
    cfg: EdgeBarrierConfig,
    pressure: f64,
    last_ts_us: u64,
}

impl EdgeBarrier {
    pub const fn new(cfg: EdgeBarrierConfig) -> Self {
        Self {
            cfg,
            pressure: 0.0,
            last_ts_us: 0,
        }
    }

    /// Feed an outward overflow delta (`outward_px > 0`) along an edge of length `edge_len_px`
    /// at logical position `pos_along_edge_px`.
    /// Returns `Some(normalized_t)` in `[0.0, 1.0]` when the user breaks through.
    pub fn push(
        &mut self,
        outward_px: f64,
        pos_along_edge_px: f64,
        edge_len_px: f64,
        now_us: u64,
    ) -> Option<f64> {
        if edge_len_px <= 0.0 {
            return None;
        }
        // Exclude dead corners (macOS Hot Corners, traffic lights, GNOME Activities).
        if pos_along_edge_px < self.cfg.dead_corner_px
            || pos_along_edge_px > (edge_len_px - self.cfg.dead_corner_px)
        {
            self.pressure = 0.0;
            self.last_ts_us = now_us;
            return None;
        }

        if self.last_ts_us != 0 && now_us > self.last_ts_us {
            let dt_ms = (now_us - self.last_ts_us) as f64 / 1000.0;
            self.pressure = (self.pressure - dt_ms * self.cfg.decay_per_ms).max(0.0);
        }
        self.last_ts_us = now_us;

        if outward_px <= 0.0 {
            self.pressure = 0.0;
            return None;
        }

        self.pressure += outward_px;
        if outward_px >= self.cfg.flick_velocity_px || self.pressure >= self.cfg.pressure_threshold
        {
            self.pressure = 0.0;
            let t = (pos_along_edge_px / edge_len_px).clamp(0.0, 1.0);
            return Some(t);
        }
        None
    }

    pub fn reset(&mut self) {
        self.pressure = 0.0;
        self.last_ts_us = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dead_corner_blocks_and_pressure_crosses() {
        let mut sticky = EdgeBarrier::new(EdgeBarrierConfig::sticky_resistance());
        // Corner hit (y=10 on 1080px edge) -> blocked even with huge push.
        assert_eq!(sticky.push(100.0, 10.0, 1080.0, 1_000), None);

        // Middle of edge: small bump doesn't cross sticky preset.
        assert_eq!(sticky.push(20.0, 540.0, 1080.0, 2_000), None);
        // Sustained push 2ms later crosses at normalized t=0.5.
        let crossed = sticky.push(30.0, 540.0, 1080.0, 4_000).unwrap();
        assert!((crossed - 0.5).abs() < 1e-6);

        // Seamless connected-screen default: corner still blocked, 4px glide crosses immediately!
        let mut seamless = EdgeBarrier::new(EdgeBarrierConfig::default());
        assert_eq!(seamless.push(100.0, 10.0, 1080.0, 1_000), None);
        assert_eq!(seamless.push(2.0, 540.0, 1080.0, 2_000), None);
        let crossed = seamless.push(3.0, 540.0, 1080.0, 10_000).unwrap();
        assert!((crossed - 0.5).abs() < 1e-6);
    }
}
