//! Cross-platform FFI wrapper around [`ViewportTouchEngine`] for iOS C ABI and Android JNI.
//!
//! Keeps all viewport state and multi-touch gesture arbitration UI-thread-owned and independent
//! of viewer session reconnects.

use std::sync::Mutex;

use plugged_in_core::{
    MAX_VIEWPORT_EVENTS, TouchFramePoint, TouchMode, TouchPhase, ViewportConfig,
    ViewportDisplayGeometry, ViewportInsets, ViewportSnapshot, ViewportTouchEngine,
};
use plugged_in_protocol::InputEvent;

use crate::{
    TOUCH_ACTION_CANCEL, TOUCH_ACTION_DOWN, TOUCH_ACTION_MOVE, TOUCH_ACTION_POINTER_DOWN,
    TOUCH_ACTION_POINTER_UP, TOUCH_ACTION_UP, TOUCH_MODE_TRACKPAD,
};

/// Number of `f32` slots packed into an Android JNI viewport state array:
/// `[0]=origin_x, [1]=origin_y, [2]=content_w, [3]=content_h, [4]=fit_w, [5]=fit_h,
///  [6]=zoom, [7]=max_zoom, [8]=cursor_norm_x, [9]=cursor_norm_y, [10]=f32::from_bits(flags)`.
pub const VIEWPORT_STATE_FLOAT_LEN: usize = 11;

/// C-ABI viewport snapshot struct matching `PluggedInViewportState` in `plugged_in_ffi.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PluggedInViewportState {
    pub origin_x: f32,
    pub origin_y: f32,
    pub content_w: f32,
    pub content_h: f32,
    pub fit_w: f32,
    pub fit_h: f32,
    pub zoom: f32,
    pub max_zoom: f32,
    pub cursor_norm_x: f32,
    pub cursor_norm_y: f32,
    pub flags: u32,
}

impl From<ViewportSnapshot> for PluggedInViewportState {
    #[inline]
    fn from(s: ViewportSnapshot) -> Self {
        Self {
            origin_x: s.origin_x,
            origin_y: s.origin_y,
            content_w: s.content_w,
            content_h: s.content_h,
            fit_w: s.fit_w,
            fit_h: s.fit_h,
            zoom: s.zoom,
            max_zoom: s.max_zoom,
            cursor_norm_x: s.cursor_norm_x,
            cursor_norm_y: s.cursor_norm_y,
            flags: s.flags,
        }
    }
}

/// C-ABI atomic touch frame contact matching `PluggedInTouchFramePoint` in `plugged_in_ffi.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PluggedInTouchFramePoint {
    pub id: u32,
    pub x_pt: f32,
    pub y_pt: f32,
    pub phase: i32,
}

/// Pack a [`ViewportSnapshot`] into a zero-alloc `f32` array for Android JNI.
#[inline]
#[must_use]
pub fn pack_viewport_snapshot_floats(s: ViewportSnapshot) -> [f32; VIEWPORT_STATE_FLOAT_LEN] {
    [
        s.origin_x,
        s.origin_y,
        s.content_w,
        s.content_h,
        s.fit_w,
        s.fit_h,
        s.zoom,
        s.max_zoom,
        s.cursor_norm_x,
        s.cursor_norm_y,
        f32::from_bits(s.flags),
    ]
}

/// Pack `(width, height)` into a single atomic `u64` (`(width << 32) | height`).
#[inline]
#[must_use]
pub const fn pack_video_size(width: u32, height: u32) -> u64 {
    ((width as u64) << 32) | (height as u64)
}

/// Map FFI touch action constant to [`TouchPhase`].
#[inline]
#[must_use]
pub const fn decode_touch_phase(action_masked: i32) -> Option<TouchPhase> {
    match action_masked {
        TOUCH_ACTION_DOWN | TOUCH_ACTION_POINTER_DOWN => Some(TouchPhase::Down),
        TOUCH_ACTION_MOVE => Some(TouchPhase::Move),
        TOUCH_ACTION_UP | TOUCH_ACTION_POINTER_UP => Some(TouchPhase::Up),
        TOUCH_ACTION_CANCEL => Some(TouchPhase::Cancel),
        _ => None,
    }
}

/// Map FFI touch mode code (`0 = Direct`, `1 = Trackpad`) to [`TouchMode`].
#[inline]
#[must_use]
pub const fn decode_touch_mode(mode: i32) -> TouchMode {
    if mode == TOUCH_MODE_TRACKPAD {
        TouchMode::Trackpad
    } else {
        TouchMode::Direct
    }
}

/// Thread-safe UI-owned viewport handle surviving viewer reconnects.
pub struct ViewportHandle {
    engine: Mutex<ViewportTouchEngine>,
}

impl ViewportHandle {
    #[must_use]
    pub fn new(mode: TouchMode) -> Self {
        let cfg = ViewportConfig {
            mode,
            ..ViewportConfig::default()
        };
        Self {
            engine: Mutex::new(ViewportTouchEngine::new(cfg)),
        }
    }

    pub fn set_layout(&self, view_w: f32, view_h: f32, insets: ViewportInsets) -> ViewportSnapshot {
        self.engine
            .lock()
            .map(|mut e| {
                e.set_layout(view_w, view_h, insets);
                e.take_snapshot()
            })
            .unwrap_or_default()
    }

    pub fn set_video_size(&self, video_w: u32, video_h: u32) -> ViewportSnapshot {
        self.engine
            .lock()
            .map(|mut e| {
                e.set_video_size(video_w, video_h);
                e.take_snapshot()
            })
            .unwrap_or_default()
    }

    pub fn set_display_geometry(&self, geom: ViewportDisplayGeometry) -> ViewportSnapshot {
        self.engine
            .lock()
            .map(|mut e| {
                e.set_display_geometry(geom);
                e.take_snapshot()
            })
            .unwrap_or_default()
    }

    pub fn reset_display_session(&self) {
        if let Ok(mut e) = self.engine.lock() {
            e.reset_display_session();
        }
    }

    pub fn set_reduce_motion(&self, reduce_motion: bool) -> ViewportSnapshot {
        self.engine
            .lock()
            .map(|mut e| {
                e.set_reduce_motion(reduce_motion);
                e.take_snapshot()
            })
            .unwrap_or_default()
    }

    pub fn set_mode(
        &self,
        mode: TouchMode,
        ts_us: u64,
        out: &mut [InputEvent; MAX_VIEWPORT_EVENTS],
    ) -> (usize, ViewportSnapshot) {
        self.engine
            .lock()
            .map(|mut e| {
                let n = e.set_mode(mode, ts_us, out);
                (n, e.take_snapshot())
            })
            .unwrap_or_else(|_| (0, ViewportSnapshot::default()))
    }

    pub fn sync_remote_cursor(&self, norm_x: f32, norm_y: f32) -> ViewportSnapshot {
        self.engine
            .lock()
            .map(|mut e| {
                e.sync_remote_cursor(norm_x, norm_y);
                e.take_snapshot()
            })
            .unwrap_or_default()
    }

    pub fn process_frame(
        &self,
        points: &[TouchFramePoint],
        ts_us: u64,
        out: &mut [InputEvent; MAX_VIEWPORT_EVENTS],
    ) -> (usize, ViewportSnapshot) {
        self.engine
            .lock()
            .map(|mut e| {
                let n = e.process_frame(points, ts_us, out);
                (n, e.take_snapshot())
            })
            .unwrap_or_else(|_| (0, ViewportSnapshot::default()))
    }

    pub fn tick(
        &self,
        ts_us: u64,
        out: &mut [InputEvent; MAX_VIEWPORT_EVENTS],
    ) -> (usize, ViewportSnapshot) {
        self.engine
            .lock()
            .map(|mut e| {
                let n = e.tick(ts_us, out);
                (n, e.take_snapshot())
            })
            .unwrap_or_else(|_| (0, ViewportSnapshot::default()))
    }

    pub fn toggle_zoom(&self, ts_us: u64) -> ViewportSnapshot {
        self.engine
            .lock()
            .map(|mut e| {
                e.toggle_zoom(ts_us);
                e.take_snapshot()
            })
            .unwrap_or_default()
    }

    pub fn reset_fit(&self, ts_us: u64) -> ViewportSnapshot {
        self.engine
            .lock()
            .map(|mut e| {
                e.reset_fit(ts_us);
                e.take_snapshot()
            })
            .unwrap_or_default()
    }

    pub fn zoom_by(&self, factor: f32, ts_us: u64) -> ViewportSnapshot {
        self.engine
            .lock()
            .map(|mut e| {
                e.zoom_by(factor, ts_us);
                e.take_snapshot()
            })
            .unwrap_or_default()
    }

    pub fn pan_by(&self, dx_pt: f32, dy_pt: f32) -> ViewportSnapshot {
        self.engine
            .lock()
            .map(|mut e| {
                e.pan_by(dx_pt, dy_pt);
                e.take_snapshot()
            })
            .unwrap_or_default()
    }

    pub fn cancel(
        &self,
        ts_us: u64,
        out: &mut [InputEvent; MAX_VIEWPORT_EVENTS],
    ) -> (usize, ViewportSnapshot) {
        self.engine
            .lock()
            .map(|mut e| {
                let n = e.cancel_all(ts_us, out);
                (n, e.take_snapshot())
            })
            .unwrap_or_else(|_| (0, ViewportSnapshot::default()))
    }

    pub fn take_snapshot(&self) -> ViewportSnapshot {
        self.engine
            .lock()
            .map(|mut e| e.take_snapshot())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use plugged_in_core::{VIEWPORT_FLAG_ZOOMED, empty_viewport_event_buf};

    use super::*;
    use crate::{make_mouse_button_event, stamp_event_seq};

    #[test]
    fn pack_floats_and_video_size_round_trip() {
        let vp = ViewportHandle::new(TouchMode::Trackpad);
        let _ = vp.set_reduce_motion(true);
        let _ = vp.set_video_size(2560, 1600);
        let _ = vp.set_layout(390.0, 844.0, ViewportInsets::new(40.0, 80.0, 0.0, 0.0));
        let snap = vp.zoom_by(2.5, 1_000_000);
        assert_ne!(snap.flags & VIEWPORT_FLAG_ZOOMED, 0);

        let packed = pack_viewport_snapshot_floats(snap);
        assert_eq!(packed[0], snap.origin_x);
        assert_eq!(packed[1], snap.origin_y);
        assert_eq!(packed[6], snap.zoom);
        assert_eq!(packed[10].to_bits(), snap.flags);

        let vs = pack_video_size(2560, 1600);
        assert_eq!((vs >> 32) as u32, 2560);
        assert_eq!((vs & 0xFFFF_FFFF) as u32, 1600);
    }

    #[test]
    fn mixed_viewport_and_direct_pointer_events_share_monotonic_sequence() {
        let vp = ViewportHandle::new(TouchMode::Direct);
        let _ = vp.set_reduce_motion(true);
        let _ = vp.set_video_size(1920, 1080);
        let _ = vp.set_layout(400.0, 800.0, ViewportInsets::default());

        let seq = AtomicU64::new(0);
        let mut out = empty_viewport_event_buf();
        let _ = vp.process_frame(
            &[TouchFramePoint::new(1, 200.0, 400.0, TouchPhase::Down)],
            100_000,
            &mut out,
        );
        let (n, _) = vp.process_frame(
            &[TouchFramePoint::new(1, 200.0, 400.0, TouchPhase::Up)],
            150_000,
            &mut out,
        );
        assert_eq!(n, 4);

        let mut last_seq = 0u64;
        for ev in &out[..n] {
            let stamped = stamp_event_seq(&seq, *ev);
            assert!(stamped.seq > last_seq);
            last_seq = stamped.seq;
        }
        // Immediately follow with a Pencil/mouse button press on the same atomic counter.
        let pencil_down = make_mouse_button_event(&seq, 0, true, 160_000);
        assert_eq!(pencil_down.seq, last_seq + 1);
    }
}
