//! `plugged-in-ffi` — clean-room native C/JNI bridge for embedding `plugged-in-session`
//! and zero-copy hardware decoders (`AMediaCodec` / `ANativeWindow` on Android) into mobile apps.

use std::sync::atomic::{AtomicU64, Ordering};

use plugged_in_protocol::{InputEvent, InputKind};
use plugged_in_session::SessionLinkStatus;
use serde::Serialize;

#[cfg(target_os = "android")]
pub mod android;

#[cfg(target_os = "ios")]
pub mod apple;

/// Android `MotionEvent.ACTION_DOWN`.
pub const TOUCH_ACTION_DOWN: i32 = 0;
/// Android `MotionEvent.ACTION_UP`.
pub const TOUCH_ACTION_UP: i32 = 1;
/// Android `MotionEvent.ACTION_MOVE`.
pub const TOUCH_ACTION_MOVE: i32 = 2;
/// Android `MotionEvent.ACTION_CANCEL`.
pub const TOUCH_ACTION_CANCEL: i32 = 3;

/// Live viewer telemetry snapshot serialized to JSON for mobile HUDs and agentic probes.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeStatsSnapshot {
    pub status: &'static str,
    pub fps: f64,
    pub bitrate_mbps: f64,
    pub decode_ms: f64,
    pub rtt_ms: f64,
    pub frames_rendered: u64,
    pub zero_copy: bool,
    pub backend: String,
    pub notice: Option<String>,
    pub width: u32,
    pub height: u32,
    pub last_frame_id: u32,
    pub surface_attached: bool,
    pub listen_port: u16,
    pub dial_host: Option<String>,
    pub peer_addr: Option<String>,
    pub transport: Option<String>,
}

impl Default for ProbeStatsSnapshot {
    fn default() -> Self {
        Self {
            status: "waiting",
            fps: 0.0,
            bitrate_mbps: 0.0,
            decode_ms: 0.0,
            rtt_ms: 0.0,
            frames_rendered: 0,
            zero_copy: false,
            backend: "mediacodec-hevc".to_owned(),
            notice: None,
            width: 0,
            height: 0,
            last_frame_id: 0,
            surface_attached: false,
            listen_port: 24940,
            dial_host: None,
            peer_addr: None,
            transport: None,
        }
    }
}

/// Map [`SessionLinkStatus`] to a stable lowercase wire string for JSON telemetry.
#[must_use]
pub const fn link_status_str(status: SessionLinkStatus) -> &'static str {
    match status {
        SessionLinkStatus::Waiting => "waiting",
        SessionLinkStatus::Live => "live",
        SessionLinkStatus::IdleSkipping => "idle_skipping",
        SessionLinkStatus::Degraded => "degraded",
    }
}

/// Translate a normalized mobile touch event (`norm_x, norm_y in [0.0, 1.0]`) into up to two
/// fixed-size 32-byte wire [`InputEvent`]s (`MouseAbs` + optional left `MouseButton` down/up).
#[must_use]
pub fn touch_to_input_events(
    seq: &AtomicU64,
    action: i32,
    norm_x: f32,
    norm_y: f32,
    ts_us: u64,
) -> [Option<InputEvent>; 2] {
    let abs_x = (norm_x.clamp(0.0, 1.0) * 65535.0).round() as i32;
    let abs_y = (norm_y.clamp(0.0, 1.0) * 65535.0).round() as i32;

    match action {
        TOUCH_ACTION_DOWN => {
            let s1 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            let s2 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            [
                Some(InputEvent::new(s1, ts_us, InputKind::MouseAbs, 0, abs_x, abs_y)),
                Some(InputEvent::new(s2, ts_us, InputKind::MouseButton, 0, 1, 0)),
            ]
        }
        TOUCH_ACTION_MOVE => {
            let s1 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            [
                Some(InputEvent::new(s1, ts_us, InputKind::MouseAbs, 0, abs_x, abs_y)),
                None,
            ]
        }
        TOUCH_ACTION_UP | TOUCH_ACTION_CANCEL => {
            let s1 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            let s2 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            [
                Some(InputEvent::new(s1, ts_us, InputKind::MouseAbs, 0, abs_x, abs_y)),
                Some(InputEvent::new(s2, ts_us, InputKind::MouseButton, 0, 0, 0)),
            ]
        }
        _ => [None, None],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_down_move_up_translates_to_clamped_mouse_abs_and_button() {
        let seq = AtomicU64::new(0);

        let down = touch_to_input_events(&seq, TOUCH_ACTION_DOWN, 0.5, 1.5, 1_000);
        let ev0 = down[0].expect("mouse abs");
        let ev1 = down[1].expect("mouse button down");
        assert_eq!(ev0.seq, 1);
        assert_eq!(ev0.kind, InputKind::MouseAbs);
        assert_eq!(ev0.val_a, 32768);
        assert_eq!(ev0.val_b, 65535);
        assert_eq!(ev1.seq, 2);
        assert_eq!(ev1.kind, InputKind::MouseButton);
        assert_eq!(ev1.code, 0);
        assert_eq!(ev1.val_a, 1);

        let mv = touch_to_input_events(&seq, TOUCH_ACTION_MOVE, -0.25, 0.0, 2_000);
        let ev2 = mv[0].expect("mouse move");
        assert!(mv[1].is_none());
        assert_eq!(ev2.seq, 3);
        assert_eq!(ev2.val_a, 0);
        assert_eq!(ev2.val_b, 0);

        let up = touch_to_input_events(&seq, TOUCH_ACTION_UP, 1.0, 0.25, 3_000);
        let ev3 = up[0].expect("mouse abs on up");
        let ev4 = up[1].expect("mouse button up");
        assert_eq!(ev3.seq, 4);
        assert_eq!(ev4.seq, 5);
        assert_eq!(ev4.kind, InputKind::MouseButton);
        assert_eq!(ev4.val_a, 0);
    }

    #[test]
    fn stats_snapshot_serializes_required_keys() {
        let snap = ProbeStatsSnapshot {
            status: link_status_str(SessionLinkStatus::Live),
            fps: 60.0,
            bitrate_mbps: 12.5,
            decode_ms: 2.3,
            rtt_ms: 4.1,
            frames_rendered: 120,
            zero_copy: true,
            backend: "mediacodec-qti-hevc".to_owned(),
            notice: Some("connected".to_owned()),
            ..ProbeStatsSnapshot::default()
        };
        let json = serde_json::to_string(&snap).expect("serialize stats json");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse json");
        assert_eq!(parsed["status"], "live");
        assert_eq!(parsed["fps"], 60.0);
        assert_eq!(parsed["bitrate_mbps"], 12.5);
        assert_eq!(parsed["decode_ms"], 2.3);
        assert_eq!(parsed["rtt_ms"], 4.1);
        assert_eq!(parsed["frames_rendered"], 120);
        assert_eq!(parsed["zero_copy"], true);
        assert_eq!(parsed["backend"], "mediacodec-qti-hevc");
        assert_eq!(parsed["notice"], "connected");
    }
}
