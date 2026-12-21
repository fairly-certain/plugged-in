//! `plugged-in-ffi` — clean-room native C/JNI bridge for embedding `plugged-in-session`
//! and zero-copy hardware decoders (`VideoToolbox`/`IOSurface` on iPadOS, `AMediaCodec`/
//! `ANativeWindow` on Android) into mobile apps.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use plugged_in_media::now_monotonic_us;
use plugged_in_protocol::{
    CandidateKind, CursorShape, InputEvent, InputKind, ScreenDialDirection, ScrollPhase,
    ViewerSessionGrant,
};
use plugged_in_session::telemetry::{TraceEvent, TraceEventKind, TraceRole};
use plugged_in_session::{
    CursorUpdate, PinnedViewerHandle, ScreenShareHandle, SessionCommand, SessionLinkStatus,
    TelemetryHub, ViewerEndpointAdvertisement, audio::SoundState,
};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "android")]
pub mod android;

#[cfg(target_os = "ios")]
pub mod apple;

pub mod wan_hud;

/// Android `MotionEvent.ACTION_DOWN`.
pub const TOUCH_ACTION_DOWN: i32 = 0;
/// Android `MotionEvent.ACTION_UP`.
pub const TOUCH_ACTION_UP: i32 = 1;
/// Android `MotionEvent.ACTION_MOVE`.
pub const TOUCH_ACTION_MOVE: i32 = 2;
/// Android `MotionEvent.ACTION_CANCEL`.
pub const TOUCH_ACTION_CANCEL: i32 = 3;
/// Android `MotionEvent.ACTION_POINTER_DOWN`.
pub const TOUCH_ACTION_POINTER_DOWN: i32 = 5;
/// Android `MotionEvent.ACTION_POINTER_UP`.
pub const TOUCH_ACTION_POINTER_UP: i32 = 6;

/// Pointer mapping mode constant: `0 = Direct` (1:1 absolute touch), `1 = Trackpad` (relative).
pub const TOUCH_MODE_DIRECT: i32 = 0;
pub const TOUCH_MODE_TRACKPAD: i32 = 1;

/// Scroll gesture phase constants (`0=Began`, `1=Changed`, `2=Ended`, `3=Cancelled`).
pub const SCROLL_PHASE_BEGAN: i32 = 0;
pub const SCROLL_PHASE_CHANGED: i32 = 1;
pub const SCROLL_PHASE_ENDED: i32 = 2;
pub const SCROLL_PHASE_CANCELLED: i32 = 3;

/// Stable numeric codes matching `plugged_in_session::audio::SoundState` (`#[repr(u8)]`).
pub const SOUND_STATE_OFF: u8 = 0;
pub const SOUND_STATE_WAITING: u8 = 1;
pub const SOUND_STATE_RECEIVING: u8 = 2;
pub const SOUND_STATE_MUTED: u8 = 3;
pub const SOUND_STATE_STOPPED: u8 = 4;
pub const SOUND_STATE_AWAITING_HOST: u8 = 5;
pub const SOUND_STATE_TIMED_OUT: u8 = 6;
pub const SOUND_STATE_UNAVAILABLE: u8 = 7;
pub const SOUND_STATE_OUTPUT_FAILED: u8 = 8;
pub const SOUND_STATE_CAPTURE_FAILED: u8 = 9;
pub const SOUND_STATE_INTERRUPTED: u8 = 10;

/// Map [`SoundState`] to its stable numeric FFI code (`SOUND_STATE_*`).
#[must_use]
pub const fn sound_state_code(state: SoundState) -> u8 {
    match state {
        SoundState::Off => SOUND_STATE_OFF,
        SoundState::Waiting => SOUND_STATE_WAITING,
        SoundState::Receiving => SOUND_STATE_RECEIVING,
        SoundState::Muted => SOUND_STATE_MUTED,
        SoundState::Stopped => SOUND_STATE_STOPPED,
        SoundState::AwaitingHost => SOUND_STATE_AWAITING_HOST,
        SoundState::TimedOut => SOUND_STATE_TIMED_OUT,
        SoundState::Unavailable => SOUND_STATE_UNAVAILABLE,
        SoundState::OutputFailed => SOUND_STATE_OUTPUT_FAILED,
        SoundState::CaptureFailed => SOUND_STATE_CAPTURE_FAILED,
        SoundState::Interrupted => SOUND_STATE_INTERRUPTED,
    }
}

/// Map [`SoundState`] to a stable lowercase wire string for JSON telemetry and HUDs.
#[must_use]
pub const fn sound_state_str(state: SoundState) -> &'static str {
    match state {
        SoundState::Off => "off",
        SoundState::Waiting => "waiting",
        SoundState::Receiving => "receiving",
        SoundState::Muted => "muted",
        SoundState::Stopped => "stopped",
        SoundState::AwaitingHost => "awaiting_host",
        SoundState::TimedOut => "timed_out",
        SoundState::Unavailable => "unavailable",
        SoundState::OutputFailed => "output_failed",
        SoundState::CaptureFailed => "capture_failed",
        SoundState::Interrupted => "interrupted",
    }
}

/// Seat v2 `PINNED_READY` JSON advertisement emitted by `prepare_pinned_viewer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedReadyPayload {
    pub role: String,
    pub control_node_id: String,
    pub media_node_id: String,
    pub control_addr: String,
    pub media_addr: String,
}

impl PinnedReadyPayload {
    /// Build a viewer `PINNED_READY` payload from bound `VO` + `VI` endpoint advertisement.
    #[must_use]
    pub fn viewer_from_advertisement(advert: &ViewerEndpointAdvertisement) -> Self {
        Self {
            role: "viewer".to_owned(),
            control_node_id: advert.control_node_id.to_hex(),
            media_node_id: advert.media_node_id.to_hex(),
            control_addr: advert.control_addr.to_string(),
            media_addr: advert.media_addr.to_string(),
        }
    }
}

/// Latest separated hardware cursor (`PICR`) overlay state for mobile UI frontends.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct CursorSnapshot {
    pub visible: bool,
    pub norm_x: f32,
    pub norm_y: f32,
    pub shape_id: u32,
    pub shape: &'static str,
    pub hotspot_x: f32,
    pub hotspot_y: f32,
    pub scale: f32,
    pub seq: u32,
}

impl CursorSnapshot {
    /// Convert a `plugged-in-session` [`CursorUpdate`], enforcing the single-owner rule
    /// (`visible` is only true when `CursorOwner::picr_renders_overlay()` is true).
    #[must_use]
    pub fn from_update(update: CursorUpdate) -> Self {
        Self {
            visible: update.visible && update.owner.picr_renders_overlay(),
            norm_x: update.norm_x,
            norm_y: update.norm_y,
            shape_id: update.shape_id,
            shape: cursor_shape_str(update.shape),
            hotspot_x: update.hotspot_x,
            hotspot_y: update.hotspot_y,
            scale: update.scale,
            seq: update.seq,
        }
    }

    /// Pack cursor position, shape, visibility, and low 23-bit sequence counter into a single
    /// lock-free 64-bit integer for zero-alloc JNI/C polling at 120 Hz:
    /// - bits `0..=15`: `norm_x` quantized `0..=65535`
    /// - bits `16..=31`: `norm_y` quantized `0..=65535`
    /// - bits `32..=39`: `CursorShape` wire id (`0..=255`)
    /// - bit `40`: `visible` (`1` iff `visible && owner.picr_renders_overlay()`)
    /// - bits `41..=63`: low 23 bits of `seq`
    #[must_use]
    pub fn pack_u64(update: CursorUpdate) -> u64 {
        let visible = update.visible && update.owner.picr_renders_overlay();
        let x = (update.norm_x.clamp(0.0, 1.0) * 65535.0).round() as u64;
        let y = (update.norm_y.clamp(0.0, 1.0) * 65535.0).round() as u64;
        let shape = u64::from(update.shape.as_u16().min(255));
        let vis = u64::from(visible);
        let seq = u64::from(update.seq) & 0x007F_FFFF;
        x | (y << 16) | (shape << 32) | (vis << 40) | (seq << 41)
    }
}

/// Map [`CursorShape`] to a stable lowercase wire string for mobile cursor overlays.
#[must_use]
pub const fn cursor_shape_str(shape: CursorShape) -> &'static str {
    match shape {
        CursorShape::Arrow => "arrow",
        CursorShape::IBeam => "ibeam",
        CursorShape::PointingHand => "pointing_hand",
        CursorShape::OpenHand => "open_hand",
        CursorShape::ClosedHand => "closed_hand",
        CursorShape::Crosshair => "crosshair",
        CursorShape::ResizeLeftRight => "resize_lr",
        CursorShape::ResizeUpDown => "resize_ud",
        CursorShape::ResizeDiagonalNwSe => "resize_nwse",
        CursorShape::ResizeDiagonalNeSw => "resize_nesw",
        CursorShape::NotAllowed => "not_allowed",
        CursorShape::Wait => "wait",
        CursorShape::Copy => "copy",
        CursorShape::ContextMenu => "context_menu",
        CursorShape::Alias => "alias",
        CursorShape::Hidden => "hidden",
        CursorShape::Custom => "custom",
    }
}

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
    pub pinned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<CursorSnapshot>,
    /// Companion carrier tier slug (`direct_lan`, `iroh_direct`, `iroh_relay`, ...).
    pub carrier_tier_slug: &'static str,
    /// Compact carrier tier code (`CarrierTier::to_code`).
    pub carrier_tier_code: u8,
    /// `true` while relayed over HTTPS/TCP and `CappedRecovery`-clamped.
    pub is_relayed_low_bandwidth: bool,
    /// `"Relayed · Low-Bandwidth"` HUD pill when relayed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relayed_pill: Option<&'static str>,
    /// Stable lowercase viewer audio state slug (`off`, `waiting`, `receiving`, `muted`, ...).
    pub sound_state: &'static str,
    /// Stable viewer audio state numeric code (`SOUND_STATE_*`).
    pub sound_state_code: u8,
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
            pinned: false,
            cursor: None,
            carrier_tier_slug: "unavailable",
            carrier_tier_code: plugged_in_protocol::CarrierTier::Unavailable.to_code(),
            is_relayed_low_bandwidth: false,
            relayed_pill: None,
            sound_state: "unavailable",
            sound_state_code: SOUND_STATE_UNAVAILABLE,
        }
    }
}

/// Unified viewer session backend supporting both legacy unpinned [`ScreenShareHandle`] and
/// Seat v2 dual-channel mutually-pinned [`PinnedViewerHandle`].
pub enum ViewerSessionBackend {
    Legacy(ScreenShareHandle),
    Pinned {
        handle: PinnedViewerHandle,
        telemetry: Arc<TelemetryHub>,
    },
}

impl ViewerSessionBackend {
    /// Forward one 32-byte wire [`InputEvent`] (uses zero-hop `DirectInputState` on pinned).
    pub fn forward_input(&self, ev: InputEvent) {
        match self {
            Self::Legacy(h) => h.send(SessionCommand::ForwardInput(ev)),
            Self::Pinned { handle, .. } => handle.forward_input(ev),
        }
    }

    /// Send an ungated 3x redundant `ReleaseAll` burst.
    pub fn release_all_now(&self) {
        match self {
            Self::Legacy(h) => h.send(SessionCommand::ReleaseAllNow),
            Self::Pinned { handle, .. } => handle.release_all_now(),
        }
    }

    /// Mobile network transition (`NWPathMonitor` / `ConnectivityManager`): rebind the pinned
    /// viewer's `quinn` endpoints and its active Tier 3 `iroh` rig (Wi-Fi <-> cellular).
    /// No-op on the legacy unpinned backend.
    pub fn notify_network_change(
        &self,
        kind: plugged_in_protocol::MobileNetworkKind,
        network_id: Option<String>,
    ) {
        if let Self::Pinned { handle, .. } = self {
            handle.notify_network_change(kind, network_id);
        }
    }

    /// Request an immediate recovery IDR keyframe from the host.
    pub fn force_keyframe(&self) {
        match self {
            Self::Legacy(h) => h.send(SessionCommand::ForceKeyframe),
            Self::Pinned { handle, .. } => handle.force_keyframe(),
        }
    }

    /// Report compositor/vsync presentation confirmation for `frame_id`.
    pub fn frame_presented(&self, frame_id: u32, present_ts_us: u64) {
        match self {
            Self::Legacy(h) => h.frame_presented(frame_id, present_ts_us),
            Self::Pinned { handle, .. } => handle.frame_presented(frame_id, present_ts_us),
        }
    }

    /// Dump the always-on ~1 MiB `rtrb` flight-recorder ring to `path`.
    pub fn dump_flight_recorder(&self, path: PathBuf, reason: String) {
        match self {
            Self::Legacy(h) => h.dump_flight_recorder(path, reason),
            Self::Pinned { telemetry, .. } => {
                let _ = telemetry.dump_flight_recorder(&path, &reason);
            }
        }
    }

    /// Access the pinned session's [`TelemetryHub`], if running in Seat v2 pinned mode.
    #[must_use]
    pub fn pinned_telemetry(&self) -> Option<&Arc<TelemetryHub>> {
        match self {
            Self::Legacy(_) => None,
            Self::Pinned { telemetry, .. } => Some(telemetry),
        }
    }

    /// Current viewer audio playback state (`None` on legacy unpinned sessions).
    #[must_use]
    pub fn sound_state(&self) -> Option<SoundState> {
        match self {
            Self::Legacy(_) => None,
            Self::Pinned { handle, .. } => handle.sound_state(),
        }
    }

    /// Mute or unmute local viewer audio playback without changing screen/input grants.
    pub fn set_audio_muted(&self, muted: bool) {
        if let Self::Pinned { handle, .. } = self {
            handle.set_audio_muted(muted);
        }
    }

    /// Cancel a pending viewer sound request even if the first packet races the click.
    pub fn cancel_sound_request(&self) {
        if let Self::Pinned { handle, .. } = self {
            handle.cancel_sound_request();
        }
    }

    /// Gracefully shut down the underlying session.
    pub fn shutdown(&self) {
        match self {
            Self::Legacy(h) => h.shutdown(),
            Self::Pinned { handle, .. } => handle.shutdown(),
        }
    }
}

/// Metadata recorded into the mobile viewer's `SessionMeta` event on pinned session teardown so
/// `plugged-in-bench analyze-trace` reports exact `handshake_ms`, `time_to_first_frame_ms`,
/// `network_path`, and `env_state`.
#[derive(Debug, Clone)]
pub struct MobileSessionMetaContext {
    pub os: &'static str,
    pub path_kind_slug: &'static str,
    pub network_path_json: &'static str,
    pub direction: ScreenDialDirection,
    pub start_us: u64,
}

impl MobileSessionMetaContext {
    /// Build a context from a [`ViewerSessionGrant`] and platform OS label (`"ios"` / `"android"`).
    #[must_use]
    pub fn from_grant(os: &'static str, grant: &ViewerSessionGrant) -> Self {
        let is_tailscale = grant
            .control_candidates
            .first()
            .is_some_and(|c| c.kind == CandidateKind::Tailscale);
        let (path_kind_slug, network_path_json) = if is_tailscale {
            ("tailscale_direct", r#"{"kind":"tailscale_direct"}"#)
        } else {
            ("direct_lan", r#"{"kind":"direct_lan"}"#)
        };
        Self {
            os,
            path_kind_slug,
            network_path_json,
            direction: grant.direction,
            start_us: now_monotonic_us(),
        }
    }

    /// Emit the viewer `SessionMeta` event and flush telemetry producers.
    pub fn emit_to_hub(
        &self,
        hub: &TelemetryHub,
        width: u32,
        height: u32,
        connected_us: u64,
        first_frame_us: u64,
        thermal: &str,
    ) {
        let handshake_ms = if connected_us > self.start_us {
            (connected_us - self.start_us) as f64 / 1_000.0
        } else {
            0.0
        };
        let time_to_first_frame_ms = if first_frame_us > self.start_us {
            (first_frame_us - self.start_us) as f64 / 1_000.0
        } else {
            0.0
        };
        let direction_slug = match self.direction {
            ScreenDialDirection::ViewerDialsHost => "viewer_dials_host",
            ScreenDialDirection::HostDialsViewer => "host_dials_viewer",
        };
        let (w, h) = if width > 0 && height > 0 {
            (width, height)
        } else {
            (1920, 1080)
        };
        let ev = TraceEvent::new(
            now_monotonic_us(),
            TraceRole::Viewer,
            TraceEventKind::SessionMeta {
                git_sha: String::new(),
                os: self.os.to_owned(),
                codec: "hevc".to_owned(),
                source: "mobile-probe".to_owned(),
                width: w,
                height: h,
                target_fps: 60,
                path_kind: self.path_kind_slug.to_owned(),
                hybrid_pq: false,
                protocol: "seat-v2".to_owned(),
                sndbuf_bytes: 0,
                rcvbuf_bytes: 0,
                handshake_ms,
                time_to_first_frame_ms,
            },
        )
        .with_tag("network_path_json", self.network_path_json)
        .with_tag("dial_direction", direction_slug)
        .with_tag("viewer_thermal", thermal)
        .with_tag("foreground", "true")
        .with_tag("readback_mode", "off")
        .with_tag("readback_overhead_us", "0");
        hub.emit_trace_event(ev);
        hub.flush_and_drain();
    }
}

/// Map [`SessionLinkStatus`] to a stable lowercase wire string for JSON telemetry.
#[must_use]
pub const fn link_status_str(status: SessionLinkStatus) -> &'static str {
    match status {
        SessionLinkStatus::Waiting => "waiting",
        SessionLinkStatus::Reconnecting => "reconnecting",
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
                Some(InputEvent::new(
                    s1,
                    ts_us,
                    InputKind::MouseAbs,
                    0,
                    abs_x,
                    abs_y,
                )),
                Some(InputEvent::new(s2, ts_us, InputKind::MouseButton, 0, 1, 0)),
            ]
        }
        TOUCH_ACTION_MOVE => {
            let s1 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            [
                Some(InputEvent::new(
                    s1,
                    ts_us,
                    InputKind::MouseAbs,
                    0,
                    abs_x,
                    abs_y,
                )),
                None,
            ]
        }
        TOUCH_ACTION_UP | TOUCH_ACTION_CANCEL => {
            let s1 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            let s2 = seq.fetch_add(1, Ordering::Relaxed) + 1;
            [
                Some(InputEvent::new(
                    s1,
                    ts_us,
                    InputKind::MouseAbs,
                    0,
                    abs_x,
                    abs_y,
                )),
                Some(InputEvent::new(s2, ts_us, InputKind::MouseButton, 0, 0, 0)),
            ]
        }
        _ => [None, None],
    }
}

/// Construct a normalized absolute pointer move (`MouseAbs`, `0..=65535`).
#[must_use]
pub fn make_pointer_move_event(
    seq: &AtomicU64,
    norm_x: f32,
    norm_y: f32,
    ts_us: u64,
) -> InputEvent {
    let s = seq.fetch_add(1, Ordering::Relaxed) + 1;
    let abs_x = (norm_x.clamp(0.0, 1.0) * 65535.0).round() as i32;
    let abs_y = (norm_y.clamp(0.0, 1.0) * 65535.0).round() as i32;
    InputEvent::new(s, ts_us, InputKind::MouseAbs, 0, abs_x, abs_y)
}

/// Construct a mouse button press/release event (`button`: `0=left`, `1=right`, `2=middle`).
#[must_use]
pub fn make_mouse_button_event(
    seq: &AtomicU64,
    button: u16,
    pressed: bool,
    ts_us: u64,
) -> InputEvent {
    let s = seq.fetch_add(1, Ordering::Relaxed) + 1;
    InputEvent::new(
        s,
        ts_us,
        InputKind::MouseButton,
        button,
        i32::from(pressed),
        0,
    )
}

/// Construct a continuous pixel-precision scroll event (`dx_px`, `dy_px` encoded Q8.8 fixed point).
#[must_use]
pub fn make_scroll_continuous_event(
    seq: &AtomicU64,
    dx_px: f32,
    dy_px: f32,
    phase_code: i32,
    ts_us: u64,
) -> InputEvent {
    let s = seq.fetch_add(1, Ordering::Relaxed) + 1;
    let phase = match phase_code {
        SCROLL_PHASE_BEGAN => ScrollPhase::Began,
        SCROLL_PHASE_ENDED => ScrollPhase::Ended,
        SCROLL_PHASE_CANCELLED => ScrollPhase::Cancelled,
        _ => ScrollPhase::Changed,
    };
    let dx_fixed = (dx_px.clamp(-4096.0, 4096.0) * 256.0).round() as i32;
    let dy_fixed = (dy_px.clamp(-4096.0, 4096.0) * 256.0).round() as i32;
    InputEvent::new(
        s,
        ts_us,
        InputKind::ScrollContinuous,
        u16::from(phase as u8),
        dx_fixed,
        dy_fixed,
    )
}

/// Construct a USB HID Usage Page `0x07` key press/release event.
#[must_use]
pub fn make_key_event(seq: &AtomicU64, hid_usage: u16, pressed: bool, ts_us: u64) -> InputEvent {
    let s = seq.fetch_add(1, Ordering::Relaxed) + 1;
    let kind = if pressed {
        InputKind::KeyDown
    } else {
        InputKind::KeyUp
    };
    InputEvent::new(s, ts_us, kind, hid_usage, i32::from(pressed), 0)
}

/// Clean-room mapping from Android `android.view.KeyEvent.KEYCODE_*` integers to canonical
/// USB HID Usage Page `0x07` scancodes (per Android SDK `KeyEvent` + USB HID Usage Tables 1.4).
#[must_use]
pub const fn android_keycode_to_hid(keycode: i32) -> Option<u16> {
    match keycode {
        // Letters A (29) .. Z (54) -> HID 0x04 .. 0x1D
        29..=54 => Some((keycode - 29 + 0x04) as u16),
        // Digits 1 (8) .. 9 (16) -> HID 0x1E .. 0x26; 0 (7) -> HID 0x27
        8..=16 => Some((keycode - 8 + 0x1E) as u16),
        7 => Some(0x27),
        // Control & editing
        66 | 160 => Some(0x28), // ENTER / NUMPAD_ENTER
        111 => Some(0x29),      // ESCAPE
        67 => Some(0x2A),       // DEL (Backspace)
        61 => Some(0x2B),       // TAB
        62 => Some(0x2C),       // SPACE
        69 => Some(0x2D),       // MINUS
        70 => Some(0x2E),       // EQUALS
        71 => Some(0x2F),       // LEFT_BRACKET
        72 => Some(0x30),       // RIGHT_BRACKET
        73 => Some(0x31),       // BACKSLASH
        74 => Some(0x33),       // SEMICOLON
        75 => Some(0x34),       // APOSTROPHE
        68 => Some(0x35),       // GRAVE
        55 => Some(0x36),       // COMMA
        56 => Some(0x37),       // PERIOD
        76 => Some(0x38),       // SLASH
        115 => Some(0x39),      // CAPS_LOCK
        // Function keys F1 (131) .. F12 (142) -> HID 0x3A .. 0x45
        131..=142 => Some((keycode - 131 + 0x3A) as u16),
        // Navigation
        124 => Some(0x49), // INSERT
        122 => Some(0x4A), // MOVE_HOME
        92 => Some(0x4B),  // PAGE_UP
        112 => Some(0x4C), // FORWARD_DEL
        123 => Some(0x4D), // MOVE_END
        93 => Some(0x4E),  // PAGE_DOWN
        22 => Some(0x4F),  // DPAD_RIGHT
        21 => Some(0x50),  // DPAD_LEFT
        20 => Some(0x51),  // DPAD_DOWN
        19 => Some(0x52),  // DPAD_UP
        // Modifiers
        113 => Some(0xE0), // CTRL_LEFT
        59 => Some(0xE1),  // SHIFT_LEFT
        57 => Some(0xE2),  // ALT_LEFT
        117 => Some(0xE3), // META_LEFT
        114 => Some(0xE4), // CTRL_RIGHT
        60 => Some(0xE5),  // SHIFT_RIGHT
        58 => Some(0xE6),  // ALT_RIGHT
        118 => Some(0xE7), // META_RIGHT
        _ => None,
    }
}

/// FFI mobile network kind code: `0` Wi-Fi, `1` cellular, `2` ethernet, anything else offline.
#[must_use]
pub fn mobile_network_kind_from_code(code: i32) -> plugged_in_protocol::MobileNetworkKind {
    use plugged_in_protocol::MobileNetworkKind;
    match code {
        0 => MobileNetworkKind::Wifi,
        1 => MobileNetworkKind::Cellular,
        2 => MobileNetworkKind::Ethernet,
        _ => MobileNetworkKind::Offline,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_protocol::CursorOwner;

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
            pinned: true,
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
        assert_eq!(parsed["pinned"], true);
        assert!(parsed.get("cursor").is_none());
    }

    #[test]
    fn cursor_snapshot_enforces_single_owner_rule() {
        let mut upd = CursorUpdate::new(true, 0.25, 0.75, CursorShape::IBeam, 4.0, 8.0, 2.0, 7);
        let snap = CursorSnapshot::from_update(upd);
        assert!(snap.visible);
        assert_eq!(snap.shape, "ibeam");
        assert_eq!(snap.seq, 7);

        upd.owner = CursorOwner::EmbeddedInVideo;
        let hidden = CursorSnapshot::from_update(upd);
        assert!(!hidden.visible);
        assert_eq!((CursorSnapshot::pack_u64(upd) >> 40) & 1, 0);
    }

    #[test]
    fn android_keycode_to_hid_maps_letters_arrows_and_modifiers() {
        assert_eq!(android_keycode_to_hid(29), Some(0x04)); // A
        assert_eq!(android_keycode_to_hid(54), Some(0x1D)); // Z
        assert_eq!(android_keycode_to_hid(66), Some(0x28)); // Enter
        assert_eq!(android_keycode_to_hid(111), Some(0x29)); // Escape
        assert_eq!(android_keycode_to_hid(19), Some(0x52)); // Up
        assert_eq!(android_keycode_to_hid(113), Some(0xE0)); // Left Ctrl
        assert_eq!(android_keycode_to_hid(117), Some(0xE3)); // Left Meta
        assert_eq!(android_keycode_to_hid(9999), None);
    }

    #[test]
    fn sound_state_codes_and_strings_match_session_enum() {
        let all = [
            (SoundState::Off, SOUND_STATE_OFF, "off"),
            (SoundState::Waiting, SOUND_STATE_WAITING, "waiting"),
            (SoundState::Receiving, SOUND_STATE_RECEIVING, "receiving"),
            (SoundState::Muted, SOUND_STATE_MUTED, "muted"),
            (SoundState::Stopped, SOUND_STATE_STOPPED, "stopped"),
            (
                SoundState::AwaitingHost,
                SOUND_STATE_AWAITING_HOST,
                "awaiting_host",
            ),
            (SoundState::TimedOut, SOUND_STATE_TIMED_OUT, "timed_out"),
            (
                SoundState::Unavailable,
                SOUND_STATE_UNAVAILABLE,
                "unavailable",
            ),
            (
                SoundState::OutputFailed,
                SOUND_STATE_OUTPUT_FAILED,
                "output_failed",
            ),
            (
                SoundState::CaptureFailed,
                SOUND_STATE_CAPTURE_FAILED,
                "capture_failed",
            ),
            (
                SoundState::Interrupted,
                SOUND_STATE_INTERRUPTED,
                "interrupted",
            ),
        ];
        for (state, code, label) in all {
            assert_eq!(sound_state_code(state), state as u8);
            assert_eq!(sound_state_code(state), code);
            assert_eq!(sound_state_str(state), label);
        }
        let snap = ProbeStatsSnapshot::default();
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&snap).expect("json")).expect("parse");
        assert_eq!(json["sound_state"], "unavailable");
        assert_eq!(json["sound_state_code"], SOUND_STATE_UNAVAILABLE);
    }
}
