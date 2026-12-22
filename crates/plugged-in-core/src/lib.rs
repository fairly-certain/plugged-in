//! `plugged-in-core` — safe, embeddable KVM + device-fabric engine (`#![forbid(unsafe_code)]`).
//!
//! Zero `wgpu`, `winit`, or `rune` dependencies so it embeds cleanly into both
//! `somewhere-desktop` and standalone `plugged-in-desktop`.
#![forbid(unsafe_code)]

#[cfg(feature = "engine")]
pub mod clipboard;
#[cfg(feature = "engine")]
pub mod controller;
#[cfg(feature = "engine")]
pub mod engine;
#[cfg(feature = "fake-engine")]
pub mod fake;
pub mod focus;
pub mod gesture;
pub mod host;
pub mod packer;
pub mod telemetry;
pub mod viewport;

#[cfg(feature = "engine")]
pub use clipboard::{
    CLIPBOARD_WORKER_QUEUE_CAPACITY, ClipboardBulkTransport, ClipboardCancelHandle,
    ClipboardCancelReason, ClipboardReceiverSession, ClipboardSenderSession,
    ClipboardTransferEvent, MAX_CLIPBOARD_PAYLOAD_BYTES, OutboundTransferJob, RequestDisposition,
};
#[cfg(feature = "engine")]
pub use controller::KvmController;
#[cfg(feature = "engine")]
pub use engine::{
    Engine, EngineCommand, EngineError, ReceiverConfig, SenderConfig, run_receiver, run_sender,
};
#[cfg(feature = "fake-engine")]
pub use fake::FakeEngine;
pub use focus::{FocusOwner, FocusStateMachine, RemoteCursorTracker, opposite_edge};
pub use gesture::{
    DEFAULT_SINGLE_TAP_MAX_US, DEFAULT_TAP_MAX_TRAVEL_NORM, DEFAULT_TWO_FINGER_TAP_MAX_US,
    MAX_GESTURE_EVENTS, MAX_TOUCH_FINGERS, MOUSE_BUTTON_LEFT, MOUSE_BUTTON_RIGHT,
    TouchGestureConfig, TouchGestureEngine, TouchMode, TouchPhase, TouchPoint,
    empty_gesture_event_buf,
};
pub use host::{CoalescingHost, EngineHost, EngineSnapshot, KvmRole, SilentHost, StdoutHost};
pub use packer::TwoLanePacker;
#[cfg(feature = "engine")]
pub use plugged_in_transport::{
    BulkPressureFeed, BulkTransferStats, BulkYieldMode, BulkYieldPolicy,
};
pub use telemetry::LatencyRing;
pub use viewport::{
    DEFAULT_SNAP_TO_FIT_THRESHOLD, DEFAULT_TOGGLE_ZOOM, MAX_MAX_ZOOM, MAX_VIEWPORT_EVENTS,
    MIN_MAX_ZOOM, MIN_ZOOM, TouchFramePoint, VIEWPORT_FLAG_CONTINUOUS_TICK, VIEWPORT_FLAG_HAPTIC,
    VIEWPORT_FLAG_NEEDS_TICK, VIEWPORT_FLAG_PINCH_ACTIVE, VIEWPORT_FLAG_PREDICTED_CURSOR,
    VIEWPORT_FLAG_REMOTE_POINTER_CLICK, VIEWPORT_FLAG_TRANSFORM_CHANGED, VIEWPORT_FLAG_ZOOMED,
    ViewportConfig, ViewportDisplayGeometry, ViewportInsets, ViewportSnapshot, ViewportTouchEngine,
    empty_viewport_event_buf,
};
