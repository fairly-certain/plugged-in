//! Clean-room wire protocol and zero-allocation hot-path types for `plugged-in`.
//!
//! All types in this crate are 100% safe Rust (`#![forbid(unsafe_code)]`) and
//! designed for zero heap allocations on the real-time input path.
#![forbid(unsafe_code)]

pub mod barrier;
pub mod control;
pub mod hid;
pub mod input;
pub mod key_state;
pub mod permissions;
pub mod seat;

pub use barrier::{Edge, EdgeBarrier, EdgeBarrierConfig};
pub use control::{
    ControlMessage, CursorShapeData, DisplayRect, DisplayTopology, MAX_CURSOR_DIM,
    PeerCapabilities, ReceiverTelemetry, VideoAckData,
};
pub use input::{INPUT_EVENT_WIRE_LEN, InputEvent, InputKind, MouseAccumulator, ScrollPhase, SeqWindow};
pub use key_state::{KeyTransition, PressedKeys, ReceiverKeyState};
pub use permissions::{PermissionEntry, PermissionKind, PermissionReport, PermissionStatus};
pub use seat::{
    ActiveScreenSession, ActiveSeatSession, CandidateAddr, CandidateKind, FormFactor, NetworkPath,
    PinScheme, SEAT_KVM_MIN_PROTOCOL_VERSION, SEAT_PROTOCOL_VERSION, SESSION_BINDING_TOKEN_HEX_LEN,
    ScreenDialDirection, ScreenPermission, ScreenShareAnswer, ScreenShareOffer, SeatAnswer,
    SeatDescriptor, SeatOffer, SeatReadiness, SeatRequest, SeatResponse, SeatRole, SeatSummary,
    ViewerSessionGrant, is_valid_session_binding_token,
};
