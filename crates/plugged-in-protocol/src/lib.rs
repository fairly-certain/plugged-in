//! Clean-room wire protocol and zero-allocation hot-path types for `plugged-in`.
//!
//! All types in this crate are 100% safe Rust (`#![forbid(unsafe_code)]`) and
//! designed for zero heap allocations on the real-time input path.
#![forbid(unsafe_code)]

pub mod barrier;
pub mod control;
pub mod cursor;
pub mod file_transfer;
pub mod hid;
pub mod identity;
pub mod input;
pub mod key_state;
pub mod key_translator;
pub mod mobile;
pub mod permissions;
pub mod portal;
pub mod seat;
pub mod text_commit;
pub mod tile;
pub mod wan;
pub(crate) mod wire;

pub use barrier::{Edge, EdgeBarrier, EdgeBarrierConfig};
pub use control::{
    ControlMessage, CursorShapeData, DisplayGeometryData, DisplayRect, DisplayTopology,
    InputCapabilitiesData, MAX_CURSOR_DIM, MAX_TEXT_COMMIT_UTF8_BYTES, PeerCapabilities,
    QualityPreset, ReceiverTelemetry, TextCommitAckData, TextCommitData, VideoAckData,
    ViewerRuntimeTelemetry,
};
pub use cursor::{
    CURSOR_HOTSPOT_Q4_SCALE, CURSOR_SCALE_1X_Q8, CURSOR_SCALE_2X_Q8, CapturedDisplayGeometry,
    CursorOwner, CursorOwnershipDecision, CursorShape, HostCursorSample,
    cursor_overlay_top_left_px, hotspot_to_q4, map_cursor_to_display,
    normalize_cursor_rotation_deg, q4_to_hotspot, q8_to_scale, resolve_cursor_ownership,
    rotate_hotspot_logical, rotate_normalized_point, scale_to_q8, unrotate_normalized_point,
};
pub use file_transfer::{
    DropOrigin, DropTargetHint, FileAccept, FileCancel, FileChunk, FileComplete, FileEntryMeta,
    FileOffer, FileReject, FileRejectReason, FsError, FsErrorCode, FsReadDirReq, FsReadDirResp,
    FsReadRangeReq, FsReadRangeResp, FsStatReq, FsStatResp, PIFS_BLAKE3_HEX_LEN, PIFS_HEADER_LEN,
    PIFS_LENGTH_PREFIX_LEN, PIFS_MAX_CHUNK_BYTES, PIFS_MAX_ENTRIES_PER_OFFER, PIFS_MAX_FRAME_BYTES,
    PIFS_MAX_MIME_BYTES, PIFS_MAX_MOUNT_FAIL_REASON_BYTES, PIFS_MAX_MOUNT_LABEL_BYTES,
    PIFS_MAX_NAME_BYTES, PIFS_MAX_PATH_BYTES, PIFS_MAX_READDIR_ENTRIES, PIFS_MAX_REASON_BYTES,
    PIFS_STREAM_MAGIC, PIFS_VERSION, PifsCodecError, PifsMessage, TransferMode, decode_pifs_frame,
    decode_pifs_payload, decode_pifs_stream_header, encode_pifs_frame, encode_pifs_stream_header,
    evaluate_file_transfer_policy, is_valid_blake3_hex, is_valid_mount_label,
    validate_safe_basename, validate_safe_rel_path,
};
pub use identity::{
    ML_DSA_65_ALGORITHM, PEER_TRUST_RECORD_SCHEMA_VERSION, PeerTrustRecord, PeerTrustStore,
    TrustAuthority, is_valid_sha256_hex,
};
pub use input::{
    INPUT_EVENT_WIRE_LEN, INPUT_FLAG_DISCRETE_ORDER_EPOCH, INPUT_FLAG_FOCUS_EXIT_FENCE,
    INPUT_FLAG_PIKS_EPOCH_ACTIVE, InputEvent, InputKind, MAX_GESTURE_SWIPE_FINGERS,
    MouseAccumulator, ScrollPhase, SeqWindow, TransitionOrder, pack_gesture_code,
    unpack_gesture_code,
};
pub use key_state::{
    KEY_STATE_SNAPSHOT_DATAGRAM_LEN, KEY_STATE_SNAPSHOT_EPOCH_DATAGRAM_LEN,
    KEY_STATE_SNAPSHOT_WIRE_LEN, KeyStateSnapshot, KeyTransition, MAGIC_PIKE, MAGIC_PIKS,
    PressedKeys, ReceiverKeyState, ReleaseResult,
};
pub use key_translator::{
    KeyAction, KeyTranslator, KeyboardProfile, TranslatedKeys, TranslatedKeysIter,
};
pub use mobile::{
    DEFAULT_MOBILE_REBIND_DEBOUNCE_MS, MobileNetworkAction, MobileNetworkBridge, MobileNetworkKind,
    MobileNetworkStateMachine, MobileNetworkTransition,
};
pub use permissions::{PermissionEntry, PermissionKind, PermissionReport, PermissionStatus};
pub use portal::{
    InputTarget, MAGIC_PKFR, MAGIC_PRCA, MAGIC_PRCT, MAGIC_PRTL, MAGIC_PVID, MAX_PORTAL_STREAMS,
    PORTAL_KEYFRAME_REQUEST_WIRE_LEN, PORTAL_RECT_ACK_WIRE_LEN, PORTAL_STREAM_ID_MAX,
    PORTAL_STREAM_ID_MIN, PortalInputRouter, PortalRect, PortalRouteDecision,
    decode_portal_keyframe_request, decode_portal_rect_ack, encode_portal_keyframe_request,
    encode_portal_rect_ack,
};
pub use seat::{
    ActiveScreenSession, ActiveSeatSession, CandidateAddr, CandidateKind, FormFactor,
    NegotiatedChroma, NetworkPath, PifsCapabilities, PinScheme, SEAT_KVM_MIN_PROTOCOL_VERSION,
    SEAT_PROTOCOL_VERSION, SESSION_BINDING_TOKEN_HEX_LEN, ScreenDialDirection, ScreenPermission,
    ScreenReplaceAnswer, ScreenShareAnswer, ScreenShareOffer, SeatAnswer, SeatDescriptor,
    SeatOffer, SeatReadiness, SeatRequest, SeatResponse, SeatRole, SeatSummary,
    VideoChromaCapabilities, ViewerSessionGrant, is_valid_session_binding_token,
    negotiate_pifs_capabilities, negotiate_video_chroma,
};
pub use text_commit::{
    MAX_QUEUED_TEXT_CHUNKS, TEXT_COMMIT_MAX_RETRIES, TEXT_COMMIT_RETRY_INTERVAL_US,
    TextCommitDecision, TextCommitDeduper, TextCommitReliabilityQueue, normalize_and_chunk_utf8,
};
pub use tile::{
    DEFAULT_TILE_SETTLE_US, MAGIC_RTIL, MAX_TILE_DIM, MAX_TILE_ENCODED_BYTES,
    STATIC_TILE_HEADER_LEN, StaticTileLane, StaticTileWireFrame, TILE_SIZE_PX, TileCodecError,
    TileRect, decode_qoi_rgbx, diff_dirty_tiles, encode_qoi_rgbx,
};
pub use wan::{
    CarrierTier, FORBIDDEN_PUBLIC_RELAY_DOMAINS, IrohEndpointsError, IrohSessionEndpoints,
    RELAY_LIFT_STABILITY_MS, RELAY_LIFT_STABILITY_SECS, RELAY_LIFT_STABILITY_US,
    RELAYED_LOW_BANDWIDTH_LABEL, RELAYED_MAX_BITRATE_BPS, RELAYED_MAX_FPS, RelayDescriptor,
    RelayFallbackPolicy, RelayUrlError, SeatSourceStatus, SourceMode, SourceReadiness,
    SourceResolution, StressDirective, StressPreset, is_capped_recovery_relayed,
    is_direct_for_relay_lift, is_forbidden_public_relay_host, is_https_relayed,
    relay_lift_stability, resolve_source_mode, validate_sovereign_relay_url,
};
