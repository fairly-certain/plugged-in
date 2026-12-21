//! Uplink camera protocol (`UCAM` / `UCQ1` / `UCP1` / `UCF1` / `UCM1` / `UCX1` / `UCW1` / `UCE1` + `CVCF` / `CVSL`).
#![forbid(unsafe_code)]

pub mod uplink;
pub mod uplink_capture;

pub use uplink::{
    ActiveCameraSession, CAMERA_CONTROL_LEN, CAMERA_CONTROL_SEQ_LEN, CAMERA_GRANT_LEN,
    CameraControlHandle, CameraGrant, CameraIndicator, CameraLipSync, CameraMediaIngress,
    CameraReceiver, CameraRevokeHandle, CameraSink, CameraSource, CameraState, CameraStats,
    CameraTrack, LIP_SYNC_DEADBAND_US, LIP_SYNC_MAX_HOLD_US, LIP_SYNC_MAX_LATE_US, LipSyncDecision,
    TAG_UCE1, TAG_UCF1, TAG_UCM1, TAG_UCP1, TAG_UCQ1, TAG_UCW1, TAG_UCX1, camera_direct_eligible,
    desktop_camera_track, desktop_camera_track_for_binding,
};
#[cfg(target_os = "android")]
pub use uplink_capture::AndroidAvcCameraEncoder;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub use uplink_capture::AppleAvcCameraEncoder;
#[cfg(target_os = "linux")]
pub use uplink_capture::LinuxAvcCameraEncoder;
pub use uplink_capture::{
    CameraFrameEncoder, CameraSubmitOutcome, DEFAULT_MAX_CAMERA_DATAGRAM_PAYLOAD,
    MAX_CONSECUTIVE_EMPTY_OUTPUTS, MAX_CONSECUTIVE_ENCODE_ERRORS, ViewerCameraController,
};

/// Open platform host virtual camera sink for `track`.
/// - Linux: zero-root native PipeWire `"Plugged-In Camera"`.
/// - macOS: CoreMediaIO `"Plugged-In Camera"` `CMIOExtension` sink feeder.
///
/// Other platforms return `Err` (fail-closed).
pub fn desktop_camera_sink(track: CameraTrack) -> Result<CameraSink, String> {
    #[cfg(target_os = "linux")]
    {
        crate::linux_cam::desktop_camera_sink(track)
    }
    #[cfg(target_os = "macos")]
    {
        crate::mac_cam::desktop_camera_sink(track)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = track;
        Err("desktop virtual camera is not supported on this platform".into())
    }
}
