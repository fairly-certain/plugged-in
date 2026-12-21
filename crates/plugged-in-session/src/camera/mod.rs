//! Uplink camera protocol (`UCAM` / `UCQ1` / `UCP1` / `UCF1` / `UCM1` / `UCX1` / `UCW1` / `UCE1` + `CVCF` / `CVSL`).
#![forbid(unsafe_code)]

pub mod uplink;

pub use uplink::{
    CAMERA_CONTROL_LEN, CAMERA_CONTROL_SEQ_LEN, CAMERA_GRANT_LEN, CameraControlHandle, CameraGrant,
    CameraIndicator, CameraMediaIngress, CameraReceiver, CameraRevokeHandle, CameraSink,
    CameraSource, CameraState, CameraStats, CameraTrack, TAG_UCE1, TAG_UCF1, TAG_UCM1, TAG_UCP1,
    TAG_UCQ1, TAG_UCW1, TAG_UCX1, camera_direct_eligible, desktop_camera_track,
    desktop_camera_track_for_binding,
};

/// Open platform host virtual camera sink for `track`.
/// On Linux this uses the zero-root native PipeWire `"Plugged-In Camera"`.
/// Other platforms return `Err` (fail-closed) in Phase 3A.
pub fn desktop_camera_sink(track: CameraTrack) -> Result<CameraSink, String> {
    #[cfg(target_os = "linux")]
    {
        crate::linux_cam::desktop_camera_sink(track)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = track;
        Err("desktop virtual camera is not supported on this platform".into())
    }
}
