//! Opt-in macOS host desktop audio grant helper (`PLUGGED_IN_MAC_HOST_SOUND=1`).
//!
//! Only authorises audio for `HostSourceMode::Display` on direct native Quinn
//! legs when explicitly opted in. Even when opted in, `mac_audio_capture::start`
//! does not open `ScreenCaptureKit` audio capture until a viewer requests the
//! matching track.
//!
//! macOS virtual microphone (`PluggedInAudio.driver` HAL) and virtual camera
//! (`PluggedInCameraExtension` CMIOExtension) remain **opt-in** via
//! `PLUGGED_IN_HOST_VIRTUAL_MIC=1` / `PLUGGED_IN_HOST_VIRTUAL_CAM=1` (or
//! `PLUGGED_IN_HOST_VIRTUAL_CAMERA=1`) until Developer ID notarisation is wired,
//! and are strictly refused on view-only sessions (`!allow_input`) or when
//! `allow_mic == Some(false)` / `allow_camera == Some(false)`.
use plugged_in_session::{
    HostSourceMode, PinnedHostConfig, PrestartedMonitorCapture,
    audio::{AudioSource, desktop_mic_sink, desktop_mic_track_for_binding, desktop_track},
    camera::{desktop_camera_sink, desktop_camera_track_for_binding},
    mac_audio_capture, run_desktop_host, run_desktop_host_with_camera,
};
use plugged_in_transport::TransportSession;
use std::time::Duration;
use tokio::time::sleep;

fn parse_opt_in(value: Option<&str>) -> bool {
    value == Some("1")
}

fn opted_in() -> bool {
    parse_opt_in(std::env::var("PLUGGED_IN_MAC_HOST_SOUND").ok().as_deref())
}

/// Session permission gate for uplink microphone capture/virtual mic.
/// View-only sessions (`!allow_input`) and explicit `Some(false)` ALWAYS deny.
pub(super) const fn mic_permitted(allow_input: bool, allow_mic: Option<bool>) -> bool {
    allow_input
        && match allow_mic {
            Some(v) => v,
            None => true,
        }
}

/// Session permission gate for uplink camera capture/virtual camera.
/// View-only sessions (`!allow_input`) and explicit `Some(false)` ALWAYS deny.
pub(super) const fn camera_permitted(allow_input: bool, allow_camera: Option<bool>) -> bool {
    allow_input
        && match allow_camera {
            Some(v) => v,
            None => true,
        }
}

fn parse_virtual_mic_opt_in(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true" | "TRUE" | "yes" | "YES"))
}

fn virtual_mic_enabled() -> bool {
    parse_virtual_mic_opt_in(std::env::var("PLUGGED_IN_HOST_VIRTUAL_MIC").ok().as_deref())
}

fn open_opt_in_virtual_mic(
    binding: &str,
    allow_input: bool,
    allow_mic: Option<bool>,
) -> Option<plugged_in_session::audio::MicSink> {
    if !mic_permitted(allow_input, allow_mic) || !virtual_mic_enabled() {
        return None;
    }
    let track = desktop_mic_track_for_binding(binding);
    match desktop_mic_sink(track) {
        Ok(mut sink) => {
            sink.set_mic_enabled(true);
            Some(sink)
        }
        Err(err) => {
            eprintln!("[plugged-in-seat] virtual microphone unavailable: {err}");
            None
        }
    }
}

fn parse_virtual_cam_opt_in(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true" | "TRUE" | "yes" | "YES"))
}

fn virtual_cam_enabled() -> bool {
    let val = std::env::var("PLUGGED_IN_HOST_VIRTUAL_CAMERA")
        .ok()
        .or_else(|| std::env::var("PLUGGED_IN_HOST_VIRTUAL_CAM").ok());
    parse_virtual_cam_opt_in(val.as_deref())
}

fn open_opt_in_virtual_cam(
    binding: &str,
    allow_input: bool,
    allow_camera: Option<bool>,
) -> Option<plugged_in_session::camera::CameraSink> {
    if !camera_permitted(allow_input, allow_camera) || !virtual_cam_enabled() {
        return None;
    }
    let track = desktop_camera_track_for_binding(binding);
    match desktop_camera_sink(track) {
        Ok(mut sink) => {
            sink.set_camera_enabled(true);
            Some(sink)
        }
        Err(err) => {
            eprintln!("[plugged-in-seat] virtual camera unavailable: {err}");
            None
        }
    }
}

fn direct_display_eligible(
    source: HostSourceMode,
    media_is_quinn: bool,
    control_is_quinn: bool,
    media_is_relayed: bool,
) -> bool {
    source == HostSourceMode::Display && media_is_quinn && control_is_quinn && !media_is_relayed
}

async fn hold(source: AudioSource, binding: &str) {
    if !source.authorise() {
        return;
    }
    while !source.requested() {
        if source.revoked() {
            return;
        }
        sleep(Duration::from_millis(25)).await;
    }
    let Ok(capture) = mac_audio_capture::start(source, desktop_track(binding)) else {
        return;
    };
    while !capture.is_finished() {
        sleep(Duration::from_millis(100)).await;
    }
}

pub(super) async fn run(
    cfg: PinnedHostConfig,
    prestarted: Option<PrestartedMonitorCapture>,
    binding: &str,
    allow_mic: Option<bool>,
    allow_camera: Option<bool>,
) -> Result<(), String> {
    let eligible = direct_display_eligible(
        cfg.source,
        cfg.media_session.as_quinn().is_some(),
        cfg.control_session.as_quinn().is_some(),
        cfg.media_session.network_path().is_relayed(),
    );
    if !eligible {
        return run_desktop_host(cfg, prestarted, None).await;
    }
    let allow_input = cfg.permissions == plugged_in_protocol::ScreenPermission::Interactive;
    let mic = open_opt_in_virtual_mic(binding, allow_input, allow_mic);
    let cam = open_opt_in_virtual_cam(binding, allow_input, allow_camera);
    if !opted_in() {
        return run_desktop_host_with_camera(cfg, prestarted, None, mic, cam).await;
    }

    let mut shutdown = cfg.shutdown.clone();
    let media = cfg.media_session.clone();
    let (source, grant) = AudioSource::pending(desktop_track(binding));
    let video = run_desktop_host_with_camera(cfg, prestarted, Some(grant), mic, cam);
    tokio::pin!(video);
    let sound = hold(source, binding);

    tokio::select! {
        biased;
        result = &mut video => result,
        () = super::wait_for_shutdown(&mut shutdown) => video.await,
        () = async {
            while !media.network_path().is_relayed() {
                sleep(Duration::from_millis(200)).await;
            }
        } => video.await,
        () = sound => video.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_only_or_denied_sessions_refuse_virtual_mic_and_camera_even_direct() {
        assert!(!mic_permitted(false, None));
        assert!(!mic_permitted(false, Some(false)));
        assert!(!mic_permitted(false, Some(true)));
        assert!(open_opt_in_virtual_mic("direct-binding", false, None).is_none());
        assert!(open_opt_in_virtual_mic("direct-binding", false, Some(true)).is_none());

        assert!(!camera_permitted(false, None));
        assert!(!camera_permitted(false, Some(false)));
        assert!(!camera_permitted(false, Some(true)));
        assert!(open_opt_in_virtual_cam("direct-binding", false, None).is_none());
        assert!(open_opt_in_virtual_cam("direct-binding", false, Some(true)).is_none());

        assert!(!mic_permitted(true, Some(false)));
        assert!(open_opt_in_virtual_mic("direct-binding", true, Some(false)).is_none());
        assert!(!camera_permitted(true, Some(false)));
        assert!(open_opt_in_virtual_cam("direct-binding", true, Some(false)).is_none());

        assert!(mic_permitted(true, None));
        assert!(mic_permitted(true, Some(true)));
        assert!(camera_permitted(true, None));
        assert!(camera_permitted(true, Some(true)));
    }

    #[test]
    fn virtual_cam_requires_explicit_opt_in() {
        for value in [
            Some("1"),
            Some("true"),
            Some("TRUE"),
            Some("yes"),
            Some("YES"),
        ] {
            assert!(parse_virtual_cam_opt_in(value));
        }
        for value in [None, Some(""), Some("0"), Some("false"), Some("no")] {
            assert!(!parse_virtual_cam_opt_in(value));
        }
    }

    #[test]
    fn virtual_mic_requires_explicit_opt_in() {
        for value in [
            Some("1"),
            Some("true"),
            Some("TRUE"),
            Some("yes"),
            Some("YES"),
        ] {
            assert!(parse_virtual_mic_opt_in(value));
        }
        for value in [None, Some(""), Some("0"), Some("false"), Some("no")] {
            assert!(!parse_virtual_mic_opt_in(value));
        }
    }

    #[test]
    fn host_sound_requires_explicit_opt_in_and_direct_display_quinn_legs() {
        assert!(parse_opt_in(Some("1")));
        for value in [None, Some(""), Some("0"), Some("true"), Some("yes")] {
            assert!(!parse_opt_in(value));
        }

        assert!(direct_display_eligible(
            HostSourceMode::Display,
            true,
            true,
            false
        ));
        assert!(!direct_display_eligible(
            HostSourceMode::Virtual,
            true,
            true,
            false
        ));
        assert!(!direct_display_eligible(
            HostSourceMode::Synthetic,
            true,
            true,
            false
        ));
        assert!(!direct_display_eligible(
            HostSourceMode::Display,
            false,
            true,
            false
        ));
        assert!(!direct_display_eligible(
            HostSourceMode::Display,
            true,
            false,
            false
        ));
        assert!(!direct_display_eligible(
            HostSourceMode::Display,
            true,
            true,
            true
        ));
    }
}
