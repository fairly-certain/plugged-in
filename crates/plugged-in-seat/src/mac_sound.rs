//! Opt-in macOS host desktop audio grant helper (`PLUGGED_IN_MAC_HOST_SOUND=1`).
//!
//! Only authorises audio for `HostSourceMode::Display` on direct native Quinn
//! legs when explicitly opted in. Even when opted in, `mac_audio_capture::start`
//! does not open `ScreenCaptureKit` audio capture until a viewer requests the
//! matching track.
use plugged_in_session::{
    HostSourceMode, PinnedHostConfig, PrestartedMonitorCapture,
    audio::{AudioSource, desktop_track},
    mac_audio_capture, run_desktop_host,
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
) -> Result<(), String> {
    let eligible = direct_display_eligible(
        cfg.source,
        cfg.media_session.as_quinn().is_some(),
        cfg.control_session.as_quinn().is_some(),
        cfg.media_session.network_path().is_relayed(),
    );
    if !eligible || !opted_in() {
        return run_desktop_host(cfg, prestarted, None).await;
    }

    let mut shutdown = cfg.shutdown.clone();
    let media = cfg.media_session.clone();
    let (source, grant) = AudioSource::pending(desktop_track(binding));
    let video = run_desktop_host(cfg, prestarted, Some(grant));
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
