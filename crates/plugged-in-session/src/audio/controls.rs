//! Shared desktop viewer controls. Only offer actions the session can still honour.
use super::SoundState;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SoundAction {
    pub label: &'static str,
    /// Argument for the pinned viewer's set_audio_muted method.
    pub muted: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SoundControls {
    pub action: Option<SoundAction>,
    pub hint: Option<&'static str>,
}

impl SoundState {
    #[must_use]
    pub fn controls(self) -> SoundControls {
        use SoundState::*;
        let action = |label, muted| Some(SoundAction { label, muted });
        let (action, hint) = match self {
            Off => (action("Play sound", false), None),
            Waiting => (
                action("Cancel sound", true),
                Some("Requesting sound from the host…"),
            ),
            AwaitingHost => (
                action("Cancel sound", true),
                Some("On the host, open Share sound and choose Allow once."),
            ),
            TimedOut => (
                action("Retry sound", false),
                Some(
                    "Sound request timed out. Check that the host is online, up to date and sharing sound.",
                ),
            ),
            Receiving => (action("Mute", true), None),
            Muted => (action("Unmute", false), None),
            Stopped => (
                None,
                Some("The host stopped sharing sound. Start a new session to request it again."),
            ),
            Unavailable => (
                None,
                Some("Sound requires a direct connection to a host physical display."),
            ),
            OutputFailed => (
                None,
                Some(
                    "Playback failed. Check this device’s sound output and app installation, then reconnect.",
                ),
            ),
            CaptureFailed => (
                None,
                Some("Sound capture failed. Check the host sound output, then reconnect."),
            ),
            Interrupted => (None, Some("Sound interrupted. Reconnect to restore it.")),
        };
        SoundControls { action, hint }
    }
}

#[cfg(test)]
mod tests {
    use super::SoundState::*;

    #[test]
    fn pending_requests_are_cancellable_and_timeouts_require_a_retry() {
        for state in [Waiting, AwaitingHost] {
            let controls = state.controls();
            assert!(controls.hint.is_some());
            assert!(controls.action.unwrap().muted);
        }
        let retry = TimedOut.controls().action.unwrap();
        assert_eq!(retry.label, "Retry sound");
        assert!(!retry.muted);
        assert!(!Off.controls().action.unwrap().muted);
        assert!(Receiving.controls().action.unwrap().muted);
        assert!(!Muted.controls().action.unwrap().muted);
    }

    #[test]
    fn terminal_states_explain_why_without_an_ineffective_button() {
        for state in [
            Stopped,
            Unavailable,
            OutputFailed,
            CaptureFailed,
            Interrupted,
        ] {
            let controls = state.controls();
            assert!(controls.hint.is_some());
            assert!(controls.action.is_none());
        }
    }
}
