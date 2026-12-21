//! Optional stereo playback for an explicitly opted-in Linux viewer.
//! No microphone, loopback capture or system volume changes.
use crate::audio::AudioPlayback;
pub use crate::audio::playback_runner::{
    PlaybackOutput, STALE_PLAYOUT_TIMEOUT, playback_with_output, playback_with_output_and_timeout,
};
use plugged_in_media::audio::{Tick, Track};
use plugged_in_media::linux::audio_output::Output;
use std::time::Duration;

impl PlaybackOutput for Output {
    fn is_open(&self) -> bool {
        Output::is_open(self)
    }

    fn warm(&mut self) -> bool {
        Output::warm(self).is_ok()
    }

    fn silence_buffer(&mut self) -> Result<(), String> {
        Output::silence_buffer(self)
    }

    fn clear(&mut self) -> Result<(), String> {
        Output::clear(self)
    }

    fn concealment_wait(&self) -> Option<Duration> {
        Output::concealment_wait(self)
    }

    fn conceal_if_due(&mut self) -> Result<(), String> {
        Output::conceal_if_due(self)
    }

    fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
        Output::writable_reserve(self)
    }

    fn target_blocks(&self) -> usize {
        Output::target_blocks(self)
    }

    fn observe_arrival_gap_us(&mut self, gap_us: u64) {
        Output::observe_arrival_gap_us(self, gap_us);
    }

    fn play(&mut self, tick: Tick) -> Result<(), String> {
        Output::play(self, tick)
    }
}

/// Check the codec on a worker. Open PulseAudio/PipeWire only on warm or a due block.
/// This lets the caller continue with a silent viewer if the codec is missing.
pub fn playback(track: Track) -> Result<AudioPlayback, String> {
    playback_with_output(track, STALE_PLAYOUT_TIMEOUT, move |silenced, metrics| {
        Output::open_with_controls(track.codec, silenced, metrics)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::audio::Codec;
    use std::num::NonZeroU64;

    #[test]
    fn desktop_playback_starts_lazily_without_opening_device() {
        let track = Track {
            generation: NonZeroU64::new(1).unwrap(),
            codec: Codec::PcmS16Le,
        };
        let mut handle = crate::audio::desktop_playback(track)
            .unwrap()
            .wait_for_user();
        assert!(!handle.sink.failed());
        handle.stop();
    }
}
