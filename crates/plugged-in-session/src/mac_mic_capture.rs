//! macOS viewer microphone capture wired to Apple `VoiceProcessingIO` (hardware AEC)
//! and `MonoOpusEncoder`.
#![forbid(unsafe_code)]

use crate::audio::uplink::MicSource;
use crate::audio::uplink_capture::{
    CapturedMicChunk, MicCaptureDevice, MicCaptureFactory, MicEncodeBackend, PcmMicEncoder,
    ViewerMicController, spawn_viewer_mic_capture,
};
use plugged_in_media::apple::mic_capture::AppleMicCapture;
use plugged_in_media::audio::{Codec, MIC_PCM_BYTES, MIC_SAMPLES, MicTrack};
use plugged_in_media::mac_audio::MonoOpusEncoder;
use std::sync::Arc;
use std::time::Duration;

struct MacMicDevice(AppleMicCapture);

impl MicCaptureDevice for MacMicDevice {
    fn poll_chunk(&mut self, timeout: Duration) -> Result<Option<CapturedMicChunk>, String> {
        Ok(self
            .0
            .poll_chunk(timeout)?
            .map(|(pcm, captured_at)| CapturedMicChunk { pcm, captured_at }))
    }

    fn check_healthy(&self) -> Result<(), String> {
        self.0.check_healthy()
    }
}

struct MacMicFactory;

impl MicCaptureFactory for MacMicFactory {
    fn open(&self) -> Result<Box<dyn MicCaptureDevice>, String> {
        Ok(Box::new(MacMicDevice(AppleMicCapture::open()?)))
    }
}

struct MacMonoOpusBackend(MonoOpusEncoder);

impl MicEncodeBackend for MacMonoOpusBackend {
    fn encode(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<usize, String> {
        self.0.encode(pcm, out)
    }
}

/// Start a macOS viewer microphone uplink capture worker bound to `source` and `track`.
/// Hardware stays closed until both local opt-in (`set_enabled(true)`) and a live host
/// request (`UMQ1`) hold.
pub fn desktop_mic_capture(
    source: MicSource,
    track: MicTrack,
) -> Result<ViewerMicController, String> {
    let codec = track.codec;
    spawn_viewer_mic_capture(
        source,
        track,
        Arc::new(MacMicFactory),
        move || match codec {
            Codec::Opus => Ok(Box::new(MacMonoOpusBackend(MonoOpusEncoder::new()?))),
            Codec::PcmS16Le => Ok(Box::new(PcmMicEncoder)),
        },
    )
}
