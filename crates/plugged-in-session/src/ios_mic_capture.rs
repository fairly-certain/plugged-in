//! iOS viewer microphone capture wired to Apple `VoiceProcessingIO` (hardware AEC)
//! and `AudioConverter` mono Opus encoding (zero bundled `libopus`).
#![forbid(unsafe_code)]

use crate::audio::uplink::MicSource;
use crate::audio::uplink_capture::{
    CapturedMicChunk, MicCaptureDevice, MicCaptureFactory, MicEncodeBackend, PcmMicEncoder,
    ViewerMicController, spawn_viewer_mic_capture,
};
use plugged_in_media::apple::mic_capture::{AppleMicCapture, AppleMonoOpusEncoder};
use plugged_in_media::audio::{Codec, MIC_PCM_BYTES, MIC_SAMPLES, MicTrack};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct IosMicDevice(AppleMicCapture);

impl MicCaptureDevice for IosMicDevice {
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

struct IosMicFactory;

impl MicCaptureFactory for IosMicFactory {
    fn open(&self) -> Result<Box<dyn MicCaptureDevice>, String> {
        Ok(Box::new(IosMicDevice(AppleMicCapture::open()?)))
    }
}

struct IosMonoOpusBackend(AppleMonoOpusEncoder);

impl MicEncodeBackend for IosMonoOpusBackend {
    fn encode(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<usize, String> {
        self.0.encode(pcm, out)
    }

    fn encode_timed(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        captured_at: Instant,
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<Option<(usize, Instant)>, String> {
        self.0.encode_block(pcm, captured_at, out)
    }

    fn reset(&mut self) {
        self.0.reset();
    }
}

/// Start an iOS viewer microphone uplink capture worker bound to `source` and `track`.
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
        Arc::new(IosMicFactory),
        move || match codec {
            Codec::Opus => Ok(Box::new(IosMonoOpusBackend(AppleMonoOpusEncoder::new()?))),
            Codec::PcmS16Le => Ok(Box::new(PcmMicEncoder)),
        },
    )
}
