//! Android viewer microphone capture wired to `AAudio` `VOICE_COMMUNICATION`
//! (platform hardware AEC, AGC, noise suppression) and `AMediaCodec` / PCM encoding.
#![forbid(unsafe_code)]

use crate::audio::uplink::MicSource;
use crate::audio::uplink_capture::{
    CapturedMicChunk, MicCaptureDevice, MicCaptureFactory, MicEncodeBackend, PcmMicEncoder,
    ViewerMicController, spawn_viewer_mic_capture,
};
use plugged_in_media::android::mic_capture::{AndroidMicCapture, AndroidMonoOpusEncoder};
use plugged_in_media::audio::{Codec, MIC_PCM_BYTES, MIC_SAMPLES, MicTrack};
use plugged_in_media::audio_output::mobile::opus_toc_frame_samples_48k;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct AndroidMicDevice(AndroidMicCapture);

impl MicCaptureDevice for AndroidMicDevice {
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

struct AndroidMicFactory;

impl MicCaptureFactory for AndroidMicFactory {
    fn open(&self) -> Result<Box<dyn MicCaptureDevice>, String> {
        Ok(Box::new(AndroidMicDevice(AndroidMicCapture::open()?)))
    }
}

struct AndroidMonoOpusBackend(AndroidMonoOpusEncoder);

fn verify_5ms_opus(packet: &[u8]) -> Result<(), String> {
    let duration = opus_toc_frame_samples_48k(packet);
    if duration != Some(MIC_SAMPLES) {
        return Err(format!(
            "Android Opus packet duration {duration:?} != {MIC_SAMPLES} samples (5 ms)"
        ));
    }
    Ok(())
}

impl MicEncodeBackend for AndroidMonoOpusBackend {
    fn encode(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<usize, String> {
        let len = self.0.encode(pcm, out)?;
        verify_5ms_opus(&out[..len])?;
        Ok(len)
    }

    fn encode_timed(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        captured_at: Instant,
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<Option<(usize, Instant)>, String> {
        let Some((len, emitted_at)) = self.0.encode_timed(pcm, captured_at, out)? else {
            return Ok(None);
        };
        verify_5ms_opus(&out[..len])?;
        Ok(Some((len, emitted_at)))
    }

    fn drain_timed(
        &mut self,
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<Option<(usize, Instant)>, String> {
        let Some((len, emitted_at)) = self.0.drain_timed(out)? else {
            return Ok(None);
        };
        verify_5ms_opus(&out[..len])?;
        Ok(Some((len, emitted_at)))
    }

    fn reset(&mut self) {
        self.0.reset();
    }
}

/// Start an Android viewer microphone uplink capture worker bound to `source` and `track`.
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
        Arc::new(AndroidMicFactory),
        move || match codec {
            Codec::Opus => Ok(Box::new(AndroidMonoOpusBackend(
                AndroidMonoOpusEncoder::new()?,
            ))),
            Codec::PcmS16Le => Ok(Box::new(PcmMicEncoder)),
        },
    )
}
