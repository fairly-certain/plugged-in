//! Safe Linux host adapter connecting `plugged_in_media::linux::virtual_mic::VirtualMic`
//! and `MonoOpusDecoder` to the shared [`crate::audio::host_mic_sink`] worker.
#![forbid(unsafe_code)]

use crate::audio::host_mic_sink::{
    HostOpusDecoder, VirtualMicOutput, VirtualMicRingHandle, spawn_host_mic_sink,
};
use crate::audio::uplink::MicSink;
use plugged_in_media::audio::{Codec, MIC_PCM_BYTES, MIC_SAMPLES, MicTrack};
use plugged_in_media::linux::opus::MonoOpusDecoder;
use plugged_in_media::linux::virtual_mic::{VirtualMic, VirtualMicRing};
use std::sync::Arc;
use std::time::Duration;

impl VirtualMicRingHandle for VirtualMicRing {
    fn clear_gen(&self) -> u64 {
        VirtualMicRing::clear_gen(self)
    }

    fn clear(&self) {
        VirtualMicRing::clear(self);
    }

    fn revoke(&self) {
        VirtualMicRing::revoke(self);
    }
}

impl VirtualMicOutput for VirtualMic {
    type Ring = VirtualMicRing;

    fn open() -> Result<Self, String> {
        VirtualMic::open()
    }

    fn ring(&self) -> Arc<Self::Ring> {
        VirtualMic::ring(self)
    }

    fn check_healthy(&self) -> Result<(), String> {
        VirtualMic::check_healthy(self)
    }

    fn push_pcm(&self, pcm: &[i16; MIC_SAMPLES], origin_us: u64, expected_gen: u64) -> bool {
        VirtualMic::push_pcm_at_origin_if_gen(self, pcm, origin_us, expected_gen)
    }

    fn stop(&mut self) {
        VirtualMic::revoke(self);
    }
}

impl HostOpusDecoder for MonoOpusDecoder {
    fn new() -> Result<Self, String> {
        MonoOpusDecoder::new()
    }

    fn decode(&mut self, data: &[u8], out: &mut [i16; MIC_SAMPLES]) -> Result<(), String> {
        MonoOpusDecoder::decode(self, data, out)
    }

    fn conceal(&mut self, out: &mut [i16; MIC_SAMPLES]) -> Result<(), String> {
        MonoOpusDecoder::conceal(self, out)
    }

    fn reset(&mut self) {
        MonoOpusDecoder::reset(self);
    }
}

/// Construct a lazy host [`MicSink`] backed by the zero-root PipeWire `"Plugged-In Microphone"`.
/// Neither `libopus` decoding hardware nor `pw-loopback` is spawned until the host opts in.
pub fn desktop_mic_sink(track: MicTrack) -> Result<MicSink, String> {
    spawn_host_mic_sink::<VirtualMic, MonoOpusDecoder>(track, "plugged-in-linux-mic")
}

struct LinuxMicCaptureDevice(plugged_in_media::linux::mic_capture::LinuxMicCapture);

impl crate::audio::uplink_capture::MicCaptureDevice for LinuxMicCaptureDevice {
    fn poll_chunk(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<crate::audio::uplink_capture::CapturedMicChunk>, String> {
        Ok(self.0.poll_chunk(timeout)?.map(|(pcm, captured_at)| {
            crate::audio::uplink_capture::CapturedMicChunk { pcm, captured_at }
        }))
    }

    fn check_healthy(&self) -> Result<(), String> {
        self.0.check_healthy()
    }
}

struct LinuxMicCaptureFactory;

impl crate::audio::uplink_capture::MicCaptureFactory for LinuxMicCaptureFactory {
    fn open(&self) -> Result<Box<dyn crate::audio::uplink_capture::MicCaptureDevice>, String> {
        Ok(Box::new(LinuxMicCaptureDevice(
            plugged_in_media::linux::mic_capture::LinuxMicCapture::open()?,
        )))
    }
}

struct LinuxMonoOpusBackend(plugged_in_media::linux::opus::MonoOpusEncoder);

impl crate::audio::uplink_capture::MicEncodeBackend for LinuxMonoOpusBackend {
    fn encode(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<usize, String> {
        self.0.encode(pcm, out)
    }
}

/// Start a Linux viewer microphone uplink capture worker backed by `libpulse.so.0`.
/// Hardware stays closed until both local opt-in (`set_enabled(true)`) and a live host
/// request (`UMQ1`) hold.
pub fn desktop_mic_capture(
    source: crate::audio::uplink::MicSource,
    track: MicTrack,
) -> Result<crate::audio::uplink_capture::ViewerMicController, String> {
    let codec = track.codec;
    crate::audio::uplink_capture::spawn_viewer_mic_capture(
        source,
        track,
        Arc::new(LinuxMicCaptureFactory),
        move || match codec {
            Codec::Opus => Ok(Box::new(LinuxMonoOpusBackend(
                plugged_in_media::linux::opus::MonoOpusEncoder::new()?,
            ))),
            Codec::PcmS16Le => Ok(Box::new(crate::audio::uplink_capture::PcmMicEncoder)),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::host_mic_sink::MicWorkerQueue;
    use std::num::NonZeroU64;

    #[test]
    fn desktop_mic_sink_starts_lazily_without_opening_pipewire() {
        let track = MicTrack {
            generation: NonZeroU64::new(1).unwrap(),
            codec: Codec::PcmS16Le,
        };
        let mut sink = desktop_mic_sink(track).unwrap().wait_for_user();
        assert_eq!(sink.state(), crate::audio::uplink::MicState::Off);
        sink.revoke();
    }

    #[test]
    fn publish_active_ring_rejects_when_stopped_or_paused() {
        let q_paused = MicWorkerQueue::<VirtualMicRing>::new();
        q_paused.set_paused(true);
        let ring = Arc::new(VirtualMicRing::new());
        assert!(!q_paused.publish_active_ring(Arc::clone(&ring)));
        assert!(!q_paused.is_warm_ready());
        assert!(!q_paused.has_active_ring());

        let q_stopped = MicWorkerQueue::<VirtualMicRing>::new();
        q_stopped.stop_and_revoke();
        assert!(!q_stopped.publish_active_ring(Arc::clone(&ring)));
        assert!(!q_stopped.is_warm_ready());
        assert!(!q_stopped.has_active_ring());
        // set_paused(false) must not unpause a stopped queue.
        q_stopped.set_paused(false);
        assert!(!q_stopped.publish_active_ring(Arc::clone(&ring)));

        let q_open = MicWorkerQueue::<VirtualMicRing>::new();
        assert!(q_open.publish_active_ring(Arc::clone(&ring)));
        assert!(q_open.is_warm_ready());
        assert!(q_open.has_active_ring());
    }

    #[test]
    fn capture_publish_gen_tracks_clear_and_rejects_stale_epoch_after_rapid_reenable() {
        let q = MicWorkerQueue::<VirtualMicRing>::new();
        let ring = Arc::new(VirtualMicRing::new());
        assert!(q.publish_active_ring(Arc::clone(&ring)));

        let e0 = q.active_ingress_epoch().expect("active epoch 0");
        let g0 = q
            .capture_publish_gen_for_epoch(e0)
            .expect("active ring gen");
        assert!(ring.push_at_if_gen(&[111i16; MIC_SAMPLES], 1_000, g0));

        // Rapid mute followed immediately by unmute bumps the control epoch AND clears the ring.
        q.set_paused(true);
        assert_eq!(q.active_ingress_epoch(), None);
        assert_eq!(q.capture_publish_gen_for_epoch(e0), None);
        assert!(!ring.push_at_if_gen(&[222i16; MIC_SAMPLES], 2_000, g0));
        assert_ne!(ring.clear_gen(), g0);

        q.set_paused(false);
        let e1 = q.active_ingress_epoch().expect("active epoch 1");
        assert_ne!(e1, e0);
        // A pre-mute packet stamped with e0 MUST still be rejected even after rapid re-enable!
        assert_eq!(q.capture_publish_gen_for_epoch(e0), None);
        let g1 = q
            .capture_publish_gen_for_epoch(e1)
            .expect("resumed ring gen for new epoch");
        assert_ne!(g1, g0);
        assert!(ring.push_at_if_gen(&[333i16; MIC_SAMPLES], 3_000, g1));

        q.stop_and_revoke();
        assert_eq!(q.active_ingress_epoch(), None);
        assert_eq!(q.capture_publish_gen_for_epoch(e1), None);
        assert!(ring.is_revoked());
    }
}
