//! Safe macOS host adapter connecting `plugged_in_media::macos::virtual_mic::MacVirtualMic`
//! and `MonoOpusDecoder` to the shared [`crate::audio::host_mic_sink`] worker.
#![forbid(unsafe_code)]

use crate::audio::host_mic_sink::{
    HostOpusDecoder, VirtualMicOutput, VirtualMicRingHandle, spawn_host_mic_sink,
};
use crate::audio::uplink::MicSink;
use plugged_in_media::audio::{MIC_SAMPLES, MicTrack};
use plugged_in_media::mac_audio::MonoOpusDecoder;
use plugged_in_media::macos::virtual_mic::{MacVirtualMic, VirtualMicRing};
use std::sync::Arc;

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

impl VirtualMicOutput for MacVirtualMic {
    type Ring = VirtualMicRing;

    fn open() -> Result<Self, String> {
        MacVirtualMic::open()
    }

    fn ring(&self) -> Arc<Self::Ring> {
        MacVirtualMic::ring(self)
    }

    fn check_healthy(&self) -> Result<(), String> {
        MacVirtualMic::check_healthy(self)
    }

    fn push_pcm(&self, pcm: &[i16; MIC_SAMPLES], origin_us: u64, expected_gen: u64) -> bool {
        MacVirtualMic::push_pcm_at_origin_if_gen(self, pcm, origin_us, expected_gen)
    }

    fn stop(&mut self) {
        MacVirtualMic::revoke(self);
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

/// Construct a lazy host [`MicSink`] backed by the signed `PluggedInAudio.driver`
/// CoreAudio virtual microphone (`"Plugged-In Microphone"`).
/// Neither `libopus` nor the `HALOutput` `AudioUnit` is opened until the host opts in.
pub fn desktop_mic_sink(track: MicTrack) -> Result<MicSink, String> {
    spawn_host_mic_sink::<MacVirtualMic, MonoOpusDecoder>(track, "plugged-in-mac-mic")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::host_mic_sink::MicWorkerQueue;
    use plugged_in_media::audio::Codec;
    use std::num::NonZeroU64;

    #[test]
    fn desktop_mic_sink_starts_lazily_without_opening_hal() {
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

        q.set_paused(true);
        assert_eq!(q.active_ingress_epoch(), None);
        assert_eq!(q.capture_publish_gen_for_epoch(e0), None);
        assert!(!ring.push_at_if_gen(&[222i16; MIC_SAMPLES], 2_000, g0));
        assert_ne!(ring.clear_gen(), g0);

        q.set_paused(false);
        let e1 = q.active_ingress_epoch().expect("active epoch 1");
        assert_ne!(e1, e0);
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
