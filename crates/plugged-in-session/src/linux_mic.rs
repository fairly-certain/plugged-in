//! Safe Linux host worker driving `plugged_in_media::linux::virtual_mic::VirtualMic`
//! and `MonoOpusDecoder` from a [`MicSink`], with `MAX_AGE = 35 ms`, `40 ms` ring
//! silence deadman, and immediate teardown on revoke/mute/drop.
#![forbid(unsafe_code)]

use crate::audio::uplink::{MAX_AGE, MicReceiver, MicSink};
use plugged_in_media::audio::{
    Codec, MAX_MIC_DATAGRAM, MIC_PCM_BYTES, MIC_SAMPLES, MicPlayout, MicTrack, Tick,
};
use plugged_in_media::linux::opus::MonoOpusDecoder;
use plugged_in_media::linux::virtual_mic::{VirtualMic, VirtualMicRing};
use plugged_in_media::now_monotonic_us;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const INGRESS_CAPACITY: usize = 32;
const MAX_AGE_US: u64 = MAX_AGE.as_micros() as u64;

enum MicCommand {
    Packet(u64, u64, Vec<u8>),
    SetCodec(Codec),
    Mute(bool),
    Warm,
    Stop,
}

struct MicRingState {
    paused: bool,
    stopped: bool,
    warm_ready: bool,
    epoch: u64,
    active_ring: Option<Arc<VirtualMicRing>>,
}

struct MicWorkerQueue {
    cmds: Mutex<VecDeque<MicCommand>>,
    ring_state: Mutex<MicRingState>,
    ready: Condvar,
    paused: AtomicBool,
    stopped: AtomicBool,
    warm_ready: AtomicBool,
    failed: AtomicBool,
}

impl MicWorkerQueue {
    fn new() -> Self {
        Self {
            cmds: Mutex::new(VecDeque::with_capacity(INGRESS_CAPACITY)),
            ring_state: Mutex::new(MicRingState {
                paused: false,
                stopped: false,
                warm_ready: false,
                epoch: 0,
                active_ring: None,
            }),
            ready: Condvar::new(),
            paused: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            warm_ready: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        }
    }

    fn is_paused_or_stopped(&self) -> bool {
        self.paused.load(Ordering::Acquire) || self.stopped.load(Ordering::Acquire)
    }

    /// Return the current mute/stop control epoch only if neither `paused` nor `stopped`.
    fn active_ingress_epoch(&self) -> Option<u64> {
        let s = self
            .ring_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if s.paused || s.stopped {
            return None;
        }
        Some(s.epoch)
    }

    /// Atomically publish a newly opened (or already open) ring only if neither
    /// `stopped` nor `paused` has been set.
    fn publish_active_ring(&self, ring: Arc<VirtualMicRing>) -> bool {
        let mut s = self
            .ring_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if s.stopped || s.paused {
            s.active_ring = None;
            s.warm_ready = false;
            self.warm_ready.store(false, Ordering::Release);
            return false;
        }
        s.active_ring = Some(ring);
        s.warm_ready = true;
        self.warm_ready.store(true, Ordering::Release);
        true
    }

    /// Capture the active ring's `clear_gen` only if neither `paused` nor `stopped`
    /// AND the control epoch still matches `pkt_epoch` captured at packet ingress.
    fn capture_publish_gen_for_epoch(&self, pkt_epoch: u64) -> Option<u64> {
        let s = self
            .ring_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if s.paused || s.stopped || s.epoch != pkt_epoch {
            return None;
        }
        s.active_ring.as_ref().map(|r| r.clear_gen())
    }

    fn clear_active_ring_slot(&self) {
        let mut s = self
            .ring_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        s.active_ring = None;
        s.warm_ready = false;
        self.warm_ready.store(false, Ordering::Release);
    }

    fn mark_failed(&self) {
        let mut s = self
            .ring_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.failed.store(true, Ordering::Release);
        s.active_ring = None;
        s.warm_ready = false;
        self.warm_ready.store(false, Ordering::Release);
    }

    fn set_paused(&self, muted: bool) {
        let mut s = self
            .ring_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if s.stopped {
            return;
        }
        s.paused = muted;
        self.paused.store(muted, Ordering::Release);
        if muted {
            s.epoch = s.epoch.wrapping_add(1);
            s.warm_ready = false;
            self.warm_ready.store(false, Ordering::Release);
            if let Some(ring) = s.active_ring.as_ref() {
                ring.clear();
            }
        }
    }

    fn stop_and_revoke(&self) {
        let mut s = self
            .ring_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        s.stopped = true;
        s.paused = true;
        s.epoch = s.epoch.wrapping_add(1);
        s.warm_ready = false;
        self.stopped.store(true, Ordering::Release);
        self.paused.store(true, Ordering::Release);
        self.warm_ready.store(false, Ordering::Release);
        if let Some(ring) = s.active_ring.take() {
            ring.revoke();
        }
    }

    fn push_packet(&self, packet: Vec<u8>) {
        let mut q = self.cmds.lock().unwrap();
        let Some(pkt_epoch) = self.active_ingress_epoch() else {
            return;
        };
        // Keep queue bounded by evicting oldest packet.
        if q.len() >= INGRESS_CAPACITY
            && let Some(pos) = q.iter().position(|c| matches!(c, MicCommand::Packet(..)))
        {
            q.remove(pos);
        }
        q.push_back(MicCommand::Packet(now_monotonic_us(), pkt_epoch, packet));
        self.ready.notify_one();
    }

    fn push_control(&self, cmd: MicCommand) {
        let mut q = self.cmds.lock().unwrap();
        if matches!(cmd, MicCommand::Stop) {
            q.clear();
        } else if self.stopped.load(Ordering::Acquire) {
            return;
        } else if matches!(cmd, MicCommand::Mute(true)) {
            q.retain(|c| !matches!(c, MicCommand::Packet(..)));
        }
        q.push_back(cmd);
        self.ready.notify_one();
    }

    fn pop_wait(&self, timeout: Duration) -> Option<MicCommand> {
        let mut q = self.cmds.lock().unwrap();
        if q.is_empty() && !self.stopped.load(Ordering::Acquire) {
            let (guard, _) = self
                .ready
                .wait_timeout_while(q, timeout, |cmds| {
                    cmds.is_empty() && !self.stopped.load(Ordering::Acquire)
                })
                .unwrap();
            q = guard;
        }
        q.pop_front()
    }
}

struct LinuxVirtualMicReceiver {
    queue: Arc<MicWorkerQueue>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for LinuxVirtualMicReceiver {
    fn drop(&mut self) {
        self.stop();
    }
}

impl MicReceiver for LinuxVirtualMicReceiver {
    fn failed(&self) -> bool {
        self.queue.failed.load(Ordering::Acquire)
    }

    fn ready_for_stream(&self) -> bool {
        self.queue.warm_ready.load(Ordering::Acquire)
    }

    fn ensure_warm(&self) {
        if !self.queue.warm_ready.load(Ordering::Acquire) && !self.queue.is_paused_or_stopped() {
            self.queue.push_control(MicCommand::Warm);
        }
    }

    fn packet(&self, bytes: &[u8]) {
        if bytes.len() > MAX_MIC_DATAGRAM || self.queue.is_paused_or_stopped() {
            return;
        }
        self.queue.push_packet(bytes.to_vec());
    }

    fn set_codec(&self, codec: Codec) {
        self.queue.push_control(MicCommand::SetCodec(codec));
    }

    fn mute(&self, muted: bool) {
        self.queue.set_paused(muted);
        self.queue.push_control(MicCommand::Mute(muted));
    }

    fn stop(&self) {
        // Silence immediately and non-blockingly, then detach the worker thread so
        // native pw-loopback/libpulse teardown never stalls ctrl_task, Tokio workers,
        // input deadman timers, or held-key ReleaseAll.
        self.queue.stop_and_revoke();
        self.queue.push_control(MicCommand::Stop);
        drop(
            self.worker
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }
}

fn check_mic_health(mic: &mut Option<VirtualMic>, queue: &MicWorkerQueue) -> bool {
    if let Some(m) = mic.as_ref()
        && let Err(err) = m.check_healthy()
    {
        eprintln!("[plugged-in] virtual mic failed: {err}");
        queue.mark_failed();
        if let Some(mut dead) = mic.take() {
            dead.revoke();
        }
        return false;
    }
    true
}

fn open_mic_if_needed(mic: &mut Option<VirtualMic>, queue: &MicWorkerQueue) -> bool {
    if let Some(existing) = mic.as_ref() {
        return queue.publish_active_ring(existing.ring());
    }
    match VirtualMic::open() {
        Ok(opened) => {
            if !queue.publish_active_ring(opened.ring()) {
                let mut closing = opened;
                closing.revoke();
                return false;
            }
            *mic = Some(opened);
            true
        }
        Err(err) => {
            eprintln!("[plugged-in] virtual mic unavailable: {err}");
            queue.mark_failed();
            false
        }
    }
}

/// Construct a lazy host [`MicSink`] backed by the zero-root PipeWire `"Plugged-In Microphone"`.
/// Neither `libopus` decoding hardware nor `pw-loopback` is spawned until the host opts in.
pub fn desktop_mic_sink(track: MicTrack) -> Result<MicSink, String> {
    let queue = Arc::new(MicWorkerQueue::new());
    let worker_q = Arc::clone(&queue);
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();

    let worker = thread::Builder::new()
        .name("plugged-in-linux-mic".into())
        .spawn(move || {
            let mut decoder = match track.codec {
                Codec::Opus => match MonoOpusDecoder::new() {
                    Ok(d) => Some(d),
                    Err(e) => {
                        worker_q.mark_failed();
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                },
                Codec::PcmS16Le => None,
            };
            let _ = ready_tx.send(Ok(()));

            let mut active_track = track;
            let mut mic: Option<VirtualMic> = None;
            let mut playout = MicPlayout::new(active_track, 3).expect("15 ms fits MicPlayout");
            let mut playout_epoch: Option<u64> = None;
            let mut last_decoded_rx_us: Option<u64> = None;
            let mut pcm = [0i16; MIC_SAMPLES];

            loop {
                if worker_q.stopped.load(Ordering::Acquire) {
                    break;
                }
                if !check_mic_health(&mut mic, &worker_q) {
                    break;
                }
                match worker_q.pop_wait(Duration::from_millis(20)) {
                    None => {
                        if worker_q.stopped.load(Ordering::Acquire) {
                            break;
                        }
                        if !check_mic_health(&mut mic, &worker_q) {
                            break;
                        }
                        continue;
                    }
                    Some(MicCommand::Stop) => break,
                    Some(MicCommand::SetCodec(codec)) => {
                        if active_track.codec != codec {
                            active_track.codec = codec;
                            playout.close();
                            playout =
                                MicPlayout::new(active_track, 3).expect("15 ms fits MicPlayout");
                            playout_epoch = None;
                            last_decoded_rx_us = None;
                            match codec {
                                Codec::PcmS16Le => {
                                    decoder = None;
                                }
                                Codec::Opus => {
                                    if decoder.is_none() {
                                        match MonoOpusDecoder::new() {
                                            Ok(d) => decoder = Some(d),
                                            Err(e) => {
                                                eprintln!(
                                                    "[plugged-in] virtual mic opus decoder unavailable: {e}"
                                                );
                                                worker_q.mark_failed();
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Some(MicCommand::Mute(true)) => {
                        playout.flush_preserving_fence();
                        playout_epoch = None;
                        last_decoded_rx_us = None;
                        if let Some(dec) = &mut decoder {
                            dec.reset();
                        }
                        worker_q.clear_active_ring_slot();
                        if let Some(mut m) = mic.take() {
                            m.revoke();
                        }
                    }
                    Some(MicCommand::Mute(false)) | Some(MicCommand::Warm) => {
                        if worker_q.is_paused_or_stopped() {
                            continue;
                        }
                        if !open_mic_if_needed(&mut mic, &worker_q)
                            && worker_q.failed.load(Ordering::Acquire)
                        {
                            break;
                        }
                    }
                    Some(MicCommand::Packet(rx_us, pkt_epoch, bytes)) => {
                        if now_monotonic_us().saturating_sub(rx_us) >= MAX_AGE_US
                            || worker_q.active_ingress_epoch() != Some(pkt_epoch)
                        {
                            continue;
                        }
                        if playout_epoch != Some(pkt_epoch) {
                            playout.flush_preserving_fence();
                            if let Some(dec) = &mut decoder {
                                dec.reset();
                            }
                            playout_epoch = Some(pkt_epoch);
                            last_decoded_rx_us = None;
                        }
                        if !open_mic_if_needed(&mut mic, &worker_q) {
                            if worker_q.failed.load(Ordering::Acquire) {
                                break;
                            }
                            continue;
                        }
                        if worker_q.active_ingress_epoch() != Some(pkt_epoch) {
                            playout.flush_preserving_fence();
                            playout_epoch = None;
                            continue;
                        }
                        if !check_mic_health(&mut mic, &worker_q) {
                            break;
                        }
                        let now_us = now_monotonic_us();
                        if now_us.saturating_sub(rx_us) >= MAX_AGE_US {
                            playout.flush_preserving_fence();
                            continue;
                        }
                        if playout
                            .oldest_rx_us()
                            .is_some_and(|oldest| now_us.saturating_sub(oldest) >= MAX_AGE_US)
                        {
                            playout.flush_preserving_fence();
                        }
                        if playout.push_at(&bytes, rx_us) {
                            while let Some(m) = mic.as_ref() {
                                let now_us = now_monotonic_us();
                                if now_us.saturating_sub(rx_us) >= MAX_AGE_US
                                    || playout.oldest_rx_us().is_some_and(|oldest| {
                                        now_us.saturating_sub(oldest) >= MAX_AGE_US
                                    })
                                {
                                    playout.flush_preserving_fence();
                                    break;
                                }
                                let Some(expected_gen) =
                                    worker_q.capture_publish_gen_for_epoch(pkt_epoch)
                                else {
                                    playout.flush_preserving_fence();
                                    playout_epoch = None;
                                    break;
                                };
                                let (tick, item_rx_us) = playout.pull_for_device_with_rx(MIC_SAMPLES);
                                match tick {
                                    Tick::Wait => break,
                                    Tick::Gap(_) => {
                                        let now_us = now_monotonic_us();
                                        let valid_history = last_decoded_rx_us.filter(|&prev| {
                                            now_us.saturating_sub(prev) < MAX_AGE_US
                                        });
                                        if let Some(history_rx_us) = valid_history {
                                            if let Some(dec) = &mut decoder {
                                                if dec.conceal(&mut pcm).is_ok() {
                                                    if now_monotonic_us()
                                                        .saturating_sub(history_rx_us)
                                                        < MAX_AGE_US
                                                    {
                                                        let _ = m.push_pcm_at_origin_if_gen(
                                                            &pcm,
                                                            history_rx_us,
                                                            expected_gen,
                                                        );
                                                    }
                                                } else if now_monotonic_us()
                                                    .saturating_sub(history_rx_us)
                                                    < MAX_AGE_US
                                                {
                                                    let _ = m.push_pcm_at_origin_if_gen(
                                                        &[0i16; MIC_SAMPLES],
                                                        history_rx_us,
                                                        expected_gen,
                                                    );
                                                }
                                            }
                                        } else if last_decoded_rx_us.take().is_some()
                                            && let Some(dec) = &mut decoder
                                        {
                                            dec.reset();
                                        }
                                    }
                                    Tick::Data(_, payload) => {
                                        let origin_us = item_rx_us.unwrap_or(rx_us);
                                        let now_us = now_monotonic_us();
                                        if last_decoded_rx_us.is_some_and(|prev| {
                                            now_us.saturating_sub(prev) >= MAX_AGE_US
                                        }) {
                                            if let Some(dec) = &mut decoder {
                                                dec.reset();
                                            }
                                            last_decoded_rx_us = None;
                                        }
                                        if let Some(dec) = &mut decoder {
                                            if dec.decode(&payload, &mut pcm).is_ok() {
                                                last_decoded_rx_us = Some(origin_us);
                                                if now_monotonic_us().saturating_sub(origin_us)
                                                    < MAX_AGE_US
                                                {
                                                    let _ = m.push_pcm_at_origin_if_gen(
                                                        &pcm,
                                                        origin_us,
                                                        expected_gen,
                                                    );
                                                }
                                            } else {
                                                pcm.fill(0);
                                            }
                                        } else if payload.len() == MIC_PCM_BYTES {
                                            for (dst, src) in
                                                pcm.iter_mut().zip(payload.as_chunks::<2>().0)
                                            {
                                                *dst = i16::from_le_bytes(*src);
                                            }
                                            last_decoded_rx_us = Some(origin_us);
                                            if now_monotonic_us().saturating_sub(origin_us)
                                                < MAX_AGE_US
                                            {
                                                let _ = m.push_pcm_at_origin_if_gen(
                                                    &pcm,
                                                    origin_us,
                                                    expected_gen,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            worker_q.clear_active_ring_slot();
            if let Some(mut m) = mic.take() {
                m.revoke();
            }
            playout.close();
        })
        .map_err(|e| e.to_string())?;

    match ready_rx.recv_timeout(Duration::from_secs(3)) {
        Ok(Ok(())) => Ok(MicSink::new(
            track,
            Arc::new(LinuxVirtualMicReceiver {
                queue,
                worker: Mutex::new(Some(worker)),
            }),
        )),
        Ok(Err(e)) => {
            queue.stop_and_revoke();
            let _ = worker.join();
            Err(e)
        }
        Err(e) => {
            queue.stop_and_revoke();
            let _ = worker.join();
            Err(e.to_string())
        }
    }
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
        pcm: &[i16; plugged_in_media::audio::MIC_SAMPLES],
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
        let q_paused = MicWorkerQueue::new();
        q_paused.set_paused(true);
        let ring = Arc::new(VirtualMicRing::new());
        assert!(!q_paused.publish_active_ring(Arc::clone(&ring)));
        assert!(!q_paused.warm_ready.load(Ordering::Acquire));
        assert!(q_paused.ring_state.lock().unwrap().active_ring.is_none());

        let q_stopped = MicWorkerQueue::new();
        q_stopped.stop_and_revoke();
        assert!(!q_stopped.publish_active_ring(Arc::clone(&ring)));
        assert!(!q_stopped.warm_ready.load(Ordering::Acquire));
        assert!(q_stopped.ring_state.lock().unwrap().active_ring.is_none());
        // set_paused(false) must not unpause a stopped queue.
        q_stopped.set_paused(false);
        assert!(!q_stopped.publish_active_ring(Arc::clone(&ring)));

        let q_open = MicWorkerQueue::new();
        assert!(q_open.publish_active_ring(Arc::clone(&ring)));
        assert!(q_open.warm_ready.load(Ordering::Acquire));
        assert!(q_open.ring_state.lock().unwrap().active_ring.is_some());
    }

    #[test]
    fn capture_publish_gen_tracks_clear_and_rejects_stale_epoch_after_rapid_reenable() {
        let q = MicWorkerQueue::new();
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
