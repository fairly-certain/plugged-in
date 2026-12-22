//! Safe macOS host worker driving `plugged_in_media::macos::virtual_cam::MacVirtualCam`
//! and `AppleAvcDecoder` (`VideoToolbox` H.264 -> `IOSurface`-backed NV12 `CVPixelBuffer`)
//! from a [`CameraSink`], with `CAMERA_MAX_AGE_US = 250 ms` privacy deadman, epoch +
//! `clear_gen` enforcement, and immediate BT.709 blacking on mute/stop/lockdown.
#![forbid(unsafe_code)]

use crate::camera::uplink::{CameraReceiver, CameraSink, CameraTrack};
use plugged_in_media::apple::codec::AppleAvcDecoder;
use plugged_in_media::avc::parse_avc_annex_b;
use plugged_in_media::camera::{
    CAMERA_MAX_AGE_US, CameraConfigFrame, CameraFrameReassembler, is_camera_config_datagram,
    is_camera_slice_datagram,
};
use plugged_in_media::macos::virtual_cam::{MacVirtualCam, MacVirtualCamGate};
use plugged_in_media::now_monotonic_us;
use plugged_in_media::{ColorMatrix, FrameBacking, MediaError};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const INGRESS_CAPACITY: usize = 64;
const MAX_IN_FLIGHT_FRAMES: usize = 32;
const MAX_CONSECUTIVE_DECODE_ERRORS: u32 = 5;
const MAX_CONSECUTIVE_OUTPUT_ERRORS: u32 = 5;

enum CamCommand {
    Media {
        rx_us: u64,
        epoch: u64,
        invalidation_gen: u64,
        bytes: Vec<u8>,
    },
    SetEpoch(u64),
    Mute(bool),
    Warm,
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SubmittedFrameMeta {
    frame_id: u32,
    epoch: u64,
    invalidation_gen: u64,
    earliest_rx_us: u64,
}

fn reset_decoder(
    decoder: &mut Option<AppleAvcDecoder>,
    in_flight: &mut VecDeque<SubmittedFrameMeta>,
    last_decode_rx_us: &mut Option<u64>,
    consecutive_decode_errors: &mut u32,
) {
    *decoder = None;
    in_flight.clear();
    *last_decode_rx_us = None;
    *consecutive_decode_errors = 0;
}

fn is_transient_decode_error(err: &MediaError) -> bool {
    matches!(
        err,
        MediaError::AwaitingKeyframe | MediaError::FrameDropped(_)
    )
}

/// Record the outcome of a virtual-camera enqueue attempt. Deliberate stale-gen/revoked/expired
/// rejections (`Ok(false)`) do NOT count toward `MAX_CONSECUTIVE_OUTPUT_ERRORS`.
fn record_output_result(
    result: Result<bool, String>,
    consecutive_output_errors: &mut u32,
) -> Option<String> {
    match result {
        Ok(true) => {
            *consecutive_output_errors = 0;
            None
        }
        Ok(false) => None,
        Err(err) => {
            *consecutive_output_errors = consecutive_output_errors.saturating_add(1);
            if *consecutive_output_errors >= MAX_CONSECUTIVE_OUTPUT_ERRORS {
                Some(err)
            } else {
                None
            }
        }
    }
}

fn should_publish_decoded_frame(
    in_flight: &mut VecDeque<SubmittedFrameMeta>,
    active_epoch: u64,
    active_invalidation_gen: u64,
    decoded_frame_id: u32,
    decoded_capture_ts_us: u64,
    now_us: u64,
) -> Option<u64> {
    let pos = in_flight
        .iter()
        .position(|m| m.frame_id == decoded_frame_id)?;
    let meta = in_flight.remove(pos)?;
    if meta.epoch != active_epoch || meta.invalidation_gen != active_invalidation_gen {
        return None;
    }
    let origin_us = meta.earliest_rx_us.min(decoded_capture_ts_us);
    if origin_us > now_us || now_us.saturating_sub(origin_us) >= CAMERA_MAX_AGE_US {
        return None;
    }
    Some(origin_us)
}

struct CamSlotState {
    paused: bool,
    stopped: bool,
    warm_ready: bool,
    /// Updated strictly by `set_epoch`; local mute/unmute never mutates this field.
    negotiated_epoch: u64,
    /// Incremented on local invalidation (`mute(true)`, `stop()`, or epoch change).
    local_invalidation_gen: u64,
    active_gate: Option<MacVirtualCamGate>,
}

struct CamWorkerQueue {
    cmds: Mutex<VecDeque<CamCommand>>,
    slot_state: Mutex<CamSlotState>,
    ready: Condvar,
    paused: AtomicBool,
    stopped: AtomicBool,
    warm_ready: AtomicBool,
    failed: AtomicBool,
    needs_keyframe: AtomicBool,
}

impl CamWorkerQueue {
    fn new() -> Self {
        Self {
            cmds: Mutex::new(VecDeque::with_capacity(INGRESS_CAPACITY)),
            slot_state: Mutex::new(CamSlotState {
                paused: false,
                stopped: false,
                warm_ready: false,
                negotiated_epoch: 0,
                local_invalidation_gen: 1,
                active_gate: None,
            }),
            ready: Condvar::new(),
            paused: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            warm_ready: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            needs_keyframe: AtomicBool::new(false),
        }
    }

    fn is_paused_or_stopped(&self) -> bool {
        self.paused.load(Ordering::Acquire) || self.stopped.load(Ordering::Acquire)
    }

    fn active_state(&self) -> Option<(u64, u64)> {
        let s = self
            .slot_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if s.paused || s.stopped {
            return None;
        }
        Some((s.negotiated_epoch, s.local_invalidation_gen))
    }

    fn set_epoch(&self, epoch: u64) {
        let gate_to_clear = {
            let mut s = self
                .slot_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if s.stopped {
                return;
            }
            if s.negotiated_epoch != epoch {
                s.negotiated_epoch = epoch;
                s.local_invalidation_gen = s.local_invalidation_gen.wrapping_add(1);
                s.active_gate.clone()
            } else {
                None
            }
        };
        if let Some(gate) = gate_to_clear
            && let Err(err) = gate.clear()
        {
            eprintln!("[plugged-in] virtual camera OOB clear failed on epoch change: {err}");
            self.mark_failed();
        }
    }

    fn publish_active_gate(&self, gate: MacVirtualCamGate) -> bool {
        let mut s = self
            .slot_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if s.stopped || s.paused {
            s.active_gate = None;
            s.warm_ready = false;
            self.warm_ready.store(false, Ordering::Release);
            return false;
        }
        s.active_gate = Some(gate);
        s.warm_ready = true;
        self.warm_ready.store(true, Ordering::Release);
        true
    }

    fn capture_publish_gen(
        &self,
        expected_epoch: u64,
        expected_invalidation_gen: u64,
    ) -> Option<u64> {
        let s = self
            .slot_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if s.paused
            || s.stopped
            || s.negotiated_epoch != expected_epoch
            || s.local_invalidation_gen != expected_invalidation_gen
        {
            return None;
        }
        let gate = s.active_gate.as_ref()?;
        (!gate.is_revoked()).then(|| gate.clear_gen())
    }

    fn clear_active_gate(&self) {
        let mut s = self
            .slot_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        s.active_gate = None;
        s.warm_ready = false;
        self.warm_ready.store(false, Ordering::Release);
    }

    fn mark_failed(&self) {
        let gate = {
            let mut s = self
                .slot_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.failed.store(true, Ordering::Release);
            s.warm_ready = false;
            self.warm_ready.store(false, Ordering::Release);
            s.active_gate.take()
        };
        if let Some(gate) = gate {
            gate.revoke();
        }
    }

    fn set_paused(&self, muted: bool) {
        let gate_to_clear = {
            let mut s = self
                .slot_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if s.stopped {
                return;
            }
            s.paused = muted;
            self.paused.store(muted, Ordering::Release);
            if muted {
                s.local_invalidation_gen = s.local_invalidation_gen.wrapping_add(1);
                s.warm_ready = false;
                self.warm_ready.store(false, Ordering::Release);
                s.active_gate.clone()
            } else {
                None
            }
        };
        if let Some(gate) = gate_to_clear
            && let Err(err) = gate.clear()
        {
            eprintln!("[plugged-in] virtual camera OOB clear failed on mute: {err}");
            self.mark_failed();
        }
    }

    fn stop_and_revoke(&self) {
        let gate = {
            let mut s = self
                .slot_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            s.stopped = true;
            s.paused = true;
            s.local_invalidation_gen = s.local_invalidation_gen.wrapping_add(1);
            s.warm_ready = false;
            self.stopped.store(true, Ordering::Release);
            self.paused.store(true, Ordering::Release);
            self.warm_ready.store(false, Ordering::Release);
            s.active_gate.take()
        };
        if let Some(gate) = gate {
            gate.revoke();
        }
    }

    fn push_media(&self, rx_us: u64, bytes: Vec<u8>) {
        let mut q = self.cmds.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((epoch, invalidation_gen)) = self.active_state() else {
            return;
        };
        if q.len() >= INGRESS_CAPACITY
            && let Some(pos) = q.iter().position(|c| matches!(c, CamCommand::Media { .. }))
        {
            q.remove(pos);
        }
        q.push_back(CamCommand::Media {
            rx_us,
            epoch,
            invalidation_gen,
            bytes,
        });
        self.ready.notify_one();
    }

    fn push_control(&self, cmd: CamCommand) {
        let mut q = self.cmds.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(cmd, CamCommand::Stop) {
            q.clear();
        } else if self.stopped.load(Ordering::Acquire) {
            return;
        } else if matches!(cmd, CamCommand::Mute(true) | CamCommand::SetEpoch(_)) {
            q.retain(|c| !matches!(c, CamCommand::Media { .. }));
        }
        q.push_back(cmd);
        self.ready.notify_one();
    }

    fn pop_wait(&self, timeout: Duration) -> Option<CamCommand> {
        let mut q = self.cmds.lock().unwrap_or_else(PoisonError::into_inner);
        if q.is_empty() && !self.stopped.load(Ordering::Acquire) {
            let (guard, _) = self
                .ready
                .wait_timeout_while(q, timeout, |cmds| {
                    cmds.is_empty() && !self.stopped.load(Ordering::Acquire)
                })
                .unwrap_or_else(PoisonError::into_inner);
            q = guard;
        }
        q.pop_front()
    }
}

struct MacVirtualCamReceiver {
    queue: Arc<CamWorkerQueue>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for MacVirtualCamReceiver {
    fn drop(&mut self) {
        self.stop();
    }
}

impl CameraReceiver for MacVirtualCamReceiver {
    fn failed(&self) -> bool {
        self.queue.failed.load(Ordering::Acquire)
    }

    fn ready_for_stream(&self) -> bool {
        self.queue.warm_ready.load(Ordering::Acquire)
    }

    fn ensure_warm(&self) {
        if !self.queue.warm_ready.load(Ordering::Acquire) && !self.queue.is_paused_or_stopped() {
            self.queue.push_control(CamCommand::Warm);
        }
    }

    fn set_epoch(&self, epoch_gen: u64) {
        self.queue.set_epoch(epoch_gen);
        self.queue.push_control(CamCommand::SetEpoch(epoch_gen));
    }

    fn media(&self, bytes: &[u8]) {
        self.media_at(bytes, now_monotonic_us());
    }

    fn media_at(&self, bytes: &[u8], rx_us: u64) {
        if self.queue.is_paused_or_stopped() {
            return;
        }
        if is_camera_config_datagram(bytes) || is_camera_slice_datagram(bytes) {
            self.queue.push_media(rx_us, bytes.to_vec());
        }
    }

    fn take_keyframe_request(&self) -> bool {
        self.queue.needs_keyframe.swap(false, Ordering::AcqRel)
    }

    fn mute(&self, muted: bool) {
        self.queue.set_paused(muted);
        self.queue.push_control(CamCommand::Mute(muted));
    }

    fn stop(&self) {
        self.queue.stop_and_revoke();
        self.queue.push_control(CamCommand::Stop);
        // Non-blocking detached teardown: drop JoinHandle so stop() never blocks ctrl_task.
        drop(
            self.worker
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }
}

fn open_cam_if_needed(cam: &mut Option<MacVirtualCam>, queue: &CamWorkerQueue) -> bool {
    if let Some(existing) = cam.as_ref() {
        return queue.publish_active_gate(existing.gate());
    }
    match MacVirtualCam::open() {
        Ok(opened) => {
            if !queue.publish_active_gate(opened.gate()) {
                opened.revoke();
                return false;
            }
            *cam = Some(opened);
            true
        }
        Err(err) => {
            eprintln!("[plugged-in] macOS virtual camera unavailable: {err}");
            queue.mark_failed();
            false
        }
    }
}

/// Construct a lazy macOS host [`CameraSink`] backed by the CoreMediaIO `"Plugged-In Camera"`
/// `CMIOExtension` and `AppleAvcDecoder` (`VideoToolbox` H.264 -> `IOSurface` NV12).
/// Neither CoreMediaIO nor VideoToolbox opens until enabled or warmed.
pub fn desktop_camera_sink(track: CameraTrack) -> Result<CameraSink, String> {
    let queue = Arc::new(CamWorkerQueue::new());
    let worker_q = Arc::clone(&queue);

    let worker = thread::Builder::new()
        .name("plugged-in-mac-cam".into())
        .spawn(move || {
            let mut cam: Option<MacVirtualCam> = None;
            let mut decoder: Option<AppleAvcDecoder> = None;
            let mut reasm = CameraFrameReassembler::default();
            let mut sps_pps: Vec<u8> = Vec::new();
            let mut dec_dims: (u32, u32) = (1280, 720);
            let mut in_flight: VecDeque<SubmittedFrameMeta> =
                VecDeque::with_capacity(MAX_IN_FLIGHT_FRAMES);
            let mut last_decode_rx_us: Option<u64> = None;
            let mut consecutive_decode_errors: u32 = 0;
            let mut consecutive_output_errors: u32 = 0;

            loop {
                if worker_q.stopped.load(Ordering::Acquire) {
                    break;
                }
                match worker_q.pop_wait(Duration::from_millis(25)) {
                    None => {
                        if let Some(prev) = last_decode_rx_us
                            && now_monotonic_us().saturating_sub(prev) >= CAMERA_MAX_AGE_US
                        {
                            reasm.clear_partials_preserving_fence();
                            reset_decoder(
                                &mut decoder,
                                &mut in_flight,
                                &mut last_decode_rx_us,
                                &mut consecutive_decode_errors,
                            );
                        }
                        continue;
                    }
                    Some(CamCommand::Stop) => break,
                    Some(CamCommand::SetEpoch(epoch_gen)) => {
                        reasm.set_epoch(epoch_gen);
                        sps_pps.clear();
                        reset_decoder(
                            &mut decoder,
                            &mut in_flight,
                            &mut last_decode_rx_us,
                            &mut consecutive_decode_errors,
                        );
                        if let Some(c) = cam.as_ref()
                            && let Err(err) = c.clear()
                        {
                            eprintln!("[plugged-in] virtual camera clear failed on epoch: {err}");
                            worker_q.mark_failed();
                            if let Some(dead) = cam.take() {
                                dead.revoke();
                            }
                            break;
                        }
                    }
                    Some(CamCommand::Mute(true)) => {
                        reasm.clear_partials_preserving_fence();
                        sps_pps.clear();
                        worker_q.clear_active_gate();
                        if let Some(c) = cam.take() {
                            c.revoke();
                        }
                        reset_decoder(
                            &mut decoder,
                            &mut in_flight,
                            &mut last_decode_rx_us,
                            &mut consecutive_decode_errors,
                        );
                    }
                    Some(CamCommand::Mute(false)) | Some(CamCommand::Warm) => {
                        if worker_q.is_paused_or_stopped() {
                            continue;
                        }
                        if !open_cam_if_needed(&mut cam, &worker_q)
                            && worker_q.failed.load(Ordering::Acquire)
                        {
                            break;
                        }
                    }
                    Some(CamCommand::Media {
                        rx_us,
                        epoch,
                        invalidation_gen,
                        bytes,
                    }) => {
                        if now_monotonic_us().saturating_sub(rx_us) >= CAMERA_MAX_AGE_US
                            || worker_q.active_state() != Some((epoch, invalidation_gen))
                        {
                            continue;
                        }
                        if !open_cam_if_needed(&mut cam, &worker_q) {
                            if worker_q.failed.load(Ordering::Acquire) {
                                break;
                            }
                            continue;
                        }
                        if let Some(prev) = last_decode_rx_us
                            && rx_us.saturating_sub(prev) >= CAMERA_MAX_AGE_US
                        {
                            reasm.clear_partials_preserving_fence();
                            reset_decoder(
                                &mut decoder,
                                &mut in_flight,
                                &mut last_decode_rx_us,
                                &mut consecutive_decode_errors,
                            );
                        }
                        if is_camera_config_datagram(&bytes) {
                            if let Ok(cfg) = CameraConfigFrame::decode(&bytes)
                                && cfg.epoch_gen == epoch
                            {
                                let next_dims = (u32::from(cfg.width), u32::from(cfg.height));
                                let config_changed =
                                    next_dims != dec_dims || cfg.sps_pps != sps_pps;
                                reasm.set_epoch(cfg.epoch_gen);
                                sps_pps = cfg.sps_pps;
                                dec_dims = next_dims;
                                if config_changed {
                                    reset_decoder(
                                        &mut decoder,
                                        &mut in_flight,
                                        &mut last_decode_rx_us,
                                        &mut consecutive_decode_errors,
                                    );
                                }
                            }
                            continue;
                        }
                        if reasm.expected_epoch() != Some(epoch) {
                            reasm.set_epoch(epoch);
                        }
                        let pushed = reasm.push_slice_at(&bytes, rx_us);
                        if reasm.take_loss_detected() {
                            worker_q.needs_keyframe.store(true, Ordering::Release);
                        }
                        let Ok(Some(frame)) = pushed else {
                            continue;
                        };
                        let first_rx_us = frame.first_rx_us;
                        let now_us = now_monotonic_us();
                        if first_rx_us > now_us
                            || now_us.saturating_sub(first_rx_us) >= CAMERA_MAX_AGE_US
                        {
                            continue;
                        }
                        if decoder.is_none() {
                            decoder = Some(AppleAvcDecoder::new(ColorMatrix::Bt709Video));
                        }
                        let Some(dec) = decoder.as_mut() else {
                            continue;
                        };
                        let mut au = frame.data;
                        if frame.is_keyframe && !sps_pps.is_empty() {
                            let mut prefixed = Vec::with_capacity(sps_pps.len() + au.len());
                            prefixed.extend_from_slice(&sps_pps);
                            prefixed.extend_from_slice(&au);
                            au = prefixed;
                        }
                        let Ok(au) = parse_avc_annex_b(&au) else {
                            continue;
                        };
                        if in_flight.len() >= MAX_IN_FLIGHT_FRAMES {
                            in_flight.pop_front();
                        }
                        in_flight.push_back(SubmittedFrameMeta {
                            frame_id: frame.frame_id,
                            epoch,
                            invalidation_gen,
                            earliest_rx_us: first_rx_us,
                        });
                        let decoded = match dec.decode_au(&au, frame.frame_id, first_rx_us) {
                            Ok(d) => {
                                consecutive_decode_errors = 0;
                                last_decode_rx_us = Some(first_rx_us);
                                d
                            }
                            Err(ref err) if is_transient_decode_error(err) => {
                                in_flight.retain(|m| m.frame_id != frame.frame_id);
                                worker_q.needs_keyframe.store(true, Ordering::Release);
                                continue;
                            }
                            Err(err) => {
                                in_flight.retain(|m| m.frame_id != frame.frame_id);
                                consecutive_decode_errors =
                                    consecutive_decode_errors.saturating_add(1);
                                if consecutive_decode_errors >= MAX_CONSECUTIVE_DECODE_ERRORS {
                                    eprintln!(
                                        "[plugged-in] persistent VideoToolbox H.264 camera decode failure: {err}"
                                    );
                                    worker_q.mark_failed();
                                    if let Some(c) = cam.take() {
                                        c.revoke();
                                    }
                                    reset_decoder(
                                        &mut decoder,
                                        &mut in_flight,
                                        &mut last_decode_rx_us,
                                        &mut consecutive_decode_errors,
                                    );
                                    break;
                                }
                                continue;
                            }
                        };
                        let Some((active_epoch, active_inv_gen)) = worker_q.active_state() else {
                            continue;
                        };
                        let pub_now_us = now_monotonic_us();
                        let Some(origin_us) = should_publish_decoded_frame(
                            &mut in_flight,
                            active_epoch,
                            active_inv_gen,
                            decoded.frame_id,
                            decoded.capture_ts_us,
                            pub_now_us,
                        ) else {
                            continue;
                        };
                        let Some(expected_gen) =
                            worker_q.capture_publish_gen(active_epoch, active_inv_gen)
                        else {
                            continue;
                        };
                        if let Some(c) = cam.as_ref()
                            && now_monotonic_us().saturating_sub(origin_us) < CAMERA_MAX_AGE_US
                            && let FrameBacking::MacPixelBuffer(ref pb) = decoded.backing
                        {
                            let res = c.push_pixel_buffer_if_gen(pb, origin_us, expected_gen);
                            if let Some(err) =
                                record_output_result(res, &mut consecutive_output_errors)
                            {
                                eprintln!(
                                    "[plugged-in] persistent macOS virtual camera output failure: {err}"
                                );
                                worker_q.mark_failed();
                                if let Some(c) = cam.take() {
                                    c.revoke();
                                }
                                reset_decoder(
                                    &mut decoder,
                                    &mut in_flight,
                                    &mut last_decode_rx_us,
                                    &mut consecutive_decode_errors,
                                );
                                break;
                            }
                        }
                    }
                }
            }
            worker_q.clear_active_gate();
            if let Some(c) = cam.take() {
                c.revoke();
            }
        })
        .map_err(|e| e.to_string())?;

    Ok(CameraSink::new(
        track,
        Arc::new(MacVirtualCamReceiver {
            queue,
            worker: Mutex::new(Some(worker)),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::camera::CameraCodec;
    use std::num::NonZeroU64;

    #[test]
    fn desktop_camera_sink_starts_lazily_without_opening_cmio() {
        let track = CameraTrack {
            codec: CameraCodec::H264,
            generation: NonZeroU64::new(1).unwrap(),
        };
        let mut sink = desktop_camera_sink(track).unwrap().wait_for_user();
        assert_eq!(sink.state(), crate::camera::CameraState::Off);
        sink.revoke();
    }

    #[test]
    fn slot_state_preserves_negotiated_epoch_across_local_mute_and_unmute() {
        let q = CamWorkerQueue::new();
        let gate = MacVirtualCamGate::new(1);
        assert!(q.publish_active_gate(gate.clone()));
        q.set_epoch(10);
        let (ep0, inv0) = q.active_state().unwrap();
        assert_eq!(ep0, 10);
        let g0 = q.capture_publish_gen(ep0, inv0).unwrap();

        // Local mute bumps invalidation_gen and clears gate, WITHOUT mutating negotiated_epoch.
        q.set_paused(true);
        assert_eq!(q.active_state(), None);
        assert_eq!(q.capture_publish_gen(ep0, inv0), None);
        assert_ne!(gate.clear_gen(), g0);

        // Local unmute resumes cleanly on epoch 10 under the new invalidation generation.
        q.set_paused(false);
        let (ep1, inv1) = q.active_state().unwrap();
        assert_eq!(ep1, 10);
        assert_ne!(inv1, inv0);
        assert_eq!(q.capture_publish_gen(ep0, inv0), None);
        assert!(q.capture_publish_gen(ep1, inv1).is_some());

        q.stop_and_revoke();
        assert!(gate.is_revoked());
    }

    #[test]
    fn decoder_meta_filter_drops_old_epoch_stale_gen_and_expired_output() {
        let mut in_flight = VecDeque::new();
        in_flight.push_back(SubmittedFrameMeta {
            frame_id: 1,
            epoch: 10,
            invalidation_gen: 2,
            earliest_rx_us: 1_000_000,
        });
        in_flight.push_back(SubmittedFrameMeta {
            frame_id: 2,
            epoch: 11,
            invalidation_gen: 3,
            earliest_rx_us: 1_100_000,
        });
        in_flight.push_back(SubmittedFrameMeta {
            frame_id: 3,
            epoch: 11,
            invalidation_gen: 2,
            earliest_rx_us: 1_100_000,
        });
        in_flight.push_back(SubmittedFrameMeta {
            frame_id: 4,
            epoch: 11,
            invalidation_gen: 3,
            earliest_rx_us: 900_000,
        });

        let now = 1_200_000;
        assert_eq!(
            should_publish_decoded_frame(&mut in_flight, 11, 3, 1, 1_000_000, now),
            None
        );
        assert_eq!(
            should_publish_decoded_frame(&mut in_flight, 11, 3, 2, 1_120_000, now),
            Some(1_100_000)
        );
        assert_eq!(
            should_publish_decoded_frame(&mut in_flight, 11, 3, 3, 1_100_000, now),
            None
        );
        assert_eq!(
            should_publish_decoded_frame(&mut in_flight, 11, 3, 4, 1_190_000, now),
            None
        );
        assert_eq!(
            should_publish_decoded_frame(&mut in_flight, 11, 3, 99, 1_190_000, now),
            None
        );
    }

    #[test]
    fn transient_decode_errors_are_excluded_from_fatal_error_budget() {
        assert!(is_transient_decode_error(&MediaError::AwaitingKeyframe));
        assert!(is_transient_decode_error(&MediaError::FrameDropped(
            "dropped".into()
        )));
        assert!(!is_transient_decode_error(&MediaError::InvalidBitstream(
            "corrupt".into()
        )));
    }

    #[test]
    fn persistent_output_errors_surface_via_failed() {
        let q = CamWorkerQueue::new();
        let gate = MacVirtualCamGate::new(1);
        assert!(q.publish_active_gate(gate.clone()));
        let mut errs = 0u32;

        // First 4 errors do not trigger failure.
        for i in 0..(MAX_CONSECUTIVE_OUTPUT_ERRORS - 1) {
            assert_eq!(
                record_output_result(Err(format!("err {i}")), &mut errs),
                None
            );
        }
        // Deliberate stale-gen / revoked rejection (`Ok(false)`) neither increments nor resets.
        assert_eq!(record_output_result(Ok(false), &mut errs), None);
        assert_eq!(errs, MAX_CONSECUTIVE_OUTPUT_ERRORS - 1);

        // A real publish (`Ok(true)`) resets the counter.
        assert_eq!(record_output_result(Ok(true), &mut errs), None);
        assert_eq!(errs, 0);

        // 5 consecutive output errors trigger failure and surface via `failed()`.
        let mut fatal = None;
        for i in 0..MAX_CONSECUTIVE_OUTPUT_ERRORS {
            fatal = record_output_result(Err(format!("queue full {i}")), &mut errs);
        }
        assert!(fatal.is_some());
        q.mark_failed();
        assert!(q.failed.load(Ordering::Acquire));
        assert!(gate.is_revoked());
    }
}
