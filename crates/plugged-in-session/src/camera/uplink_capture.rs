//! Safe viewer uplink camera controller (`#![forbid(unsafe_code)]`).
//!
//! Mirrors `audio/uplink_capture.rs` privacy and epoch-fencing invariants:
//! - Drops wrong-facing, revoked, paused, locally muted, unacked-mute, pre-epoch, and stale
//!   (`>= 250 ms`) frames BEFORE encoding.
//! - Forces an immediate IDR keyframe whenever `(wire_epoch, facing)` changes.
//! - Re-checks `CameraSource` active session state AFTER encoding so a mute, pause, revoke,
//!   or flip racing with encoding can never leak pre-mute or wrong-camera pixels.
//! - Emits `CameraConfigFrame` (`CVCF`) whenever `(wire_epoch, facing, sps_pps, width, height,
//!   rotation)` changes and on keyframes, then slices the Annex-B AU via `slice_camera_frame`
//!   (`CVSL`) using the shared monotonic `capture_ts_us` clock for `CameraLipSync`.
//! - Escalates persistent encoder errors (`>= 5` consecutive failures) via
//!   [`CameraSource::capture_failed_for_epoch`] (`UCE1`).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use plugged_in_media::camera::{
    CAMERA_MAX_AGE_US, CameraCodec, CameraConfigFrame, CameraEncodedFrame, CameraFacing,
    CameraRotation, contains_avc_idr, extract_annex_b_sps_pps, slice_camera_frame,
};

use crate::camera::uplink::{ActiveCameraSession, CameraSource};

/// Consecutive encoder errors before reporting fatal `UCE1` capture failure for the active epoch.
pub const MAX_CONSECUTIVE_ENCODE_ERRORS: usize = 5;

/// Consecutive empty (`Ok(None)`) encoder outputs before treating the encoder as stalled.
pub const MAX_CONSECUTIVE_EMPTY_OUTPUTS: usize = 10;

/// Maximum in-flight submissions tracked by monotonic `encode_pts_us` key.
const MAX_IN_FLIGHT_INPUTS: usize = 32;

/// Default MTU-safe QUIC media datagram ceiling (matches `TAILSCALE_SAFE_MAX_DGRAM`).
pub const DEFAULT_MAX_CAMERA_DATAGRAM_PAYLOAD: usize = 1162;

/// Platform H.264 uplink frame encoder abstraction implemented by Apple VideoToolbox,
/// Android AMediaCodec, Linux GStreamer VA-API/fallback, and deterministic test encoders.
pub trait CameraFrameEncoder: Send {
    /// Encode one NV12 frame. Returns `Ok(None)` while an async encoder warms up.
    #[allow(clippy::too_many_arguments)]
    fn encode_nv12(
        &mut self,
        y: &[u8],
        uv: &[u8],
        width: u32,
        height: u32,
        y_stride: usize,
        uv_stride: usize,
        capture_ts_us: u64,
        force_keyframe: bool,
    ) -> Result<Option<CameraEncodedFrame>, String>;

    /// Adjust target encoding bitrate in kbps.
    fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<(), String>;

    /// Clear buffered encoder state so the next frame starts fresh with an IDR.
    fn reset(&mut self);
}

/// Platform adapter wrapping [`plugged_in_media::apple::AppleAvcEncoder`].
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub struct AppleAvcCameraEncoder(pub plugged_in_media::apple::AppleAvcEncoder);

#[cfg(any(target_os = "macos", target_os = "ios"))]
impl CameraFrameEncoder for AppleAvcCameraEncoder {
    fn encode_nv12(
        &mut self,
        y: &[u8],
        uv: &[u8],
        width: u32,
        height: u32,
        y_stride: usize,
        uv_stride: usize,
        capture_ts_us: u64,
        force_keyframe: bool,
    ) -> Result<Option<CameraEncodedFrame>, String> {
        self.0
            .encode_nv12(
                y,
                uv,
                width,
                height,
                y_stride,
                uv_stride,
                capture_ts_us,
                force_keyframe,
            )
            .map(Some)
            .map_err(|e| e.to_string())
    }

    fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<(), String> {
        self.0
            .set_bitrate_kbps(bitrate_kbps)
            .map_err(|e| e.to_string())
    }

    fn reset(&mut self) {
        self.0.reset();
    }
}

/// Platform adapter wrapping [`plugged_in_media::linux::LinuxAvcEncoder`].
#[cfg(target_os = "linux")]
pub struct LinuxAvcCameraEncoder(pub plugged_in_media::linux::LinuxAvcEncoder);

#[cfg(target_os = "linux")]
impl CameraFrameEncoder for LinuxAvcCameraEncoder {
    fn encode_nv12(
        &mut self,
        y: &[u8],
        uv: &[u8],
        width: u32,
        height: u32,
        y_stride: usize,
        uv_stride: usize,
        capture_ts_us: u64,
        force_keyframe: bool,
    ) -> Result<Option<CameraEncodedFrame>, String> {
        self.0
            .encode_nv12(
                y,
                uv,
                width,
                height,
                y_stride,
                uv_stride,
                capture_ts_us,
                force_keyframe,
            )
            .map_err(|e| e.to_string())
    }

    fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<(), String> {
        self.0
            .set_bitrate_kbps(bitrate_kbps)
            .map_err(|e| e.to_string())
    }

    fn reset(&mut self) {
        self.0.reset();
    }
}

/// Platform adapter wrapping [`plugged_in_media::android::AndroidAvcEncoder`].
#[cfg(target_os = "android")]
pub struct AndroidAvcCameraEncoder(pub plugged_in_media::android::AndroidAvcEncoder);

#[cfg(target_os = "android")]
impl CameraFrameEncoder for AndroidAvcCameraEncoder {
    fn encode_nv12(
        &mut self,
        y: &[u8],
        uv: &[u8],
        width: u32,
        height: u32,
        y_stride: usize,
        uv_stride: usize,
        capture_ts_us: u64,
        force_keyframe: bool,
    ) -> Result<Option<CameraEncodedFrame>, String> {
        self.0
            .encode_nv12(
                y,
                uv,
                width,
                height,
                y_stride,
                uv_stride,
                capture_ts_us,
                force_keyframe,
            )
            .map_err(|e| e.to_string())
    }

    fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<(), String> {
        self.0
            .set_bitrate_kbps(bitrate_kbps)
            .map_err(|e| e.to_string())
    }

    fn reset(&mut self) {
        self.0.reset();
    }
}

/// Result of submitting one captured NV12 frame into [`ViewerCameraController`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CameraSubmitOutcome {
    Submitted {
        frame_id: u32,
        config_sent: bool,
        slice_count: usize,
        is_keyframe: bool,
    },
    Dropped,
    Warming,
    EncodeError(String),
    CaptureFailed,
}

type EpochKey = (u64, u64, u64, CameraFacing);
type SentConfigKey = (u64, CameraFacing, Vec<u8>, u16, u16, CameraRotation);

#[derive(Clone, Copy, Debug)]
struct SubmittedCameraInput {
    capture_at: Instant,
    capture_ts_us: u64,
    local_gen: u64,
    control_seq: u64,
    wire_epoch: u64,
    facing: CameraFacing,
    rotation: CameraRotation,
}

/// Safe viewer-side uplink camera frame gate, encoder coordinator, and `CVCF`/`CVSL` slicer.
pub struct ViewerCameraController<E: CameraFrameEncoder> {
    source: CameraSource,
    encoder: E,
    fps: u8,
    max_datagram_payload: usize,
    next_frame_id: u32,
    last_encode_pts_us: Option<u64>,
    in_flight: BTreeMap<u64, SubmittedCameraInput>,
    last_active_epoch: Option<EpochKey>,
    last_committed_epoch_facing: Option<EpochKey>,
    last_sent_config: Option<SentConfigKey>,
    cached_sps_pps: Vec<u8>,
    consecutive_encode_errors: usize,
    consecutive_empty_outputs: usize,
}

impl<E: CameraFrameEncoder> ViewerCameraController<E> {
    /// Construct a new controller bound to `source` and `encoder`.
    #[must_use]
    pub fn new(source: CameraSource, encoder: E, fps: u8, max_datagram_payload: usize) -> Self {
        Self {
            source,
            encoder,
            fps: fps.max(1),
            max_datagram_payload,
            next_frame_id: 0,
            last_encode_pts_us: None,
            in_flight: BTreeMap::new(),
            last_active_epoch: None,
            last_committed_epoch_facing: None,
            last_sent_config: None,
            cached_sps_pps: Vec::new(),
            consecutive_encode_errors: 0,
            consecutive_empty_outputs: 0,
        }
    }

    /// Borrow the underlying [`CameraSource`].
    #[must_use]
    pub const fn source(&self) -> &CameraSource {
        &self.source
    }

    /// Borrow the underlying encoder (useful for diagnostics/tests).
    #[must_use]
    pub const fn encoder(&self) -> &E {
        &self.encoder
    }

    /// Adjust the encoder bitrate in kbps.
    pub fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) -> Result<(), String> {
        self.encoder.set_bitrate_kbps(bitrate_kbps)
    }

    /// Reset encoder and config history so the next frame emits a fresh IDR and `CVCF`.
    pub fn reset(&mut self) {
        self.encoder.reset();
        self.in_flight.clear();
        self.last_active_epoch = None;
        self.last_committed_epoch_facing = None;
        self.last_sent_config = None;
        self.cached_sps_pps.clear();
        self.consecutive_encode_errors = 0;
        self.consecutive_empty_outputs = 0;
    }

    fn alloc_encode_pts_us(&mut self, capture_ts_us: u64) -> Option<u64> {
        let max_pts = i64::MAX as u64;
        if capture_ts_us > max_pts {
            return None;
        }
        let next = match self.last_encode_pts_us {
            None => capture_ts_us,
            Some(prev) => {
                if prev >= max_pts {
                    return None;
                }
                capture_ts_us.max(prev.checked_add(1)?)
            }
        };
        if next > max_pts {
            return None;
        }
        self.last_encode_pts_us = Some(next);
        Some(next)
    }

    fn sync_epoch_state(&mut self, active: Option<ActiveCameraSession>) {
        match active {
            None => {
                if self.last_active_epoch.is_some() || !self.in_flight.is_empty() {
                    self.in_flight.clear();
                    self.encoder.reset();
                    self.last_active_epoch = None;
                    self.last_committed_epoch_facing = None;
                    self.last_sent_config = None;
                    self.cached_sps_pps.clear();
                    self.consecutive_encode_errors = 0;
                    self.consecutive_empty_outputs = 0;
                }
            }
            Some(session) => {
                let key: EpochKey = (
                    session.local_gen,
                    session.control_seq,
                    session.wire_epoch,
                    session.facing,
                );
                if self.last_active_epoch != Some(key) {
                    let prev = self.last_active_epoch.replace(key);
                    if prev.is_some() {
                        self.in_flight.clear();
                        self.encoder.reset();
                    }
                    self.last_committed_epoch_facing = None;
                    self.last_sent_config = None;
                    self.cached_sps_pps.clear();
                    if prev.is_none_or(|(lg, cs, we, _)| {
                        (lg, cs, we) != (session.local_gen, session.control_seq, session.wire_epoch)
                    }) {
                        self.consecutive_encode_errors = 0;
                        self.consecutive_empty_outputs = 0;
                    }
                }
            }
        }
    }

    fn escalate_failure(&mut self, local_gen: u64, control_seq: u64) -> CameraSubmitOutcome {
        if self.source.capture_failed_for_epoch(local_gen, control_seq) {
            self.sync_epoch_state(None);
            CameraSubmitOutcome::CaptureFailed
        } else {
            CameraSubmitOutcome::Dropped
        }
    }

    /// Validate session/facing/freshness, encode NV12, match output back to its ORIGINAL
    /// submitted input metadata, re-validate post-encode, emit verified IDR + `CVCF` on
    /// epoch/facing transitions, and atomically submit `CVCF` + all `CVSL` slices.
    ///
    /// `capture_ts_us` MUST come from the same [`plugged_in_media::now_monotonic_us`] clock as
    /// uplink microphone capture so host [`crate::camera::CameraLipSync`] aligns A/V accurately.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_nv12_frame(
        &mut self,
        y: &[u8],
        uv: &[u8],
        width: u32,
        height: u32,
        y_stride: usize,
        uv_stride: usize,
        facing: CameraFacing,
        rotation: CameraRotation,
        capture_at: Instant,
        capture_ts_us: u64,
    ) -> CameraSubmitOutcome {
        let Some(pre) = self.source.active_session_state() else {
            self.sync_epoch_state(None);
            return CameraSubmitOutcome::Dropped;
        };
        self.sync_epoch_state(Some(pre));
        if !Self::frame_eligible(&pre, facing, capture_at) {
            return CameraSubmitOutcome::Dropped;
        }

        let pre_key: EpochKey = (pre.local_gen, pre.control_seq, pre.wire_epoch, pre.facing);
        let pli_requested = self.source.take_keyframe_request();
        let force_keyframe = pli_requested || self.last_committed_epoch_facing != Some(pre_key);

        let Some(encode_pts_us) = self.alloc_encode_pts_us(capture_ts_us) else {
            return CameraSubmitOutcome::Dropped;
        };
        if self.in_flight.len() >= MAX_IN_FLIGHT_INPUTS {
            let _ = self.in_flight.pop_first();
        }
        self.in_flight.insert(
            encode_pts_us,
            SubmittedCameraInput {
                capture_at,
                capture_ts_us,
                local_gen: pre.local_gen,
                control_seq: pre.control_seq,
                wire_epoch: pre.wire_epoch,
                facing: pre.facing,
                rotation,
            },
        );

        let encoded = match self.encoder.encode_nv12(
            y,
            uv,
            width,
            height,
            y_stride,
            uv_stride,
            encode_pts_us,
            force_keyframe,
        ) {
            Ok(Some(frame)) => {
                self.consecutive_encode_errors = 0;
                self.consecutive_empty_outputs = 0;
                frame
            }
            Ok(None) => {
                // Do NOT reset `consecutive_encode_errors` on `Ok(None)`; detect encoder stalls.
                self.consecutive_empty_outputs = self.consecutive_empty_outputs.saturating_add(1);
                if self.consecutive_empty_outputs >= MAX_CONSECUTIVE_EMPTY_OUTPUTS {
                    return self.escalate_failure(pre.local_gen, pre.control_seq);
                }
                return CameraSubmitOutcome::Warming;
            }
            Err(err) => {
                self.in_flight.remove(&encode_pts_us);
                self.consecutive_encode_errors = self.consecutive_encode_errors.saturating_add(1);
                if self.consecutive_encode_errors >= MAX_CONSECUTIVE_ENCODE_ERRORS {
                    return self.escalate_failure(pre.local_gen, pre.control_seq);
                }
                return CameraSubmitOutcome::EncodeError(err);
            }
        };

        // Match output strictly to its ORIGINAL submitted input; drop any unmatched output.
        let Some(orig) = self.in_flight.remove(&encoded.capture_ts_us) else {
            return CameraSubmitOutcome::Dropped;
        };

        // Re-check post-encode session state, facing, active_since, and freshness against `orig`.
        let Some(post) = self.source.active_session_state() else {
            self.sync_epoch_state(None);
            return CameraSubmitOutcome::Dropped;
        };
        if orig.local_gen != post.local_gen
            || orig.control_seq != post.control_seq
            || orig.wire_epoch != post.wire_epoch
            || orig.facing != post.facing
            || !Self::frame_eligible(&post, orig.facing, orig.capture_at)
        {
            return CameraSubmitOutcome::Dropped;
        }

        let orig_key: EpochKey = (
            orig.local_gen,
            orig.control_seq,
            orig.wire_epoch,
            orig.facing,
        );
        let needs_verified_idr = self.last_committed_epoch_facing != Some(orig_key);

        let frame_sps_pps = (!encoded.sps_pps.is_empty())
            .then(|| extract_annex_b_sps_pps(&encoded.sps_pps))
            .flatten()
            .or_else(|| extract_annex_b_sps_pps(&encoded.data));

        if needs_verified_idr
            && (!encoded.is_keyframe || !contains_avc_idr(&encoded.data) || frame_sps_pps.is_none())
        {
            // Keep `last_committed_epoch_facing` unset so subsequent frames keep requesting IDR.
            return CameraSubmitOutcome::Dropped;
        }

        let resolved_sps_pps = frame_sps_pps.clone().or_else(|| {
            (!needs_verified_idr && !self.cached_sps_pps.is_empty())
                .then(|| self.cached_sps_pps.clone())
        });

        let mut frame_datagrams = Vec::new();
        let mut config_sent = false;
        let mut pending_cfg_key: Option<SentConfigKey> = None;
        if let Some(sps_pps) = resolved_sps_pps {
            let cfg_key: SentConfigKey = (
                orig.wire_epoch,
                orig.facing,
                sps_pps.clone(),
                encoded.width,
                encoded.height,
                orig.rotation,
            );
            let need_cfg = self.last_sent_config.as_ref() != Some(&cfg_key)
                || encoded.is_keyframe
                || needs_verified_idr;
            if need_cfg {
                let cfg = CameraConfigFrame {
                    epoch_gen: orig.wire_epoch,
                    codec: CameraCodec::H264,
                    facing: orig.facing,
                    rotation: orig.rotation,
                    width: encoded.width,
                    height: encoded.height,
                    fps: self.fps,
                    sps_pps,
                };
                let Ok(cfg_bytes) = cfg.encode() else {
                    return CameraSubmitOutcome::Dropped;
                };
                frame_datagrams.push(cfg_bytes);
                pending_cfg_key = Some(cfg_key);
                config_sent = true;
            }
        }

        let frame_id = self.next_frame_id;
        let Ok(slices) = slice_camera_frame(
            orig.wire_epoch,
            frame_id,
            orig.capture_ts_us,
            encoded.is_keyframe,
            orig.facing,
            orig.rotation,
            &encoded.data,
            self.max_datagram_payload,
        ) else {
            return CameraSubmitOutcome::Dropped;
        };
        let slice_count = slices.len();
        frame_datagrams.extend(slices);

        if !self.source.submit_frame_atomic_for_epoch(
            frame_datagrams,
            orig.capture_at,
            orig.local_gen,
            orig.control_seq,
        ) {
            return CameraSubmitOutcome::Dropped;
        }

        // Commit transition & config history ONLY after atomic submission succeeded.
        self.next_frame_id = self.next_frame_id.wrapping_add(1);
        self.last_committed_epoch_facing = Some(orig_key);
        if let Some(ps) = frame_sps_pps {
            self.cached_sps_pps = ps;
        }
        if let Some(cfg_key) = pending_cfg_key {
            self.last_sent_config = Some(cfg_key);
        }

        CameraSubmitOutcome::Submitted {
            frame_id,
            config_sent,
            slice_count,
            is_keyframe: encoded.is_keyframe,
        }
    }

    fn frame_eligible(
        session: &ActiveCameraSession,
        facing: CameraFacing,
        capture_at: Instant,
    ) -> bool {
        if facing != session.facing {
            return false;
        }
        let now = Instant::now();
        if capture_at > now {
            return false;
        }
        if session.active_since.is_some_and(|start| capture_at < start) {
            return false;
        }
        now.duration_since(capture_at) < Duration::from_micros(CAMERA_MAX_AGE_US)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::camera::uplink::{
        TAG_UCE1, TAG_UCP1, camera_flip_message, camera_grant_message, camera_sequenced,
        desktop_camera_track, epoch_generation,
    };
    use plugged_in_media::camera::{
        CameraSliceHeader, is_camera_config_datagram, is_camera_slice_datagram,
    };
    use plugged_in_transport::TransportSession;
    use plugged_in_transport::sim::{NetProfile, SimSession};
    use std::sync::Arc;

    const SAMPLE_SPS_PPS: &[u8] = &[
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x1E, 0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C,
        0x80,
    ];

    struct StubEncoder {
        encode_calls: usize,
        forced_flags: Vec<bool>,
        fail_msg: Option<String>,
        payload_len: usize,
        on_encode: Option<Box<dyn FnMut() + Send>>,
    }

    impl StubEncoder {
        fn new() -> Self {
            Self {
                encode_calls: 0,
                forced_flags: Vec::new(),
                fail_msg: None,
                payload_len: 128,
                on_encode: None,
            }
        }
    }

    impl CameraFrameEncoder for StubEncoder {
        fn encode_nv12(
            &mut self,
            _y: &[u8],
            _uv: &[u8],
            width: u32,
            height: u32,
            _y_stride: usize,
            _uv_stride: usize,
            capture_ts_us: u64,
            force_keyframe: bool,
        ) -> Result<Option<CameraEncodedFrame>, String> {
            self.encode_calls += 1;
            self.forced_flags.push(force_keyframe);
            if let Some(cb) = self.on_encode.as_mut() {
                cb();
            }
            if let Some(err) = self.fail_msg.clone() {
                return Err(err);
            }
            let mut data = Vec::with_capacity(self.payload_len + 32);
            if force_keyframe {
                data.extend_from_slice(SAMPLE_SPS_PPS);
                data.extend_from_slice(&[0, 0, 0, 1, 0x65]);
            } else {
                data.extend_from_slice(&[0, 0, 0, 1, 0x41]);
            }
            data.resize(data.len() + self.payload_len, 0xAB);
            Ok(Some(CameraEncodedFrame {
                data,
                sps_pps: if force_keyframe {
                    SAMPLE_SPS_PPS.to_vec()
                } else {
                    Vec::new()
                },
                is_keyframe: force_keyframe,
                capture_ts_us,
                width: width as u16,
                height: height as u16,
            }))
        }

        fn set_bitrate_kbps(&mut self, _bitrate_kbps: u32) -> Result<(), String> {
            Ok(())
        }

        fn reset(&mut self) {}
    }

    fn dummy_nv12() -> (Vec<u8>, Vec<u8>) {
        (vec![16u8; 640 * 360], vec![128u8; 640 * 180])
    }

    #[tokio::test]
    async fn initial_grant_forces_keyframe_and_emits_cvcf_and_cvsl_under_exact_epoch() {
        let track = desktop_camera_track(&[1u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            3,
            CameraFacing::Front,
            0
        )));
        let expected_epoch = epoch_generation(track.generation, 3).get();

        let (vo_tx, _vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 101);
        let (vi_tx, vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 102);
        let drainer = grant.drainer();

        let mut ctrl = ViewerCameraController::new(source, StubEncoder::new(), 30, 1162);
        let (y, uv) = dummy_nv12();
        let now = Instant::now();
        let out = ctrl.submit_nv12_frame(
            &y,
            &uv,
            640,
            360,
            640,
            640,
            CameraFacing::Front,
            CameraRotation::Deg0,
            now,
            555_000,
        );
        assert!(matches!(
            out,
            CameraSubmitOutcome::Submitted {
                frame_id: 0,
                config_sent: true,
                slice_count: 1,
                is_keyframe: true,
            }
        ));
        assert_eq!(ctrl.encoder().forced_flags, vec![true]);

        drainer.drain_paired(&vo_tx, &vi_tx);
        let cfg_dgram = tokio::time::timeout(Duration::from_millis(50), vi_rx.recv_raw_datagram())
            .await
            .expect("CVCF timeout")
            .expect("CVCF datagram");
        assert!(is_camera_config_datagram(&cfg_dgram));
        let cfg = plugged_in_media::camera::CameraConfigFrame::decode(&cfg_dgram).unwrap();
        assert_eq!(cfg.epoch_gen, expected_epoch);
        assert_eq!(cfg.facing, CameraFacing::Front);
        assert_eq!(cfg.width, 640);
        assert_eq!(cfg.height, 360);
        assert_eq!(cfg.sps_pps, SAMPLE_SPS_PPS);

        let sl_dgram = tokio::time::timeout(Duration::from_millis(50), vi_rx.recv_raw_datagram())
            .await
            .expect("CVSL timeout")
            .expect("CVSL datagram");
        assert!(is_camera_slice_datagram(&sl_dgram));
        let hdr = CameraSliceHeader::decode(&sl_dgram).unwrap();
        assert_eq!(hdr.epoch_gen, expected_epoch);
        assert_eq!(hdr.capture_ts_us, 555_000);
        assert!(hdr.is_keyframe);
        assert_eq!(hdr.facing, CameraFacing::Front);
    }

    #[test]
    fn wrong_facing_dropped_before_encode_and_flip_forces_idr_without_revoking_consent() {
        let track = desktop_camera_track(&[2u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));

        let mut ctrl = ViewerCameraController::new(source, StubEncoder::new(), 30, 1162);
        let (y, uv) = dummy_nv12();

        // Wrong-facing frame must be dropped BEFORE encoding.
        let wrong = ctrl.submit_nv12_frame(
            &y,
            &uv,
            640,
            360,
            640,
            640,
            CameraFacing::Rear,
            CameraRotation::Deg0,
            Instant::now(),
            10_000,
        );
        assert_eq!(wrong, CameraSubmitOutcome::Dropped);
        assert_eq!(ctrl.encoder().encode_calls, 0);

        // First matching Front frame -> forced IDR.
        let f0 = ctrl.submit_nv12_frame(
            &y,
            &uv,
            640,
            360,
            640,
            640,
            CameraFacing::Front,
            CameraRotation::Deg0,
            Instant::now(),
            20_000,
        );
        assert!(matches!(
            f0,
            CameraSubmitOutcome::Submitted {
                config_sent: true,
                is_keyframe: true,
                ..
            }
        ));

        // Flip to Rear -> new epoch without revoking consent; next Rear frame MUST force IDR + CVCF.
        assert!(reader(&camera_flip_message(track, CameraFacing::Rear, 2)));
        assert!(!ctrl.source().revoked());
        let f1 = ctrl.submit_nv12_frame(
            &y,
            &uv,
            640,
            360,
            640,
            640,
            CameraFacing::Rear,
            CameraRotation::Deg90,
            Instant::now(),
            50_000,
        );
        assert!(matches!(
            f1,
            CameraSubmitOutcome::Submitted {
                config_sent: true,
                is_keyframe: true,
                ..
            }
        ));
        assert_eq!(ctrl.encoder().forced_flags, vec![true, true]);
    }

    #[tokio::test]
    async fn stale_pre_mute_and_during_encode_pause_frames_are_dropped_and_never_queued() {
        let (y, uv) = dummy_nv12();

        // 1. Stale frame (>= 250 ms) dropped before encode.
        let track1 = desktop_camera_track(&[3u8; 32]);
        let (source1, grant1) = CameraSource::grant(track1);
        let reader1 = grant1.reader_paired(Arc::new(|| true));
        assert!(reader1(&camera_grant_message(
            track1,
            1,
            CameraFacing::Front,
            0
        )));
        let (vo1_tx, _vo1_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 201);
        let (vi1_tx, vi1_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 202);
        let drainer1 = grant1.drainer();

        let mut ctrl1 = ViewerCameraController::new(source1, StubEncoder::new(), 30, 1162);
        let stale_at = Instant::now() - Duration::from_millis(260);
        assert_eq!(
            ctrl1.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Front,
                CameraRotation::Deg0,
                stale_at,
                1_000,
            ),
            CameraSubmitOutcome::Dropped
        );
        assert_eq!(ctrl1.encoder().encode_calls, 0);

        // 2. Pre-mute / pre-active_since frame dropped before encode.
        let pre_mute_at = Instant::now() - Duration::from_millis(5);
        ctrl1.source().set_locally_muted_at(true, Instant::now());
        assert_eq!(
            ctrl1.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Front,
                CameraRotation::Deg0,
                Instant::now(),
                1_500,
            ),
            CameraSubmitOutcome::Dropped
        );
        // Unmute without host ack still fenced by unacked_mute_gen.
        ctrl1.source().set_locally_muted_at(false, Instant::now());
        assert_eq!(
            ctrl1.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Front,
                CameraRotation::Deg0,
                Instant::now(),
                1_600,
            ),
            CameraSubmitOutcome::Dropped
        );
        // Ack mute generation, then submit a frame captured BEFORE mute -> still dropped.
        assert!(reader1(&camera_grant_message(
            track1,
            2,
            CameraFacing::Front,
            1
        )));
        assert_eq!(
            ctrl1.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Front,
                CameraRotation::Deg0,
                pre_mute_at,
                1_700,
            ),
            CameraSubmitOutcome::Dropped
        );
        assert_eq!(ctrl1.encoder().encode_calls, 0);
        drainer1.drain_paired(&vo1_tx, &vi1_tx);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), vi1_rx.recv_raw_datagram())
                .await
                .is_err()
        );

        // 3. Pause (UCP1) racing during encode: post-encode check MUST drop before queuing.
        let track2 = desktop_camera_track(&[4u8; 32]);
        let (source2, grant2) = CameraSource::grant(track2);
        let reader2 = grant2.reader_paired(Arc::new(|| true));
        assert!(reader2(&camera_grant_message(
            track2,
            1,
            CameraFacing::Front,
            0
        )));
        let (vo2_tx, _vo2_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 203);
        let (vi2_tx, vi2_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 204);
        let drainer2 = grant2.drainer();

        let mut enc2 = StubEncoder::new();
        enc2.on_encode = Some(Box::new(move || {
            assert!(reader2(&camera_sequenced(track2, TAG_UCP1, 2)));
        }));
        let mut ctrl2 = ViewerCameraController::new(source2, enc2, 30, 1162);
        assert_eq!(
            ctrl2.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Front,
                CameraRotation::Deg0,
                Instant::now(),
                2_000,
            ),
            CameraSubmitOutcome::Dropped
        );
        assert_eq!(ctrl2.encoder().encode_calls, 1);
        drainer2.drain_paired(&vo2_tx, &vi2_tx);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), vi2_rx.recv_raw_datagram())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn persistent_encode_errors_surface_uce1_capture_failed() {
        let track = desktop_camera_track(&[9u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));

        let (vo_tx, vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 301);
        let (vi_tx, _vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 302);
        let drainer = grant.drainer();

        let mut enc = StubEncoder::new();
        enc.fail_msg = Some("hardware encoder fault".into());
        let mut ctrl = ViewerCameraController::new(source, enc, 30, 1162);
        let (y, uv) = dummy_nv12();

        for i in 0..(MAX_CONSECUTIVE_ENCODE_ERRORS - 1) {
            assert!(
                matches!(
                    ctrl.submit_nv12_frame(
                        &y,
                        &uv,
                        640,
                        360,
                        640,
                        640,
                        CameraFacing::Front,
                        CameraRotation::Deg0,
                        Instant::now(),
                        (i as u64) * 33_333,
                    ),
                    CameraSubmitOutcome::EncodeError(_)
                ),
                "error {i} should not fail session yet"
            );
            assert!(!ctrl.source().revoked());
        }

        let final_out = ctrl.submit_nv12_frame(
            &y,
            &uv,
            640,
            360,
            640,
            640,
            CameraFacing::Front,
            CameraRotation::Deg0,
            Instant::now(),
            200_000,
        );
        assert_eq!(final_out, CameraSubmitOutcome::CaptureFailed);
        assert!(ctrl.source().revoked());

        drainer.drain_paired(&vo_tx, &vi_tx);
        let msg = tokio::time::timeout(Duration::from_millis(50), vo_rx.recv_raw_datagram())
            .await
            .expect("UCE1 timeout")
            .expect("UCE1 notice");
        assert_eq!(&msg[..4], &TAG_UCE1);
    }

    #[tokio::test]
    async fn delayed_async_output_crossing_flip_is_dropped_never_retagged() {
        struct DelayedEncoder {
            buffered_ts: Option<u64>,
            reset_calls: usize,
            calls: usize,
        }
        impl CameraFrameEncoder for DelayedEncoder {
            fn encode_nv12(
                &mut self,
                _y: &[u8],
                _uv: &[u8],
                width: u32,
                height: u32,
                _y_stride: usize,
                _uv_stride: usize,
                capture_ts_us: u64,
                _force_keyframe: bool,
            ) -> Result<Option<CameraEncodedFrame>, String> {
                self.calls += 1;
                if self.calls == 1 {
                    // Buffer frame 1 (Front / pre-flip) and return Warming.
                    self.buffered_ts = Some(capture_ts_us);
                    return Ok(None);
                }
                // Buggy encoder ignores reset and emits frame 1's PTS when fed frame 2 (Rear)!
                let stale_ts = self.buffered_ts.take().expect("buffered frame 1");
                let mut data = SAMPLE_SPS_PPS.to_vec();
                data.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84]);
                Ok(Some(CameraEncodedFrame {
                    data,
                    sps_pps: SAMPLE_SPS_PPS.to_vec(),
                    is_keyframe: true,
                    capture_ts_us: stale_ts,
                    width: width as u16,
                    height: height as u16,
                }))
            }
            fn set_bitrate_kbps(&mut self, _bitrate_kbps: u32) -> Result<(), String> {
                Ok(())
            }
            fn reset(&mut self) {
                self.reset_calls += 1;
            }
        }

        let track = desktop_camera_track(&[11u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));
        let (vo_tx, _vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 401);
        let (vi_tx, vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 402);
        let drainer = grant.drainer();

        let mut ctrl = ViewerCameraController::new(
            source,
            DelayedEncoder {
                buffered_ts: None,
                reset_calls: 0,
                calls: 0,
            },
            30,
            1162,
        );
        let (y, uv) = dummy_nv12();

        assert_eq!(
            ctrl.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Front,
                CameraRotation::Deg0,
                Instant::now(),
                10_000,
            ),
            CameraSubmitOutcome::Warming
        );

        // Flip to Rear -> controller must reset encoder and drop delayed Front frame 1.
        assert!(reader(&camera_flip_message(track, CameraFacing::Rear, 2)));
        assert_eq!(
            ctrl.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Rear,
                CameraRotation::Deg0,
                Instant::now(),
                20_000,
            ),
            CameraSubmitOutcome::Dropped
        );
        assert!(ctrl.encoder().reset_calls >= 1);

        drainer.drain_paired(&vo_tx, &vi_tx);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), vi_rx.recv_raw_datagram())
                .await
                .is_err()
        );
    }

    #[test]
    fn flip_requires_verified_idr_with_usable_sps_pps_before_committing() {
        struct ScriptedEncoder {
            step: usize,
            forced_flags: Vec<bool>,
        }
        impl CameraFrameEncoder for ScriptedEncoder {
            fn encode_nv12(
                &mut self,
                _y: &[u8],
                _uv: &[u8],
                width: u32,
                height: u32,
                _y_stride: usize,
                _uv_stride: usize,
                capture_ts_us: u64,
                force_keyframe: bool,
            ) -> Result<Option<CameraEncodedFrame>, String> {
                self.forced_flags.push(force_keyframe);
                self.step += 1;
                let frame = match self.step {
                    // 1. P-frame (must be dropped, stay pending).
                    1 => CameraEncodedFrame {
                        data: vec![0, 0, 0, 1, 0x41, 0x9A, 0x11],
                        sps_pps: Vec::new(),
                        is_keyframe: false,
                        capture_ts_us,
                        width: width as u16,
                        height: height as u16,
                    },
                    // 2. IDR without SPS/PPS (must be dropped, stay pending).
                    2 => CameraEncodedFrame {
                        data: vec![0, 0, 0, 1, 0x65, 0x88, 0x84],
                        sps_pps: Vec::new(),
                        is_keyframe: true,
                        capture_ts_us,
                        width: width as u16,
                        height: height as u16,
                    },
                    // 3. Valid IDR + SPS/PPS (commits transition!).
                    _ => {
                        let mut data = SAMPLE_SPS_PPS.to_vec();
                        data.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84]);
                        CameraEncodedFrame {
                            data,
                            sps_pps: SAMPLE_SPS_PPS.to_vec(),
                            is_keyframe: true,
                            capture_ts_us,
                            width: width as u16,
                            height: height as u16,
                        }
                    }
                };
                Ok(Some(frame))
            }
            fn set_bitrate_kbps(&mut self, _bitrate_kbps: u32) -> Result<(), String> {
                Ok(())
            }
            fn reset(&mut self) {}
        }

        let track = desktop_camera_track(&[12u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));

        let mut ctrl = ViewerCameraController::new(
            source,
            ScriptedEncoder {
                step: 0,
                forced_flags: Vec::new(),
            },
            30,
            1162,
        );
        let (y, uv) = dummy_nv12();

        assert_eq!(
            ctrl.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Front,
                CameraRotation::Deg0,
                Instant::now(),
                10_000,
            ),
            CameraSubmitOutcome::Dropped
        );
        assert_eq!(
            ctrl.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Front,
                CameraRotation::Deg0,
                Instant::now(),
                20_000,
            ),
            CameraSubmitOutcome::Dropped
        );
        assert!(matches!(
            ctrl.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Front,
                CameraRotation::Deg0,
                Instant::now(),
                30_000,
            ),
            CameraSubmitOutcome::Submitted {
                config_sent: true,
                is_keyframe: true,
                ..
            }
        ));
        // All 3 kept requesting force_keyframe = true until valid IDR + SPS/PPS committed.
        assert_eq!(ctrl.encoder().forced_flags, vec![true, true, true]);
    }

    #[test]
    fn errors_before_flip_do_not_revoke_new_epoch_and_none_does_not_reset_errors() {
        let track = desktop_camera_track(&[13u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));

        struct ToggleEncoder {
            mode: u8, // 0 = err, 1 = none
        }
        impl CameraFrameEncoder for ToggleEncoder {
            fn encode_nv12(
                &mut self,
                _y: &[u8],
                _uv: &[u8],
                _width: u32,
                _height: u32,
                _y_stride: usize,
                _uv_stride: usize,
                _capture_ts_us: u64,
                _force_keyframe: bool,
            ) -> Result<Option<CameraEncodedFrame>, String> {
                if self.mode == 0 {
                    Err("transient fault".into())
                } else {
                    Ok(None)
                }
            }
            fn set_bitrate_kbps(&mut self, _bitrate_kbps: u32) -> Result<(), String> {
                Ok(())
            }
            fn reset(&mut self) {}
        }

        let mut ctrl = ViewerCameraController::new(source, ToggleEncoder { mode: 0 }, 30, 1162);
        let (y, uv) = dummy_nv12();

        // 4 errors before flip.
        for i in 0..(MAX_CONSECUTIVE_ENCODE_ERRORS - 1) {
            assert!(matches!(
                ctrl.submit_nv12_frame(
                    &y,
                    &uv,
                    640,
                    360,
                    640,
                    640,
                    CameraFacing::Front,
                    CameraRotation::Deg0,
                    Instant::now(),
                    (i as u64) * 33_333,
                ),
                CameraSubmitOutcome::EncodeError(_)
            ));
        }

        // Flip resets error counter: 1 error on new epoch must NOT revoke.
        assert!(reader(&camera_flip_message(track, CameraFacing::Rear, 2)));
        assert!(matches!(
            ctrl.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Rear,
                CameraRotation::Deg0,
                Instant::now(),
                200_000,
            ),
            CameraSubmitOutcome::EncodeError(_)
        ));
        assert!(!ctrl.source().revoked());

        // 3 more errors (total 4) + Ok(None) + 1 more error -> MUST revoke (Ok(None) didn't reset).
        for i in 0..3 {
            assert!(matches!(
                ctrl.submit_nv12_frame(
                    &y,
                    &uv,
                    640,
                    360,
                    640,
                    640,
                    CameraFacing::Rear,
                    CameraRotation::Deg0,
                    Instant::now(),
                    250_000 + (i as u64) * 33_333,
                ),
                CameraSubmitOutcome::EncodeError(_)
            ));
        }
        ctrl.encoder = ToggleEncoder { mode: 1 };
        assert_eq!(
            ctrl.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Rear,
                CameraRotation::Deg0,
                Instant::now(),
                400_000,
            ),
            CameraSubmitOutcome::Warming
        );
        ctrl.encoder = ToggleEncoder { mode: 0 };
        assert_eq!(
            ctrl.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Rear,
                CameraRotation::Deg0,
                Instant::now(),
                450_000,
            ),
            CameraSubmitOutcome::CaptureFailed
        );
        assert!(ctrl.source().revoked());
    }

    #[test]
    fn encoder_stall_on_consecutive_none_escalates_capture_failed() {
        struct StallEncoder;
        impl CameraFrameEncoder for StallEncoder {
            fn encode_nv12(
                &mut self,
                _y: &[u8],
                _uv: &[u8],
                _width: u32,
                _height: u32,
                _y_stride: usize,
                _uv_stride: usize,
                _capture_ts_us: u64,
                _force_keyframe: bool,
            ) -> Result<Option<CameraEncodedFrame>, String> {
                Ok(None)
            }
            fn set_bitrate_kbps(&mut self, _bitrate_kbps: u32) -> Result<(), String> {
                Ok(())
            }
            fn reset(&mut self) {}
        }

        let track = desktop_camera_track(&[14u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));
        let mut ctrl = ViewerCameraController::new(source, StallEncoder, 30, 1162);
        let (y, uv) = dummy_nv12();

        for i in 0..(MAX_CONSECUTIVE_EMPTY_OUTPUTS - 1) {
            assert_eq!(
                ctrl.submit_nv12_frame(
                    &y,
                    &uv,
                    640,
                    360,
                    640,
                    640,
                    CameraFacing::Front,
                    CameraRotation::Deg0,
                    Instant::now(),
                    (i as u64) * 33_333,
                ),
                CameraSubmitOutcome::Warming
            );
        }
        assert_eq!(
            ctrl.submit_nv12_frame(
                &y,
                &uv,
                640,
                360,
                640,
                640,
                CameraFacing::Front,
                CameraRotation::Deg0,
                Instant::now(),
                500_000,
            ),
            CameraSubmitOutcome::CaptureFailed
        );
        assert!(ctrl.source().revoked());
    }

    #[tokio::test]
    async fn controller_admits_40kib_idr_atomically_with_cvcf_and_all_slices() {
        let track = desktop_camera_track(&[15u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));
        let (vo_tx, _vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 501);
        let (vi_tx, vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 502);
        let drainer = grant.drainer();

        let mut enc = StubEncoder::new();
        enc.payload_len = 42 * 1024;
        let mut ctrl = ViewerCameraController::new(source, enc, 30, 1162);
        let (y, uv) = dummy_nv12();

        let out = ctrl.submit_nv12_frame(
            &y,
            &uv,
            640,
            360,
            640,
            640,
            CameraFacing::Front,
            CameraRotation::Deg0,
            Instant::now(),
            999_000,
        );
        let CameraSubmitOutcome::Submitted {
            config_sent: true,
            slice_count,
            is_keyframe: true,
            ..
        } = out
        else {
            panic!("expected Submitted IDR with CVCF, got {out:?}");
        };
        assert!(slice_count > 37, "got {slice_count} slices");

        drainer.drain_paired(&vo_tx, &vi_tx);
        let mut received = Vec::new();
        while let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(50), vi_rx.recv_raw_datagram()).await
        {
            received.push(d);
        }
        assert_eq!(received.len(), 1 + slice_count);
        assert!(is_camera_config_datagram(&received[0]));
        assert!(received[1..].iter().all(|d| is_camera_slice_datagram(d)));
    }

    #[test]
    fn capture_failed_for_epoch_returning_false_reports_dropped_not_capture_failed() {
        let track = desktop_camera_track(&[16u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));

        let mut enc = StubEncoder::new();
        enc.fail_msg = Some("fault".into());
        let mut ctrl = ViewerCameraController::new(source, enc, 30, 1162);
        let (y, uv) = dummy_nv12();

        for i in 0..(MAX_CONSECUTIVE_ENCODE_ERRORS - 1) {
            assert!(matches!(
                ctrl.submit_nv12_frame(
                    &y,
                    &uv,
                    640,
                    360,
                    640,
                    640,
                    CameraFacing::Front,
                    CameraRotation::Deg0,
                    Instant::now(),
                    (i as u64) * 33_333,
                ),
                CameraSubmitOutcome::EncodeError(_)
            ));
        }

        // Flip happens during the 5th failing encode call, so capture_failed_for_epoch returns false.
        let r2 = grant.reader_paired(Arc::new(|| true));
        ctrl.encoder.on_encode = Some(Box::new(move || {
            assert!(r2(&camera_flip_message(track, CameraFacing::Rear, 2)));
        }));
        let out = ctrl.submit_nv12_frame(
            &y,
            &uv,
            640,
            360,
            640,
            640,
            CameraFacing::Front,
            CameraRotation::Deg0,
            Instant::now(),
            200_000,
        );
        assert_eq!(out, CameraSubmitOutcome::Dropped);
        assert!(!ctrl.source().revoked());
    }

    #[test]
    fn exhausted_encode_pts_at_i64_max_is_rejected() {
        let track = desktop_camera_track(&[17u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));
        let mut ctrl = ViewerCameraController::new(source, StubEncoder::new(), 30, 1162);
        let (y, uv) = dummy_nv12();
        // Frame at i64::MAX is admitted once.
        let first = ctrl.submit_nv12_frame(
            &y,
            &uv,
            640,
            360,
            640,
            640,
            CameraFacing::Front,
            CameraRotation::Deg0,
            Instant::now(),
            i64::MAX as u64,
        );
        assert!(matches!(first, CameraSubmitOutcome::Submitted { .. }));
        // Subsequent frame cannot allocate a strictly greater PTS <= i64::MAX and must be dropped.
        let second = ctrl.submit_nv12_frame(
            &y,
            &uv,
            640,
            360,
            640,
            640,
            CameraFacing::Front,
            CameraRotation::Deg0,
            Instant::now(),
            i64::MAX as u64,
        );
        assert_eq!(second, CameraSubmitOutcome::Dropped);
    }
}
