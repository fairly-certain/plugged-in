//! Uplink camera control & grant state machine (`UCAM` / `UCQ1` / `UCP1` / `UCF1` / `UCM1` /
//! `UCX1` / `UCW1` / `UCE1` + `CVCF` / `CVSL`).
//!
//! Mirrors `audio/uplink.rs` with every security invariant built in from day 1:
//! - Viewer owns [`CameraSource`] (uplink sender), starting dormant when created with `pending`.
//! - Host owns [`CameraSink`] (uplink receiver), strictly opt-in and fail-closed on relay,
//!   pair replacement, or shutdown.
//! - All control traffic (`UCAM` + `UC*1`) rides `VO` and is intercepted before
//!   `PinnedHostInputProcessor` so camera traffic never refreshes input deadman or ABR.
//! - Camera video frames (`CVCF`/`CVSL`) ride `VI`, strictly direct-only on BOTH legs.
#![forbid(unsafe_code)]

use bytes::Bytes;
use plugged_in_media::camera::{
    CAMERA_MAX_AGE_US, CameraCodec, CameraConfigFrame, CameraFacing, CameraSliceHeader,
    is_camera_config_datagram, is_camera_media_datagram, is_camera_slice_datagram,
    read_camera_media_epoch, stamp_camera_media_epoch,
};
use plugged_in_protocol::NetworkPath;
use plugged_in_transport::TransportSession;
use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub(crate) const RENEW: Duration = Duration::from_millis(100);
pub(crate) const LEASE: Duration = Duration::from_millis(1000);
pub(crate) const MAX_AGE: Duration = Duration::from_micros(CAMERA_MAX_AGE_US);
pub(crate) const REARM_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const REARM_MAX_RETRIES: u8 = 12;
pub(crate) const FLIP_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const FLIP_MAX_RETRIES: u8 = 8;
const MAX_QUEUED_FRAMES: usize = 4;
const MAX_QUEUED_DATAGRAMS: usize = 256;
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(8);
const WARM_TIMEOUT: Duration = Duration::from_secs(10);
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(90);

pub const TAG_UCQ1: [u8; 4] = *b"UCQ1";
pub const TAG_UCP1: [u8; 4] = *b"UCP1";
pub const TAG_UCF1: [u8; 4] = *b"UCF1";
pub const TAG_UCM1: [u8; 4] = *b"UCM1";
pub const TAG_UCX1: [u8; 4] = *b"UCX1";
pub const TAG_UCW1: [u8; 4] = *b"UCW1";
pub const TAG_UCE1: [u8; 4] = *b"UCE1";
/// Viewer-to-host opt-in re-arm datagram (`CAMR`) sent when the viewer enables camera
/// while no active host grant exists (for example after the 90 s offer window expired).
pub const TAG_CAMR: [u8; 4] = *b"CAMR";
/// Viewer-to-host facing flip request datagram (`CAMF`):
/// `b"CAMF" | facing_u8 | generation_u64_le | seq_u64_le`.
pub const TAG_CAMF: [u8; 4] = *b"CAMF";
/// Host-to-viewer keyframe/PLI request datagram (`CAMK`):
/// `b"CAMK" | codec_u8 | generation_u64_le | seq_u64_le`.
pub const TAG_CAMK: [u8; 4] = *b"CAMK";
const PLI_MIN_INTERVAL: Duration = Duration::from_millis(200);
pub const CAMERA_CONTROL_LEN: usize = 13;
pub const CAMERA_CONTROL_SEQ_LEN: usize = 21;
/// Length of `UCQ1` grant datagram carrying `desired_facing` and `acked_mute_gen`:
/// `[b"UCQ1"; 4] | codec_u8 | generation_u64_le | control_seq_u64_le | desired_facing_u8 | acked_mute_gen_u64_le`.
pub const CAMERA_GRANT_LEN: usize = 30;

/// Strict direct-only route eligibility check for ALL uplink camera control and media traffic.
/// Requires BOTH legs to be explicitly `DirectLan` or `TailscaleDirect`, rejecting `Idle`,
/// `Unavailable`, `TailscalePeerRelay`, and `TailscaleDerp`.
#[inline]
#[must_use]
pub fn camera_direct_eligible(vi_route: &NetworkPath, vo_route: &NetworkPath) -> bool {
    matches!(
        vi_route,
        NetworkPath::DirectLan | NetworkPath::TailscaleDirect
    ) && matches!(
        vo_route,
        NetworkPath::DirectLan | NetworkPath::TailscaleDirect
    )
}

fn camera_media_facing(bytes: &[u8]) -> Option<CameraFacing> {
    if is_camera_config_datagram(bytes) {
        CameraConfigFrame::decode(bytes).ok().map(|cfg| cfg.facing)
    } else if is_camera_slice_datagram(bytes) {
        CameraSliceHeader::decode(bytes).ok().map(|hdr| hdr.facing)
    } else {
        None
    }
}

/// Negotiated uplink camera track discriminator (codec + per-session generation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CameraTrack {
    pub codec: CameraCodec,
    pub generation: NonZeroU64,
}

/// Derive a per-session uplink camera track discriminator from the 32-byte session binding.
/// Authentication belongs to the mutually pinned legs.
#[must_use]
pub fn desktop_camera_track(binding: &[u8; 32]) -> CameraTrack {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"plugged-in/desktop-camera/v1");
    hash.update(binding);
    let bytes = hash.finalize();
    let id = u64::from_le_bytes(bytes[..8].try_into().expect("SHA256 prefix"));
    CameraTrack {
        codec: CameraCodec::H264,
        generation: NonZeroU64::new(id).unwrap_or(NonZeroU64::MIN),
    }
}

/// Convenience wrapper deriving the 32-byte binding digest from a string binding token.
#[must_use]
pub fn desktop_camera_track_for_binding(binding: &str) -> CameraTrack {
    use sha2::{Digest, Sha256};
    let digest: [u8; 32] = Sha256::digest(binding.as_bytes()).into();
    desktop_camera_track(&digest)
}

/// Bijective per-epoch media generation derived from the session track generation and
/// monotonic `control_seq`. Returns `base` unchanged for epoch `0` and strictly distinct
/// non-zero generations for all subsequent pause/mute/flip/resume epochs.
pub(crate) fn epoch_generation(base: NonZeroU64, control_seq: u64) -> NonZeroU64 {
    let raw = (((u128::from(base.get() - 1) + u128::from(control_seq)) % u128::from(u64::MAX)) + 1)
        as u64;
    NonZeroU64::new(raw).expect("1..=u64::MAX is non-zero")
}

pub(crate) fn camera_hint(track: CameraTrack, tag: [u8; 4]) -> [u8; CAMERA_CONTROL_LEN] {
    let mut out = [0u8; CAMERA_CONTROL_LEN];
    out[..4].copy_from_slice(&tag);
    out[4] = track.codec as u8;
    out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
    out
}

pub(crate) fn camera_stop_message(track: CameraTrack) -> [u8; CAMERA_CONTROL_LEN] {
    camera_hint(track, TAG_UCX1)
}

/// 21-byte sequenced control datagram (`UCQ1`, `UCP1`, `UCM1`):
/// `[tag; 4] | codec_u8 | generation_u64_le | seq_u64_le`.
pub(crate) fn camera_sequenced(
    track: CameraTrack,
    tag: [u8; 4],
    seq: u64,
) -> [u8; CAMERA_CONTROL_SEQ_LEN] {
    let mut out = [0u8; CAMERA_CONTROL_SEQ_LEN];
    out[..4].copy_from_slice(&tag);
    out[4] = track.codec as u8;
    out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
    out[13..21].copy_from_slice(&seq.to_le_bytes());
    out
}

/// 21-byte sequenced flip request/ack datagram (`UCF1`):
/// `b"UCF1" | facing_u8 | generation_u64_le | control_seq_u64_le`.
pub(crate) fn camera_flip_message(
    track: CameraTrack,
    facing: CameraFacing,
    seq: u64,
) -> [u8; CAMERA_CONTROL_SEQ_LEN] {
    let mut out = [0u8; CAMERA_CONTROL_SEQ_LEN];
    out[..4].copy_from_slice(&TAG_UCF1);
    out[4] = facing as u8;
    out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
    out[13..21].copy_from_slice(&seq.to_le_bytes());
    out
}

pub(crate) fn parse_camera_sequenced(
    track: CameraTrack,
    tag: [u8; 4],
    bytes: &[u8],
) -> Option<u64> {
    if bytes.len() != CAMERA_CONTROL_SEQ_LEN || bytes[..4] != tag {
        return None;
    }
    if bytes[4] != track.codec as u8 {
        return None;
    }
    let gen_bytes: [u8; 8] = bytes[5..13].try_into().ok()?;
    if u64::from_le_bytes(gen_bytes) != track.generation.get() {
        return None;
    }
    let seq_bytes: [u8; 8] = bytes[13..21].try_into().ok()?;
    Some(u64::from_le_bytes(seq_bytes))
}

pub(crate) fn parse_camera_flip(track: CameraTrack, bytes: &[u8]) -> Option<(CameraFacing, u64)> {
    if bytes.len() != CAMERA_CONTROL_SEQ_LEN || bytes[..4] != TAG_UCF1 {
        return None;
    }
    let facing = CameraFacing::from_u8(bytes[4])?;
    let gen_bytes: [u8; 8] = bytes[5..13].try_into().ok()?;
    if u64::from_le_bytes(gen_bytes) != track.generation.get() {
        return None;
    }
    let seq_bytes: [u8; 8] = bytes[13..21].try_into().ok()?;
    Some((facing, u64::from_le_bytes(seq_bytes)))
}

/// 30-byte grant datagram (`UCQ1`) atomically carrying `(control_seq, desired_facing, acked_mute_gen)`.
pub(crate) fn camera_grant_message(
    track: CameraTrack,
    seq: u64,
    facing: CameraFacing,
    acked_mute_gen: u64,
) -> [u8; CAMERA_GRANT_LEN] {
    let mut out = [0u8; CAMERA_GRANT_LEN];
    out[..4].copy_from_slice(&TAG_UCQ1);
    out[4] = track.codec as u8;
    out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
    out[13..21].copy_from_slice(&seq.to_le_bytes());
    out[21] = facing as u8;
    out[22..30].copy_from_slice(&acked_mute_gen.to_le_bytes());
    out
}

pub(crate) fn parse_camera_grant(
    track: CameraTrack,
    bytes: &[u8],
) -> Option<(u64, CameraFacing, u64)> {
    if bytes.len() != CAMERA_GRANT_LEN || bytes[..4] != TAG_UCQ1 {
        return None;
    }
    if bytes[4] != track.codec as u8 {
        return None;
    }
    let gen_bytes: [u8; 8] = bytes[5..13].try_into().ok()?;
    if u64::from_le_bytes(gen_bytes) != track.generation.get() {
        return None;
    }
    let seq_bytes: [u8; 8] = bytes[13..21].try_into().ok()?;
    let facing = CameraFacing::from_u8(bytes[21])?;
    let ack_bytes: [u8; 8] = bytes[22..30].try_into().ok()?;
    Some((
        u64::from_le_bytes(seq_bytes),
        facing,
        u64::from_le_bytes(ack_bytes),
    ))
}

pub(crate) fn camera_rearm_message(track: CameraTrack) -> [u8; CAMERA_CONTROL_LEN] {
    camera_hint(track, TAG_CAMR)
}

/// 21-byte viewer-to-host flip request datagram (`CAMF`):
/// `b"CAMF" | facing_u8 | generation_u64_le | seq_u64_le`.
pub(crate) fn camera_flip_request_message(
    track: CameraTrack,
    facing: CameraFacing,
    seq: u64,
) -> [u8; CAMERA_CONTROL_SEQ_LEN] {
    let mut out = [0u8; CAMERA_CONTROL_SEQ_LEN];
    out[..4].copy_from_slice(&TAG_CAMF);
    out[4] = facing as u8;
    out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
    out[13..21].copy_from_slice(&seq.to_le_bytes());
    out
}

pub(crate) fn parse_camera_flip_request(
    track: CameraTrack,
    bytes: &[u8],
) -> Option<(CameraFacing, u64)> {
    if bytes.len() != CAMERA_CONTROL_SEQ_LEN || bytes[..4] != TAG_CAMF {
        return None;
    }
    let facing = CameraFacing::from_u8(bytes[4])?;
    let gen_bytes: [u8; 8] = bytes[5..13].try_into().ok()?;
    if u64::from_le_bytes(gen_bytes) != track.generation.get() {
        return None;
    }
    let seq_bytes: [u8; 8] = bytes[13..21].try_into().ok()?;
    Some((facing, u64::from_le_bytes(seq_bytes)))
}

#[must_use]
pub(crate) fn is_host_camera_control_datagram(dgram: &[u8]) -> bool {
    (dgram.len() == CAMERA_GRANT_LEN && dgram[0..4] == TAG_UCQ1)
        || (dgram.len() == CAMERA_CONTROL_SEQ_LEN
            && matches!(&dgram[0..4], b"UCP1" | b"UCF1" | b"UCM1" | b"CAMF"))
        || (dgram.len() == CAMERA_CONTROL_LEN
            && matches!(&dgram[0..4], b"UCX1" | b"UCW1" | b"UCE1" | b"CAMR"))
}

#[must_use]
pub(crate) fn is_viewer_camera_control_datagram(dgram: &[u8]) -> bool {
    (dgram.len() == CAMERA_GRANT_LEN && dgram[0..4] == TAG_UCQ1)
        || (dgram.len() == CAMERA_CONTROL_SEQ_LEN
            && matches!(&dgram[0..4], b"UCP1" | b"UCF1" | b"CAMK"))
        || (dgram.len() == CAMERA_CONTROL_LEN && dgram[0..4] == TAG_UCX1)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum CameraState {
    Off = 0,
    Waiting = 1,
    Receiving = 2,
    Paused = 3,
    Stopped = 4,
    AwaitingViewer = 5,
    TimedOut = 6,
    Unavailable = 7,
    OutputFailed = 8,
    CaptureFailed = 9,
    Interrupted = 10,
}

#[derive(Clone)]
pub struct CameraIndicator(Arc<AtomicU8>);

impl CameraIndicator {
    pub(crate) fn new(state: CameraState) -> Self {
        Self(Arc::new(AtomicU8::new(state as u8)))
    }

    fn set(&self, value: CameraState) {
        self.0.store(value as u8, Ordering::Release);
    }

    #[must_use]
    pub fn get(&self) -> CameraState {
        match self.0.load(Ordering::Acquire) {
            0 => CameraState::Off,
            1 => CameraState::Waiting,
            2 => CameraState::Receiving,
            3 => CameraState::Paused,
            5 => CameraState::AwaitingViewer,
            6 => CameraState::TimedOut,
            7 => CameraState::Unavailable,
            8 => CameraState::OutputFailed,
            9 => CameraState::CaptureFailed,
            10 => CameraState::Interrupted,
            _ => CameraState::Stopped,
        }
    }
}

const CMD_ENABLE: u8 = 1;
const CMD_DISABLE: u8 = 2;
const CMD_CANCEL: u8 = 3;
const CMD_FLIP_FRONT: u8 = 4;
const CMD_FLIP_REAR: u8 = 5;
const CMD_FLIP_TOGGLE: u8 = 6;
const MAX_PENDING_COMMANDS: usize = 64;

/// Thread-safe FIFO control handle allowing UI/seat code to enable, pause, flip,
/// or stop uplink camera streaming while [`CameraSink`] is owned by `ctrl_task`.
#[derive(Clone)]
pub struct CameraControlHandle {
    status: CameraIndicator,
    facing: Arc<AtomicU8>,
    commands: Arc<Mutex<VecDeque<u8>>>,
}

impl CameraControlHandle {
    fn new(status: CameraIndicator, facing: Arc<AtomicU8>) -> Self {
        Self {
            status,
            facing,
            commands: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    #[must_use]
    pub fn state(&self) -> CameraState {
        self.status.get()
    }

    #[must_use]
    pub fn facing(&self) -> CameraFacing {
        CameraFacing::from_u8(self.facing.load(Ordering::Acquire)).unwrap_or(CameraFacing::Front)
    }

    fn enqueue(&self, cmd: u8) {
        let mut q = self.commands.lock().unwrap_or_else(PoisonError::into_inner);
        if q.back() == Some(&cmd) && cmd != CMD_FLIP_TOGGLE {
            return;
        }
        if q.len() >= MAX_PENDING_COMMANDS {
            let had_cancel = q.contains(&CMD_CANCEL);
            let had_disable = q.contains(&CMD_DISABLE);
            q.clear();
            if had_cancel {
                q.push_back(CMD_CANCEL);
            } else if had_disable {
                q.push_back(CMD_DISABLE);
            }
        }
        q.push_back(cmd);
    }

    pub fn set_camera_enabled(&self, enabled: bool) {
        self.enqueue(if enabled { CMD_ENABLE } else { CMD_DISABLE });
    }

    pub fn set_facing(&self, facing: CameraFacing) {
        self.enqueue(match facing {
            CameraFacing::Front => CMD_FLIP_FRONT,
            CameraFacing::Rear => CMD_FLIP_REAR,
        });
    }

    pub fn flip_camera(&self) {
        self.enqueue(CMD_FLIP_TOGGLE);
    }

    pub fn cancel_camera_request(&self) {
        self.enqueue(CMD_CANCEL);
    }

    fn drain_commands(&self) -> Vec<u8> {
        let mut q = self.commands.lock().unwrap_or_else(PoisonError::into_inner);
        q.drain(..).collect()
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraStats {
    pub sent: u64,
    pub bytes: u64,
    pub expired: u64,
    pub overflow: u64,
    pub rejected: u64,
}

struct QueuedCameraFrame {
    captured: Instant,
    atomic_frame: bool,
    datagrams: VecDeque<Bytes>,
}

const LEGACY_DATAGRAM_CAPACITY: usize = 32;

#[derive(Default)]
struct SourceState {
    until: Option<Instant>,
    active_since: Option<Instant>,
    queue: VecDeque<QueuedCameraFrame>,
    queued_datagrams: usize,
    queued_atomic_frames: usize,
    revoked: bool,
    send_stop: bool,
    local_gen: u64,
    local_mute_gen: u64,
    unacked_mute_gen: Option<u64>,
    control_seq: u64,
    paused_seq: Option<u64>,
    last_flip_seq: Option<u64>,
    send_pause_ack_seq: Option<u64>,
    send_flip_ack: Option<(u64, CameraFacing)>,
    facing: CameraFacing,
    awaiting_consent: bool,
    pending_hint: bool,
    locally_muted: bool,
    send_local_mute_hint: bool,
    rearm_retries_left: u8,
    rearm_next_at: Option<Instant>,
    flip_request_seq: u64,
    /// Active viewer-initiated `CAMF` request: `(facing, req_seq, retries_left, next_send_at)`.
    pending_flip_request: Option<(CameraFacing, u64, u8, Option<Instant>)>,
    /// Latched when all `CAMF` retries expired without host confirmation (e.g. older host).
    flip_timed_out: bool,
    keyframe_requested: bool,
    last_pli_seq: u64,
    failed: bool,
    stats: CameraStats,
}

impl SourceState {
    fn arm_rearm(&mut self) {
        self.rearm_retries_left = REARM_MAX_RETRIES;
        self.rearm_next_at = None;
    }

    fn clear_rearm(&mut self) {
        self.rearm_retries_left = 0;
        self.rearm_next_at = None;
    }

    fn clear_queue(&mut self) {
        self.queue.clear();
        self.queued_datagrams = 0;
        self.queued_atomic_frames = 0;
    }

    fn pop_oldest_frame(&mut self) -> Option<QueuedCameraFrame> {
        let frame = self.queue.pop_front()?;
        self.queued_datagrams = self.queued_datagrams.saturating_sub(frame.datagrams.len());
        if frame.atomic_frame {
            self.queued_atomic_frames = self.queued_atomic_frames.saturating_sub(1);
        }
        Some(frame)
    }

    fn pause_at(&mut self, seq: u64) {
        self.until = None;
        self.active_since = None;
        self.clear_queue();
        self.pending_hint = false;
        self.send_local_mute_hint = false;
        self.clear_rearm();
        self.pending_flip_request = None;
        self.flip_timed_out = false;
        self.send_flip_ack = None;
        self.control_seq = self.control_seq.max(seq);
        self.paused_seq = Some(seq);
        self.send_pause_ack_seq = Some(seq);
    }

    fn revoke(&mut self) {
        self.revoked = true;
        self.active_since = None;
        self.clear_queue();
        self.pending_hint = false;
        self.send_local_mute_hint = false;
        self.clear_rearm();
        self.pending_flip_request = None;
        self.flip_timed_out = false;
        self.send_pause_ack_seq = None;
        self.send_flip_ack = None;
        self.send_stop |= self.until.take().is_some();
    }
}

struct SourceShared {
    track: CameraTrack,
    state: Mutex<SourceState>,
    control_ready: Notify,
    media_ready: Notify,
    control_pending: AtomicBool,
    media_pending: AtomicBool,
    vo_active: AtomicBool,
}

impl SourceShared {
    fn wake_control(&self) {
        self.control_pending.store(true, Ordering::Release);
        self.control_ready.notify_one();
    }

    fn wake_media(&self) {
        self.media_pending.store(true, Ordering::Release);
        self.media_ready.notify_one();
    }

    fn wake_all(&self) {
        self.wake_control();
        self.wake_media();
    }

    fn revoke(&self) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !s.revoked {
            s.revoke();
            self.wake_all();
        }
    }

    fn handle_control(&self, bytes: &[u8], now: Instant, both_direct: bool) -> bool {
        if bytes == camera_stop_message(self.track) {
            self.revoke();
            return true;
        }
        if let Some(pli_seq) = parse_camera_sequenced(self.track, TAG_CAMK, bytes) {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if both_direct
                && !s.revoked
                && s.until.is_some_and(|end| now < end)
                && pli_seq > s.last_pli_seq
            {
                s.last_pli_seq = pli_seq;
                s.keyframe_requested = true;
            }
            return true;
        }
        if let Some(seq) = parse_camera_sequenced(self.track, TAG_UCP1, bytes) {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if !both_direct || s.until.is_some_and(|end| now >= end) {
                s.revoke();
                self.wake_all();
            } else if !s.revoked && seq >= s.control_seq {
                s.pause_at(seq);
                self.wake_all();
            }
            return true;
        }
        if let Some((facing, seq)) = parse_camera_flip(self.track, bytes) {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if !both_direct || s.until.is_some_and(|end| now >= end) {
                s.revoke();
                self.wake_all();
                return true;
            }
            if s.revoked {
                s.send_stop = true;
                self.wake_all();
                return false;
            }
            if s.paused_seq.is_some_and(|p| seq <= p) || seq < s.control_seq {
                return true;
            }
            // Duplicate UCF1 retry for an already-applied flip epoch (including when UCQ1 arrived
            // ahead of UCF1): re-ack without clearing newly captured frames from the flipped epoch.
            if (s.last_flip_seq == Some(seq) || s.control_seq == seq) && s.facing == facing {
                s.last_flip_seq = Some(seq);
                s.send_flip_ack = Some((seq, facing));
                self.wake_control();
                return true;
            }
            // Switch facing and start a new epoch WITHOUT revoking viewer consent.
            s.control_seq = seq;
            s.last_flip_seq = Some(seq);
            s.paused_seq = None;
            s.send_pause_ack_seq = None;
            s.clear_rearm();
            s.facing = facing;
            if s.pending_flip_request
                .is_some_and(|(req_facing, _, _, _)| req_facing == facing)
            {
                s.pending_flip_request = None;
                s.flip_timed_out = false;
            }
            s.clear_queue();
            if s.awaiting_consent {
                s.pending_hint = true;
                self.wake_control();
            } else {
                s.active_since = Some(now);
                s.until = Some(now + LEASE);
                s.send_flip_ack = Some((seq, facing));
                if s.locally_muted || s.unacked_mute_gen.is_some() {
                    s.send_local_mute_hint = true;
                }
                self.wake_control();
            }
            return true;
        }
        let Some((seq, desired_facing, acked_mute_gen)) = parse_camera_grant(self.track, bytes)
        else {
            return false;
        };
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !both_direct || s.until.is_some_and(|end| now >= end) {
            s.revoke();
        }
        if s.revoked {
            s.send_stop = true;
            self.wake_all();
            false
        } else if s.paused_seq.is_some_and(|p| seq <= p) || seq < s.control_seq {
            true
        } else if s.awaiting_consent {
            s.control_seq = seq;
            s.facing = desired_facing;
            s.paused_seq = None;
            s.send_pause_ack_seq = None;
            s.clear_rearm();
            s.pending_hint = true;
            self.wake_control();
            true
        } else {
            let starting_epoch =
                s.until.is_none() || seq != s.control_seq || desired_facing != s.facing;
            s.control_seq = seq;
            s.facing = desired_facing;
            s.paused_seq = None;
            s.send_pause_ack_seq = None;
            s.clear_rearm();
            if s.pending_flip_request
                .is_some_and(|(req_facing, _, _, _)| req_facing == desired_facing)
            {
                s.pending_flip_request = None;
                s.flip_timed_out = false;
            }
            s.until = Some(now + LEASE);
            if starting_epoch {
                s.active_since = Some(now);
                s.clear_queue();
            }
            if let Some(pending_mute_gen) = s.unacked_mute_gen {
                if acked_mute_gen >= pending_mute_gen {
                    s.unacked_mute_gen = None;
                    s.send_local_mute_hint = false;
                    // Advance active_since on ack so pre-mute / pre-ack callbacks cannot submit.
                    s.active_since = Some(now);
                    s.clear_queue();
                } else {
                    s.send_local_mute_hint = true;
                    self.wake_control();
                }
            }
            if s.locally_muted {
                s.send_local_mute_hint = true;
                self.wake_control();
            }
            true
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveCameraSession {
    pub local_gen: u64,
    pub control_seq: u64,
    pub wire_epoch: u64,
    pub facing: CameraFacing,
    pub active_since: Option<Instant>,
}

/// Viewer-side producer for one explicitly authorised uplink camera track.
/// Dropping it revokes the grant.
pub struct CameraSource(Arc<SourceShared>);

/// Non-cloneable grant half consumed by one pinned viewer session.
pub struct CameraGrant(Arc<SourceShared>);

/// Internal drain handle owned by the viewer's dedicated `cam_tx_task`.
#[derive(Clone)]
pub(crate) struct CameraDrainer(Arc<SourceShared>);

impl CameraDrainer {
    pub(crate) async fn ready(&self) {
        tokio::select! {
            () = self.0.control_ready.notified() => {}
            () = self.0.media_ready.notified() => {}
        }
    }

    pub(crate) fn wake(&self) {
        self.0.wake_all();
    }

    pub(crate) fn mark_vo_active(&self) {
        self.0.vo_active.store(true, Ordering::Release);
    }

    pub(crate) fn revoke(&self) {
        self.0.revoke();
    }

    pub(crate) fn request_facing(&self, facing: CameraFacing) -> bool {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.revoked {
            return false;
        }
        s.flip_request_seq = s.flip_request_seq.saturating_add(1);
        s.pending_flip_request = Some((facing, s.flip_request_seq, FLIP_MAX_RETRIES, None));
        s.flip_timed_out = false;
        self.0.wake_control();
        true
    }

    pub(crate) fn next_retry_deadline(&self) -> Option<Instant> {
        let s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.revoked {
            return None;
        }
        let rearm = (!s.locally_muted
            && !s.awaiting_consent
            && s.until.is_none()
            && s.rearm_retries_left > 0)
            .then_some(s.rearm_next_at)
            .flatten();
        let flip = s
            .pending_flip_request
            .and_then(|(_, _, _, next_at)| next_at);
        match (rearm, flip) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub(crate) fn drain_paired(
        &self,
        vo_session: &impl TransportSession,
        vi_session: &impl TransportSession,
    ) {
        self.drain_paired_at(vo_session, vi_session, Instant::now());
    }

    pub(crate) fn drain_paired_at(
        &self,
        vo_session: &impl TransportSession,
        vi_session: &impl TransportSession,
        now: Instant,
    ) {
        drain_shared_at(&self.0, vo_session, vi_session, now);
    }
}

impl CameraSource {
    #[must_use]
    pub fn track(&self) -> CameraTrack {
        self.0.track
    }

    /// Create an already-authorised uplink camera source.
    #[must_use]
    pub fn grant(track: CameraTrack) -> (Self, CameraGrant) {
        let shared = Arc::new(SourceShared {
            track,
            state: Mutex::default(),
            control_ready: Notify::new(),
            media_ready: Notify::new(),
            control_pending: AtomicBool::new(false),
            media_pending: AtomicBool::new(false),
            vo_active: AtomicBool::new(false),
        });
        (Self(shared.clone()), CameraGrant(shared))
    }

    /// Create a dormant uplink camera source awaiting explicit viewer consent.
    #[must_use]
    pub fn pending(track: CameraTrack) -> (Self, CameraGrant) {
        let (source, grant) = Self::grant(track);
        source
            .0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .awaiting_consent = true;
        (source, grant)
    }

    /// One-way consent transition. A revoked or previously approved grant cannot rearm.
    pub fn authorise(&self) -> bool {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.revoked || !s.awaiting_consent {
            return false;
        }
        s.awaiting_consent = false;
        s.pending_hint = false;
        if s.until.is_none() {
            s.arm_rearm();
            self.0.wake_control();
        }
        true
    }

    /// Explicitly request that an authorized host re-arm an expired/idle camera offer (`CAMR`).
    /// No-op when revoked or while an active host lease is already present.
    pub fn request_rearm(&self) -> bool {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.revoked || s.until.is_some_and(|end| Instant::now() < end) {
            return false;
        }
        s.arm_rearm();
        self.0.wake_control();
        true
    }

    /// Queue a viewer-to-host camera facing request (`CAMF`) without prematurely mutating
    /// `self.facing()`; frame emission remains gated until the host advances epoch and sends
    /// `UCQ1`/`UCF1` with the requested lens. Retries every 250 ms (bounded to 8 attempts / 2 s).
    pub fn request_facing(&self, facing: CameraFacing) -> bool {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.revoked {
            return false;
        }
        s.flip_request_seq = s.flip_request_seq.saturating_add(1);
        s.pending_flip_request = Some((facing, s.flip_request_seq, FLIP_MAX_RETRIES, None));
        s.flip_timed_out = false;
        self.0.wake_control();
        true
    }

    /// Consume a latched `CAMF` flip-timeout signal emitted when all retries expire without
    /// the host adopting the requested lens (for example an older host pre-`CAMF`).
    pub fn take_flip_timeout(&self) -> bool {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut s.flip_timed_out)
    }

    /// Whether a viewer-initiated `CAMF` facing flip request is still awaiting host confirmation.
    #[must_use]
    pub fn has_pending_flip_request(&self) -> bool {
        self.0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending_flip_request
            .is_some()
    }

    /// Consume a pending host `CAMK` PLI keyframe request so the next uplink frame forces IDR.
    pub fn take_keyframe_request(&self) -> bool {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut s.keyframe_requested)
    }

    #[must_use]
    pub fn awaiting_consent(&self) -> bool {
        self.0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .awaiting_consent
    }

    #[must_use]
    pub fn facing(&self) -> CameraFacing {
        self.0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .facing
    }

    #[must_use]
    pub fn revoked(&self) -> bool {
        let s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.revoked || s.until.is_some_and(|end| Instant::now() >= end)
    }

    #[must_use]
    pub fn requested(&self) -> bool {
        self.0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .until
            .is_some_and(|end| Instant::now() < end)
    }

    /// Synchronously advance local mute generation and clear queued frames.
    pub fn bump_local_gen_and_clear(&self) -> u64 {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.local_gen = s.local_gen.wrapping_add(1);
        s.clear_queue();
        s.local_gen
    }

    /// Synchronously clear all queued outgoing camera frames (for example on local camera flip).
    pub fn clear_queued_frames(&self) {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.clear_queue();
    }

    /// Number of queued outgoing camera frames awaiting transport drain.
    #[must_use]
    pub fn queued_frame_count(&self) -> usize {
        self.0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .queue
            .len()
    }

    /// Mark the viewer camera locally off/muted (privacy mute), advancing `local_gen`,
    /// clearing queued frames atomically, latching `unacked_mute_gen`, and sending `UCM1`
    /// until acknowledged by the host.
    pub fn set_locally_muted(&self, muted: bool) -> u64 {
        self.set_locally_muted_at(muted, Instant::now())
    }

    /// Timestamp-explicit variant of [`Self::set_locally_muted`] advancing `active_since = now`.
    pub fn set_locally_muted_at(&self, muted: bool, now: Instant) -> u64 {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.local_gen = s.local_gen.wrapping_add(1);
        s.clear_queue();
        s.active_since = Some(now);
        s.locally_muted = muted;
        if muted {
            s.clear_rearm();
            s.local_mute_gen = s.local_mute_gen.wrapping_add(1);
            s.unacked_mute_gen = Some(s.local_mute_gen);
            if !s.revoked && s.until.is_some() {
                s.send_local_mute_hint = true;
                self.0.wake_control();
            }
        } else if !muted && !s.revoked {
            if s.unacked_mute_gen.is_some() && s.until.is_some() {
                // Do NOT clear `unacked_mute_gen` on unmute; keep sending UCM1 until host acks it.
                s.send_local_mute_hint = true;
                self.0.wake_control();
            } else if s.until.is_none() {
                s.arm_rearm();
                self.0.wake_control();
            }
        }
        s.local_gen
    }

    /// Return `Some((local_gen, control_seq, facing))` only when active, unrevoked,
    /// not locally muted, with no unacknowledged local mute fence, and within an unexpired lease.
    #[must_use]
    pub fn active_session_epoch(&self) -> Option<(u64, u64, CameraFacing)> {
        let s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        (!s.revoked
            && !s.locally_muted
            && s.unacked_mute_gen.is_none()
            && s.until.is_some_and(|end| Instant::now() < end))
        .then_some((s.local_gen, s.control_seq, s.facing))
    }

    /// Return the active wire `epoch_gen` stamped onto outgoing `CVCF`/`CVSL` frames.
    #[must_use]
    pub fn active_wire_epoch(&self) -> Option<u64> {
        let s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        (!s.revoked
            && !s.locally_muted
            && s.unacked_mute_gen.is_none()
            && s.until.is_some_and(|end| Instant::now() < end))
        .then(|| epoch_generation(self.0.track.generation, s.control_seq).get())
    }

    /// Return the full active camera session state atomically under the source mutex.
    #[must_use]
    pub fn active_session_state(&self) -> Option<ActiveCameraSession> {
        let s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        (!s.revoked
            && !s.locally_muted
            && s.unacked_mute_gen.is_none()
            && s.until.is_some_and(|end| Instant::now() < end))
        .then(|| ActiveCameraSession {
            local_gen: s.local_gen,
            control_seq: s.control_seq,
            wire_epoch: epoch_generation(self.0.track.generation, s.control_seq).get(),
            facing: s.facing,
            active_since: s.active_since,
        })
    }

    pub fn capture_failed(&self) {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !s.revoked {
            s.failed = true;
            s.revoke();
            self.0.wake_all();
        }
    }

    pub fn capture_failed_for_epoch(
        &self,
        expected_local_gen: u64,
        expected_control_seq: u64,
    ) -> bool {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.revoked || s.local_gen != expected_local_gen || s.control_seq != expected_control_seq {
            return false;
        }
        s.failed = true;
        s.revoke();
        self.0.wake_all();
        true
    }

    /// Submit a `CVCF` config frame stamped with the active epoch generation.
    pub fn submit_config(&self, cfg: &CameraConfigFrame, captured: Instant) -> bool {
        let Ok(bytes) = cfg.encode() else {
            self.0
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .stats
                .rejected += 1;
            return false;
        };
        self.submit_frame_inner(vec![bytes], captured, None, false)
    }

    /// Submit a `CVSL` slice datagram stamped with the active epoch generation.
    pub fn submit_slice(&self, slice: Vec<u8>, captured: Instant) -> bool {
        self.submit_frame_inner(vec![slice], captured, None, false)
    }

    /// Submit a `CVSL` slice or `CVCF` config datagram only if `(local_gen, control_seq)`
    /// still matches under the source mutex.
    pub fn submit_media_for_epoch(
        &self,
        bytes: Vec<u8>,
        captured: Instant,
        expected_local_gen: u64,
        expected_control_seq: u64,
    ) -> bool {
        self.submit_frame_inner(
            vec![bytes],
            captured,
            Some((expected_local_gen, expected_control_seq)),
            false,
        )
    }

    /// Atomically admit a complete camera frame (optional `CVCF` + all `CVSL` slices).
    /// Evicts oldest whole frames when queue limits are reached — never splits a frame or
    /// evicts part of the newly admitted frame.
    pub fn submit_frame_atomic(&self, datagrams: Vec<Vec<u8>>, captured: Instant) -> bool {
        self.submit_frame_inner(datagrams, captured, None, true)
    }

    /// Atomically admit a complete camera frame only if `(local_gen, control_seq)` still
    /// matches under the source mutex.
    pub fn submit_frame_atomic_for_epoch(
        &self,
        datagrams: Vec<Vec<u8>>,
        captured: Instant,
        expected_local_gen: u64,
        expected_control_seq: u64,
    ) -> bool {
        self.submit_frame_inner(
            datagrams,
            captured,
            Some((expected_local_gen, expected_control_seq)),
            true,
        )
    }

    fn submit_frame_inner(
        &self,
        datagrams: Vec<Vec<u8>>,
        captured: Instant,
        expected_epoch: Option<(u64, u64)>,
        atomic_frame: bool,
    ) -> bool {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if let Some((expected_local_gen, expected_control_seq)) = expected_epoch
            && (s.revoked
                || s.local_gen != expected_local_gen
                || s.control_seq != expected_control_seq)
        {
            s.stats.rejected += 1;
            return false;
        }
        if datagrams.is_empty() || datagrams.len() > MAX_QUEUED_DATAGRAMS {
            s.stats.rejected += 1;
            return false;
        }
        if s.revoked
            || s.locally_muted
            || s.unacked_mute_gen.is_some()
            || s.until.is_none_or(|end| now >= end)
            || captured > now
            || s.active_since.is_some_and(|start| captured < start)
        {
            s.stats.rejected += 1;
            return false;
        }
        if now.duration_since(captured) >= MAX_AGE {
            s.stats.expired += 1;
            return false;
        }
        let wire_gen = epoch_generation(self.0.track.generation, s.control_seq).get();
        let mut stamped = VecDeque::with_capacity(datagrams.len());
        for mut bytes in datagrams {
            if !is_camera_media_datagram(&bytes) || bytes.len() < 12 {
                s.stats.rejected += 1;
                return false;
            }
            if camera_media_facing(&bytes) != Some(s.facing) {
                s.stats.rejected += 1;
                return false;
            }
            let _ = stamp_camera_media_epoch(&mut bytes, wire_gen);
            stamped.push_back(bytes.into());
        }
        let count = stamped.len();
        if atomic_frame {
            while s.queued_atomic_frames >= MAX_QUEUED_FRAMES
                || s.queued_datagrams.saturating_add(count) > MAX_QUEUED_DATAGRAMS
            {
                if s.pop_oldest_frame().is_none() {
                    break;
                }
                s.stats.overflow += 1;
            }
            s.queued_atomic_frames = s.queued_atomic_frames.saturating_add(1);
        } else {
            let max_dgrams = if s.queued_atomic_frames > 0 {
                MAX_QUEUED_DATAGRAMS
            } else {
                LEGACY_DATAGRAM_CAPACITY
            };
            while s.queued_datagrams.saturating_add(count) > max_dgrams {
                if s.pop_oldest_frame().is_none() {
                    break;
                }
                s.stats.overflow += 1;
            }
        }
        s.queued_datagrams = s.queued_datagrams.saturating_add(count);
        s.queue.push_back(QueuedCameraFrame {
            captured,
            atomic_frame,
            datagrams: stamped,
        });
        self.0.wake_media();
        true
    }

    #[must_use]
    pub fn stats(&self) -> CameraStats {
        self.0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stats
    }

    pub fn revoke(&self) {
        self.0.revoke();
    }
}

impl Drop for CameraSource {
    fn drop(&mut self) {
        self.revoke();
    }
}

impl Drop for CameraGrant {
    fn drop(&mut self) {
        self.0.revoke();
    }
}

impl CameraGrant {
    #[must_use]
    pub fn track(&self) -> CameraTrack {
        self.0.track
    }

    /// Apply one incoming host camera control datagram (`UCQ1`, `UCP1`, `UCF1`, `UCX1`) to this
    /// grant's state machine.
    pub fn handle_control(&self, bytes: &[u8], now: Instant, both_direct: bool) -> bool {
        self.0.handle_control(bytes, now, both_direct)
    }

    /// Evaluate the pending `CAMF` retry timer at `now`, returning `Some((facing, req_seq))`
    /// when a retry is due and latching `flip_timed_out` once all 8 retries expire without
    /// host confirmation.
    pub fn step_flip_retry_at(&self, now: Instant) -> Option<(CameraFacing, u64)> {
        let mut s = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (req_facing, req_seq, retries_left, next_at) = s.pending_flip_request?;
        if s.until.is_some() && s.facing == req_facing {
            s.pending_flip_request = None;
            s.flip_timed_out = false;
            return None;
        }
        if retries_left == 0 {
            if next_at.is_none_or(|t| now >= t) {
                s.pending_flip_request = None;
                s.flip_timed_out = true;
            }
            return None;
        }
        if next_at.is_none_or(|t| now >= t) {
            s.pending_flip_request = Some((
                req_facing,
                req_seq,
                retries_left - 1,
                Some(now + FLIP_RETRY_INTERVAL),
            ));
            return Some((req_facing, req_seq));
        }
        None
    }

    pub(crate) fn reader_paired(
        &self,
        both_direct: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> impl Fn(&[u8]) -> bool + Send + 'static + use<> {
        let shared = self.0.clone();
        move |d| shared.handle_control(d, Instant::now(), both_direct())
    }

    pub(crate) fn drainer(&self) -> CameraDrainer {
        CameraDrainer(self.0.clone())
    }

    pub(crate) fn revoke(&self) {
        self.0.revoke();
    }
}

fn drain_shared_at(
    shared: &SourceShared,
    vo_session: &impl TransportSession,
    vi_session: &impl TransportSession,
    now: Instant,
) {
    let do_ctrl = shared.control_pending.swap(false, Ordering::AcqRel);
    let do_media = shared.media_pending.swap(false, Ordering::AcqRel);
    let mut s = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    let retry_due = !s.revoked
        && ((s.rearm_retries_left > 0
            && !s.locally_muted
            && !s.awaiting_consent
            && s.until.is_none()
            && s.rearm_next_at.is_none_or(|t| now >= t))
            || s.pending_flip_request
                .is_some_and(|(_, _, _, next_at)| next_at.is_none_or(|t| now >= t)));
    if !do_ctrl && !do_media && !retry_due {
        return;
    }
    let legs_ok = !vo_session.is_closed()
        && !vi_session.is_closed()
        && camera_direct_eligible(&vi_session.network_path(), &vo_session.network_path());
    if !legs_ok {
        s.revoke();
        s.send_stop = false;
        s.send_pause_ack_seq = None;
        s.send_flip_ack = None;
        s.send_local_mute_hint = false;
        s.pending_hint = false;
        s.clear_queue();
        return;
    }
    if s.until.is_some_and(|end| now >= end) {
        s.revoke();
    }
    if s.revoked || s.locally_muted || s.until.is_some() {
        s.clear_rearm();
    }
    if let Some((req_facing, _, retries_left, next_at)) = s.pending_flip_request {
        if s.until.is_some() && s.facing == req_facing {
            s.pending_flip_request = None;
            s.flip_timed_out = false;
        } else if retries_left == 0 && next_at.is_none_or(|t| now >= t) {
            s.pending_flip_request = None;
            s.flip_timed_out = true;
        }
    }
    let notice: Option<Bytes> = if std::mem::take(&mut s.send_stop) {
        Some(Bytes::copy_from_slice(&if s.failed {
            camera_hint(shared.track, TAG_UCE1)
        } else {
            camera_stop_message(shared.track)
        }))
    } else if let Some(ack_seq) = s.send_pause_ack_seq.take() {
        Some(Bytes::copy_from_slice(&camera_sequenced(
            shared.track,
            TAG_UCP1,
            ack_seq,
        )))
    } else if let Some((flip_seq, facing)) = s.send_flip_ack.take() {
        Some(Bytes::copy_from_slice(&camera_flip_message(
            shared.track,
            facing,
            flip_seq,
        )))
    } else if std::mem::take(&mut s.send_local_mute_hint) {
        let mute_gen = s.unacked_mute_gen.unwrap_or(s.local_mute_gen);
        Some(Bytes::copy_from_slice(&camera_sequenced(
            shared.track,
            TAG_UCM1,
            mute_gen,
        )))
    } else if let Some((facing, req_seq, retries_left, next_at)) = s.pending_flip_request
        && retries_left > 0
        && next_at.is_none_or(|t| now >= t)
    {
        s.pending_flip_request = Some((
            facing,
            req_seq,
            retries_left - 1,
            Some(now + FLIP_RETRY_INTERVAL),
        ));
        Some(Bytes::copy_from_slice(&camera_flip_request_message(
            shared.track,
            facing,
            req_seq,
        )))
    } else if s.rearm_retries_left > 0
        && !s.locally_muted
        && !s.awaiting_consent
        && s.until.is_none()
        && s.rearm_next_at.is_none_or(|t| now >= t)
    {
        s.rearm_retries_left -= 1;
        s.rearm_next_at = (s.rearm_retries_left > 0).then_some(now + REARM_RETRY_INTERVAL);
        Some(Bytes::copy_from_slice(&camera_rearm_message(shared.track)))
    } else if std::mem::take(&mut s.pending_hint) {
        Some(Bytes::copy_from_slice(&camera_hint(shared.track, TAG_UCW1)))
    } else {
        None
    };
    if let Some(msg) = notice
        && !vo_session.is_closed()
        && vo_session.datagram_send_buffer_space() >= msg.len()
        && vo_session
            .max_datagram_size()
            .is_some_and(|mtu| msg.len() <= mtu)
    {
        let _ = vo_session.send_raw_datagram(msg);
    }

    if s.locally_muted || s.unacked_mute_gen.is_some() {
        s.clear_queue();
        return;
    }

    while let Some(at) = s.queue.front().map(|front| front.captured) {
        let now = Instant::now();
        let still_direct = !vo_session.is_closed()
            && !vi_session.is_closed()
            && camera_direct_eligible(&vi_session.network_path(), &vo_session.network_path());
        if !still_direct {
            s.revoke();
            s.send_stop = false;
            break;
        }
        if s.revoked || s.until.is_none_or(|end| now >= end) {
            s.revoke();
            if std::mem::take(&mut s.send_stop) {
                let stop_msg = if s.failed {
                    camera_hint(shared.track, TAG_UCE1)
                } else {
                    camera_stop_message(shared.track)
                };
                if !vo_session.is_closed()
                    && vo_session.datagram_send_buffer_space() >= stop_msg.len()
                    && vo_session
                        .max_datagram_size()
                        .is_some_and(|mtu| stop_msg.len() <= mtu)
                {
                    let _ = vo_session.send_raw_datagram(Bytes::copy_from_slice(&stop_msg));
                }
            }
            break;
        }
        if now.saturating_duration_since(at) >= MAX_AGE {
            let expired = s.pop_oldest_frame().map_or(0, |f| f.datagrams.len() as u64);
            s.stats.expired += expired;
            continue;
        }
        let Some((bytes, empty_after)) = s.queue.front_mut().and_then(|front| {
            let b = front.datagrams.pop_front()?;
            Some((b, front.datagrams.is_empty()))
        }) else {
            let _ = s.pop_oldest_frame();
            continue;
        };
        s.queued_datagrams = s.queued_datagrams.saturating_sub(1);
        if empty_after {
            let _ = s.pop_oldest_frame();
        }
        let len = bytes.len();
        if vi_session.max_datagram_size().is_some_and(|mtu| len <= mtu)
            && vi_session.datagram_send_buffer_space() >= len
            && vi_session.send_raw_datagram(bytes).is_ok()
        {
            s.stats.sent += 1;
            s.stats.bytes += len as u64;
        } else {
            s.stats.rejected += 1;
        }
    }
}

/// Host-side receiver of decoded/framed uplink camera datagrams (e.g. PipeWire virtual camera).
pub trait CameraReceiver: Send + Sync + 'static {
    fn failed(&self) -> bool {
        false
    }
    fn ready_for_stream(&self) -> bool {
        true
    }
    fn ensure_warm(&self) {}
    /// Advance the active epoch generation; receiver must clear partial frames and reject old epochs.
    fn set_epoch(&self, _epoch_gen: u64) {}
    /// Feed one raw `CVCF` config or `CVSL` slice datagram for the active epoch.
    fn media(&self, bytes: &[u8]);
    /// Feed one raw `CVCF` config or `CVSL` slice datagram with the monotonic ingress
    /// timestamp captured before `SinkShared` lock acquisition.
    fn media_at(&self, bytes: &[u8], _rx_us: u64) {
        self.media(bytes);
    }
    /// Consume a latched slice-loss / frame-ID-gap signal so the host can emit a `CAMK` PLI.
    fn take_keyframe_request(&self) -> bool {
        false
    }
    fn mute(&self, muted: bool);
    fn stop(&self);
}

struct SinkShared {
    track: CameraTrack,
    receiver: Arc<dyn CameraReceiver>,
    last: Option<Instant>,
    warming_since: Option<Instant>,
    waiting_since: Option<Instant>,
    last_hint: Option<Instant>,
    peer_ucam: bool,
    stopped: bool,
    host_disabled: bool,
    muted: bool,
    viewer_locally_muted: bool,
    last_viewer_mute_gen: u64,
    last_viewer_flip_seq: u64,
    pli_seq: u64,
    last_pli_sent: Option<Instant>,
    pending_pli: bool,
    opted_in: bool,
    request_issued: bool,
    control_seq: u64,
    pause_seq: u64,
    flip_seq: u64,
    requested_facing: CameraFacing,
    send_stop: bool,
    send_pause: bool,
    send_flip: bool,
    pause_until: Option<Instant>,
    flip_until: Option<Instant>,
    status: CameraIndicator,
    facing_atomic: Arc<AtomicU8>,
}

impl SinkShared {
    fn active_epoch(&self) -> u64 {
        epoch_generation(self.track.generation, self.control_seq).get()
    }

    fn has_pending_notice(&self) -> bool {
        self.send_stop || self.send_pause || self.send_flip
    }

    fn finish(&mut self, reason: CameraState) {
        if !self.stopped {
            self.stopped = true;
            self.send_stop |= self.request_issued || self.send_pause || self.send_flip;
            self.send_pause = false;
            self.send_flip = false;
            self.pause_until = None;
            self.flip_until = None;
            self.pending_pli = false;
            self.request_issued = false;
            self.opted_in = false;
            self.warming_since = None;
            self.status.set(reason);
            self.receiver.stop();
        }
    }

    fn cancel(&mut self, state: CameraState) {
        if self.request_issued || self.send_pause || self.send_flip {
            self.control_seq = self.control_seq.saturating_add(1);
            self.pause_seq = self.control_seq;
            self.send_pause = true;
            self.pause_until = None;
            self.send_flip = false;
            self.flip_until = None;
            self.receiver.set_epoch(self.active_epoch());
        }
        self.opted_in = false;
        self.muted = true;
        self.request_issued = false;
        self.pending_pli = false;
        self.warming_since = None;
        self.waiting_since = None;
        self.last_hint = None;
        self.last = None;
        self.status.set(state);
        self.receiver.mute(true);
    }

    fn receive_media(&mut self, bytes: &[u8], now: Instant, rx_us: u64) -> bool {
        if !is_camera_media_datagram(bytes) {
            return false;
        }
        if self.stopped || !self.opted_in || self.muted || !self.request_issued || !self.peer_ucam {
            return true;
        }
        if self.receiver.failed() {
            self.finish(CameraState::OutputFailed);
            return true;
        }
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) >= LEASE)
        {
            self.finish(CameraState::Interrupted);
            return true;
        }
        let expected_epoch = self.active_epoch();
        if read_camera_media_epoch(bytes) != Some(expected_epoch) {
            return true;
        }
        if camera_media_facing(bytes) != Some(self.requested_facing) {
            return true;
        }
        self.last = Some(now);
        self.waiting_since = None;
        self.last_hint = None;
        let was_viewer_muted = std::mem::replace(&mut self.viewer_locally_muted, false);
        if was_viewer_muted {
            self.receiver.mute(false);
        }
        if self.status.get() != CameraState::Receiving {
            self.status.set(CameraState::Receiving);
        }
        self.receiver.media_at(bytes, rx_us);
        true
    }
}

/// Cloneable `VI` media ingress handle sharing epoch/lease state with [`CameraSink`].
#[derive(Clone)]
pub struct CameraMediaIngress(Arc<Mutex<SinkShared>>);

impl CameraMediaIngress {
    /// Validate epoch, directness, and lease on `VI`, forwarding accepted `CVCF`/`CVSL`
    /// datagrams to the host [`CameraReceiver`].
    pub fn receive_on_vi(
        &self,
        bytes: &[u8],
        now: Instant,
        vi_session: &impl TransportSession,
        vo_session: &impl TransportSession,
    ) -> bool {
        let rx_us = plugged_in_media::now_monotonic_us();
        if !is_camera_media_datagram(bytes) {
            return false;
        }
        let mut s = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if vi_session.is_closed()
            || vo_session.is_closed()
            || !camera_direct_eligible(&vi_session.network_path(), &vo_session.network_path())
        {
            s.finish(CameraState::Unavailable);
            s.send_stop = false;
            s.send_pause = false;
            s.send_flip = false;
            s.pause_until = None;
            s.flip_until = None;
            return true;
        }
        s.receive_media(bytes, now, rx_us)
    }
}

/// Independent synchronous revocation handle retained outside `ctrl_task` so pair
/// replacement, shutdown, or grant loss revokes camera capture immediately before
/// awaiting control/input teardown.
#[derive(Clone)]
pub struct CameraRevokeHandle(Arc<Mutex<SinkShared>>);

impl CameraRevokeHandle {
    pub fn finish(&self, reason: CameraState) {
        let mut s = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        s.finish(reason);
    }
}

/// Host-owned uplink camera controller. Opt-in, direct-leg only, and strictly isolated
/// from input deadman and ABR.
pub struct CameraSink {
    shared: Arc<Mutex<SinkShared>>,
    control: CameraControlHandle,
}

impl CameraSink {
    #[must_use]
    pub fn new(track: CameraTrack, receiver: Arc<dyn CameraReceiver>) -> Self {
        let status = CameraIndicator::new(CameraState::Waiting);
        let facing_atomic = Arc::new(AtomicU8::new(CameraFacing::Front as u8));
        let control = CameraControlHandle::new(status.clone(), Arc::clone(&facing_atomic));
        let initial_epoch = epoch_generation(track.generation, 0).get();
        receiver.set_epoch(initial_epoch);
        let shared = Arc::new(Mutex::new(SinkShared {
            track,
            receiver,
            last: None,
            warming_since: None,
            waiting_since: None,
            last_hint: None,
            peer_ucam: false,
            stopped: false,
            host_disabled: false,
            muted: false,
            viewer_locally_muted: false,
            last_viewer_mute_gen: 0,
            opted_in: true,
            request_issued: false,
            control_seq: 0,
            pause_seq: 0,
            flip_seq: 0,
            last_viewer_flip_seq: 0,
            pli_seq: 0,
            last_pli_sent: None,
            pending_pli: false,
            requested_facing: CameraFacing::Front,
            send_stop: false,
            send_pause: false,
            send_flip: false,
            pause_until: None,
            flip_until: None,
            status,
            facing_atomic,
        }));
        Self { shared, control }
    }

    /// Leave the virtual camera and network idle until the host explicitly enables camera uplink.
    #[must_use]
    pub fn wait_for_user(self) -> Self {
        {
            let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            s.opted_in = false;
            s.muted = true;
            s.host_disabled = true;
            s.status.set(CameraState::Off);
        }
        self
    }

    #[must_use]
    pub fn control_handle(&self) -> CameraControlHandle {
        self.control.clone()
    }

    #[must_use]
    pub fn media_ingress(&self) -> CameraMediaIngress {
        CameraMediaIngress(Arc::clone(&self.shared))
    }

    #[must_use]
    pub fn revoke_handle(&self) -> CameraRevokeHandle {
        CameraRevokeHandle(Arc::clone(&self.shared))
    }

    #[must_use]
    pub fn state(&self) -> CameraState {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .status
            .get()
    }

    #[must_use]
    pub fn facing(&self) -> CameraFacing {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .requested_facing
    }

    #[must_use]
    pub fn track(&self) -> CameraTrack {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .track
    }

    pub fn set_peer_ucam(&mut self, supported: bool) {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .peer_ucam = supported;
    }

    #[must_use]
    pub fn has_pending_notice(&self) -> bool {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .has_pending_notice()
    }

    /// Echo-only handler for incoming viewer `MAGIC_UCAM` probe on `VO`.
    pub fn handle_ucam_on_vo(
        &mut self,
        tx_session: &impl TransportSession,
        other_session: &impl TransportSession,
    ) -> bool {
        let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if tx_session.is_closed()
            || other_session.is_closed()
            || !camera_direct_eligible(&other_session.network_path(), &tx_session.network_path())
        {
            s.finish(CameraState::Unavailable);
            s.send_stop = false;
            s.send_pause = false;
            s.send_flip = false;
            s.pause_until = None;
            s.flip_until = None;
            return false;
        }
        if s.has_pending_notice() {
            return true;
        }
        if s.stopped {
            return false;
        }
        s.peer_ucam = true;
        let _ = tx_session.send_raw_datagram(Bytes::from_static(&crate::MAGIC_UCAM));
        true
    }

    fn set_camera_enabled_locked(s: &mut SinkShared, enabled: bool) {
        if s.stopped {
            return;
        }
        if enabled {
            if !s.opted_in || s.muted || s.host_disabled {
                s.host_disabled = false;
                s.control_seq = s.control_seq.saturating_add(1);
                s.muted = false;
                s.opted_in = true;
                s.waiting_since = None;
                s.last_hint = None;
                s.receiver.set_epoch(s.active_epoch());
                s.status.set(if s.last.is_some() {
                    CameraState::Receiving
                } else if s.viewer_locally_muted {
                    CameraState::AwaitingViewer
                } else {
                    CameraState::Waiting
                });
                if !s.viewer_locally_muted {
                    s.receiver.mute(false);
                }
            }
        } else {
            s.host_disabled = true;
            if s.opted_in || !s.muted {
                let was_receiving = s.last.is_some();
                if s.request_issued || s.send_pause || s.send_flip {
                    s.control_seq = s.control_seq.saturating_add(1);
                    s.pause_seq = s.control_seq;
                    s.send_pause = true;
                    s.pause_until = None;
                    s.send_flip = false;
                    s.flip_until = None;
                    s.receiver.set_epoch(s.active_epoch());
                }
                s.opted_in = false;
                s.muted = true;
                s.request_issued = false;
                s.pending_pli = false;
                s.warming_since = None;
                s.waiting_since = None;
                s.last_hint = None;
                s.last = None;
                s.status.set(if was_receiving {
                    CameraState::Paused
                } else {
                    CameraState::Off
                });
                s.receiver.mute(true);
            }
        }
    }

    pub fn set_camera_enabled(&mut self, enabled: bool) {
        let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        Self::set_camera_enabled_locked(&mut s, enabled);
    }

    fn request_facing_locked(s: &mut SinkShared, facing: CameraFacing) {
        if s.stopped {
            return;
        }
        s.requested_facing = facing;
        s.facing_atomic.store(facing as u8, Ordering::Release);
        s.control_seq = s.control_seq.saturating_add(1);
        s.flip_seq = s.control_seq;
        s.send_flip = s.opted_in && s.request_issued;
        s.flip_until = None;
        s.pending_pli = false;
        s.last = None;
        s.receiver.set_epoch(s.active_epoch());
    }

    pub fn request_facing(&mut self, facing: CameraFacing) {
        let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        Self::request_facing_locked(&mut s, facing);
    }

    pub fn flip_camera(&mut self) {
        let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let next = s.requested_facing.flipped();
        Self::request_facing_locked(&mut s, next);
    }

    pub fn cancel_camera_request(&mut self) {
        let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        s.host_disabled = true;
        if s.last.is_some() {
            s.finish(CameraState::Stopped);
        } else if s.opted_in && !s.stopped {
            s.cancel(CameraState::Off);
        }
    }

    pub fn revoke(&mut self) {
        self.finish(CameraState::Stopped);
    }

    pub fn finish(&mut self, reason: CameraState) {
        let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        s.finish(reason);
    }

    fn apply_pending_control_locked(&self, s: &mut SinkShared) {
        for cmd in self.control.drain_commands() {
            match cmd {
                CMD_ENABLE => Self::set_camera_enabled_locked(s, true),
                CMD_DISABLE => Self::set_camera_enabled_locked(s, false),
                CMD_CANCEL => {
                    s.host_disabled = true;
                    if s.last.is_some() {
                        s.finish(CameraState::Stopped);
                    } else if s.opted_in && !s.stopped {
                        s.cancel(CameraState::Off);
                    }
                }
                CMD_FLIP_FRONT => Self::request_facing_locked(s, CameraFacing::Front),
                CMD_FLIP_REAR => Self::request_facing_locked(s, CameraFacing::Rear),
                CMD_FLIP_TOGGLE => {
                    let next = s.requested_facing.flipped();
                    Self::request_facing_locked(s, next);
                }
                _ => {}
            }
        }
    }

    fn try_send_notice(
        s: &mut SinkShared,
        tx_session: &impl TransportSession,
        other_session: &impl TransportSession,
        now: Instant,
    ) -> bool {
        if !s.peer_ucam
            || tx_session.is_closed()
            || other_session.is_closed()
            || !camera_direct_eligible(&other_session.network_path(), &tx_session.network_path())
        {
            s.send_stop = false;
            s.send_pause = false;
            s.send_flip = false;
            s.pause_until = None;
            s.flip_until = None;
            return false;
        }
        let notice: Bytes = if s.send_stop {
            Bytes::copy_from_slice(&camera_stop_message(s.track))
        } else if s.send_pause {
            let deadline = *s.pause_until.get_or_insert(now + LEASE);
            if now >= deadline {
                s.send_pause = false;
                s.pause_until = None;
                return s.has_pending_notice();
            }
            Bytes::copy_from_slice(&camera_sequenced(s.track, TAG_UCP1, s.pause_seq))
        } else if s.send_flip {
            let deadline = *s.flip_until.get_or_insert(now + LEASE);
            if now >= deadline {
                s.send_flip = false;
                s.flip_until = None;
                return false;
            }
            Bytes::copy_from_slice(&camera_flip_message(
                s.track,
                s.requested_facing,
                s.flip_seq,
            ))
        } else {
            return false;
        };
        if tx_session.datagram_send_buffer_space() < notice.len()
            || !tx_session
                .max_datagram_size()
                .is_some_and(|mtu| notice.len() <= mtu)
        {
            return true;
        }
        if tx_session.send_raw_datagram(notice).is_ok() && s.send_stop {
            s.send_stop = false;
            s.send_pause = false;
            s.send_flip = false;
            s.pause_until = None;
            s.flip_until = None;
        }
        s.has_pending_notice()
    }

    pub fn tick_paired(
        &mut self,
        tx_session: &impl TransportSession,
        other_session: &impl TransportSession,
        now: Instant,
    ) -> bool {
        let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        self.apply_pending_control_locked(&mut s);
        if s.stopped {
            return Self::try_send_notice(&mut s, tx_session, other_session, now);
        }
        if tx_session.is_closed()
            || other_session.is_closed()
            || !camera_direct_eligible(&other_session.network_path(), &tx_session.network_path())
        {
            s.finish(CameraState::Unavailable);
            s.send_stop = false;
            s.send_pause = false;
            s.send_flip = false;
            s.pause_until = None;
            s.flip_until = None;
            return false;
        }
        if !s.peer_ucam {
            return true;
        }
        if s.receiver.failed() {
            s.finish(CameraState::OutputFailed);
            return Self::try_send_notice(&mut s, tx_session, other_session, now);
        }
        if s.last
            .is_some_and(|last| now.saturating_duration_since(last) >= LEASE)
        {
            s.finish(CameraState::Interrupted);
            return Self::try_send_notice(&mut s, tx_session, other_session, now);
        }
        if s.opted_in {
            if !s.muted && !s.viewer_locally_muted {
                if !s.receiver.ready_for_stream() {
                    if s.has_pending_notice() {
                        let _ = Self::try_send_notice(&mut s, tx_session, other_session, now);
                    }
                    s.receiver.ensure_warm();
                    let since = *s.warming_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= WARM_TIMEOUT {
                        s.finish(CameraState::OutputFailed);
                        return Self::try_send_notice(&mut s, tx_session, other_session, now);
                    }
                    s.status.set(CameraState::Waiting);
                    return true;
                }
                s.warming_since = None;
            }
            if s.last.is_none() {
                let since = *s.waiting_since.get_or_insert(now);
                let approval_expired = !s.viewer_locally_muted
                    && now.saturating_duration_since(since) >= APPROVAL_TIMEOUT;
                let response_expired =
                    now.saturating_duration_since(s.last_hint.unwrap_or(since)) >= RESPONSE_TIMEOUT;
                if approval_expired || response_expired {
                    s.cancel(CameraState::TimedOut);
                    let _ = Self::try_send_notice(&mut s, tx_session, other_session, now);
                    return true;
                }
            }
            let ucq1 = camera_grant_message(
                s.track,
                s.control_seq,
                s.requested_facing,
                s.last_viewer_mute_gen,
            );
            if tx_session.datagram_send_buffer_space() >= ucq1.len()
                && tx_session
                    .max_datagram_size()
                    .is_some_and(|mtu| ucq1.len() <= mtu)
                && tx_session
                    .send_raw_datagram(Bytes::copy_from_slice(&ucq1))
                    .is_ok()
            {
                s.request_issued = true;
                s.send_pause = false;
                s.pause_until = None;
            }
            if s.send_flip {
                let _ = Self::try_send_notice(&mut s, tx_session, other_session, now);
            }
            if s.receiver.take_keyframe_request() {
                s.pending_pli = true;
            }
            if s.pending_pli
                && s.last_pli_sent
                    .is_none_or(|t| now.saturating_duration_since(t) >= PLI_MIN_INTERVAL)
            {
                s.pli_seq = s.pli_seq.saturating_add(1);
                let camk = camera_sequenced(s.track, TAG_CAMK, s.pli_seq);
                if tx_session.datagram_send_buffer_space() >= camk.len()
                    && tx_session
                        .max_datagram_size()
                        .is_some_and(|mtu| camk.len() <= mtu)
                    && tx_session
                        .send_raw_datagram(Bytes::copy_from_slice(&camk))
                        .is_ok()
                {
                    s.last_pli_sent = Some(now);
                    s.pending_pli = false;
                }
            }
        } else if s.has_pending_notice()
            && Self::try_send_notice(&mut s, tx_session, other_session, now)
        {
            return true;
        }
        true
    }

    pub(crate) fn timer() -> tokio::time::Interval {
        let mut timer = tokio::time::interval(RENEW);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer
    }

    /// Receive a `UC*1` / `CAMR` / `CAMF` control datagram on `VO`.
    pub fn receive_control_on_vo(&mut self, bytes: &[u8], now: Instant) -> bool {
        let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        self.apply_pending_control_locked(&mut s);
        if bytes == camera_rearm_message(s.track) {
            if !s.stopped
                && !s.host_disabled
                && s.peer_ucam
                && (!s.opted_in || s.muted || s.status.get() == CameraState::TimedOut)
            {
                s.control_seq = s.control_seq.saturating_add(1);
                s.opted_in = true;
                s.muted = false;
                s.waiting_since = None;
                s.last_hint = None;
                s.last = None;
                s.send_pause = false;
                s.pause_until = None;
                s.receiver.set_epoch(s.active_epoch());
                s.receiver.mute(false);
                s.status.set(CameraState::Waiting);
            }
            return true;
        }
        if let Some((facing, req_seq)) = parse_camera_flip_request(s.track, bytes) {
            if !s.stopped && s.peer_ucam && req_seq > s.last_viewer_flip_seq {
                s.last_viewer_flip_seq = req_seq;
                Self::request_facing_locked(&mut s, facing);
            }
            return true;
        }
        if bytes == camera_stop_message(s.track) {
            s.finish(CameraState::Stopped);
            return true;
        }
        if let Some(ack_seq) = parse_camera_sequenced(s.track, TAG_UCP1, bytes) {
            if s.send_pause && ack_seq == s.pause_seq {
                s.send_pause = false;
                s.pause_until = None;
            }
            return true;
        }
        if let Some((facing, ack_seq)) = parse_camera_flip(s.track, bytes) {
            if s.send_flip && ack_seq == s.flip_seq && facing == s.requested_facing {
                s.send_flip = false;
                s.flip_until = None;
            }
            return true;
        }
        if bytes == camera_hint(s.track, TAG_UCE1) {
            s.finish(CameraState::CaptureFailed);
            return true;
        }
        if bytes == camera_hint(s.track, TAG_UCW1) {
            if !s.stopped && s.opted_in && s.last.is_none() {
                s.last_hint = Some(now);
                s.status.set(CameraState::AwaitingViewer);
            }
            return true;
        }
        if let Some(mute_gen) = parse_camera_sequenced(s.track, TAG_UCM1, bytes) {
            if s.last
                .is_some_and(|last| now.saturating_duration_since(last) >= LEASE)
            {
                s.finish(CameraState::Interrupted);
                return true;
            }
            if !s.stopped && s.opted_in && s.request_issued && s.peer_ucam {
                if mute_gen > s.last_viewer_mute_gen {
                    s.last_viewer_mute_gen = mute_gen;
                    s.control_seq = s.control_seq.saturating_add(1);
                    s.last = None;
                    s.last_hint = Some(now);
                    s.waiting_since = None;
                    s.viewer_locally_muted = true;
                    s.receiver.set_epoch(s.active_epoch());
                    s.receiver.mute(true);
                    s.status.set(CameraState::AwaitingViewer);
                } else if mute_gen == s.last_viewer_mute_gen && s.viewer_locally_muted {
                    s.last_hint = Some(now);
                }
            }
            return true;
        }
        false
    }

    /// Receive a `CVCF`/`CVSL` media datagram directly (used by unit tests and single-lane callers).
    pub fn receive_media(&mut self, bytes: &[u8], now: Instant) -> bool {
        let rx_us = plugged_in_media::now_monotonic_us();
        let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        self.apply_pending_control_locked(&mut s);
        s.receive_media(bytes, now, rx_us)
    }
}

impl Drop for CameraSink {
    fn drop(&mut self) {
        self.revoke();
    }
}

/// Maximum brief video hold (40 ms) when camera frames arrive ahead of uplink mic audio.
pub const LIP_SYNC_MAX_HOLD_US: u64 = 40_000;
/// Maximum tolerable video lag behind uplink mic audio (80 ms) before dropping late video.
pub const LIP_SYNC_MAX_LATE_US: u64 = 80_000;
/// Deadband (5 ms) within which video displays immediately without unnecessary holding.
pub const LIP_SYNC_DEADBAND_US: u64 = 5_000;

/// Presentation decision returned by [`CameraLipSync::evaluate_video`].
///
/// Mic audio is never delayed by lip-sync; only video presentation may hold briefly or drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LipSyncDecision {
    /// Present the video frame immediately.
    DisplayNow,
    /// Hold the video frame briefly (strictly `<= LIP_SYNC_MAX_HOLD_US`, and bounded so
    /// `video_age_us + delay_us < CAMERA_MAX_AGE_US`).
    HoldBriefly(u64),
    /// Drop the frame because it lags mic past [`LIP_SYNC_MAX_LATE_US`] or exceeds the
    /// `250 ms` privacy deadman.
    DropLate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MicClockSample {
    capture_ts_us: u64,
    host_rx_us: u64,
}

/// Deterministic, lock-free A/V lip-sync skew tracker comparing uplink camera (`CVSL`) and
/// uplink microphone (`MIC1`/`MIC2`) timestamps on the shared viewer monotonic clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct CameraLipSync {
    last_mic: Option<MicClockSample>,
}

impl CameraLipSync {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self { last_mic: None }
    }

    /// Clear any cached mic reference (e.g. on epoch rotation, mute, or session reset).
    #[inline]
    pub fn reset(&mut self) {
        self.last_mic = None;
    }

    /// Record the latest uplink mic packet's viewer `capture_ts_us` and host arrival `host_rx_us`.
    /// Ignores reordered older mic timestamps so the reference clock never regresses.
    /// Never delays or drops mic audio.
    #[inline]
    pub fn observe_mic(&mut self, mic_capture_ts_us: u64, host_rx_us: u64) {
        if let Some(prev) = self.last_mic
            && mic_capture_ts_us < prev.capture_ts_us
        {
            return;
        }
        self.last_mic = Some(MicClockSample {
            capture_ts_us: mic_capture_ts_us,
            host_rx_us,
        });
    }

    /// Compute the bounded presentation skew (`video_capture_ts_us - mic_capture_ts_us`
    /// adjusted for host arrival elapsed time) and return a [`LipSyncDecision`].
    ///
    /// - Positive skew: video is ahead of mic -> `HoldBriefly(delay_us <= 40_000)` capped so
    ///   total video age + delay stays strictly `< CAMERA_MAX_AGE_US` (`250 ms`).
    /// - Negative skew past `-80 ms`: video lags mic -> `DropLate`.
    /// - Video age `>= 250 ms` or future `video_origin_us`: `DropLate`.
    /// - Absent/stale mic reference (`>= 250 ms` old): `DisplayNow` (bounded by `250 ms` deadman).
    #[must_use]
    pub fn evaluate_video(
        &self,
        video_capture_ts_us: u64,
        video_origin_us: u64,
        now_us: u64,
    ) -> LipSyncDecision {
        if video_origin_us > now_us {
            return LipSyncDecision::DropLate;
        }
        let video_age_us = now_us.saturating_sub(video_origin_us);
        if video_age_us >= CAMERA_MAX_AGE_US {
            return LipSyncDecision::DropLate;
        }

        let Some(mic) = self.last_mic else {
            return LipSyncDecision::DisplayNow;
        };
        if mic.host_rx_us > now_us || now_us.saturating_sub(mic.host_rx_us) >= CAMERA_MAX_AGE_US {
            return LipSyncDecision::DisplayNow;
        }

        // Advance the viewer capture timestamp by how long ago the mic packet arrived on the host.
        let mic_elapsed_us = i128::from(now_us.saturating_sub(mic.host_rx_us));
        let expected_mic_capture_us = i128::from(mic.capture_ts_us) + mic_elapsed_us;
        let skew_us = i128::from(video_capture_ts_us) - expected_mic_capture_us;

        if skew_us < -i128::from(LIP_SYNC_MAX_LATE_US) {
            return LipSyncDecision::DropLate;
        }
        if skew_us <= i128::from(LIP_SYNC_DEADBAND_US) {
            return LipSyncDecision::DisplayNow;
        }

        // Video is ahead of mic: hold briefly, capped by 40 ms AND remaining < 250 ms budget.
        let remaining_budget_us = CAMERA_MAX_AGE_US
            .saturating_sub(video_age_us)
            .saturating_sub(1);
        let delay_us = (skew_us as u64)
            .min(LIP_SYNC_MAX_HOLD_US)
            .min(remaining_budget_us);
        if delay_us == 0 {
            LipSyncDecision::DisplayNow
        } else {
            LipSyncDecision::HoldBriefly(delay_us)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::camera::{CameraRotation, slice_camera_frame};
    use plugged_in_transport::{NetProfile, NetworkPath, SimSession};

    const TRACK: CameraTrack = CameraTrack {
        codec: CameraCodec::H264,
        generation: NonZeroU64::MIN,
    };

    fn make_slice(epoch_gen: u64, frame_id: u32, payload: &[u8]) -> Vec<u8> {
        make_slice_facing(epoch_gen, frame_id, CameraFacing::Front, payload)
    }

    fn make_slice_facing(
        epoch_gen: u64,
        frame_id: u32,
        facing: CameraFacing,
        payload: &[u8],
    ) -> Vec<u8> {
        slice_camera_frame(
            epoch_gen,
            frame_id,
            1_000,
            true,
            facing,
            CameraRotation::Deg0,
            payload,
            1200,
        )
        .unwrap()
        .remove(0)
    }

    #[derive(Default)]
    struct RecordingCameraReceiver {
        events: Mutex<Vec<&'static str>>,
        media: Mutex<Vec<Vec<u8>>>,
        epochs: Mutex<Vec<u64>>,
    }

    impl CameraReceiver for RecordingCameraReceiver {
        fn set_epoch(&self, epoch_gen: u64) {
            self.epochs.lock().unwrap().push(epoch_gen);
        }
        fn media(&self, bytes: &[u8]) {
            self.events.lock().unwrap().push("media");
            self.media.lock().unwrap().push(bytes.to_vec());
        }
        fn mute(&self, muted: bool) {
            self.events
                .lock()
                .unwrap()
                .push(if muted { "mute" } else { "resume" });
        }
        fn stop(&self) {
            self.events.lock().unwrap().push("stop");
        }
    }

    #[tokio::test]
    async fn ucam_is_echo_only_and_never_unsolicited() {
        let (vo_tx, vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 301);
        let (vi_tx, _vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 302);
        let rec = Arc::new(RecordingCameraReceiver::default());
        let mut sink = CameraSink::new(TRACK, rec);
        let now = Instant::now();

        sink.tick_paired(&vo_tx, &vi_tx, now);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), vo_rx.recv_raw_datagram())
                .await
                .is_err()
        );

        assert!(sink.handle_ucam_on_vo(&vo_tx, &vi_tx));
        let echoed = tokio::time::timeout(Duration::from_secs(1), vo_rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed.as_ref(), crate::MAGIC_UCAM);

        sink.tick_paired(&vo_tx, &vi_tx, now + RENEW);
        let ucq1 = tokio::time::timeout(Duration::from_secs(1), vo_rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ucq1.as_ref(),
            camera_grant_message(TRACK, 0, CameraFacing::Front, 0)
        );
    }

    #[tokio::test]
    async fn non_direct_routes_block_all_control_stop_and_media_sends() {
        let non_direct = [
            NetworkPath::Idle,
            NetworkPath::Unavailable,
            NetworkPath::TailscalePeerRelay,
            NetworkPath::TailscaleDerp {
                region: "dub".into(),
            },
        ];
        for bad in non_direct {
            for bad_on_vi in [true, false] {
                let (vo_tx, vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 351);
                let (vi_tx, vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 352);
                if bad_on_vi {
                    vi_tx.set_network_path(bad.clone());
                } else {
                    vo_tx.set_network_path(bad.clone());
                }
                assert!(!camera_direct_eligible(
                    &vi_tx.network_path(),
                    &vo_tx.network_path()
                ));

                // Host sink: blocks UCAM echo, UCQ1, and even pending UCX1 stop notices.
                let rec = Arc::new(RecordingCameraReceiver::default());
                let mut sink = CameraSink::new(TRACK, rec);
                assert!(!sink.handle_ucam_on_vo(&vo_tx, &vi_tx));
                sink.tick_paired(&vo_tx, &vi_tx, Instant::now());
                assert!(
                    tokio::time::timeout(Duration::from_millis(15), vo_rx.recv_raw_datagram())
                        .await
                        .is_err()
                );

                // Even if stopped with a pending stop flag while direct, switching to non-direct
                // suppresses UCX1 emission completely.
                let (vo2, vo2_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 353);
                let (vi2, vi2_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 354);
                let mut sink2 =
                    CameraSink::new(TRACK, Arc::new(RecordingCameraReceiver::default()));
                sink2.set_peer_ucam(true);
                sink2.tick_paired(&vo2, &vi2, Instant::now());
                let _ = vo2_rx.recv_raw_datagram().await.unwrap();
                sink2.revoke();
                assert!(sink2.has_pending_notice());
                if bad_on_vi {
                    vi2.set_network_path(bad.clone());
                } else {
                    vo2.set_network_path(bad.clone());
                }
                assert!(!sink2.tick_paired(&vo2, &vi2, Instant::now()));
                assert!(
                    tokio::time::timeout(Duration::from_millis(15), vo2_rx.recv_raw_datagram())
                        .await
                        .is_err()
                );

                // Viewer drainer: blocks UC*1 notices and CVCF/CVSL media on non-direct legs.
                let (source, grant) = CameraSource::grant(TRACK);
                let now = Instant::now();
                assert!(grant.0.handle_control(
                    &camera_grant_message(TRACK, 0, CameraFacing::Front, 0),
                    now,
                    true
                ));
                assert!(source.submit_slice(make_slice(1, 1, b"blocked"), now));
                let _ = source.set_locally_muted(true);
                let drainer = grant.drainer();
                drainer.wake();
                drainer.drain_paired(&vo2, &vi2);
                assert!(
                    tokio::time::timeout(Duration::from_millis(15), vo2_rx.recv_raw_datagram())
                        .await
                        .is_err()
                );
                assert!(
                    tokio::time::timeout(Duration::from_millis(15), vi2_rx.recv_raw_datagram())
                        .await
                        .is_err()
                );
                assert!(source.revoked());
                assert!(
                    tokio::time::timeout(Duration::from_millis(15), vi_rx.recv_raw_datagram())
                        .await
                        .is_err()
                );
            }
        }
    }

    #[tokio::test]
    async fn relay_on_either_leg_fails_closed_to_unavailable() {
        for relay_vo in [true, false] {
            let (vo, _vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 311);
            let (vi, _vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 312);
            let rec = Arc::new(RecordingCameraReceiver::default());
            let mut sink = CameraSink::new(TRACK, rec.clone());
            sink.set_peer_ucam(true);
            let now = Instant::now();
            sink.tick_paired(&vo, &vi, now);
            assert!(sink.receive_media(&make_slice(1, 1, b"ok"), now));
            assert_eq!(sink.state(), CameraState::Receiving);

            if relay_vo {
                vo.set_network_path(NetworkPath::TailscalePeerRelay);
            } else {
                vi.set_network_path(NetworkPath::TailscalePeerRelay);
            }
            let ingress = sink.media_ingress();
            assert!(ingress.receive_on_vi(&make_slice(1, 2, b"drop"), now + RENEW, &vi, &vo));
            assert_eq!(sink.state(), CameraState::Unavailable);
            assert_eq!(rec.events.lock().unwrap().last(), Some(&"stop"));
            assert_eq!(rec.media.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn lost_ucp1_retries_and_reordered_ucq1_never_restarts_paused_camera() {
        let (vo_tx, vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 321);
        let (vi_tx, _vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 322);
        let rec = Arc::new(RecordingCameraReceiver::default());
        let mut sink = CameraSink::new(TRACK, rec.clone());
        sink.set_peer_ucam(true);
        let (source, grant) = CameraSource::grant(TRACK);
        let now = Instant::now();

        sink.tick_paired(&vo_tx, &vi_tx, now);
        let ucq1_0 = vo_rx.recv_raw_datagram().await.unwrap();
        assert!(grant.0.handle_control(&ucq1_0, now, true));
        let pre_pause_slice = make_slice(1, 1, b"pre");
        assert!(source.submit_slice(pre_pause_slice.clone(), now));

        // Pause -> control_seq becomes 1, UCP1(1) sent.
        sink.set_camera_enabled(false);
        sink.tick_paired(&vo_tx, &vi_tx, now + RENEW);
        let ucp1_first = vo_rx.recv_raw_datagram().await.unwrap();
        assert_eq!(ucp1_first.as_ref(), camera_sequenced(TRACK, TAG_UCP1, 1));
        // Simulate lost UCP1: tick again -> retried!
        sink.tick_paired(&vo_tx, &vi_tx, now + RENEW * 2);
        let ucp1_retry = vo_rx.recv_raw_datagram().await.unwrap();
        assert_eq!(ucp1_retry.as_ref(), camera_sequenced(TRACK, TAG_UCP1, 1));

        assert!(grant.0.handle_control(&ucp1_retry, now + RENEW * 2, true));
        assert!(!source.requested());
        // Delayed old UCQ1(0) must NOT restart capture.
        assert!(grant.0.handle_control(&ucq1_0, now + RENEW * 3, true));
        assert!(!source.requested());

        // Host acks UCP1(1) -> stops retrying.
        assert!(sink.receive_control_on_vo(&camera_sequenced(TRACK, TAG_UCP1, 1), now + RENEW * 3));
        assert!(!sink.has_pending_notice());
        // Delayed pre-pause frame rejected on host.
        assert!(sink.receive_media(&pre_pause_slice, now + RENEW * 3));
        assert!(rec.media.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn flip_preserves_viewer_consent_and_rejects_old_epoch_frames() {
        let (vo_tx, vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 331);
        let (vi_tx, _vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 332);
        let rec = Arc::new(RecordingCameraReceiver::default());
        let mut sink = CameraSink::new(TRACK, rec.clone());
        sink.set_peer_ucam(true);
        let (source, grant) = CameraSource::pending(TRACK);
        assert!(source.authorise());
        let now = Instant::now();

        sink.tick_paired(&vo_tx, &vi_tx, now);
        let ucq0 = vo_rx.recv_raw_datagram().await.unwrap();
        assert!(grant.0.handle_control(&ucq0, now, true));
        assert_eq!(source.facing(), CameraFacing::Front);
        let old_epoch = source.active_wire_epoch().unwrap();
        assert_eq!(old_epoch, epoch_generation(TRACK.generation, 0).get());
        assert!(sink.receive_media(&make_slice(old_epoch, 1, b"front"), now));
        assert_eq!(rec.media.lock().unwrap().len(), 1);

        // Host requests flip to Rear.
        sink.flip_camera();
        assert_eq!(sink.facing(), CameraFacing::Rear);
        let now2 = now + RENEW;
        sink.tick_paired(&vo_tx, &vi_tx, now2);
        let m1 = vo_rx.recv_raw_datagram().await.unwrap();
        let m2 = vo_rx.recv_raw_datagram().await.unwrap();
        assert!(grant.0.handle_control(&m1, now2, true));
        assert!(grant.0.handle_control(&m2, now2, true));
        assert!(!source.awaiting_consent());
        assert!(source.requested());
        assert_eq!(source.facing(), CameraFacing::Rear);

        let new_epoch = source.active_wire_epoch().unwrap();
        assert_ne!(new_epoch, old_epoch);
        // Old-epoch frame rejected on host after flip.
        assert!(sink.receive_media(&make_slice(old_epoch, 2, b"stale-front"), now2));
        assert_eq!(rec.media.lock().unwrap().len(), 1);
        // Wrong-facing frame even with the NEW epoch rejected on host!
        assert!(sink.receive_media(
            &make_slice_facing(new_epoch, 1, CameraFacing::Front, b"wrong-cam"),
            now2
        ));
        assert_eq!(rec.media.lock().unwrap().len(), 1);
        // Wrong-facing CVCF config even with NEW epoch rejected on host!
        let wrong_cfg = CameraConfigFrame {
            epoch_gen: new_epoch,
            codec: CameraCodec::H264,
            facing: CameraFacing::Front,
            rotation: CameraRotation::Deg0,
            width: 640,
            height: 480,
            fps: 30,
            sps_pps: vec![0, 0, 0, 1, 0x67],
        }
        .encode()
        .unwrap();
        assert!(sink.receive_media(&wrong_cfg, now2));
        assert_eq!(rec.media.lock().unwrap().len(), 1);
        // New-epoch + Rear frame accepted.
        assert!(sink.receive_media(
            &make_slice_facing(new_epoch, 1, CameraFacing::Rear, b"rear"),
            now2
        ));
        assert_eq!(rec.media.lock().unwrap().len(), 2);

        // Viewer ack clears pending flip retry.
        let ack = camera_flip_message(TRACK, CameraFacing::Rear, 1);
        assert!(sink.receive_control_on_vo(&ack, now2));
        assert!(!sink.has_pending_notice());
    }

    #[tokio::test]
    async fn flip_atomic_with_dropped_ucf1_reordered_packets_and_before_first_grant() {
        // (a) Dropped UCF1: UCQ1 carries desired_facing atomically.
        let (vo_tx, vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 361);
        let (vi_tx, _vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 362);
        let rec = Arc::new(RecordingCameraReceiver::default());
        let mut sink = CameraSink::new(TRACK, rec.clone());
        sink.set_peer_ucam(true);
        let (source, grant) = CameraSource::grant(TRACK);
        let now = Instant::now() - Duration::from_millis(120);
        sink.tick_paired(&vo_tx, &vi_tx, now);
        let ucq0 = vo_rx.recv_raw_datagram().await.unwrap();
        assert!(grant.0.handle_control(&ucq0, now, true));
        assert_eq!(source.facing(), CameraFacing::Front);

        sink.flip_camera();
        let now2 = now + RENEW;
        sink.tick_paired(&vo_tx, &vi_tx, now2);
        let m1 = vo_rx.recv_raw_datagram().await.unwrap();
        let m2 = vo_rx.recv_raw_datagram().await.unwrap();
        // Deliver ONLY UCQ1, dropping UCF1 completely.
        let ucq1 = if m1[..4] == TAG_UCQ1 { m1 } else { m2 };
        assert!(grant.0.handle_control(&ucq1, now2, true));
        assert_eq!(source.facing(), CameraFacing::Rear);
        // Viewer rejects submitting Front frame under Rear epoch.
        let ep1 = source.active_wire_epoch().unwrap();
        assert!(!source.submit_slice(
            make_slice_facing(ep1, 1, CameraFacing::Front, b"front"),
            now2
        ));
        assert!(source.submit_slice(make_slice_facing(ep1, 2, CameraFacing::Rear, b"rear"), now2));

        // (b) Reordered UCF1(seq=2, Front) arrives before stale UCQ1(seq=1, Rear).
        sink.flip_camera();
        let now3 = Instant::now();
        sink.tick_paired(&vo_tx, &vi_tx, now3);
        let n1 = vo_rx.recv_raw_datagram().await.unwrap();
        let n2 = vo_rx.recv_raw_datagram().await.unwrap();
        let ucf2 = if n1[..4] == TAG_UCF1 { n1 } else { n2 };
        assert!(grant.0.handle_control(&ucf2, now3, true));
        assert_eq!(source.facing(), CameraFacing::Front);
        assert!(grant.0.handle_control(&ucq1, now3, true)); // stale UCQ1(1, Rear)
        assert_eq!(source.facing(), CameraFacing::Front);

        // (c) Facing change requested BEFORE the very first grant.
        let (vo2, vo2_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 363);
        let (vi2, _vi2_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 364);
        let mut sink2 = CameraSink::new(TRACK, Arc::new(RecordingCameraReceiver::default()));
        sink2.set_peer_ucam(true);
        sink2.request_facing(CameraFacing::Rear);
        let (source2, grant2) = CameraSource::grant(TRACK);
        let t0 = Instant::now();
        sink2.tick_paired(&vo2, &vi2, t0);
        let first_ucq = vo2_rx.recv_raw_datagram().await.unwrap();
        assert_eq!(&first_ucq[..4], &TAG_UCQ1);
        assert!(grant2.0.handle_control(&first_ucq, t0, true));
        assert_eq!(source2.facing(), CameraFacing::Rear);
    }

    #[tokio::test]
    async fn rapid_local_mute_unmute_preserves_privacy_fence_until_host_ack() {
        let (vo_tx, vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 371);
        let (vi_tx, vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 372);
        let rec = Arc::new(RecordingCameraReceiver::default());
        let mut sink = CameraSink::new(TRACK, rec.clone());
        sink.set_peer_ucam(true);
        let (source, grant) = CameraSource::grant(TRACK);
        let t0 = Instant::now();
        sink.tick_paired(&vo_tx, &vi_tx, t0);
        let ucq0 = vo_rx.recv_raw_datagram().await.unwrap();
        assert!(grant.0.handle_control(&ucq0, t0, true));
        let pre_epoch = source.active_wire_epoch().unwrap();
        let pre_mute_slice = make_slice(pre_epoch, 1, b"pre-mute");

        // Rapid mute -> immediate unmute BEFORE draining UCM1 to host!
        let _ = source.set_locally_muted_at(true, t0);
        let _ = source.set_locally_muted_at(false, t0);
        // Media submission MUST stay blocked while unacked_mute_gen is latched.
        assert_eq!(source.active_wire_epoch(), None);
        assert!(!source.submit_slice(pre_mute_slice.clone(), t0));

        // Drainer sends UCM1(1) instead of media.
        let drainer = grant.drainer();
        drainer.drain_paired(&vo_tx, &vi_tx);
        let ucm1 = vo_rx.recv_raw_datagram().await.unwrap();
        assert_eq!(ucm1.as_ref(), camera_sequenced(TRACK, TAG_UCM1, 1));
        assert!(
            tokio::time::timeout(Duration::from_millis(15), vi_rx.recv_raw_datagram())
                .await
                .is_err()
        );

        // Host handles UCM1(1) -> rotates epoch and sends UCQ1(seq=1, Front, acked=1).
        assert!(sink.receive_control_on_vo(&ucm1, t0));
        // Delayed pre-mute wire packet rejected on host.
        assert!(sink.receive_media(&pre_mute_slice, t0));
        assert!(rec.media.lock().unwrap().is_empty());

        sink.tick_paired(&vo_tx, &vi_tx, t0 + RENEW);
        let ack_ucq = vo_rx.recv_raw_datagram().await.unwrap();
        let ack_time = Instant::now();
        assert!(grant.0.handle_control(&ack_ucq, ack_time, true));

        // Delayed pre-mute / pre-ack capture callback rejected on viewer!
        let post_epoch = source.active_wire_epoch().expect("unlocked after ack");
        assert_ne!(post_epoch, pre_epoch);
        let stale_cb = make_slice(post_epoch, 1, b"stale-cb");
        assert!(!source.submit_slice(stale_cb, ack_time - Duration::from_millis(5)));

        // Fresh post-ack capture callback accepted and delivered on host.
        let fresh = make_slice(post_epoch, 2, b"fresh");
        assert!(source.submit_slice(fresh, ack_time));
        drainer.drain_paired(&vo_tx, &vi_tx);
        let delivered = vi_rx.recv_raw_datagram().await.unwrap();
        assert!(sink.receive_media(&delivered, ack_time));
        assert_eq!(rec.media.lock().unwrap().len(), 1);
        assert_eq!(sink.state(), CameraState::Receiving);
    }

    #[tokio::test]
    async fn delayed_pre_mute_frame_rejected_and_ucm1_survives_host_pause_resume_past_8s() {
        let (vo_tx, _vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 341);
        let (vi_tx, _vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 342);
        let rec = Arc::new(RecordingCameraReceiver::default());
        let mut sink = CameraSink::new(TRACK, rec.clone());
        sink.set_peer_ucam(true);
        let t0 = Instant::now();
        sink.tick_paired(&vo_tx, &vi_tx, t0);

        let pre_mute_epoch = epoch_generation(TRACK.generation, 0).get();
        assert!(sink.receive_media(&make_slice(pre_mute_epoch, 1, b"live"), t0));
        assert_eq!(sink.state(), CameraState::Receiving);

        // Viewer enters local privacy mute (gen = 1) within the live lease.
        let ucm1 = camera_sequenced(TRACK, TAG_UCM1, 1);
        assert!(sink.receive_control_on_vo(&ucm1, t0 + RENEW));
        assert_eq!(sink.state(), CameraState::AwaitingViewer);

        // Delayed pre-mute frame MUST be rejected.
        assert!(sink.receive_media(&make_slice(pre_mute_epoch, 2, b"stale"), t0 + RENEW * 2));
        assert_eq!(rec.media.lock().unwrap().len(), 1);

        // Host pauses and immediately resumes while viewer stays locally muted.
        sink.set_camera_enabled(false);
        sink.set_camera_enabled(true);
        assert_eq!(sink.state(), CameraState::AwaitingViewer);

        // Keep sending UCM1(1) heartbeats past 8s RESPONSE_TIMEOUT.
        for step in 1..=10 {
            let ts = t0 + RENEW * 2 + Duration::from_secs(step);
            assert!(sink.receive_control_on_vo(&ucm1, ts));
            sink.tick_paired(&vo_tx, &vi_tx, ts);
            assert_eq!(sink.state(), CameraState::AwaitingViewer);
        }
    }

    #[test]
    fn camera_lip_sync_handles_in_sync_ahead_late_deadman_and_mic_absent() {
        let mut sync = CameraLipSync::new();

        // Mic absent: displays immediately while within 250 ms, drops at >= 250 ms.
        assert_eq!(
            sync.evaluate_video(1_000_000, 1_000_000, 1_050_000),
            LipSyncDecision::DisplayNow
        );
        assert_eq!(
            sync.evaluate_video(1_000_000, 1_000_000, 1_000_000 + CAMERA_MAX_AGE_US),
            LipSyncDecision::DropLate
        );

        // Observe mic at capture_ts = 1_000_000, host_rx = 2_000_000.
        sync.observe_mic(1_000_000, 2_000_000);

        // In sync (exact match and within 5 ms deadband) -> DisplayNow.
        assert_eq!(
            sync.evaluate_video(1_010_000, 2_005_000, 2_010_000),
            LipSyncDecision::DisplayNow
        );
        assert_eq!(
            sync.evaluate_video(1_014_000, 2_005_000, 2_010_000),
            LipSyncDecision::DisplayNow
        );

        // Video ahead by 25 ms -> HoldBriefly(25_000).
        assert_eq!(
            sync.evaluate_video(1_035_000, 2_005_000, 2_010_000),
            LipSyncDecision::HoldBriefly(25_000)
        );
        // Video ahead by 70 ms -> capped at LIP_SYNC_MAX_HOLD_US (40_000).
        assert_eq!(
            sync.evaluate_video(1_080_000, 2_005_000, 2_010_000),
            LipSyncDecision::HoldBriefly(LIP_SYNC_MAX_HOLD_US)
        );

        // Video ahead by 35 ms, but already 235 ms old -> delay capped so age + delay < 250 ms.
        let origin = 2_000_000;
        let now = origin + 235_000;
        sync.observe_mic(1_000_000, now);
        let age_us = now - origin;
        assert_eq!(
            sync.evaluate_video(1_035_000, origin, now),
            LipSyncDecision::HoldBriefly(14_999)
        );
        assert!(age_us + 14_999 < CAMERA_MAX_AGE_US);

        // Video lags mic by 80 ms (at boundary) -> DisplayNow; lags by 81 ms -> DropLate.
        sync.observe_mic(1_100_000, 2_500_000);
        assert_eq!(
            sync.evaluate_video(1_020_000, 2_490_000, 2_500_000),
            LipSyncDecision::DisplayNow
        );
        assert_eq!(
            sync.evaluate_video(1_019_000, 2_490_000, 2_500_000),
            LipSyncDecision::DropLate
        );

        // Stale mic reference (>= 250 ms old) treated as mic-absent -> DisplayNow if video fresh.
        assert_eq!(
            sync.evaluate_video(1_000_000, 2_740_000, 2_750_000),
            LipSyncDecision::DisplayNow
        );

        // Future origin timestamp rejected.
        assert_eq!(
            sync.evaluate_video(1_100_000, 2_510_000, 2_500_000),
            LipSyncDecision::DropLate
        );

        sync.reset();
        assert_eq!(
            sync.evaluate_video(1_000_000, 2_490_000, 2_500_000),
            LipSyncDecision::DisplayNow
        );
    }

    #[test]
    fn camera_lip_sync_ignores_reordered_older_mic_timestamps() {
        let mut sync = CameraLipSync::new();
        sync.observe_mic(1_050_000, 2_050_000);
        // Reordered older mic packet must not regress the reference clock.
        sync.observe_mic(1_000_000, 2_060_000);
        // Video at capture_ts = 1_050_000 evaluated at host now = 2_050_000 matches the newer mic.
        assert_eq!(
            sync.evaluate_video(1_050_000, 2_040_000, 2_050_000),
            LipSyncDecision::DisplayNow
        );
        // If the older packet (capture_ts = 1_000_000, host_rx = 2_060_000) had overwritten the
        // reference, video at 1_050_000 evaluated at now = 2_060_000 would look +50 ms ahead
        // (HoldBriefly(40_000)). Keeping the newer reference (expected mic = 1_060_000 at 2_060_000)
        // means video lags by -10 ms -> DisplayNow.
        assert_eq!(
            sync.evaluate_video(1_050_000, 2_050_000, 2_060_000),
            LipSyncDecision::DisplayNow
        );
    }

    #[tokio::test]
    async fn atomic_frame_admission_preserves_cvcf_and_all_slices_of_large_40kib_idr() {
        use plugged_in_media::camera::{CameraRotation, slice_camera_frame};

        let track = desktop_camera_track(&[77u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));
        let epoch = epoch_generation(track.generation, 1).get();
        let now = Instant::now();

        let cfg = CameraConfigFrame {
            epoch_gen: epoch,
            codec: CameraCodec::H264,
            facing: CameraFacing::Front,
            rotation: CameraRotation::Deg0,
            width: 640,
            height: 360,
            fps: 30,
            sps_pps: vec![0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68, 0xCE],
        };
        let idr_payload = vec![0x5Au8; 42 * 1024];
        let slices = slice_camera_frame(
            epoch,
            7,
            123_456,
            true,
            CameraFacing::Front,
            CameraRotation::Deg0,
            &idr_payload,
            1162,
        )
        .unwrap();
        assert!(
            slices.len() > 37,
            "expected > 37 slices for 42 KiB IDR, got {}",
            slices.len()
        );
        let mut frame = Vec::with_capacity(1 + slices.len());
        frame.push(cfg.encode().unwrap());
        frame.extend(slices.iter().cloned());
        let expected_total = frame.len();

        // Admit without concurrent draining; CVCF + ALL slices must stay intact.
        assert!(source.submit_frame_atomic(frame, now));

        let (vo_tx, _vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 701);
        let (vi_tx, vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 702);
        let drainer = grant.drainer();
        drainer.drain_paired(&vo_tx, &vi_tx);

        let mut received = Vec::with_capacity(expected_total);
        while let Ok(Ok(d)) =
            tokio::time::timeout(Duration::from_millis(50), vi_rx.recv_raw_datagram()).await
        {
            received.push(d);
        }
        assert_eq!(received.len(), expected_total);
        assert!(is_camera_config_datagram(&received[0]));
        let mut reasm = plugged_in_media::camera::CameraFrameReassembler::default();
        reasm.set_epoch(epoch);
        let mut completed = None;
        for s in &received[1..] {
            completed = reasm.push_slice(s).unwrap();
        }
        let done = completed.expect("complete 42 KiB IDR reassembled");
        assert_eq!(done.data, idr_payload);
        assert_eq!(source.stats().overflow, 0);
    }

    #[test]
    fn atomic_frame_admission_evicts_oldest_whole_frame_not_partial_slices() {
        use plugged_in_media::camera::{CameraRotation, slice_camera_frame};

        let track = desktop_camera_track(&[78u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));
        let epoch = epoch_generation(track.generation, 1).get();
        let now = Instant::now();

        for fid in 0..5u32 {
            let slices = slice_camera_frame(
                epoch,
                fid,
                u64::from(fid) * 1000,
                fid == 4,
                CameraFacing::Front,
                CameraRotation::Deg0,
                &vec![fid as u8; 2500],
                1162,
            )
            .unwrap();
            assert!(source.submit_frame_atomic(slices, now));
        }

        let (vo_tx, _vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 703);
        let (vi_tx, _vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 704);
        grant.drainer().drain_paired(&vo_tx, &vi_tx);
        // 5 frames queued with MAX_QUEUED_FRAMES = 4 -> 1 whole frame evicted, all 4 remaining sent.
        assert_eq!(source.stats().overflow, 1);
        assert_eq!(source.stats().sent, 4 * 3);
    }

    #[test]
    fn legacy_submit_config_and_slices_retains_32_datagram_capacity() {
        use plugged_in_media::camera::{CameraCodec, CameraRotation, slice_camera_frame};

        let track = desktop_camera_track(&[79u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));
        let epoch = epoch_generation(track.generation, 1).get();
        let now = Instant::now();
        let cfg = CameraConfigFrame {
            epoch_gen: epoch,
            codec: CameraCodec::H264,
            facing: CameraFacing::Front,
            rotation: CameraRotation::Deg0,
            width: 640,
            height: 360,
            fps: 30,
            sps_pps: vec![0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68, 0xce],
        };
        assert!(source.submit_config(&cfg, now));
        let slices = slice_camera_frame(
            epoch,
            1,
            1000,
            true,
            CameraFacing::Front,
            CameraRotation::Deg0,
            &vec![0xAB; 12_000],
            1162,
        )
        .unwrap();
        assert!(slices.len() > 8);
        for s in &slices {
            assert!(source.submit_slice(s.clone(), now));
        }
        assert_eq!(source.stats().overflow, 0);
        let (vo_tx, _vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 705);
        let (vi_tx, _vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 706);
        grant.drainer().drain_paired(&vo_tx, &vi_tx);
        assert_eq!(source.stats().sent, (1 + slices.len()) as u64);
    }

    #[test]
    fn drain_and_refill_resets_atomic_frame_accounting_and_legacy_cap() {
        use plugged_in_media::camera::{CameraRotation, slice_camera_frame};

        let track = desktop_camera_track(&[80u8; 32]);
        let (source, grant) = CameraSource::grant(track);
        let reader = grant.reader_paired(Arc::new(|| true));
        assert!(reader(&camera_grant_message(
            track,
            1,
            CameraFacing::Front,
            0
        )));
        let epoch = epoch_generation(track.generation, 1).get();
        let now = Instant::now();
        let (vo_tx, _vo_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 707);
        let (vi_tx, _vi_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 708);

        // Drain 4 atomic frames (each 2 slices), then refill 4 more atomic frames without eviction.
        for batch in 0..2u32 {
            for i in 0..4u32 {
                let fid = batch * 4 + i + 1;
                let slices = slice_camera_frame(
                    epoch,
                    fid,
                    u64::from(fid) * 1000,
                    true,
                    CameraFacing::Front,
                    CameraRotation::Deg0,
                    &vec![fid as u8; 1800],
                    1162,
                )
                .unwrap();
                assert_eq!(slices.len(), 2);
                assert!(source.submit_frame_atomic(slices, now));
            }
            assert_eq!(source.stats().overflow, 0);
            grant.drainer().drain_paired(&vo_tx, &vi_tx);
        }
        assert_eq!(source.stats().sent, 16);

        // With all atomic frames drained, legacy submissions revert to the 32-datagram cap.
        for i in 0..33u32 {
            let single = slice_camera_frame(
                epoch,
                100 + i,
                u64::from(100 + i) * 1000,
                false,
                CameraFacing::Front,
                CameraRotation::Deg0,
                b"legacy",
                1162,
            )
            .unwrap();
            assert!(source.submit_slice(single[0].clone(), now));
        }
        assert_eq!(source.stats().overflow, 1);
    }

    #[tokio::test]
    async fn camr_rearms_expired_host_after_90s_and_delivers_frames() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 911);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 912);
        let track = CameraTrack {
            codec: CameraCodec::H264,
            generation: NonZeroU64::new(7).unwrap(),
        };
        let rec = Arc::new(RecordingCameraReceiver::default());
        let mut host_sink = CameraSink::new(track, rec.clone());
        host_sink.set_peer_ucam(true);
        let (source, grant) = CameraSource::pending(track);
        let drainer = grant.drainer();
        drainer.mark_vo_active();

        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        // Advance past 90 s APPROVAL_TIMEOUT so host cancels to TimedOut.
        let t_expired = t0 + Duration::from_secs(95);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t_expired));
        assert_eq!(host_sink.state(), CameraState::TimedOut);

        while tokio::time::timeout(Duration::from_millis(20), viewer_vo.recv_raw_datagram())
            .await
            .is_ok()
        {}

        // Viewer enables camera -> authorises & emits CAMR.
        assert!(source.authorise());
        drainer.drain_paired(&viewer_vo, &viewer_vi);
        let camr = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(camr.as_ref(), camera_rearm_message(track));

        // Host handles CAMR -> re-arms to Waiting and emits fresh UCQ1 immediately.
        assert!(host_sink.receive_control_on_vo(&camr, t_expired + RENEW));
        assert_eq!(host_sink.state(), CameraState::Waiting);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t_expired + RENEW));
        let ucq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let (seq, facing, _) = parse_camera_grant(track, &ucq1).expect("valid UCQ1");
        assert_eq!(facing, CameraFacing::Front);
        assert!(grant.handle_control(&ucq1, Instant::now(), true));

        // Submit frame under new epoch and verify host accepts it as Receiving.
        let epoch = epoch_generation(track.generation, seq).get();
        let slice = slice_camera_frame(
            epoch,
            1,
            1000,
            true,
            CameraFacing::Front,
            CameraRotation::Deg0,
            b"idr-frame",
            1162,
        )
        .unwrap();
        assert!(host_sink.receive_media(&slice[0], t_expired + RENEW * 2));
        assert_eq!(host_sink.state(), CameraState::Receiving);
        assert_eq!(rec.media.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn camf_flips_host_facing_and_accepts_new_lens_without_stalling() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 921);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 922);
        let track = CameraTrack {
            codec: CameraCodec::H264,
            generation: NonZeroU64::new(9).unwrap(),
        };
        let rec = Arc::new(RecordingCameraReceiver::default());
        let mut host_sink = CameraSink::new(track, rec.clone());
        host_sink.set_peer_ucam(true);
        let (source, grant) = CameraSource::grant(track);
        let drainer = grant.drainer();
        drainer.mark_vo_active();

        let now = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, now));
        let ucq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(grant.handle_control(&ucq1, now, true));
        assert_eq!(source.facing(), CameraFacing::Front);

        // Viewer calls request_facing(Rear) -> sends CAMF on VO.
        assert!(source.request_facing(CameraFacing::Rear));
        // Source must NOT prematurely flip its facing before host acknowledges.
        assert_eq!(source.facing(), CameraFacing::Front);
        drainer.drain_paired(&viewer_vo, &viewer_vi);
        let camf = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_camera_flip_request(track, &camf),
            Some((CameraFacing::Rear, 1))
        );

        // Host handles CAMF -> updates requested_facing, bumps epoch, emits UCQ1(Rear).
        assert!(host_sink.receive_control_on_vo(&camf, now + RENEW));
        assert_eq!(host_sink.facing(), CameraFacing::Rear);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, now + RENEW));
        let mut saw_rear_ucq1 = None;
        while let Ok(Ok(msg)) =
            tokio::time::timeout(Duration::from_millis(50), viewer_vo.recv_raw_datagram()).await
        {
            if let Some(parsed) = parse_camera_grant(track, &msg) {
                saw_rear_ucq1 = Some((msg, parsed));
            }
        }
        let (ucq_rear, (seq_rear, facing_rear, _)) =
            saw_rear_ucq1.expect("host sends UCQ1 with Rear facing");
        assert_eq!(facing_rear, CameraFacing::Rear);
        assert!(grant.handle_control(&ucq_rear, now + RENEW, true));
        assert_eq!(source.facing(), CameraFacing::Rear);

        // Rear-lens frame under new epoch is accepted cleanly.
        let epoch_rear = epoch_generation(track.generation, seq_rear).get();
        let rear_slice = slice_camera_frame(
            epoch_rear,
            1,
            2000,
            true,
            CameraFacing::Rear,
            CameraRotation::Deg0,
            b"rear-idr",
            1162,
        )
        .unwrap();
        assert!(host_sink.receive_media(&rear_slice[0], now + RENEW * 2));
        assert_eq!(host_sink.state(), CameraState::Receiving);
        assert_eq!(rec.media.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn camk_pli_request_propagates_from_host_receiver_to_viewer_source() {
        struct PliReceiver(AtomicBool);
        impl CameraReceiver for PliReceiver {
            fn media(&self, _: &[u8]) {}
            fn mute(&self, _: bool) {}
            fn stop(&self) {}
            fn take_keyframe_request(&self) -> bool {
                self.0.swap(false, Ordering::AcqRel)
            }
        }
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 931);
        let (host_vi, _viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 932);
        let track = CameraTrack {
            codec: CameraCodec::H264,
            generation: NonZeroU64::new(11).unwrap(),
        };
        let pli_flag = Arc::new(PliReceiver(AtomicBool::new(true)));
        let mut host_sink = CameraSink::new(track, pli_flag);
        host_sink.set_peer_ucam(true);
        let (source, grant) = CameraSource::grant(track);
        let now = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, now));
        let mut camk = None;
        while let Ok(Ok(msg)) =
            tokio::time::timeout(Duration::from_millis(50), viewer_vo.recv_raw_datagram()).await
        {
            if let Some(parsed) = parse_camera_grant(track, &msg) {
                assert_eq!(parsed.1, CameraFacing::Front);
                assert!(grant.handle_control(&msg, now, true));
            } else if msg.len() == CAMERA_CONTROL_SEQ_LEN && msg[0..4] == TAG_CAMK {
                camk = Some(msg);
            }
        }
        let camk = camk.expect("host must emit CAMK when receiver reports loss");
        assert!(grant.handle_control(&camk, now, true));
        assert!(source.take_keyframe_request());
        assert!(!source.take_keyframe_request());
    }

    #[tokio::test]
    async fn camr_refused_after_host_disable_or_cancel_never_emits_ucq1() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 941);
        let (host_vi, _viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 942);
        let track = CameraTrack {
            codec: CameraCodec::H264,
            generation: NonZeroU64::new(13).unwrap(),
        };
        let rec = Arc::new(RecordingCameraReceiver::default());
        let t0 = Instant::now();

        // Case A: host explicitly disables camera via set_camera_enabled(false).
        let mut disabled_sink = CameraSink::new(track, rec.clone());
        disabled_sink.set_peer_ucam(true);
        disabled_sink.set_camera_enabled(false);
        assert_eq!(disabled_sink.state(), CameraState::Off);
        assert!(disabled_sink.receive_control_on_vo(&camera_rearm_message(track), t0 + RENEW));
        assert_eq!(disabled_sink.state(), CameraState::Off);
        assert!(disabled_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW));
        assert!(
            tokio::time::timeout(Duration::from_millis(40), viewer_vo.recv_raw_datagram())
                .await
                .is_err(),
            "host must not emit UCQ1 after set_camera_enabled(false) + CAMR"
        );

        // Case B: host explicitly cancels pending camera offer via cancel_camera_request().
        let mut cancelled_sink = CameraSink::new(track, rec);
        cancelled_sink.set_peer_ucam(true);
        cancelled_sink.cancel_camera_request();
        assert_eq!(cancelled_sink.state(), CameraState::Off);
        assert!(cancelled_sink.receive_control_on_vo(&camera_rearm_message(track), t0 + RENEW * 2));
        assert_eq!(cancelled_sink.state(), CameraState::Off);
        assert!(cancelled_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW * 2));
        assert!(
            tokio::time::timeout(Duration::from_millis(40), viewer_vo.recv_raw_datagram())
                .await
                .is_err(),
            "host must not emit UCQ1 after cancel_camera_request() + CAMR"
        );

        // Host re-enabling clears host_disabled so a later natural expiry can re-arm again.
        cancelled_sink.set_camera_enabled(true);
        assert!(cancelled_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW * 3));
        let _ = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(cancelled_sink.tick_paired(&host_vo, &host_vi, t0 + Duration::from_secs(95)));
        assert_eq!(cancelled_sink.state(), CameraState::TimedOut);
        assert!(cancelled_sink.receive_control_on_vo(
            &camera_rearm_message(track),
            t0 + Duration::from_secs(95) + RENEW,
        ));
        assert_eq!(cancelled_sink.state(), CameraState::Waiting);
    }

    #[tokio::test]
    async fn camr_retries_after_first_datagram_drop_and_stops_on_ucq1() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 943);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 944);
        let track = CameraTrack {
            codec: CameraCodec::H264,
            generation: NonZeroU64::new(15).unwrap(),
        };
        let rec = Arc::new(RecordingCameraReceiver::default());
        let mut host_sink = CameraSink::new(track, rec.clone());
        host_sink.set_peer_ucam(true);
        let (source, grant) = CameraSource::pending(track);
        let drainer = grant.drainer();
        drainer.mark_vo_active();

        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        let t_exp = t0 + Duration::from_secs(95);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t_exp));
        assert_eq!(host_sink.state(), CameraState::TimedOut);
        while tokio::time::timeout(Duration::from_millis(20), viewer_vo.recv_raw_datagram())
            .await
            .is_ok()
        {}

        // First CAMR is sent and intentionally dropped.
        assert!(source.authorise());
        drainer.drain_paired_at(&viewer_vo, &viewer_vi, t_exp);
        let dropped = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dropped.as_ref(), camera_rearm_message(track));

        // No retry before 250 ms.
        drainer.drain_paired_at(&viewer_vo, &viewer_vi, t_exp + Duration::from_millis(100));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), host_vo.recv_raw_datagram())
                .await
                .is_err()
        );

        // Retry fires at 250 ms, re-arms host, and stops retrying once UCQ1 arrives.
        drainer.drain_paired_at(&viewer_vo, &viewer_vi, t_exp + REARM_RETRY_INTERVAL);
        let retry = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retry.as_ref(), camera_rearm_message(track));
        assert!(host_sink.receive_control_on_vo(&retry, t_exp + REARM_RETRY_INTERVAL));
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t_exp + REARM_RETRY_INTERVAL));
        let ucq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let (seq, _, _) = parse_camera_grant(track, &ucq1).expect("valid UCQ1");
        assert!(grant.handle_control(&ucq1, Instant::now(), true));
        assert_eq!(drainer.next_retry_deadline(), None);

        let epoch = epoch_generation(track.generation, seq).get();
        let slice = slice_camera_frame(
            epoch,
            1,
            1000,
            true,
            CameraFacing::Front,
            CameraRotation::Deg0,
            b"idr-frame",
            1162,
        )
        .unwrap();
        assert!(host_sink.receive_media(&slice[0], t_exp + REARM_RETRY_INTERVAL + RENEW));
        assert_eq!(host_sink.state(), CameraState::Receiving);
        assert_eq!(rec.media.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn camf_retries_after_first_datagram_drop_and_flips_on_retry() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 945);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 946);
        let track = CameraTrack {
            codec: CameraCodec::H264,
            generation: NonZeroU64::new(17).unwrap(),
        };
        let rec = Arc::new(RecordingCameraReceiver::default());
        let mut host_sink = CameraSink::new(track, rec.clone());
        host_sink.set_peer_ucam(true);
        let (source, grant) = CameraSource::grant(track);
        let drainer = grant.drainer();
        drainer.mark_vo_active();

        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        let ucq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(grant.handle_control(&ucq1, t0, true));

        // Viewer requests Rear -> first CAMF is dropped.
        assert!(source.request_facing(CameraFacing::Rear));
        drainer.drain_paired_at(&viewer_vo, &viewer_vi, t0);
        let dropped_camf =
            tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(
            parse_camera_flip_request(track, &dropped_camf),
            Some((CameraFacing::Rear, 1))
        );
        assert!(source.has_pending_flip_request());

        // Host sends unchanged UCQ1(Front) -> retries stay armed.
        let ucq_front = camera_grant_message(track, 0, CameraFacing::Front, 0);
        assert!(grant.handle_control(&ucq_front, t0 + Duration::from_millis(100), true));
        assert!(source.has_pending_flip_request());

        // At 250 ms, second CAMF retries automatically and flips the host.
        drainer.drain_paired_at(&viewer_vo, &viewer_vi, t0 + FLIP_RETRY_INTERVAL);
        let retry_camf = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_camera_flip_request(track, &retry_camf),
            Some((CameraFacing::Rear, 1))
        );
        assert!(host_sink.receive_control_on_vo(&retry_camf, t0 + FLIP_RETRY_INTERVAL));
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + FLIP_RETRY_INTERVAL));
        let mut saw_rear = None;
        while let Ok(Ok(msg)) =
            tokio::time::timeout(Duration::from_millis(50), viewer_vo.recv_raw_datagram()).await
        {
            if let Some(parsed) = parse_camera_grant(track, &msg)
                && parsed.1 == CameraFacing::Rear
            {
                saw_rear = Some((msg, parsed));
            }
        }
        let (ucq_rear, (seq_rear, _, _)) = saw_rear.expect("host sends UCQ1(Rear)");
        assert!(grant.handle_control(&ucq_rear, t0 + FLIP_RETRY_INTERVAL, true));
        assert_eq!(source.facing(), CameraFacing::Rear);
        assert!(!source.has_pending_flip_request());
        assert!(!source.take_flip_timeout());

        let epoch_rear = epoch_generation(track.generation, seq_rear).get();
        let rear_slice = slice_camera_frame(
            epoch_rear,
            1,
            2000,
            true,
            CameraFacing::Rear,
            CameraRotation::Deg0,
            b"rear-idr",
            1162,
        )
        .unwrap();
        assert!(host_sink.receive_media(&rear_slice[0], t0 + FLIP_RETRY_INTERVAL + RENEW));
        assert_eq!(host_sink.state(), CameraState::Receiving);
        assert_eq!(rec.media.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn camk_pli_within_cooldown_is_latched_and_fires_at_200ms() {
        struct PliFlagReceiver(AtomicBool);
        impl CameraReceiver for PliFlagReceiver {
            fn media(&self, _: &[u8]) {}
            fn mute(&self, _: bool) {}
            fn stop(&self) {}
            fn take_keyframe_request(&self) -> bool {
                self.0.swap(false, Ordering::AcqRel)
            }
        }
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 947);
        let (host_vi, _viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 948);
        let track = CameraTrack {
            codec: CameraCodec::H264,
            generation: NonZeroU64::new(19).unwrap(),
        };
        let pli_flag = Arc::new(PliFlagReceiver(AtomicBool::new(true)));
        let mut host_sink = CameraSink::new(track, pli_flag.clone());
        host_sink.set_peer_ucam(true);

        let drain_camk = || async {
            let mut found = Vec::new();
            while let Ok(Ok(msg)) =
                tokio::time::timeout(Duration::from_millis(30), viewer_vo.recv_raw_datagram()).await
            {
                if let Some(seq) = parse_camera_sequenced(track, TAG_CAMK, &msg) {
                    found.push(seq);
                }
            }
            found
        };

        // Initial PLI fires immediately as seq=1.
        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        assert_eq!(drain_camk().await, vec![1]);

        // Second PLI raised at +50 ms is latched (NOT emitted yet, NOT dropped).
        pli_flag.0.store(true, Ordering::Release);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + Duration::from_millis(50)));
        assert!(drain_camk().await.is_empty());

        // Still inside 200 ms cooldown at +150 ms -> still latched.
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + Duration::from_millis(150)));
        assert!(drain_camk().await.is_empty());

        // Once 200 ms elapses, the latched PLI fires automatically as seq=2.
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + PLI_MIN_INTERVAL));
        assert_eq!(drain_camk().await, vec![2]);
    }
}
