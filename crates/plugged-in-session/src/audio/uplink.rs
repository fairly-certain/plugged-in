//! Uplink microphone protocol (`UMIC` / `UMQ1` / `UMP1` / `UMX1` / `UMW1` / `UME1` + `MIC1`/`MIC2`).
//!
//! Inverted roles relative to downlink desktop audio:
//! - Viewer owns [`MicSource`] (uplink sender), starting with `awaiting_consent = true`
//!   unless explicitly granted.
//! - Host owns [`MicSink`] (uplink receiver), strictly opt-in and fail-closed on relay,
//!   pair replacement, or shutdown.
//!
//! All control and media traffic rides the dedicated `VO` control leg and is intercepted
//! before `PinnedHostInputProcessor` so mic traffic never refreshes input deadman or ABR.
#![forbid(unsafe_code)]

use bytes::Bytes;
use plugged_in_media::audio::{Codec, MAGIC_MIC1, MAGIC_MIC2, MicTrack, PERIOD_US};
use plugged_in_transport::TransportSession;
use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub(crate) const RENEW: Duration = Duration::from_millis(100);
pub(crate) const LEASE: Duration = Duration::from_millis(1000);
pub(crate) const MAX_AGE: Duration = Duration::from_millis(35);
pub(crate) const REARM_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const REARM_MAX_RETRIES: u8 = 12;
const CAPACITY: usize = 8;
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(8);
const WARM_TIMEOUT: Duration = Duration::from_secs(10);
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(90);

pub const TAG_UMQ1: [u8; 4] = *b"UMQ1";
pub const TAG_UMP1: [u8; 4] = *b"UMP1";
pub const TAG_UMX1: [u8; 4] = *b"UMX1";
pub const TAG_UMW1: [u8; 4] = *b"UMW1";
pub const TAG_UME1: [u8; 4] = *b"UME1";
pub const TAG_UMM1: [u8; 4] = *b"UMM1";
/// Viewer-to-host opt-in re-arm datagram (`MICR`) sent when the viewer enables its mic
/// while no active host grant exists (for example after the 90 s offer window expired).
pub const TAG_MICR: [u8; 4] = *b"MICR";
pub const MIC_CONTROL_LEN: usize = 13;
pub const MIC_CONTROL_SEQ_LEN: usize = 21;

/// Return the preferred uplink microphone codec for the current platform.
///
/// On Android, probes `AMediaCodec` (`audio/opus`) for verified 5 ms (240-sample)
/// framing and automatically falls back to `Codec::PcmS16Le` when unsupported.
#[must_use]
pub fn preferred_mic_codec() -> Codec {
    #[cfg(target_os = "android")]
    {
        if plugged_in_media::android::mic_capture::probe_5ms_opus_encoder() {
            Codec::Opus
        } else {
            Codec::PcmS16Le
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        Codec::Opus
    }
}

/// Derive a per-session uplink mic track discriminator using an explicit codec.
/// Authentication belongs to the mutually pinned legs.
#[must_use]
pub fn desktop_mic_track_with_codec(binding: &[u8; 32], codec: Codec) -> MicTrack {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"plugged-in/desktop-mic/v1");
    hash.update(binding);
    let bytes = hash.finalize();
    let id = u64::from_le_bytes(bytes[..8].try_into().expect("SHA256 prefix"));
    MicTrack {
        codec,
        generation: NonZeroU64::new(id).unwrap_or(NonZeroU64::MIN),
    }
}

/// Per-session discriminator only. Authentication belongs to the mutually pinned legs.
#[must_use]
pub fn desktop_mic_track(binding: &[u8; 32]) -> MicTrack {
    desktop_mic_track_with_codec(binding, Codec::Opus)
}

/// Derive a per-session uplink mic track for the viewer using [`preferred_mic_codec`].
/// On Android this automatically selects `Codec::PcmS16Le` when 5 ms Opus encoding is unavailable.
#[must_use]
pub fn desktop_mic_track_for_viewer(binding: &[u8; 32]) -> MicTrack {
    desktop_mic_track_with_codec(binding, preferred_mic_codec())
}

/// Convenience wrapper deriving the 32-byte binding digest from a string binding token.
#[must_use]
pub fn desktop_mic_track_for_binding(binding: &str) -> MicTrack {
    use sha2::{Digest, Sha256};
    let digest: [u8; 32] = Sha256::digest(binding.as_bytes()).into();
    desktop_mic_track(&digest)
}

pub(crate) fn mic_hint(track: MicTrack, tag: [u8; 4]) -> [u8; MIC_CONTROL_LEN] {
    let mut msg = mic_stop_message(track);
    msg[..4].copy_from_slice(&tag);
    msg
}

pub(crate) fn mic_stop_message(track: MicTrack) -> [u8; MIC_CONTROL_LEN] {
    let mut out = [0; MIC_CONTROL_LEN];
    out[..4].copy_from_slice(&TAG_UMX1);
    out[4] = match track.codec {
        Codec::PcmS16Le => 0,
        Codec::Opus => 1,
    };
    out[5..].copy_from_slice(&track.generation.get().to_le_bytes());
    out
}

/// 21-byte sequenced control datagram (`UMQ1` renewal or `UMP1` pause/ack):
/// `[tag; 4] | codec_u8 | generation_u64_le | control_seq_u64_le`.
pub(crate) fn mic_sequenced(track: MicTrack, tag: [u8; 4], seq: u64) -> [u8; MIC_CONTROL_SEQ_LEN] {
    let mut out = [0; MIC_CONTROL_SEQ_LEN];
    out[..4].copy_from_slice(&tag);
    out[4] = match track.codec {
        Codec::PcmS16Le => 0,
        Codec::Opus => 1,
    };
    out[5..13].copy_from_slice(&track.generation.get().to_le_bytes());
    out[13..21].copy_from_slice(&seq.to_le_bytes());
    out
}

pub(crate) fn parse_mic_sequenced(track: MicTrack, tag: [u8; 4], bytes: &[u8]) -> Option<u64> {
    if bytes.len() != MIC_CONTROL_SEQ_LEN || bytes[..4] != tag {
        return None;
    }
    let expected_codec = match track.codec {
        Codec::PcmS16Le => 0,
        Codec::Opus => 1,
    };
    if bytes[4] != expected_codec {
        return None;
    }
    let gen_bytes: [u8; 8] = bytes[5..13].try_into().ok()?;
    if u64::from_le_bytes(gen_bytes) != track.generation.get() {
        return None;
    }
    let seq_bytes: [u8; 8] = bytes[13..21].try_into().ok()?;
    Some(u64::from_le_bytes(seq_bytes))
}

/// Bijective per-epoch media generation derived from the session track generation and
/// monotonic `control_seq`. Returns `base` unchanged for epoch `0` and strictly distinct
/// non-zero generations for all subsequent mute/resume epochs, binding `MIC1`/`MIC2`
/// frames to the active request epoch without expanding the wire header.
pub(crate) fn epoch_generation(base: NonZeroU64, control_seq: u64) -> NonZeroU64 {
    let raw = (((u128::from(base.get() - 1) + u128::from(control_seq)) % u128::from(u64::MAX)) + 1)
        as u64;
    NonZeroU64::new(raw).expect("1..=u64::MAX is non-zero")
}

fn stamp_mic_generation(packet: &mut [u8], generation: NonZeroU64) {
    if packet.len() >= 13 {
        packet[5..13].copy_from_slice(&generation.get().to_le_bytes());
    }
}

pub(crate) fn mic_rearm_message(track: MicTrack) -> [u8; MIC_CONTROL_LEN] {
    mic_hint(track, TAG_MICR)
}

#[must_use]
pub(crate) fn is_host_mic_control_datagram(dgram: &[u8]) -> bool {
    (dgram.len() == MIC_CONTROL_SEQ_LEN && matches!(&dgram[0..4], b"UMQ1" | b"UMP1" | b"UMM1"))
        || (dgram.len() == MIC_CONTROL_LEN
            && matches!(&dgram[0..4], b"UMX1" | b"UMW1" | b"UME1" | b"MICR"))
}

#[must_use]
pub(crate) fn is_viewer_mic_control_datagram(dgram: &[u8]) -> bool {
    (dgram.len() == MIC_CONTROL_SEQ_LEN && matches!(&dgram[0..4], b"UMQ1" | b"UMP1"))
        || (dgram.len() == MIC_CONTROL_LEN && dgram[0..4] == TAG_UMX1)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum MicState {
    Off = 0,
    Waiting = 1,
    Receiving = 2,
    Muted = 3,
    Stopped = 4,
    AwaitingViewer = 5,
    TimedOut = 6,
    Unavailable = 7,
    OutputFailed = 8,
    CaptureFailed = 9,
    Interrupted = 10,
}

#[derive(Clone)]
pub struct MicIndicator(Arc<AtomicU8>);

impl MicIndicator {
    pub(crate) fn new(state: MicState) -> Self {
        Self(Arc::new(AtomicU8::new(state as u8)))
    }

    fn set(&self, value: MicState) {
        self.0.store(value as u8, Ordering::Release);
    }

    #[must_use]
    pub fn get(&self) -> MicState {
        match self.0.load(Ordering::Acquire) {
            0 => MicState::Off,
            1 => MicState::Waiting,
            2 => MicState::Receiving,
            3 => MicState::Muted,
            5 => MicState::AwaitingViewer,
            6 => MicState::TimedOut,
            7 => MicState::Unavailable,
            8 => MicState::OutputFailed,
            9 => MicState::CaptureFailed,
            10 => MicState::Interrupted,
            _ => MicState::Stopped,
        }
    }
}

/// Thread-safe handle allowing UI/seat code to enable, disable, or cancel uplink mic
/// requests while [`MicSink`] is owned by the host `ctrl_task`.
/// Preserves ordered transitions (e.g. rapid disable -> enable or cancel -> enable
/// between 100 ms ticks) so mute boundaries are never lost.
#[derive(Clone)]
pub struct MicControlHandle {
    status: MicIndicator,
    commands: Arc<Mutex<VecDeque<u8>>>,
}

const CMD_ENABLE: u8 = 1;
const CMD_DISABLE: u8 = 2;
const CMD_CANCEL: u8 = 3;
const MAX_PENDING_COMMANDS: usize = 64;

impl MicControlHandle {
    fn new(status: MicIndicator) -> Self {
        Self {
            status,
            commands: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    #[must_use]
    pub fn state(&self) -> MicState {
        self.status.get()
    }

    fn enqueue(&self, cmd: u8) {
        let mut q = self.commands.lock().unwrap();
        if q.back() == Some(&cmd) {
            return;
        }
        if q.len() >= MAX_PENDING_COMMANDS {
            // Preserve the most recent boundary (disable/cancel) if present.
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

    pub fn set_mic_enabled(&self, enabled: bool) {
        self.enqueue(if enabled { CMD_ENABLE } else { CMD_DISABLE });
    }

    pub fn cancel_mic_request(&self) {
        self.enqueue(CMD_CANCEL);
    }

    fn drain_commands(&self) -> Vec<u8> {
        let mut q = self.commands.lock().unwrap();
        q.drain(..).collect()
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicStats {
    pub sent: u64,
    pub bytes: u64,
    pub expired: u64,
    pub overflow: u64,
    pub rejected: u64,
}

struct QueuedMicPacket {
    captured: Instant,
    bytes: Bytes,
    fallback: Option<(Instant, Bytes)>,
}

#[derive(Default)]
struct SourceState {
    until: Option<Instant>,
    active_since: Option<Instant>,
    queue: VecDeque<QueuedMicPacket>,
    revoked: bool,
    send_stop: bool,
    local_gen: u64,
    control_seq: u64,
    paused_seq: Option<u64>,
    send_pause_ack_seq: Option<u64>,
    awaiting_consent: bool,
    pending_hint: bool,
    locally_muted: bool,
    send_local_mute_hint: bool,
    rearm_retries_left: u8,
    rearm_next_at: Option<Instant>,
    failed: bool,
    stats: MicStats,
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

    fn pause_at(&mut self, seq: u64) {
        self.until = None;
        self.active_since = None;
        self.queue.clear();
        self.pending_hint = false;
        self.send_local_mute_hint = false;
        self.clear_rearm();
        self.control_seq = self.control_seq.max(seq);
        self.paused_seq = Some(seq);
        self.send_pause_ack_seq = Some(seq);
    }

    fn revoke(&mut self) {
        self.revoked = true;
        self.active_since = None;
        self.queue.clear();
        self.pending_hint = false;
        self.send_local_mute_hint = false;
        self.clear_rearm();
        self.send_pause_ack_seq = None;
        self.send_stop |= self.until.take().is_some();
    }
}

struct SourceShared {
    track: MicTrack,
    state: Mutex<SourceState>,
    ready: Notify,
    pending: AtomicBool,
    vo_active: AtomicBool,
    vo_redundancy: AtomicBool,
}

impl SourceShared {
    fn wake(&self) {
        self.pending.store(true, Ordering::Release);
        self.ready.notify_one();
    }

    fn revoke(&self) {
        let mut s = self.state.lock().unwrap();
        if !s.revoked {
            s.revoke();
            self.wake();
        }
    }

    fn renew(&self, bytes: &[u8], now: Instant, both_direct: bool) -> bool {
        if bytes == mic_stop_message(self.track) {
            self.revoke();
            return true;
        }
        if let Some(seq) = parse_mic_sequenced(self.track, TAG_UMP1, bytes) {
            let mut s = self.state.lock().unwrap();
            if !both_direct || s.until.is_some_and(|end| now >= end) {
                s.revoke();
                self.wake();
            } else if !s.revoked && seq >= s.control_seq {
                s.pause_at(seq);
                self.wake();
            }
            return true;
        }
        let Some(seq) = parse_mic_sequenced(self.track, TAG_UMQ1, bytes) else {
            return false;
        };
        let mut s = self.state.lock().unwrap();
        if !both_direct || s.until.is_some_and(|end| now >= end) {
            s.revoke();
        }
        if s.revoked {
            // Retry lost stop notice on the next host renewal.
            s.send_stop = true;
            self.wake();
            false
        } else if s.paused_seq.is_some_and(|p| seq <= p) || seq < s.control_seq {
            // Ignore delayed pre-mute or stale-epoch renewals so reordered UMQ1
            // datagrams can never restart capture while muted.
            true
        } else if s.awaiting_consent {
            // Never bank requests while waiting for local viewer approval.
            s.control_seq = seq;
            s.paused_seq = None;
            s.send_pause_ack_seq = None;
            s.clear_rearm();
            s.pending_hint = true;
            self.wake();
            true
        } else {
            let starting_epoch = s.until.is_none() || seq != s.control_seq;
            s.control_seq = seq;
            s.paused_seq = None;
            s.send_pause_ack_seq = None;
            s.clear_rearm();
            s.until = Some(now + LEASE);
            if starting_epoch {
                s.active_since = Some(now);
                s.queue.clear();
            }
            if s.locally_muted {
                s.send_local_mute_hint = true;
                self.wake();
            }
            true
        }
    }
}

/// Viewer-side producer for one explicitly authorised uplink mic track.
/// Dropping it revokes the grant.
pub struct MicSource(Arc<SourceShared>);

/// Non-cloneable grant half consumed by one pinned viewer session.
pub struct MicGrant(Arc<SourceShared>);

/// Internal drain handle owned by the viewer's dedicated `mic_tx_task`.
#[derive(Clone)]
pub(crate) struct MicDrainer(Arc<SourceShared>);

impl MicDrainer {
    #[must_use]
    pub(crate) fn track(&self) -> MicTrack {
        self.0.track
    }

    pub(crate) async fn ready(&self) {
        self.0.ready.notified().await;
    }

    pub(crate) fn wake(&self) {
        self.0.wake();
    }

    pub(crate) fn mark_vo_active(&self) {
        self.0.vo_active.store(true, Ordering::Release);
    }

    pub(crate) fn mark_vo_redundancy(&self) {
        self.0.vo_redundancy.store(true, Ordering::Release);
    }

    pub(crate) fn revoke(&self) {
        self.0.revoke();
    }

    pub(crate) fn next_retry_deadline(&self) -> Option<Instant> {
        let s = self.0.state.lock().unwrap();
        (!s.revoked
            && !s.locally_muted
            && !s.awaiting_consent
            && s.until.is_none()
            && s.rearm_retries_left > 0)
            .then_some(s.rearm_next_at)
            .flatten()
    }

    pub(crate) fn drain_paired(
        &self,
        tx_session: &impl TransportSession,
        other_session: &impl TransportSession,
    ) {
        self.drain_paired_at(tx_session, other_session, Instant::now());
    }

    pub(crate) fn drain_paired_at(
        &self,
        tx_session: &impl TransportSession,
        other_session: &impl TransportSession,
        now: Instant,
    ) {
        drain_shared_at(
            &self.0,
            tx_session,
            || !other_session.is_closed() && !other_session.network_path().is_relayed(),
            now,
        );
    }
}

impl MicSource {
    /// Return the negotiated uplink track descriptor (codec and session generation).
    #[must_use]
    pub fn track(&self) -> MicTrack {
        self.0.track
    }

    /// Create an already-authorised uplink mic source (e.g. after viewer mic approval).
    pub fn grant(track: MicTrack) -> (Self, MicGrant) {
        let shared = Arc::new(SourceShared {
            track,
            state: Mutex::default(),
            ready: Notify::new(),
            pending: AtomicBool::new(false),
            vo_active: AtomicBool::new(false),
            vo_redundancy: AtomicBool::new(false),
        });
        (Self(shared.clone()), MicGrant(shared))
    }

    /// Create a dormant uplink mic source awaiting explicit viewer consent.
    pub fn pending(track: MicTrack) -> (Self, MicGrant) {
        let (source, grant) = Self::grant(track);
        source.0.state.lock().unwrap().awaiting_consent = true;
        (source, grant)
    }

    /// One-way consent transition. A revoked or previously approved grant cannot rearm.
    pub fn authorise(&self) -> bool {
        let mut s = self.0.state.lock().unwrap();
        if s.revoked || !s.awaiting_consent {
            return false;
        }
        s.awaiting_consent = false;
        s.pending_hint = false;
        if s.until.is_none() {
            s.arm_rearm();
            self.0.wake();
        }
        true
    }

    /// Explicitly request that an authorized host re-arm an expired/idle mic offer (`MICR`).
    /// No-op when revoked or while an active host lease is already present.
    pub fn request_rearm(&self) -> bool {
        let mut s = self.0.state.lock().unwrap();
        if s.revoked || s.until.is_some_and(|end| Instant::now() < end) {
            return false;
        }
        s.arm_rearm();
        self.0.wake();
        true
    }

    #[must_use]
    pub fn revoked(&self) -> bool {
        let s = self.0.state.lock().unwrap();
        s.revoked || s.until.is_some_and(|end| Instant::now() >= end)
    }

    #[must_use]
    pub fn requested(&self) -> bool {
        self.0
            .state
            .lock()
            .unwrap()
            .until
            .is_some_and(|end| Instant::now() < end)
    }

    /// Synchronously advance the local mute generation and clear all queued packets
    /// so in-flight encoders holding an older `local_gen` are rejected under the source lock.
    pub fn bump_local_gen_and_clear(&self) -> u64 {
        let mut s = self.0.state.lock().unwrap();
        s.local_gen = s.local_gen.wrapping_add(1);
        s.queue.clear();
        s.local_gen
    }

    /// Mark the viewer microphone locally muted or unmuted, advancing `local_gen` and
    /// clearing queued packets synchronously under the source lock.
    ///
    /// While muted on an active unrevoked lease, emits a 21-byte sequenced `UMM1` liveness
    /// heartbeat carrying `local_gen` so the host keeps the session resumable across mutes
    /// longer than `LEASE` without weakening the audio deadman.
    pub fn set_locally_muted(&self, muted: bool) -> u64 {
        let mut s = self.0.state.lock().unwrap();
        s.local_gen = s.local_gen.wrapping_add(1);
        s.queue.clear();
        s.locally_muted = muted;
        if muted {
            s.clear_rearm();
            if !s.revoked && s.until.is_some() {
                s.send_local_mute_hint = true;
                self.0.wake();
            }
        } else {
            s.send_local_mute_hint = false;
            if !s.revoked && s.until.is_none() {
                s.arm_rearm();
                self.0.wake();
            }
        }
        s.local_gen
    }

    /// Return `Some((local_gen, control_seq))` only when the grant is active, unrevoked,
    /// not locally muted, and its host lease has not expired.
    #[must_use]
    pub fn active_session_epoch(&self) -> Option<(u64, u64)> {
        let s = self.0.state.lock().unwrap();
        (!s.revoked && !s.locally_muted && s.until.is_some_and(|end| Instant::now() < end))
            .then_some((s.local_gen, s.control_seq))
    }

    /// True only when both `MAGIC_UMIC` and `MAGIC_ARED` are negotiated on `VO`.
    #[must_use]
    pub fn redundancy_enabled(&self) -> bool {
        self.0.vo_active.load(Ordering::Acquire) && self.0.vo_redundancy.load(Ordering::Acquire)
    }

    pub fn capture_failed(&self) {
        let mut s = self.0.state.lock().unwrap();
        if !s.revoked {
            s.failed = true;
            s.revoke();
            self.0.wake();
        }
    }

    /// Mark capture failed and revoke the grant only if unrevoked and `(local_gen, control_seq)`
    /// still matches under the source mutex. Returns `false` if the failure belonged to a
    /// superseded epoch (e.g. during a concurrent mute/resume) without touching the new session.
    pub fn capture_failed_for_epoch(
        &self,
        expected_local_gen: u64,
        expected_control_seq: u64,
    ) -> bool {
        let mut s = self.0.state.lock().unwrap();
        if s.revoked || s.local_gen != expected_local_gen || s.control_seq != expected_control_seq {
            return false;
        }
        s.failed = true;
        s.revoke();
        self.0.wake();
        true
    }

    /// Submit a framed `MIC1` packet stamped when its samples were captured locally.
    pub fn submit(&self, packet: Vec<u8>, captured: Instant) -> bool {
        self.submit_queued(packet, captured, None, None)
    }

    /// Submit a framed `MIC1` packet only if `(local_gen, control_seq)` still matches
    /// the source state under lock (rejecting in-flight audio across local mute or host pause).
    pub fn submit_for_epoch(
        &self,
        packet: Vec<u8>,
        captured: Instant,
        expected_local_gen: u64,
        expected_control_seq: u64,
    ) -> bool {
        self.submit_queued(
            packet,
            captured,
            None,
            Some((expected_local_gen, expected_control_seq)),
        )
    }

    /// Submit a `MIC2` packet alongside a matching `MIC1` primary-only fallback so
    /// drain strips expired redundancy (`>= MAX_AGE`) without dropping a fresh primary.
    pub fn submit_with_redundancy(
        &self,
        packet: Vec<u8>,
        captured: Instant,
        fallback_mic1: Vec<u8>,
        redundant_captured: Instant,
    ) -> bool {
        self.submit_queued(
            packet,
            captured,
            Some((redundant_captured, fallback_mic1)),
            None,
        )
    }

    /// Submit a `MIC2` packet with matching `MIC1` fallback only if `(local_gen, control_seq)`
    /// still matches the source state under lock.
    pub fn submit_with_redundancy_for_epoch(
        &self,
        packet: Vec<u8>,
        captured: Instant,
        fallback_mic1: Vec<u8>,
        redundant_captured: Instant,
        expected_local_gen: u64,
        expected_control_seq: u64,
    ) -> bool {
        self.submit_queued(
            packet,
            captured,
            Some((redundant_captured, fallback_mic1)),
            Some((expected_local_gen, expected_control_seq)),
        )
    }

    fn submit_queued(
        &self,
        mut packet: Vec<u8>,
        captured: Instant,
        mut fallback: Option<(Instant, Vec<u8>)>,
        expected_epoch: Option<(u64, u64)>,
    ) -> bool {
        let mut s = self.0.state.lock().unwrap();
        let now = Instant::now();
        if let Some((expected_local_gen, expected_control_seq)) = expected_epoch
            && (s.revoked
                || s.local_gen != expected_local_gen
                || s.control_seq != expected_control_seq)
        {
            s.stats.rejected += 1;
            return false;
        }
        let Some((primary_idx, primary_payload)) = self.0.track.parse(&packet) else {
            s.stats.rejected += 1;
            return false;
        };
        if s.locally_muted
            || s.until.is_none_or(|end| now >= end)
            || captured > now
            || s.active_since.is_some_and(|start| captured < start)
        {
            s.stats.rejected += 1;
            return false;
        }
        let is_mic2 = packet.starts_with(&MAGIC_MIC2);
        if is_mic2 && fallback.is_none() {
            s.stats.rejected += 1;
            return false;
        }
        if let Some((red_at, ref fb)) = fallback {
            let valid_fb = red_at <= captured
                && fb.starts_with(&MAGIC_MIC1)
                && self.0.track.parse(fb).is_some_and(|(fb_idx, fb_payload)| {
                    fb_idx == primary_idx && fb_payload == primary_payload
                });
            if !valid_fb {
                s.stats.rejected += 1;
                return false;
            }
        }
        if now.duration_since(captured) >= MAX_AGE {
            s.stats.expired += 1;
            return false;
        }
        let wire_gen = epoch_generation(self.0.track.generation, s.control_seq);
        if wire_gen != self.0.track.generation {
            stamp_mic_generation(&mut packet, wire_gen);
            if let Some((_, ref mut fb)) = fallback {
                stamp_mic_generation(fb, wire_gen);
            }
        }
        let queued = match fallback {
            Some((red_at, fb))
                if now.duration_since(red_at) >= MAX_AGE
                    || s.active_since.is_some_and(|start| red_at < start) =>
            {
                QueuedMicPacket {
                    captured,
                    bytes: fb.into(),
                    fallback: None,
                }
            }
            Some((red_at, fb)) => QueuedMicPacket {
                captured,
                bytes: packet.into(),
                fallback: Some((red_at, fb.into())),
            },
            None => QueuedMicPacket {
                captured,
                bytes: packet.into(),
                fallback: None,
            },
        };
        if s.queue.len() == CAPACITY {
            s.queue.pop_front();
            s.stats.overflow += 1;
        }
        s.queue.push_back(queued);
        self.0.wake();
        true
    }

    #[must_use]
    pub fn stats(&self) -> MicStats {
        self.0.state.lock().unwrap().stats
    }

    pub fn revoke(&self) {
        self.0.revoke();
    }
}

impl Drop for MicSource {
    fn drop(&mut self) {
        self.revoke();
    }
}

impl Drop for MicGrant {
    fn drop(&mut self) {
        self.0.revoke();
    }
}

impl MicGrant {
    /// Return the negotiated uplink track descriptor (codec and session generation).
    #[must_use]
    pub fn track(&self) -> MicTrack {
        self.0.track
    }

    pub(crate) fn reader_paired(
        &self,
        both_direct: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> impl Fn(&[u8]) -> bool + Send + 'static + use<> {
        let shared = self.0.clone();
        move |d| shared.renew(d, Instant::now(), both_direct())
    }

    pub(crate) fn drainer(&self) -> MicDrainer {
        MicDrainer(self.0.clone())
    }

    pub(crate) fn revoke(&self) {
        self.0.revoke();
    }
}

fn drain_shared_at(
    shared: &SourceShared,
    session: &impl TransportSession,
    other_direct: impl Fn() -> bool,
    now: Instant,
) {
    let pending = shared.pending.swap(false, Ordering::AcqRel);
    let mut s = shared.state.lock().unwrap();
    let retry_due = s.rearm_retries_left > 0
        && !s.locally_muted
        && !s.awaiting_consent
        && s.until.is_none()
        && !s.revoked
        && s.rearm_next_at.is_none_or(|t| now >= t);
    if !pending && !retry_due {
        return;
    }
    if session.is_closed()
        || session.network_path().is_relayed()
        || !other_direct()
        || s.until.is_some_and(|end| now >= end)
    {
        s.revoke();
    }
    if s.revoked || s.locally_muted || s.until.is_some() {
        s.clear_rearm();
    }
    let notice: Option<Bytes> = if std::mem::take(&mut s.send_stop) {
        Some(Bytes::copy_from_slice(&if s.failed {
            mic_hint(shared.track, TAG_UME1)
        } else {
            mic_stop_message(shared.track)
        }))
    } else if let Some(ack_seq) = s.send_pause_ack_seq.take() {
        Some(Bytes::copy_from_slice(&mic_sequenced(
            shared.track,
            TAG_UMP1,
            ack_seq,
        )))
    } else if std::mem::take(&mut s.send_local_mute_hint) {
        Some(Bytes::copy_from_slice(&mic_sequenced(
            shared.track,
            TAG_UMM1,
            s.local_gen,
        )))
    } else if s.rearm_retries_left > 0
        && !s.locally_muted
        && !s.awaiting_consent
        && s.until.is_none()
        && s.rearm_next_at.is_none_or(|t| now >= t)
    {
        s.rearm_retries_left -= 1;
        s.rearm_next_at = (s.rearm_retries_left > 0).then_some(now + REARM_RETRY_INTERVAL);
        Some(Bytes::copy_from_slice(&mic_rearm_message(shared.track)))
    } else if std::mem::take(&mut s.pending_hint) {
        Some(Bytes::copy_from_slice(&mic_hint(shared.track, TAG_UMW1)))
    } else {
        None
    };
    if let Some(msg) = notice
        && !session.is_closed()
        && session.datagram_send_buffer_space() >= msg.len()
        && session
            .max_datagram_size()
            .is_some_and(|mtu| msg.len() <= mtu)
    {
        let _ = session.send_raw_datagram(msg);
    }
    let allow_red =
        shared.vo_active.load(Ordering::Acquire) && shared.vo_redundancy.load(Ordering::Acquire);
    while let Some(QueuedMicPacket {
        captured: at,
        bytes,
        fallback,
    }) = s.queue.pop_front()
    {
        let now = Instant::now();
        if s.revoked
            || s.until.is_none_or(|end| now >= end)
            || session.is_closed()
            || session.network_path().is_relayed()
            || !other_direct()
        {
            s.revoke();
            if std::mem::take(&mut s.send_stop) {
                let stop_msg = if s.failed {
                    mic_hint(shared.track, TAG_UME1)
                } else {
                    mic_stop_message(shared.track)
                };
                if !session.is_closed()
                    && session.datagram_send_buffer_space() >= stop_msg.len()
                    && session
                        .max_datagram_size()
                        .is_some_and(|mtu| stop_msg.len() <= mtu)
                {
                    let _ = session.send_raw_datagram(Bytes::copy_from_slice(&stop_msg));
                }
            }
            break;
        }
        if now.saturating_duration_since(at) >= MAX_AGE {
            s.stats.expired += 1;
            continue;
        }
        let send_bytes = match fallback {
            Some((red_at, fb))
                if !allow_red || now.saturating_duration_since(red_at) >= MAX_AGE =>
            {
                fb
            }
            _ => bytes,
        };
        let len = send_bytes.len();
        if session.max_datagram_size().is_some_and(|mtu| len <= mtu)
            && session.datagram_send_buffer_space() >= len
            && session.send_raw_datagram(send_bytes).is_ok()
        {
            s.stats.sent += 1;
            s.stats.bytes += len as u64;
        } else {
            s.stats.rejected += 1;
        }
    }
}

/// Host-side receiver of decoded/framed uplink microphone blocks (e.g. PipeWire virtual mic).
pub trait MicReceiver: Send + Sync + 'static {
    fn failed(&self) -> bool {
        false
    }
    fn ready_for_stream(&self) -> bool {
        true
    }
    fn ensure_warm(&self) {}
    /// Switch decoder/playout codec before audio flows (e.g. negotiated Android PCM fallback).
    fn set_codec(&self, _codec: Codec) {}
    fn packet(&self, bytes: &[u8]);
    fn mute(&self, muted: bool);
    fn stop(&self);
}

/// Host-owned uplink microphone controller. Opt-in, direct-leg only, and strictly
/// isolated from input deadman and ABR.
pub struct MicSink {
    track: MicTrack,
    receiver: Arc<dyn MicReceiver>,
    last: Option<Instant>,
    highest_index: u64,
    warming_since: Option<Instant>,
    waiting_since: Option<Instant>,
    last_hint: Option<Instant>,
    peer_umic: bool,
    peer_ared: bool,
    stopped: bool,
    host_disabled: bool,
    muted: bool,
    viewer_locally_muted: bool,
    last_viewer_mute_gen: u64,
    opted_in: bool,
    request_issued: bool,
    control_seq: u64,
    pause_seq: u64,
    send_stop: bool,
    send_pause: bool,
    pause_until: Option<Instant>,
    status: MicIndicator,
    control: MicControlHandle,
}

impl MicSink {
    #[must_use]
    pub fn new(track: MicTrack, receiver: Arc<dyn MicReceiver>) -> Self {
        let status = MicIndicator::new(MicState::Waiting);
        let control = MicControlHandle::new(status.clone());
        Self {
            track,
            receiver,
            last: None,
            highest_index: 0,
            warming_since: None,
            waiting_since: None,
            last_hint: None,
            peer_umic: false,
            peer_ared: false,
            stopped: false,
            host_disabled: false,
            muted: false,
            viewer_locally_muted: false,
            last_viewer_mute_gen: 0,
            opted_in: true,
            request_issued: false,
            control_seq: 0,
            pause_seq: 0,
            send_stop: false,
            send_pause: false,
            pause_until: None,
            status,
            control,
        }
    }

    /// Leave the virtual mic and network idle until the host explicitly enables mic uplink.
    #[must_use]
    pub fn wait_for_user(mut self) -> Self {
        self.opted_in = false;
        self.muted = true;
        self.host_disabled = true;
        self.status.set(MicState::Off);
        self
    }

    #[must_use]
    pub fn control_handle(&self) -> MicControlHandle {
        self.control.clone()
    }

    #[must_use]
    pub fn state(&self) -> MicState {
        self.status.get()
    }

    #[must_use]
    pub fn track(&self) -> MicTrack {
        self.track
    }

    pub fn set_peer_umic(&mut self, supported: bool) {
        self.peer_umic = supported;
    }

    pub fn set_peer_ared(&mut self, supported: bool) {
        self.peer_ared = supported;
    }

    /// True when a `UMX1` stop or `UMP1` pause notice is still waiting to be sent.
    #[must_use]
    pub fn has_pending_notice(&self) -> bool {
        self.send_stop || self.send_pause
    }

    /// Handle an incoming viewer `MAGIC_UMIC` capability probe on `VO`.
    /// Fails closed to `MicState::Unavailable` if either leg is closed or relayed;
    /// keeps the sink alive without echoing `UMIC` if a stop/pause notice is pending;
    /// otherwise records `peer_umic = true` before echoing `MAGIC_UMIC` back.
    pub fn handle_umic_on_vo(
        &mut self,
        tx_session: &impl TransportSession,
        other_session: &impl TransportSession,
    ) -> bool {
        if tx_session.is_closed()
            || other_session.is_closed()
            || tx_session.network_path().is_relayed()
            || other_session.network_path().is_relayed()
        {
            self.finish(MicState::Unavailable);
            self.send_stop = false;
            self.send_pause = false;
            self.pause_until = None;
            return false;
        }
        if self.has_pending_notice() {
            return true;
        }
        if self.stopped {
            return false;
        }
        self.peer_umic = true;
        let _ = tx_session.send_raw_datagram(Bytes::from_static(&crate::MAGIC_UMIC));
        true
    }

    /// Handle an incoming viewer `MAGIC_UMPC` capability probe on `VO` requesting
    /// uncompressed 48 kHz mono `Codec::PcmS16Le` uplink streaming.
    /// Fails closed to `MicState::Unavailable` if either leg is closed or relayed;
    /// preserves any pending `UMX1`/`UMP1` notice without echoing; switches the sink
    /// and receiver to `Codec::PcmS16Le` only before any request/audio has flowed.
    pub fn handle_umpc_on_vo(
        &mut self,
        tx_session: &impl TransportSession,
        other_session: &impl TransportSession,
    ) -> bool {
        if tx_session.is_closed()
            || other_session.is_closed()
            || tx_session.network_path().is_relayed()
            || other_session.network_path().is_relayed()
        {
            self.finish(MicState::Unavailable);
            self.send_stop = false;
            self.send_pause = false;
            self.pause_until = None;
            return false;
        }
        if self.has_pending_notice() {
            return true;
        }
        if self.stopped {
            return false;
        }
        if !self.request_issued && self.last.is_none() {
            self.track.codec = Codec::PcmS16Le;
            self.receiver.set_codec(Codec::PcmS16Le);
            self.peer_umic = true;
            let _ = tx_session.send_raw_datagram(Bytes::from_static(&crate::MAGIC_UMPC));
        } else if self.track.codec == Codec::PcmS16Le {
            self.peer_umic = true;
            let _ = tx_session.send_raw_datagram(Bytes::from_static(&crate::MAGIC_UMPC));
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn mark_request_issued_for_test(&mut self) {
        self.request_issued = true;
        self.peer_umic = true;
    }

    pub fn set_mic_enabled(&mut self, enabled: bool) {
        if self.stopped {
            return;
        }
        if enabled {
            if !self.opted_in || self.muted || self.host_disabled {
                self.host_disabled = false;
                self.control_seq = self.control_seq.saturating_add(1);
                self.muted = false;
                self.opted_in = true;
                // Keep any unacknowledged send_pause armed until a superseding UMQ1
                // actually transmits so re-enabling during cold warm-up and re-muting
                // before UMQ1 goes out never drops the viewer's pause notice.
                // Preserve `viewer_locally_muted` until fresh audio arrives so ongoing
                // `UMM1` heartbeats with the same mute_gen remain valid after host
                // pause/resume.
                self.waiting_since = None;
                self.last_hint = None;
                self.status.set(if self.last.is_some() {
                    MicState::Receiving
                } else if self.viewer_locally_muted {
                    MicState::AwaitingViewer
                } else {
                    MicState::Waiting
                });
                if !self.viewer_locally_muted {
                    self.receiver.mute(false);
                }
            }
        } else {
            self.host_disabled = true;
            if self.opted_in || !self.muted {
                // Advance control_seq so any delayed pre-mute UMQ1, delayed pre-mute
                // audio, or earlier-mute UMP1 ack cannot cross the mute boundary.
                let was_receiving = self.last.is_some();
                if self.request_issued || self.send_pause {
                    self.control_seq = self.control_seq.saturating_add(1);
                    self.pause_seq = self.control_seq;
                    self.send_pause = true;
                    self.pause_until = None;
                }
                self.opted_in = false;
                self.muted = true;
                self.request_issued = false;
                self.warming_since = None;
                self.waiting_since = None;
                self.last_hint = None;
                self.last = None;
                self.highest_index = 0;
                self.status.set(if was_receiving {
                    MicState::Muted
                } else {
                    MicState::Off
                });
                self.receiver.mute(true);
            }
        }
    }

    pub fn cancel_mic_request(&mut self) {
        self.host_disabled = true;
        if self.last.is_some() {
            self.revoke();
        } else if self.opted_in && !self.stopped {
            self.cancel(MicState::Off);
        }
    }

    pub fn revoke(&mut self) {
        self.finish(MicState::Stopped);
    }

    pub fn on_transport_loss(&mut self) {
        if self.stopped {
            return;
        }
        if self.last.is_some() {
            self.finish(MicState::Interrupted);
        } else if self.opted_in {
            self.cancel(MicState::Off);
        }
    }

    pub fn finish(&mut self, reason: MicState) {
        if !self.stopped {
            self.stopped = true;
            self.send_stop |= self.request_issued || self.send_pause;
            self.send_pause = false;
            self.pause_until = None;
            self.request_issued = false;
            self.opted_in = false;
            self.warming_since = None;
            self.status.set(reason);
            self.receiver.stop();
        }
    }

    fn cancel(&mut self, state: MicState) {
        // Non-terminal cancel (before first audio or on timeout) pauses the pending
        // viewer request with sequenced UMP1 rather than terminal UMX1, so a later
        // retry works and terminal send_stop is exclusively owned by finish().
        if self.request_issued || self.send_pause {
            self.control_seq = self.control_seq.saturating_add(1);
            self.pause_seq = self.control_seq;
            self.send_pause = true;
            self.pause_until = None;
        }
        self.opted_in = false;
        self.muted = true;
        self.request_issued = false;
        self.warming_since = None;
        self.waiting_since = None;
        self.last_hint = None;
        self.last = None;
        self.highest_index = 0;
        self.status.set(state);
        self.receiver.mute(true);
    }

    fn apply_pending_control(&mut self) {
        for cmd in self.control.drain_commands() {
            match cmd {
                CMD_ENABLE => self.set_mic_enabled(true),
                CMD_DISABLE => self.set_mic_enabled(false),
                CMD_CANCEL => self.cancel_mic_request(),
                _ => {}
            }
        }
    }

    /// Send any pending `UMX1` stop or sequenced `UMP1` pause notice on `tx_session`.
    /// Returns `true` if a notice remains pending for retry on a still-open control leg.
    fn try_send_notice(&mut self, tx_session: &impl TransportSession, now: Instant) -> bool {
        if !self.peer_umic || tx_session.is_closed() {
            self.send_stop = false;
            self.send_pause = false;
            self.pause_until = None;
            return false;
        }
        let notice: Bytes = if self.send_stop {
            Bytes::copy_from_slice(&mic_stop_message(self.track))
        } else if self.send_pause {
            let deadline = *self.pause_until.get_or_insert(now + LEASE);
            if now >= deadline {
                self.send_pause = false;
                self.pause_until = None;
                return false;
            }
            Bytes::copy_from_slice(&mic_sequenced(self.track, TAG_UMP1, self.pause_seq))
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
        if tx_session.send_raw_datagram(notice).is_ok() {
            if self.send_stop {
                self.send_stop = false;
                self.send_pause = false;
                self.pause_until = None;
            }
            // For UMP1 pause, keep send_pause armed so unreliable datagram loss is
            // retried on subsequent ticks until the viewer echoes UMP1(pause_seq)
            // or LEASE elapses.
        } else {
            return true;
        }
        self.has_pending_notice()
    }

    /// Drive uplink renewals and pending stop/pause notices.
    /// Returns `false` only when the sink is terminal AND no pending notice remains
    /// to send on an open control leg.
    pub fn tick_paired(
        &mut self,
        tx_session: &impl TransportSession,
        other_session: &impl TransportSession,
        now: Instant,
    ) -> bool {
        self.apply_pending_control();
        if self.stopped {
            return self.try_send_notice(tx_session, now);
        }
        if tx_session.is_closed()
            || other_session.is_closed()
            || tx_session.network_path().is_relayed()
            || other_session.network_path().is_relayed()
        {
            self.finish(MicState::Unavailable);
            self.send_stop = false;
            self.send_pause = false;
            self.pause_until = None;
            return false;
        }
        if !self.peer_umic {
            // Never send UMQ1 to a legacy peer that has not negotiated MAGIC_UMIC.
            return true;
        }
        if self.receiver.failed() {
            self.finish(MicState::OutputFailed);
            return self.try_send_notice(tx_session, now);
        }
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) >= LEASE)
        {
            self.finish(MicState::Interrupted);
            return self.try_send_notice(tx_session, now);
        }
        if self.opted_in {
            if !self.muted && !self.viewer_locally_muted {
                if !self.receiver.ready_for_stream() {
                    if self.has_pending_notice() {
                        let _ = self.try_send_notice(tx_session, now);
                    }
                    self.receiver.ensure_warm();
                    let since = *self.warming_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= WARM_TIMEOUT {
                        self.finish(MicState::OutputFailed);
                        return self.try_send_notice(tx_session, now);
                    }
                    self.status.set(MicState::Waiting);
                    return true;
                }
                self.warming_since = None;
            }
            if self.last.is_none() {
                let since = *self.waiting_since.get_or_insert(now);
                let approval_expired = !self.viewer_locally_muted
                    && now.saturating_duration_since(since) >= APPROVAL_TIMEOUT;
                let response_expired = now
                    .saturating_duration_since(self.last_hint.unwrap_or(since))
                    >= RESPONSE_TIMEOUT;
                if approval_expired || response_expired {
                    self.cancel(MicState::TimedOut);
                    let _ = self.try_send_notice(tx_session, now);
                    return true;
                }
            }
            let umq1 = mic_sequenced(self.track, TAG_UMQ1, self.control_seq);
            if tx_session.datagram_send_buffer_space() >= umq1.len()
                && tx_session
                    .max_datagram_size()
                    .is_some_and(|mtu| umq1.len() <= mtu)
                && tx_session
                    .send_raw_datagram(Bytes::copy_from_slice(&umq1))
                    .is_ok()
            {
                self.request_issued = true;
                self.send_pause = false;
                self.pause_until = None;
            } else if self.has_pending_notice() {
                let _ = self.try_send_notice(tx_session, now);
            }
        } else if self.has_pending_notice() && self.try_send_notice(tx_session, now) {
            return true;
        }
        true
    }

    pub(crate) fn timer() -> tokio::time::Interval {
        let mut timer = tokio::time::interval(RENEW);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer
    }

    #[must_use]
    pub fn is_mic_datagram(&self, bytes: &[u8]) -> bool {
        bytes == mic_stop_message(self.track)
            || bytes == mic_rearm_message(self.track)
            || parse_mic_sequenced(self.track, TAG_UMP1, bytes).is_some()
            || parse_mic_sequenced(self.track, TAG_UMM1, bytes).is_some()
            || bytes == mic_hint(self.track, TAG_UME1)
            || bytes == mic_hint(self.track, TAG_UMW1)
            || MicTrack::is_mic(bytes)
    }

    /// Re-arm an expired/idle (non-stopped) host mic offer in response to viewer `MICR`.
    /// Returns `true` when the offer was re-armed and the caller should immediately tick
    /// to emit a fresh `UMQ1`.
    pub fn handle_rearm(&mut self, bytes: &[u8]) -> bool {
        if bytes != mic_rearm_message(self.track) {
            return false;
        }
        self.apply_pending_control();
        if self.stopped || self.host_disabled || !self.peer_umic {
            return false;
        }
        if !self.opted_in || self.muted || self.status.get() == MicState::TimedOut {
            self.control_seq = self.control_seq.saturating_add(1);
            self.opted_in = true;
            self.muted = false;
            self.waiting_since = None;
            self.last_hint = None;
            self.last = None;
            self.highest_index = 0;
            self.send_pause = false;
            self.pause_until = None;
            self.status.set(MicState::Waiting);
            self.receiver.mute(false);
            return true;
        }
        false
    }

    /// Receive an uplink mic datagram. `MIC2` redundancy is accepted strictly on `VO`
    /// (`allow_redundancy = true`) when the peer negotiated both `UMIC` and `ARED`.
    pub fn receive_on_lane(&mut self, bytes: &[u8], now: Instant, allow_redundancy: bool) -> bool {
        self.apply_pending_control();
        if bytes == mic_rearm_message(self.track) {
            let _ = self.handle_rearm(bytes);
            return true;
        }
        if bytes == mic_stop_message(self.track) {
            self.revoke();
            return true;
        }
        if let Some(ack_seq) = parse_mic_sequenced(self.track, TAG_UMP1, bytes) {
            if self.send_pause && ack_seq == self.pause_seq {
                self.send_pause = false;
                self.pause_until = None;
            }
            return true;
        }
        if bytes == mic_hint(self.track, TAG_UME1) {
            self.finish(MicState::CaptureFailed);
            return true;
        }
        if bytes == mic_hint(self.track, TAG_UMW1) {
            if !self.stopped && self.opted_in && self.last.is_none() {
                self.last_hint = Some(now);
                self.status.set(MicState::AwaitingViewer);
            }
            return true;
        }
        if let Some(mute_gen) = parse_mic_sequenced(self.track, TAG_UMM1, bytes) {
            if self
                .last
                .is_some_and(|last| now.saturating_duration_since(last) >= LEASE)
            {
                self.finish(MicState::Interrupted);
                return true;
            }
            if !self.stopped && self.opted_in && self.request_issued && self.peer_umic {
                if mute_gen > self.last_viewer_mute_gen {
                    // Advance control_seq so any delayed pre-mute MIC1/MIC2 from the
                    // previous epoch is rejected and can never undo viewer-local mute.
                    self.last_viewer_mute_gen = mute_gen;
                    self.control_seq = self.control_seq.saturating_add(1);
                    self.last = None;
                    self.highest_index = 0;
                    self.last_hint = Some(now);
                    self.waiting_since = None;
                    self.viewer_locally_muted = true;
                    self.receiver.mute(true);
                    self.status.set(MicState::AwaitingViewer);
                } else if mute_gen == self.last_viewer_mute_gen && self.viewer_locally_muted {
                    self.last_hint = Some(now);
                }
            }
            return true;
        }
        if !MicTrack::is_mic(bytes) {
            return false;
        }
        if self.receiver.failed() {
            self.finish(MicState::OutputFailed);
            return true;
        }
        if !self.request_issued || !self.peer_umic {
            return true;
        }
        if bytes.starts_with(&MAGIC_MIC2) && (!allow_redundancy || !self.peer_ared) {
            return true;
        }
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) >= LEASE)
        {
            self.finish(MicState::Interrupted);
        }
        let active_track = MicTrack {
            codec: self.track.codec,
            generation: epoch_generation(self.track.generation, self.control_seq),
        };
        if self.opted_in
            && !self.stopped
            && let Some((index, _)) = active_track.parse(bytes)
        {
            // Cap lease progress at 1000 ppm per source block so delayed bursts
            // can never bank future lease time.
            let progress = match self.last {
                None => now,
                Some(last) => {
                    let blocks = index.saturating_sub(self.highest_index);
                    let budget =
                        Duration::from_micros(blocks.saturating_mul(PERIOD_US + PERIOD_US / 1000));
                    last + budget.min(now.saturating_duration_since(last))
                }
            };
            self.highest_index = self.highest_index.max(index);
            self.last = Some(progress);
            self.waiting_since = None;
            self.last_hint = None;
            let was_viewer_muted = std::mem::replace(&mut self.viewer_locally_muted, false);
            if !self.muted {
                if was_viewer_muted {
                    self.receiver.mute(false);
                }
                if self.status.get() != MicState::Receiving {
                    self.status.set(MicState::Receiving);
                }
                if active_track.generation == self.track.generation {
                    self.receiver.packet(bytes);
                } else {
                    let mut normalized = bytes.to_vec();
                    stamp_mic_generation(&mut normalized, self.track.generation);
                    self.receiver.packet(&normalized);
                }
            }
        }
        true
    }
}

impl Drop for MicSink {
    fn drop(&mut self) {
        self.revoke();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_transport::{NetProfile, NetworkPath, SimSession};

    const TRACK: MicTrack = MicTrack {
        generation: NonZeroU64::MIN,
        codec: Codec::Opus,
    };

    fn mic1(id: u64) -> Vec<u8> {
        TRACK.packet(id, &[42]).unwrap()
    }

    #[derive(Default)]
    struct RecordingReceiver {
        events: Mutex<Vec<&'static str>>,
        packets: Mutex<Vec<Vec<u8>>>,
    }

    impl MicReceiver for RecordingReceiver {
        fn packet(&self, bytes: &[u8]) {
            self.events.lock().unwrap().push("packet");
            self.packets.lock().unwrap().push(bytes.to_vec());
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

    #[test]
    fn desktop_mic_track_is_deterministic_and_unique_per_binding() {
        let a = desktop_mic_track(&[1u8; 32]);
        let b = desktop_mic_track(&[2u8; 32]);
        assert_eq!(a, desktop_mic_track(&[1u8; 32]));
        assert_ne!(a.generation, b.generation);
        assert_eq!(a.codec, Codec::Opus);
    }

    #[tokio::test]
    async fn legacy_peer_without_umic_never_receives_umq1_or_mic2() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 101);
        let (other_tx, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 102);
        let rec = Arc::new(RecordingReceiver::default());
        let mut sink = MicSink::new(TRACK, rec.clone());
        let now = Instant::now();

        // peer_umic is false -> tick_paired must NOT send UMQ1.
        sink.tick_paired(&tx, &other_tx, now);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                .await
                .is_err()
        );
        // Even if MIC2 arrives unexpectedly, it must be rejected.
        let m2 = TRACK.packet_with_redundancy(2, &[9], &[(1, &[8])]).unwrap();
        assert!(sink.receive_on_lane(&m2, now, true));
        assert!(rec.packets.lock().unwrap().is_empty());

        // Negotiating UMIC enables UMQ1, while MIC2 still requires ARED + VO.
        sink.set_peer_umic(true);
        sink.tick_paired(&tx, &other_tx, now);
        let got = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 0));
        assert!(sink.receive_on_lane(&m2, now, true));
        assert!(rec.packets.lock().unwrap().is_empty());
        sink.set_peer_ared(true);
        assert!(sink.receive_on_lane(&m2, now, false)); // VI rejected
        assert!(rec.packets.lock().unwrap().is_empty());
        assert!(sink.receive_on_lane(&m2, now, true)); // VO accepted
        assert_eq!(rec.packets.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn relay_on_either_leg_immediately_revokes_mic_sink_to_unavailable() {
        for relay_tx in [true, false] {
            let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 111);
            let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 112);
            let rec = Arc::new(RecordingReceiver::default());
            let mut sink = MicSink::new(TRACK, rec.clone());
            sink.set_peer_umic(true);
            let now = Instant::now();
            sink.tick_paired(&tx, &other, now);
            assert!(sink.receive_on_lane(&mic1(0), now, true));
            assert_eq!(sink.state(), MicState::Receiving);

            if relay_tx {
                tx.set_network_path(NetworkPath::TailscalePeerRelay);
            } else {
                other.set_network_path(NetworkPath::TailscalePeerRelay);
            }
            sink.tick_paired(&tx, &other, now + RENEW);
            assert_eq!(sink.state(), MicState::Unavailable);
            assert_eq!(rec.events.lock().unwrap().last(), Some(&"stop"));

            // Returning to direct must never re-open a revoked MicSink.
            tx.set_network_path(NetworkPath::DirectLan);
            other.set_network_path(NetworkPath::DirectLan);
            sink.set_mic_enabled(true);
            assert!(sink.receive_on_lane(&mic1(1), now + RENEW * 2, true));
            assert_eq!(sink.state(), MicState::Unavailable);
            assert_eq!(rec.packets.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn stale_mic2_redundancy_is_stripped_at_drain_preserving_fresh_primary() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 121);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 122);
        let (source, grant) = MicSource::grant(TRACK);
        let drainer = grant.drainer();
        drainer.mark_vo_active();
        drainer.mark_vo_redundancy();
        let req = grant.reader_paired(Arc::new(|| true));
        assert!(req(&mic_sequenced(TRACK, TAG_UMQ1, 0)));

        let now = Instant::now();
        let m2 = TRACK
            .packet_with_redundancy(1, &[0xBB], &[(0, &[0xAA])])
            .unwrap();
        let m1_fb = TRACK.packet(1, &[0xBB]).unwrap();
        assert!(m2.starts_with(&MAGIC_MIC2));
        assert!(source.submit_with_redundancy(m2, now, m1_fb.clone(), now - MAX_AGE,));
        drainer.drain_paired(&tx, &other);
        let sent = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sent.as_ref(), m1_fb.as_slice());
        assert!(sent.starts_with(&MAGIC_MIC1));

        // Reject MIC2 without a matching MIC1 fallback.
        let m2_no_fb = TRACK
            .packet_with_redundancy(2, &[0xCC], &[(1, &[0xBB])])
            .unwrap();
        assert!(!source.submit(m2_no_fb, Instant::now()));
    }

    #[tokio::test]
    async fn mic2_50_percent_drop_recovers_via_mic_playout() {
        use plugged_in_media::audio::{MIC_SAMPLES, MicPlayout, Tick};

        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 131);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 132);
        let (source, grant) = MicSource::grant(TRACK);
        let drainer = grant.drainer();
        drainer.mark_vo_active();
        drainer.mark_vo_redundancy();
        let req = grant.reader_paired(Arc::new(|| true));
        assert!(req(&mic_sequenced(TRACK, TAG_UMQ1, 0)));

        let mut playout = MicPlayout::new(TRACK, 3).unwrap();
        let mut delivered = Vec::new();
        let payload = |id: u64| vec![id as u8, 0x5A];

        for id in (0..40u64).step_by(2) {
            let now = Instant::now();
            let primary = payload(id);
            if id == 0 {
                let m1 = TRACK.packet(id, &primary).unwrap();
                assert!(source.submit(m1, now));
            } else {
                let prev = payload(id - 1);
                let m2 = TRACK
                    .packet_with_redundancy(id, &primary, &[(id - 1, &prev)])
                    .unwrap();
                let fb = TRACK.packet(id, &primary).unwrap();
                assert!(source.submit_with_redundancy(m2, now, fb, now));
            }
            drainer.drain_paired(&tx, &other);
            let wire = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
            assert!(playout.push(&wire));
            while let Tick::Data(got, data) = playout.pull_for_device(2 * MIC_SAMPLES) {
                assert_eq!(data, payload(got));
                delivered.push(got);
            }
        }
        while playout.has_pending() {
            match playout.pull_for_device(0) {
                Tick::Data(got, data) => {
                    assert_eq!(data, payload(got));
                    delivered.push(got);
                }
                Tick::Pcm(id, _) => panic!("unexpected PCM mic block {id}"),
                Tick::Gap(id) => panic!("unexpected missing mic block {id}"),
                Tick::Wait => break,
            }
        }
        let expected: Vec<u64> = (0..39).collect();
        assert_eq!(delivered, expected);
        assert_eq!(playout.counts().missing, 0);
    }

    #[test]
    fn mic_lease_caps_progress_at_1000ppm_and_pending_consent_is_one_way() {
        let start = Instant::now();
        let rec = Arc::new(RecordingReceiver::default());
        let mut sink = MicSink::new(TRACK, rec);
        sink.mark_request_issued_for_test();
        sink.receive_on_lane(&mic1(0), start, true);
        // Jump ahead 100 blocks immediately at t=0: progress must stay anchored.
        sink.receive_on_lane(&mic1(100), start, true);
        assert_eq!(sink.last, Some(start));
        // Duplicate/reordered cannot extend lease.
        sink.receive_on_lane(&mic1(99), start + LEASE / 2, true);
        assert_eq!(sink.last, Some(start));
        // At LEASE boundary, playback terminates to Interrupted.
        sink.receive_on_lane(&mic1(101), start + LEASE, true);
        assert_eq!(sink.state(), MicState::Interrupted);

        // Viewer pending consent is strictly one-way.
        let (source, grant) = MicSource::pending(TRACK);
        assert!(source.authorise());
        assert!(!source.authorise());
        drop(grant);
        assert!(source.revoked());
        let (source2, grant2) = MicSource::pending(TRACK);
        drop(grant2);
        assert!(!source2.authorise());
    }

    #[tokio::test]
    async fn viewer_stop_and_capture_failure_retry_on_next_renewal() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 141);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 142);
        let (source, grant) = MicSource::grant(TRACK);
        let drainer = grant.drainer();
        let req = grant.reader_paired(Arc::new(|| true));
        assert!(req(&mic_sequenced(TRACK, TAG_UMQ1, 0)));
        source.capture_failed();
        tx.set_datagram_send_buffer_space(0);
        drainer.drain_paired(&tx, &other);
        tx.set_datagram_send_buffer_space(100);
        assert!(!req(&mic_sequenced(TRACK, TAG_UMQ1, 0)));
        drainer.drain_paired(&tx, &other);
        let got = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.as_ref(), mic_hint(TRACK, TAG_UME1));
    }

    #[tokio::test]
    async fn host_mute_withdraws_consent_sends_umx1_and_stops_umq1_until_reenabled() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 151);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 152);
        let rec = Arc::new(RecordingReceiver::default());
        let mut sink = MicSink::new(TRACK, rec.clone());
        sink.set_peer_umic(true);
        let now = Instant::now();

        // Active stream: UMQ1 sent, MIC1 received.
        sink.tick_paired(&tx, &other, now);
        let umq1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 0));
        assert!(sink.receive_on_lane(&mic1(0), now, true));
        assert_eq!(sink.state(), MicState::Receiving);

        // Mute pauses via sequenced UMP1(1) (not terminal UMX1) and stops UMQ1 renewals.
        sink.set_mic_enabled(false);
        assert_eq!(sink.state(), MicState::Muted);
        assert!(sink.tick_paired(&tx, &other, now + RENEW));
        let ump1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ump1.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 1));
        // Deliver viewer's matching UMP1(1) acknowledgement; subsequent ticks emit neither UMP1 nor UMQ1.
        assert!(sink.receive_on_lane(&mic_sequenced(TRACK, TAG_UMP1, 1), now + RENEW, true));

        for step in 2..=5 {
            assert!(sink.tick_paired(&tx, &other, now + RENEW * step));
            assert!(
                tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                    .await
                    .is_err(),
                "muted host must NOT send UMQ1 renewals (step {step})"
            );
        }

        // Re-enabling cleanly advances control_seq to 2 and resumes UMQ1(2) renewals.
        sink.set_mic_enabled(true);
        assert_eq!(sink.state(), MicState::Waiting);
        assert!(sink.tick_paired(&tx, &other, now + RENEW * 6));
        let resumed = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resumed.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 2));
    }

    #[tokio::test]
    async fn paired_host_mute_sends_ump1_and_reenable_resumes_viewer_mic1() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 155);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 156);
        let rec = Arc::new(RecordingReceiver::default());
        let mut host_sink = MicSink::new(TRACK, rec.clone());
        host_sink.set_peer_umic(true);

        // 1. Viewer starts pending consent: MIC1 cannot flow until authorise().
        let (mic_source, mic_grant) = MicSource::pending(TRACK);
        let viewer_renew = mic_grant.reader_paired(Arc::new(|| true));
        let viewer_drainer = mic_grant.drainer();
        viewer_drainer.mark_vo_active();

        let now = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, now));
        let umq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 0));
        assert!(viewer_renew(&umq1));
        assert!(!mic_source.requested());
        assert!(!mic_source.submit(mic1(0), Instant::now()));

        // 2. Explicit viewer consent -> host enables mic -> UMQ1(0) -> MIC1 flows.
        assert!(mic_source.authorise());
        assert!(host_sink.tick_paired(&host_vo, &host_vi, now + RENEW));
        let umq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 0));
        assert!(viewer_renew(&umq1));
        assert!(mic_source.requested());
        assert!(mic_source.submit(mic1(1), Instant::now()));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let rx_mic1 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(host_sink.receive_on_lane(&rx_mic1, Instant::now(), true));
        assert_eq!(rec.packets.lock().unwrap().len(), 1);
        assert_eq!(host_sink.state(), MicState::Receiving);

        // 3. Host disables mic -> emits UMP1(1) (zero UMQ1) -> viewer pauses without revoking.
        host_sink.set_mic_enabled(false);
        assert_eq!(host_sink.state(), MicState::Muted);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, now + RENEW * 2));
        let ump1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ump1.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 1));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), viewer_vo.recv_raw_datagram())
                .await
                .is_err(),
            "muted host must emit zero UMQ1 datagrams"
        );
        assert!(viewer_renew(&ump1));
        assert!(!mic_source.revoked());
        assert!(!mic_source.requested());
        assert!(!mic_source.submit(mic1(2), Instant::now()));

        // 4. Host re-enables mic -> emits UMQ1(2) -> viewer resumes and host receives fresh MIC1.
        host_sink.set_mic_enabled(true);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, now + RENEW * 3));
        let resumed_umq1 =
            tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(resumed_umq1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 2));
        assert!(viewer_renew(&resumed_umq1));
        assert!(mic_source.requested());
        assert!(mic_source.submit(mic1(3), Instant::now()));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let fresh_mic1 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(host_sink.receive_on_lane(&fresh_mic1, Instant::now(), true));
        assert_eq!(rec.packets.lock().unwrap().len(), 2);
        assert_eq!(host_sink.state(), MicState::Receiving);
    }

    #[tokio::test]
    async fn output_failure_retains_umx1_across_umic_and_retries_failed_send() {
        struct FailableReceiver {
            failed: AtomicBool,
            stopped: AtomicBool,
        }
        impl MicReceiver for FailableReceiver {
            fn failed(&self) -> bool {
                self.failed.load(Ordering::Acquire)
            }
            fn packet(&self, _bytes: &[u8]) {}
            fn mute(&self, _muted: bool) {}
            fn stop(&self) {
                self.stopped.store(true, Ordering::Release);
            }
        }

        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 165);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 166);
        let rec = Arc::new(FailableReceiver {
            failed: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });
        let mut sink = MicSink::new(TRACK, rec.clone());
        sink.set_peer_umic(true);
        let now = Instant::now();

        assert!(sink.tick_paired(&tx, &other, now));
        let umq1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 0));

        // receive_on_lane detects receiver failure and queues pending UMX1.
        rec.failed.store(true, Ordering::Release);
        assert!(sink.receive_on_lane(&mic1(0), now + RENEW, true));
        assert_eq!(sink.state(), MicState::OutputFailed);
        assert!(rec.stopped.load(Ordering::Acquire));
        assert!(sink.has_pending_notice());

        // Intervening UMIC must return true (keep sink alive) and NOT echo UMIC.
        assert!(sink.handle_umic_on_vo(&tx, &other));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                .await
                .is_err(),
            "handle_umic_on_vo must not echo UMIC while UMX1 is pending"
        );

        // First tick_paired send fails on still-open leg -> retains UMX1 and returns true.
        tx.set_datagram_send_buffer_space(0);
        assert!(sink.tick_paired(&tx, &other, now + RENEW * 2));
        assert!(sink.has_pending_notice());

        // Second tick_paired succeeds -> delivers UMX1 and returns false.
        tx.set_datagram_send_buffer_space(100);
        assert!(!sink.tick_paired(&tx, &other, now + RENEW * 3));
        assert!(!sink.has_pending_notice());
        let umx1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umx1.as_ref(), mic_stop_message(TRACK));
    }

    #[tokio::test]
    async fn receiver_failure_emits_umx1_stops_umq1_and_transitions_to_output_failed() {
        struct FailableReceiver {
            failed: AtomicBool,
            stopped: AtomicBool,
        }
        impl MicReceiver for FailableReceiver {
            fn failed(&self) -> bool {
                self.failed.load(Ordering::Acquire)
            }
            fn packet(&self, _bytes: &[u8]) {}
            fn mute(&self, _muted: bool) {}
            fn stop(&self) {
                self.stopped.store(true, Ordering::Release);
            }
        }

        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 161);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 162);
        let rec = Arc::new(FailableReceiver {
            failed: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });
        let mut sink = MicSink::new(TRACK, rec.clone());
        sink.set_peer_umic(true);
        let now = Instant::now();

        sink.tick_paired(&tx, &other, now);
        let umq1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 0));

        // Simulate virtual mic / PulseAudio feeder failure.
        rec.failed.store(true, Ordering::Release);
        sink.tick_paired(&tx, &other, now + RENEW);
        assert_eq!(sink.state(), MicState::OutputFailed);
        assert!(rec.stopped.load(Ordering::Acquire));

        let umx1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umx1.as_ref(), mic_stop_message(TRACK));

        // Subsequent ticks send zero UMQ1 packets.
        sink.tick_paired(&tx, &other, now + RENEW * 2);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn dropped_initial_umic_recovers_end_to_end_via_echo_and_retry() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 171);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 172);
        let rec = Arc::new(RecordingReceiver::default());
        let mut host_sink = MicSink::new(TRACK, rec.clone());
        let (mic_source, mic_grant) = MicSource::grant(TRACK);
        let viewer_renew = mic_grant.reader_paired(Arc::new(|| true));
        let viewer_drainer = mic_grant.drainer();

        // Viewer sends initial MAGIC_UMIC; drop it on the wire.
        viewer_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_UMIC))
            .unwrap();
        let dropped = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dropped.as_ref(), crate::MAGIC_UMIC);

        // Host must not send unsolicited MAGIC_UMIC or UMQ1 before receiving viewer UMIC.
        let now = Instant::now();
        host_sink.tick_paired(&host_vo, &host_vi, now);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), viewer_vo.recv_raw_datagram())
                .await
                .is_err()
        );

        // Retry delivers MAGIC_UMIC; host marks peer_umic via handle_umic_on_vo and echoes it.
        viewer_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_UMIC))
            .unwrap();
        let retry = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retry.as_ref(), crate::MAGIC_UMIC);
        assert!(host_sink.handle_umic_on_vo(&host_vo, &host_vi));
        let echo = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echo.as_ref(), crate::MAGIC_UMIC);
        viewer_drainer.mark_vo_active();

        // Host sends UMQ1; viewer renews MicSource lease and streams MIC1.
        host_sink.tick_paired(&host_vo, &host_vi, now + Duration::from_millis(50));
        let umq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 0));
        assert!(viewer_renew(&umq1));
        assert!(mic_source.requested());
        assert!(mic_source.submit(mic1(0), Instant::now()));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let rx_mic = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(host_sink.receive_on_lane(&rx_mic, Instant::now(), true));
        assert_eq!(rec.packets.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn lost_first_ump1_retries_until_acked_and_preserves_resume_after_long_mute() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 181);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 182);
        let rec = Arc::new(RecordingReceiver::default());
        let mut host_sink = MicSink::new(TRACK, rec.clone());
        host_sink.set_peer_umic(true);
        let (mic_source, mic_grant) = MicSource::grant(TRACK);
        let viewer_drainer = mic_grant.drainer();
        viewer_drainer.mark_vo_active();

        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        let umq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(mic_grant.0.renew(&umq1, t0, true));
        assert!(mic_source.submit(mic1(0), t0));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let rx0 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(host_sink.receive_on_lane(&rx0, t0, true));

        // Host mutes -> first UMP1(1) is dropped on the wire.
        host_sink.set_mic_enabled(false);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW));
        let dropped_ump1 =
            tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(dropped_ump1.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 1));

        // Second tick retries UMP1(1) before the 1 s lease expires; viewer receives it and acks.
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW * 2));
        let retried_ump1 =
            tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(retried_ump1.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 1));
        assert!(mic_grant.0.renew(&retried_ump1, t0 + RENEW * 2, true));
        assert!(!mic_source.revoked());
        assert!(!mic_source.requested());

        // Viewer drains UMP1(1) acknowledgement back to host, stopping further retries.
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let ump1_ack = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ump1_ack.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 1));
        assert!(host_sink.receive_on_lane(&ump1_ack, t0 + RENEW * 2, true));
        assert!(!host_sink.has_pending_notice());

        // Mute lasts > 1 s (2 full seconds), then host re-enables -> viewer resumes cleanly.
        let t_now = Instant::now();
        let t_resume = t0 + Duration::from_secs(2);
        host_sink.set_mic_enabled(true);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t_resume));
        let resumed_umq1 =
            tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(resumed_umq1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 2));
        assert!(mic_grant.0.renew(&resumed_umq1, t_now, true));
        assert!(!mic_source.revoked());
        assert!(mic_source.requested());
        assert!(mic_source.submit(mic1(1), Instant::now()));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let rx1 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(host_sink.receive_on_lane(&rx1, t_resume, true));
        assert_eq!(rec.packets.lock().unwrap().len(), 2);
    }

    #[test]
    fn delayed_ump1_after_lease_expiry_revokes_and_never_revives_consent() {
        let (mic_source, mic_grant) = MicSource::grant(TRACK);
        let t0 = Instant::now();
        let umq1 = mic_sequenced(TRACK, TAG_UMQ1, 0);
        let ump1 = mic_sequenced(TRACK, TAG_UMP1, 1);

        // Active lease granted at t0, expires at t0 + LEASE.
        assert!(mic_grant.0.renew(&umq1, t0, true));
        assert!(mic_source.requested());

        // Delayed UMP1 arriving after lease expiry MUST revoke, never clear-and-revive.
        assert!(mic_grant.0.renew(&ump1, t0 + LEASE, true));
        assert!(mic_source.revoked());

        // Subsequent UMQ1 is permanently rejected.
        assert!(
            !mic_grant
                .0
                .renew(&mic_sequenced(TRACK, TAG_UMQ1, 2), t0 + LEASE + RENEW, true)
        );
        assert!(mic_source.revoked());
    }

    #[test]
    fn delayed_pre_mute_umq1_cannot_restart_capture_while_muted() {
        let (mic_source, mic_grant) = MicSource::grant(TRACK);
        let t0 = Instant::now();
        let pre_mute_umq1 = mic_sequenced(TRACK, TAG_UMQ1, 0);
        let mute_ump1 = mic_sequenced(TRACK, TAG_UMP1, 1);
        let resume_umq1 = mic_sequenced(TRACK, TAG_UMQ1, 2);

        // Active at seq 0, then host mutes with UMP1(1).
        assert!(mic_grant.0.renew(&pre_mute_umq1, t0, true));
        assert!(mic_source.requested());
        assert!(mic_grant.0.renew(&mute_ump1, t0 + RENEW, true));
        assert!(!mic_source.revoked());
        assert!(!mic_source.requested());

        // A delayed pre-mute UMQ1(0) arriving after UMP1(1) MUST be ignored:
        // it must not restart capture or arm a lease that expires consent 1 s later.
        assert!(mic_grant.0.renew(&pre_mute_umq1, t0 + RENEW * 2, true));
        assert!(!mic_source.revoked());
        assert!(!mic_source.requested());
        assert!(!mic_source.submit(mic1(0), t0 + RENEW * 2));

        // Even 2 s later (> LEASE), consent is intact and UMQ1(2) cleanly resumes capture.
        let t_resume = t0 + Duration::from_secs(2);
        assert!(mic_grant.0.renew(&resume_umq1, t_resume, true));
        assert!(!mic_source.revoked());
        assert!(mic_source.requested());

        // A delayed older UMP1(1) arriving after UMQ1(2) MUST NOT pause the active epoch.
        assert!(mic_grant.0.renew(&mute_ump1, t_resume + RENEW, true));
        assert!(mic_source.requested());
    }

    #[tokio::test]
    async fn delayed_earlier_mute_ack_cannot_cancel_later_mute_retries() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 189);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 190);
        let rec = Arc::new(RecordingReceiver::default());
        let mut sink = MicSink::new(TRACK, rec);
        sink.set_peer_umic(true);
        let t0 = Instant::now();

        // Active at seq 0 -> Mute #1 (seq 1) -> Unmute (seq 2) -> Mute #2 (seq 3).
        assert!(sink.tick_paired(&tx, &other, t0));
        let _ = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        sink.set_mic_enabled(false); // pause_seq = 1
        assert!(sink.tick_paired(&tx, &other, t0 + RENEW));
        let ump1_first = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ump1_first.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 1));

        sink.set_mic_enabled(true); // control_seq = 2
        assert!(sink.tick_paired(&tx, &other, t0 + RENEW * 2));
        let umq1_second = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1_second.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 2));

        sink.set_mic_enabled(false); // pause_seq = 3
        assert!(sink.tick_paired(&tx, &other, t0 + RENEW * 3));
        let ump1_third = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ump1_third.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 3));

        // Delayed ack UMP1(1) from Mute #1 arrives during Mute #2 -> MUST NOT cancel retries.
        assert!(sink.receive_on_lane(&mic_sequenced(TRACK, TAG_UMP1, 1), t0 + RENEW * 3, true));
        assert!(sink.has_pending_notice());
        assert!(sink.tick_paired(&tx, &other, t0 + RENEW * 4));
        let retry_third = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retry_third.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 3));

        // Matching ack UMP1(3) clears retries immediately.
        assert!(sink.receive_on_lane(&mic_sequenced(TRACK, TAG_UMP1, 3), t0 + RENEW * 4, true));
        assert!(!sink.has_pending_notice());
    }

    #[tokio::test]
    async fn cancel_before_first_audio_uses_pause_and_terminal_stop_cannot_be_cleared_by_reenable()
    {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 185);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 186);
        let rec = Arc::new(RecordingReceiver::default());
        let mut sink = MicSink::new(TRACK, rec);
        sink.set_peer_umic(true);
        let t0 = Instant::now();

        // Start requesting, then cancel before first audio arrives.
        assert!(sink.tick_paired(&tx, &other, t0));
        let umq1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 0));

        sink.cancel_mic_request();
        assert_eq!(sink.state(), MicState::Off);
        // Non-terminal cancel sends sequenced UMP1(1), so re-enable cleanly retries at seq 2.
        assert!(sink.tick_paired(&tx, &other, t0 + RENEW));
        let ump1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ump1.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 1));

        sink.set_mic_enabled(true);
        assert!(sink.tick_paired(&tx, &other, t0 + RENEW * 2));
        let retry_umq1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retry_umq1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 2));

        // Now trigger terminal stop (revoke/finish) with failing initial send.
        sink.revoke();
        assert_eq!(sink.state(), MicState::Stopped);
        tx.set_datagram_send_buffer_space(0);
        assert!(sink.tick_paired(&tx, &other, t0 + RENEW * 3));
        assert!(sink.has_pending_notice());

        // Attempting set_mic_enabled(true) MUST NOT clear pending terminal UMX1.
        sink.set_mic_enabled(true);
        assert_eq!(sink.state(), MicState::Stopped);
        assert!(sink.has_pending_notice());

        tx.set_datagram_send_buffer_space(100);
        assert!(!sink.tick_paired(&tx, &other, t0 + RENEW * 4));
        let umx1 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umx1.as_ref(), mic_stop_message(TRACK));
    }

    #[tokio::test]
    async fn delayed_pre_mute_audio_with_unseen_index_is_rejected_after_unmute() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 191);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 192);
        let rec = Arc::new(RecordingReceiver::default());
        let mut host_sink = MicSink::new(TRACK, rec.clone());
        host_sink.set_peer_umic(true);
        let (mic_source, mic_grant) = MicSource::grant(TRACK);
        let viewer_drainer = mic_grant.drainer();
        viewer_drainer.mark_vo_active();

        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        let umq1_0 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(mic_grant.0.renew(&umq1_0, t0, true));

        // Viewer emits idx 0 and idx 5 under epoch 0; host receives idx 0, idx 5 is delayed.
        assert!(mic_source.submit(mic1(0), t0));
        assert!(mic_source.submit(mic1(5), t0));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let pkt0 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let delayed_pre_mute_pkt5 =
            tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert!(host_sink.receive_on_lane(&pkt0, t0, true));
        assert_eq!(rec.packets.lock().unwrap().len(), 1);

        // Host mutes (epoch 1), viewer pauses, host unmutes (epoch 2) and issues UMQ1(2).
        host_sink.set_mic_enabled(false);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW));
        let ump1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(mic_grant.0.renew(&ump1, t0 + RENEW, true));

        host_sink.set_mic_enabled(true);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW * 2));
        let umq1_2 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1_2.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 2));
        assert!(mic_grant.0.renew(&umq1_2, Instant::now(), true));

        // Delayed pre-mute packet idx 5 (unseen index, stamped with epoch 0) MUST be rejected.
        assert!(host_sink.receive_on_lane(&delayed_pre_mute_pkt5, t0 + RENEW * 2, true));
        assert_eq!(rec.packets.lock().unwrap().len(), 1);
        assert_eq!(host_sink.state(), MicState::Waiting);

        // Fresh post-unmute packet idx 6 (stamped with epoch 2) IS accepted and normalized to TRACK.
        assert!(mic_source.submit(mic1(6), Instant::now()));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let fresh_pkt6 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(host_sink.receive_on_lane(&fresh_pkt6, t0 + RENEW * 2, true));
        let packets = rec.packets.lock().unwrap();
        assert_eq!(packets.len(), 2);
        assert_eq!(TRACK.parse(&packets[1]).map(|(idx, _)| idx), Some(6));
        assert_eq!(host_sink.state(), MicState::Receiving);
    }

    #[tokio::test]
    async fn reenable_during_cold_warmup_then_remute_preserves_pause_retries() {
        struct ColdWarmupReceiver {
            ready: AtomicBool,
            packets: Mutex<Vec<Vec<u8>>>,
        }
        impl MicReceiver for ColdWarmupReceiver {
            fn ready_for_stream(&self) -> bool {
                self.ready.load(Ordering::Acquire)
            }
            fn packet(&self, bytes: &[u8]) {
                self.packets.lock().unwrap().push(bytes.to_vec());
            }
            fn mute(&self, muted: bool) {
                if muted {
                    // Simulate Linux VirtualMic closing on mute so next enable requires warm-up.
                    self.ready.store(false, Ordering::Release);
                }
            }
            fn stop(&self) {}
        }

        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 195);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 196);
        let rec = Arc::new(ColdWarmupReceiver {
            ready: AtomicBool::new(true),
            packets: Mutex::new(Vec::new()),
        });
        let mut host_sink = MicSink::new(TRACK, rec.clone());
        host_sink.set_peer_umic(true);
        let (mic_source, mic_grant) = MicSource::grant(TRACK);
        let viewer_drainer = mic_grant.drainer();
        viewer_drainer.mark_vo_active();

        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        let umq1_0 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(mic_grant.0.renew(&umq1_0, t0, true));
        assert!(mic_source.requested());

        // 1. Host mutes (receiver goes cold). First UMP1(1) is lost on the wire.
        host_sink.set_mic_enabled(false);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW));
        let lost_ump1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lost_ump1.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 1));

        // 2. Host re-enables while receiver is STILL cold (ready == false) -> no UMQ1(2) sent yet,
        //    and unacknowledged UMP1(1) continues retrying during warm-up.
        host_sink.set_mic_enabled(true);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW * 2));
        let warmup_retry =
            tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(warmup_retry.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 1));
        assert!(host_sink.has_pending_notice());

        // 3. Host mutes AGAIN before warm-up completes -> MUST still emit sequenced UMP1(3).
        host_sink.set_mic_enabled(false);
        assert!(host_sink.has_pending_notice());
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW * 3));
        let remute_ump1 =
            tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(remute_ump1.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 3));

        // Viewer receives UMP1(3), pauses without revoking, and acks UMP1(3).
        assert!(mic_grant.0.renew(&remute_ump1, t0 + RENEW * 3, true));
        assert!(!mic_source.revoked());
        assert!(!mic_source.requested());
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let ack3 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ack3.as_ref(), mic_sequenced(TRACK, TAG_UMP1, 3));
        assert!(host_sink.receive_on_lane(&ack3, t0 + RENEW * 3, true));
        assert!(!host_sink.has_pending_notice());

        // 4. After > 1 s muted, receiver finishes warming and host re-enables -> clean resume!
        let t_resume = t0 + Duration::from_secs(2);
        rec.ready.store(true, Ordering::Release);
        host_sink.set_mic_enabled(true);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t_resume));
        let umq1_4 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1_4.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 4));
        assert!(mic_grant.0.renew(&umq1_4, t_resume, true));
        assert!(mic_source.requested());
    }

    #[tokio::test]
    async fn pre_resume_samples_are_rejected_and_pre_resume_mic2_redundancy_is_stripped() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 197);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 198);
        let (source, grant) = MicSource::grant(TRACK);
        let drainer = grant.drainer();
        drainer.mark_vo_active();
        drainer.mark_vo_redundancy();

        // Start epoch 0, pause at epoch 1, then resume at epoch 2 with active_since = resume_at.
        let t0 = Instant::now();
        assert!(grant.0.renew(&mic_sequenced(TRACK, TAG_UMQ1, 0), t0, true));
        assert!(grant.0.renew(&mic_sequenced(TRACK, TAG_UMP1, 1), t0, true));

        let pre_resume_captured = Instant::now() - Duration::from_millis(10);
        let resume_at = Instant::now();
        assert!(
            grant
                .0
                .renew(&mic_sequenced(TRACK, TAG_UMQ1, 2), resume_at, true)
        );
        assert!(source.requested());

        // 1. Primary sample captured BEFORE resume (even within 35 ms MAX_AGE) MUST be rejected.
        assert!(!source.submit(mic1(10), pre_resume_captured));
        assert_eq!(source.stats().rejected, 1);

        // 2. MIC2 with fresh primary (>= resume_at) and pre-resume redundant block (< resume_at,
        //    within 35 ms) MUST strip the redundant block and emit only primary MIC1 stamped with
        //    epoch 2's generation.
        let fresh_captured = Instant::now();
        let m2 = TRACK
            .packet_with_redundancy(11, &[0xDD], &[(10, &[0xCC])])
            .unwrap();
        let m1_fb = TRACK.packet(11, &[0xDD]).unwrap();
        assert!(source.submit_with_redundancy(m2, fresh_captured, m1_fb, pre_resume_captured,));
        drainer.drain_paired(&tx, &other);
        let sent = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(
            sent.starts_with(&MAGIC_MIC1),
            "pre-resume redundancy must be stripped to primary MIC1"
        );
        let epoch2_track = MicTrack {
            codec: TRACK.codec,
            generation: epoch_generation(TRACK.generation, 2),
        };
        assert_eq!(epoch2_track.parse(&sent), Some((11, &[0xDD][..])));
    }

    #[tokio::test]
    async fn control_handle_preserves_rapid_disable_and_cancel_before_enable() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 199);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 200);
        let rec = Arc::new(RecordingReceiver::default());
        let mut sink = MicSink::new(TRACK, rec.clone());
        sink.set_peer_umic(true);
        let handle = sink.control_handle();
        let t0 = Instant::now();

        // Active at epoch 0.
        assert!(sink.tick_paired(&tx, &other, t0));
        let umq1_0 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1_0.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 0));

        // Rapid disable -> enable via MicControlHandle BEFORE the next 100 ms tick
        // MUST preserve the mute boundary (control_seq advances 0 -> 1 -> 2).
        handle.set_mic_enabled(false);
        handle.set_mic_enabled(true);
        assert!(sink.tick_paired(&tx, &other, t0 + RENEW));
        let umq1_2 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1_2.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 2));
        // Pre-mute epoch-0 packet is now rejected!
        assert!(sink.receive_on_lane(&mic1(5), t0 + RENEW, true));
        assert!(rec.packets.lock().unwrap().is_empty());

        // Rapid cancel -> enable before first audio ALSO preserves the boundary (2 -> 3 -> 4).
        handle.cancel_mic_request();
        handle.set_mic_enabled(true);
        assert!(sink.tick_paired(&tx, &other, t0 + RENEW * 2));
        let umq1_4 = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1_4.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 4));
    }

    #[tokio::test]
    async fn higher_epoch_umq1_clears_queued_previous_epoch_audio_even_if_ump1_was_lost() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 201);
        let (other, _other_rx) = SimSession::pair(NetProfile::LAN_CLEAN, 202);
        let (source, grant) = MicSource::grant(TRACK);
        let drainer = grant.drainer();
        drainer.mark_vo_active();

        let t0 = Instant::now();
        assert!(grant.0.renew(&mic_sequenced(TRACK, TAG_UMQ1, 0), t0, true));
        // Queue epoch-0 audio on the viewer without draining yet.
        assert!(source.submit(mic1(0), t0));

        // UMP1(1) is lost/skipped during rapid mute+resume; UMQ1(2) arrives directly.
        let t2 = Instant::now();
        assert!(grant.0.renew(&mic_sequenced(TRACK, TAG_UMQ1, 2), t2, true));

        // Draining now MUST transmit zero epoch-0 packets.
        drainer.drain_paired(&tx, &other);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                .await
                .is_err(),
            "stale epoch-0 audio must not leave the viewer after UMQ1(2)"
        );

        // Fresh epoch-2 audio submits and drains cleanly with epoch-2 generation.
        assert!(source.submit(mic1(1), Instant::now()));
        drainer.drain_paired(&tx, &other);
        let sent = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let epoch2_track = MicTrack {
            codec: TRACK.codec,
            generation: epoch_generation(TRACK.generation, 2),
        };
        assert_eq!(epoch2_track.parse(&sent), Some((1, &[42][..])));
    }

    #[tokio::test]
    async fn umpc_negotiates_pcm_fallback_from_default_opus_host_end_to_end() {
        struct CodecRecordingReceiver {
            codecs: Mutex<Vec<Codec>>,
            packets: Mutex<Vec<Vec<u8>>>,
        }
        impl MicReceiver for CodecRecordingReceiver {
            fn set_codec(&self, codec: Codec) {
                self.codecs.lock().unwrap().push(codec);
            }
            fn packet(&self, bytes: &[u8]) {
                self.packets.lock().unwrap().push(bytes.to_vec());
            }
            fn mute(&self, _muted: bool) {}
            fn stop(&self) {}
        }

        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 211);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 212);
        let binding = [0xABu8; 32];
        let host_track = desktop_mic_track(&binding);
        let viewer_track = desktop_mic_track_with_codec(&binding, Codec::PcmS16Le);
        assert_eq!(host_track.codec, Codec::Opus);
        assert_eq!(viewer_track.codec, Codec::PcmS16Le);
        assert_eq!(host_track.generation, viewer_track.generation);

        let rec = Arc::new(CodecRecordingReceiver {
            codecs: Mutex::new(Vec::new()),
            packets: Mutex::new(Vec::new()),
        });
        let mut host_sink = MicSink::new(host_track, rec.clone());
        let (mic_source, mic_grant) = MicSource::grant(viewer_track);
        let viewer_renew = mic_grant.reader_paired(Arc::new(|| true));
        let viewer_drainer = mic_grant.drainer();

        // Viewer announces MAGIC_UMPC on VO.
        viewer_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_UMPC))
            .unwrap();
        let cap = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cap.as_ref(), crate::MAGIC_UMPC);

        // Host switches track and receiver to PcmS16Le and echoes MAGIC_UMPC.
        assert!(host_sink.handle_umpc_on_vo(&host_vo, &host_vi));
        assert_eq!(host_sink.track().codec, Codec::PcmS16Le);
        assert_eq!(*rec.codecs.lock().unwrap(), vec![Codec::PcmS16Le]);
        let echo = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echo.as_ref(), crate::MAGIC_UMPC);
        viewer_drainer.mark_vo_active();

        // Host sends PCM UMQ1(0); viewer renews and streams PCM MIC1.
        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        let umq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1.as_ref(), mic_sequenced(viewer_track, TAG_UMQ1, 0));
        assert!(viewer_renew(&umq1));
        assert!(mic_source.requested());

        let pcm_payload = [0x12u8; plugged_in_media::audio::MIC_PCM_BYTES];
        let pcm_mic1 = viewer_track.packet(0, &pcm_payload).unwrap();
        assert!(mic_source.submit(pcm_mic1, Instant::now()));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let wire_pcm = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(host_sink.receive_on_lane(&wire_pcm, t0, true));
        assert_eq!(host_sink.state(), MicState::Receiving);
        let got = rec.packets.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(viewer_track.parse(&got[0]), Some((0, &pcm_payload[..])));
    }

    #[tokio::test]
    async fn umm1_survives_past_approval_timeout_and_still_times_out_if_heartbeats_stop() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 221);
        let (host_vi, _viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 222);
        let rec = Arc::new(RecordingReceiver::default());
        let mut sink = MicSink::new(TRACK, rec);
        sink.set_peer_umic(true);
        let t0 = Instant::now();

        assert!(sink.tick_paired(&host_vo, &host_vi, t0));
        let _ = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let umm1 = mic_sequenced(TRACK, TAG_UMM1, 1);

        // Live UMM1(1) heartbeats every 100 ms for 2 minutes (> 90 s APPROVAL_TIMEOUT) keep host alive.
        let mut now = t0;
        for _ in 0..1200 {
            now += RENEW;
            assert!(sink.receive_on_lane(&umm1, now, true));
            assert!(sink.tick_paired(&host_vo, &host_vi, now));
            assert_eq!(sink.state(), MicState::AwaitingViewer);
        }

        // If UMM1 heartbeats stop (viewer crash/network death), RESPONSE_TIMEOUT (8 s) fires.
        now += RESPONSE_TIMEOUT;
        assert!(sink.tick_paired(&host_vo, &host_vi, now));
        assert_eq!(sink.state(), MicState::TimedOut);
    }

    #[tokio::test]
    async fn delayed_pre_mute_audio_cannot_undo_viewer_local_mute_umm1() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 223);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 224);
        let rec = Arc::new(RecordingReceiver::default());
        let mut host_sink = MicSink::new(TRACK, rec.clone());
        host_sink.set_peer_umic(true);
        let (mic_source, mic_grant) = MicSource::grant(TRACK);
        let viewer_drainer = mic_grant.drainer();
        viewer_drainer.mark_vo_active();

        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        let umq1_0 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(mic_grant.0.renew(&umq1_0, t0, true));

        // Viewer emits idx 0 and idx 5 under epoch 0; host receives idx 0, idx 5 is delayed.
        assert!(mic_source.submit(mic1(0), t0));
        assert!(mic_source.submit(mic1(5), t0));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let pkt0 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let delayed_pre_mute_pkt5 =
            tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert!(host_sink.receive_on_lane(&pkt0, t0, true));
        assert_eq!(rec.packets.lock().unwrap().len(), 1);
        assert_eq!(host_sink.state(), MicState::Receiving);

        // Viewer locally mutes -> emits sequenced UMM1(1); host advances control_seq to 1.
        let mute_gen = mic_source.set_locally_muted(true);
        assert_eq!(mute_gen, 1);
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let umm1 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umm1.as_ref(), mic_sequenced(TRACK, TAG_UMM1, 1));
        assert!(host_sink.receive_on_lane(&umm1, t0 + RENEW, true));
        assert_eq!(host_sink.state(), MicState::AwaitingViewer);

        // Delayed pre-mute idx 5 (unseen index, stamped with epoch 0) arrives AFTER UMM1(1) ->
        // MUST be rejected and MUST NOT unmute the receiver or restore Receiving state.
        assert!(host_sink.receive_on_lane(&delayed_pre_mute_pkt5, t0 + RENEW, true));
        assert_eq!(rec.packets.lock().unwrap().len(), 1);
        assert_eq!(host_sink.state(), MicState::AwaitingViewer);

        // Host emits UMQ1(1) -> viewer adopts control_seq 1, then unmutes and streams idx 6.
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW * 2));
        let umq1_1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umq1_1.as_ref(), mic_sequenced(TRACK, TAG_UMQ1, 1));
        assert!(mic_grant.0.renew(&umq1_1, Instant::now(), true));
        mic_source.set_locally_muted(false);
        assert!(mic_source.submit(mic1(6), Instant::now()));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let fresh_pkt6 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(host_sink.receive_on_lane(&fresh_pkt6, t0 + RENEW * 2, true));
        assert_eq!(rec.packets.lock().unwrap().len(), 2);
        assert_eq!(host_sink.state(), MicState::Receiving);

        // Delayed stale UMM1(1) arriving after viewer already resumed MUST NOT re-mute host.
        assert!(host_sink.receive_on_lane(&umm1, t0 + RENEW * 3, true));
        assert_eq!(host_sink.state(), MicState::Receiving);
    }

    #[tokio::test]
    async fn viewer_local_mute_heartbeats_survive_host_pause_and_resume_past_response_timeout() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 225);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 226);
        let rec = Arc::new(RecordingReceiver::default());
        let mut host_sink = MicSink::new(TRACK, rec.clone());
        host_sink.set_peer_umic(true);
        let (mic_source, mic_grant) = MicSource::grant(TRACK);
        let viewer_drainer = mic_grant.drainer();
        viewer_drainer.mark_vo_active();

        let mut now = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, now));
        let umq1_0 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(mic_grant.0.renew(&umq1_0, now, true));

        // 1. Viewer mutes locally -> host accepts UMM1(1).
        assert_eq!(mic_source.set_locally_muted(true), 1);
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let umm1 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(umm1.as_ref(), mic_sequenced(TRACK, TAG_UMM1, 1));
        assert!(host_sink.receive_on_lane(&umm1, now, true));
        assert_eq!(host_sink.state(), MicState::AwaitingViewer);

        // 2. Host pauses (disables) and re-enables while viewer remains locally muted at gen 1.
        now += RENEW;
        host_sink.set_mic_enabled(false);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, now));
        let ump1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(mic_grant.0.renew(&ump1, now, true));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let ump1_ack = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(host_sink.receive_on_lane(&ump1_ack, now, true));

        now += RENEW;
        host_sink.set_mic_enabled(true);
        assert_eq!(host_sink.state(), MicState::AwaitingViewer);

        // 3. Viewer continues emitting UMM1(1) past RESPONSE_TIMEOUT (8 s -> test 12 s = 120 ticks).
        for _ in 0..120 {
            now += RENEW;
            assert!(host_sink.tick_paired(&host_vo, &host_vi, now));
            let umq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
            assert!(mic_grant.0.renew(&umq1, Instant::now(), true));
            viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
            let hb = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(hb.as_ref(), mic_sequenced(TRACK, TAG_UMM1, 1));
            assert!(host_sink.receive_on_lane(&hb, now, true));
            assert_eq!(host_sink.state(), MicState::AwaitingViewer);
        }

        // 4. Viewer unmutes -> fresh MIC1 arrives under the new host control_seq and resumes cleanly.
        mic_source.set_locally_muted(false);
        assert!(mic_source.submit(mic1(7), Instant::now()));
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let fresh = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(host_sink.receive_on_lane(&fresh, now + RENEW, true));
        assert_eq!(host_sink.state(), MicState::Receiving);
        assert_eq!(rec.packets.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn micr_rearms_expired_host_after_90s_and_delivers_live_audio() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 901);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 902);
        let rec = Arc::new(RecordingReceiver::default());
        let mut host_sink = MicSink::new(TRACK, rec.clone());
        host_sink.set_peer_umic(true);
        let (mic_source, mic_grant) = MicSource::pending(TRACK);
        let viewer_drainer = mic_grant.drainer();
        viewer_drainer.mark_vo_active();

        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        let _ = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        // Advance past 90 s APPROVAL_TIMEOUT so host cancels to TimedOut.
        let t_expired = t0 + Duration::from_secs(95);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t_expired));
        assert_eq!(host_sink.state(), MicState::TimedOut);

        while tokio::time::timeout(Duration::from_millis(20), viewer_vo.recv_raw_datagram())
            .await
            .is_ok()
        {}

        // Viewer enables mic -> authorises & emits MICR.
        assert!(mic_source.authorise());
        viewer_drainer.drain_paired(&viewer_vo, &viewer_vi);
        let micr = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(micr.as_ref(), mic_rearm_message(TRACK));

        // Host re-arms and immediately emits a fresh UMQ1.
        assert!(host_sink.handle_rearm(&micr));
        assert_eq!(host_sink.state(), MicState::Waiting);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t_expired + RENEW));
        let umq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let seq = parse_mic_sequenced(TRACK, TAG_UMQ1, &umq1).expect("valid UMQ1");
        assert!(mic_grant.0.renew(&umq1, Instant::now(), true));

        // Audio stamped with the new epoch is accepted and delivered!
        let mut pkt = mic1(1);
        stamp_mic_generation(&mut pkt, epoch_generation(TRACK.generation, seq));
        assert!(host_sink.receive_on_lane(&pkt, t_expired + RENEW * 2, true));
        assert_eq!(host_sink.state(), MicState::Receiving);
        assert_eq!(rec.packets.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn micr_refused_after_host_disable_or_cancel_never_emits_umq1() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 903);
        let (host_vi, _viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 904);
        let rec = Arc::new(RecordingReceiver::default());

        // Case A: host explicitly disables mic via set_mic_enabled(false).
        let mut disabled_sink = MicSink::new(TRACK, rec.clone());
        disabled_sink.set_peer_umic(true);
        let t0 = Instant::now();
        disabled_sink.set_mic_enabled(false);
        assert_eq!(disabled_sink.state(), MicState::Off);
        assert!(!disabled_sink.handle_rearm(&mic_rearm_message(TRACK)));
        assert_eq!(disabled_sink.state(), MicState::Off);
        assert!(disabled_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW));
        assert!(
            tokio::time::timeout(Duration::from_millis(40), viewer_vo.recv_raw_datagram())
                .await
                .is_err(),
            "host must not emit UMQ1 after set_mic_enabled(false) + MICR"
        );

        // Case B: host explicitly cancels pending mic offer via cancel_mic_request().
        let mut cancelled_sink = MicSink::new(TRACK, rec);
        cancelled_sink.set_peer_umic(true);
        cancelled_sink.cancel_mic_request();
        assert_eq!(cancelled_sink.state(), MicState::Off);
        assert!(!cancelled_sink.handle_rearm(&mic_rearm_message(TRACK)));
        assert_eq!(cancelled_sink.state(), MicState::Off);
        assert!(cancelled_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW * 2));
        assert!(
            tokio::time::timeout(Duration::from_millis(40), viewer_vo.recv_raw_datagram())
                .await
                .is_err(),
            "host must not emit UMQ1 after cancel_mic_request() + MICR"
        );

        // Host re-enabling clears host_disabled so a later natural expiry can re-arm again.
        cancelled_sink.set_mic_enabled(true);
        assert!(cancelled_sink.tick_paired(&host_vo, &host_vi, t0 + RENEW * 3));
        let _ = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(cancelled_sink.tick_paired(&host_vo, &host_vi, t0 + Duration::from_secs(95)));
        assert_eq!(cancelled_sink.state(), MicState::TimedOut);
        assert!(cancelled_sink.handle_rearm(&mic_rearm_message(TRACK)));
        assert_eq!(cancelled_sink.state(), MicState::Waiting);
    }

    #[tokio::test]
    async fn micr_retries_after_first_datagram_drop_and_stops_on_umq1() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 905);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 906);
        let rec = Arc::new(RecordingReceiver::default());
        let mut host_sink = MicSink::new(TRACK, rec.clone());
        host_sink.set_peer_umic(true);
        let (mic_source, mic_grant) = MicSource::pending(TRACK);
        let viewer_drainer = mic_grant.drainer();
        viewer_drainer.mark_vo_active();

        let t0 = Instant::now();
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t0));
        let _ = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let t_exp = t0 + Duration::from_secs(95);
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t_exp));
        assert_eq!(host_sink.state(), MicState::TimedOut);
        while tokio::time::timeout(Duration::from_millis(20), viewer_vo.recv_raw_datagram())
            .await
            .is_ok()
        {}

        // Viewer enables mic -> first MICR is emitted and intentionally DROPPED.
        assert!(mic_source.authorise());
        viewer_drainer.drain_paired_at(&viewer_vo, &viewer_vi, t_exp);
        let dropped_micr =
            tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(dropped_micr.as_ref(), mic_rearm_message(TRACK));

        // Before 250 ms elapses, no retry is emitted.
        viewer_drainer.drain_paired_at(&viewer_vo, &viewer_vi, t_exp + Duration::from_millis(100));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), host_vo.recv_raw_datagram())
                .await
                .is_err()
        );

        // At 250 ms, second MICR retries automatically and re-arms the host.
        viewer_drainer.drain_paired_at(&viewer_vo, &viewer_vi, t_exp + REARM_RETRY_INTERVAL);
        let retry_micr = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retry_micr.as_ref(), mic_rearm_message(TRACK));
        assert!(host_sink.handle_rearm(&retry_micr));
        assert!(host_sink.tick_paired(&host_vo, &host_vi, t_exp + REARM_RETRY_INTERVAL));
        let umq1 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let seq = parse_mic_sequenced(TRACK, TAG_UMQ1, &umq1).expect("valid UMQ1");
        assert!(mic_grant.0.renew(&umq1, Instant::now(), true));
        assert_eq!(viewer_drainer.next_retry_deadline(), None);

        // Audio now flows cleanly under the new epoch.
        let mut pkt = mic1(1);
        stamp_mic_generation(&mut pkt, epoch_generation(TRACK.generation, seq));
        assert!(host_sink.receive_on_lane(&pkt, t_exp + REARM_RETRY_INTERVAL + RENEW, true));
        assert_eq!(host_sink.state(), MicState::Receiving);
        assert_eq!(rec.packets.lock().unwrap().len(), 1);
    }
}
