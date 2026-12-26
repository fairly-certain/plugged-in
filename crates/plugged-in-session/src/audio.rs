//! Optional stereo on a single bound Quinn media connection. Audio is
//! independent of input permission. Both endpoints must explicitly choose
//! the same track. Never open a device on the basis of a peer request.
//!
//! The viewer renews a short lease on the media leg. An old host already
//! discards unknown viewer datagrams. An old viewer never asks, so receives
//! no audio traffic. Stop is terminal even if a renewal arrives out of order.
pub mod capture;
pub mod controls;
pub(crate) mod host_mic_sink;
pub mod playback_runner;
pub mod uplink;
pub mod uplink_capture;

pub use uplink::{
    MicControlHandle, MicGrant, MicIndicator, MicReceiver, MicSink, MicSource, MicState, MicStats,
    desktop_mic_track, desktop_mic_track_for_binding, desktop_mic_track_for_viewer,
    desktop_mic_track_with_codec, preferred_mic_codec,
};
pub use uplink_capture::{
    CapturedMicChunk, MicBlockAssembler, MicCaptureDevice, MicCaptureFactory, MicEncodeBackend,
    PcmMicEncoder, ViewerMicController, spawn_viewer_mic_capture,
};

use bytes::Bytes;
use plugged_in_media::audio::{Codec, MicTrack, Track};
use plugged_in_transport::TransportSession;
use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::sync::atomic::AtomicU8;

/// Open platform viewer audio playback for `track`.
///
/// Codec availability is checked on a worker thread and the output device is opened
/// lazily on `warm()` or the first due block so silent sessions never touch hardware.
pub fn desktop_playback(track: Track) -> Result<AudioPlayback, String> {
    #[cfg(target_os = "macos")]
    {
        crate::mac_audio::playback(track)
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux_audio_playback::playback(track)
    }
    #[cfg(target_os = "ios")]
    {
        crate::ios_audio_playback::playback(track)
    }
    #[cfg(target_os = "android")]
    {
        crate::android_audio_playback::playback(track)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "ios",
        target_os = "android"
    )))]
    {
        let _ = track;
        Err("desktop audio playback is not supported on this platform".into())
    }
}

/// Open platform host virtual microphone sink for `track`.
/// On Linux this uses the zero-root PipeWire `"Plugged-In Microphone"`. On macOS this uses
/// the signed `PluggedInAudio.driver` CoreAudio `AudioServerPlugIn` virtual microphone.
/// Other platforms return `Err` (fail-closed).
pub fn desktop_mic_sink(track: MicTrack) -> Result<MicSink, String> {
    #[cfg(target_os = "linux")]
    {
        crate::linux_mic::desktop_mic_sink(track)
    }
    #[cfg(target_os = "macos")]
    {
        crate::mac_mic::desktop_mic_sink(track)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = track;
        Err("desktop virtual microphone is not supported on this platform".into())
    }
}

/// Start platform viewer microphone capture with hardware AEC for `source` and `track`.
///
/// Hardware stays closed until BOTH local opt-in (`ViewerMicController::set_enabled(true)`)
/// and a live host request (`UMQ1`) hold.
pub fn desktop_mic_capture(
    source: MicSource,
    track: MicTrack,
) -> Result<ViewerMicController, String> {
    #[cfg(target_os = "linux")]
    {
        crate::linux_mic::desktop_mic_capture(source, track)
    }
    #[cfg(target_os = "macos")]
    {
        crate::mac_mic_capture::desktop_mic_capture(source, track)
    }
    #[cfg(target_os = "ios")]
    {
        crate::ios_mic_capture::desktop_mic_capture(source, track)
    }
    #[cfg(target_os = "android")]
    {
        crate::android_mic_capture::desktop_mic_capture(source, track)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "android"
    )))]
    {
        let _ = (source, track);
        Err("viewer microphone capture is not supported on this platform".into())
    }
}

/// Per-session discriminator only. Authentication still belongs to the two
/// mutually pinned legs. Never send or log the binding token in audio packets.
pub fn desktop_track(binding: &str) -> Track {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"plugged-in/desktop-sound/v1");
    hash.update(binding.as_bytes());
    let bytes = hash.finalize();
    let id = u64::from_le_bytes(bytes[..8].try_into().expect("SHA256 prefix"));
    Track {
        codec: Codec::Opus,
        generation: NonZeroU64::new(id).unwrap_or(NonZeroU64::MIN),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum SoundState {
    Off,
    Waiting,
    Receiving,
    Muted,
    Stopped,
    AwaitingHost,
    TimedOut,
    Unavailable,
    OutputFailed,
    CaptureFailed,
    Interrupted,
}

#[derive(Clone)]
pub(crate) struct SoundIndicator(Arc<AtomicU8>);

impl SoundIndicator {
    pub(crate) fn new(state: SoundState) -> Self {
        Self(Arc::new(AtomicU8::new(state as u8)))
    }

    fn set(&self, value: SoundState) {
        self.0.store(value as u8, Ordering::Release);
    }

    pub(crate) fn get(&self) -> SoundState {
        match self.0.load(Ordering::Acquire) {
            0 => SoundState::Off,
            1 => SoundState::Waiting,
            2 => SoundState::Receiving,
            3 => SoundState::Muted,
            5 => SoundState::AwaitingHost,
            6 => SoundState::TimedOut,
            7 => SoundState::Unavailable,
            8 => SoundState::OutputFailed,
            9 => SoundState::CaptureFailed,
            10 => SoundState::Interrupted,
            _ => SoundState::Stopped,
        }
    }
}
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const RENEW: Duration = Duration::from_millis(100);
const LEASE: Duration = Duration::from_millis(1000);
pub(crate) const MAX_AGE: Duration = Duration::from_millis(35);
const CAPACITY: usize = 8;
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(8);
const WARM_TIMEOUT: Duration = Duration::from_secs(10);
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(90);

// These hints contain only the existing track discriminator. They neither
// authorise a source nor refresh playback. Older viewers ignore them.
fn hint(track: Track, tag: [u8; 4]) -> [u8; 13] {
    let mut msg = message(track, false);
    msg[..4].copy_from_slice(&tag);
    msg
}

fn message(track: Track, stop: bool) -> [u8; 13] {
    let mut out = [0; 13];
    out[..4].copy_from_slice(if stop { b"PAX1" } else { b"PAQ1" });
    out[4] = match track.codec {
        Codec::PcmS16Le => 0,
        Codec::Opus => 1,
    };
    out[5..].copy_from_slice(&track.generation.get().to_le_bytes());
    out
}

#[derive(Default, Debug, Clone, Copy)]
pub struct AudioStats {
    pub sent: u64,
    pub bytes: u64,
    pub expired: u64,
    pub overflow: u64,
    pub rejected: u64,
}

struct QueuedPacket {
    captured: Instant,
    bytes: Bytes,
    fallback: Option<(Instant, Bytes)>,
}

#[derive(Default)]
struct State {
    until: Option<Instant>,
    queue: VecDeque<QueuedPacket>,
    revoked: bool,
    send_stop: bool,
    awaiting_consent: bool,
    pending_hint: bool,
    failed: bool,
    stats: AudioStats,
}

impl State {
    fn revoke(&mut self) {
        self.revoked = true;
        self.queue.clear();
        self.pending_hint = false;
        self.send_stop |= self.until.take().is_some();
    }
}

type RouteCheck = Arc<dyn Fn() -> bool + Send + Sync>;

struct Shared {
    track: Track,
    state: Mutex<State>,
    ready: Notify,
    pending: AtomicBool,
    vo_active: AtomicBool,
    vo_redundancy: AtomicBool,
    vo_adaptive_pcm: AtomicBool,
    adaptive_pcm_active: AtomicBool,
    route_check: Mutex<Option<RouteCheck>>,
    silence_blocks: AtomicU64,
    read_gaps: AtomicU64,
    drift_realigns: AtomicU64,
}

impl Shared {
    fn wake(&self) {
        self.pending.store(true, Ordering::Release);
        self.ready.notify_one();
    }

    fn revoke(&self) {
        let mut state = self.state.lock().unwrap();
        if !state.revoked {
            state.revoke();
            self.wake();
        }
        drop(state);
        *self.route_check.lock().unwrap() = None;
    }

    fn renew(&self, bytes: &[u8], now: Instant, both_direct: bool) -> bool {
        if bytes != message(self.track, false) {
            return false;
        }
        let mut s = self.state.lock().unwrap();
        if !both_direct || s.until.is_some_and(|end| now >= end) {
            s.revoke();
        }
        if s.revoked {
            // Retry lost Stop on the next viewer renewal.
            s.send_stop = true;
            self.wake();
            false
        } else {
            if s.awaiting_consent {
                // Never bank requests while waiting for local approval.
                s.pending_hint = true;
                self.wake();
                return true;
            }
            s.until = Some(now + LEASE);
            true
        }
    }
}

/// Producer for a single explicitly authorised track. Dropping it revokes
/// the grant. Use from an encoder worker, never a hardware callback.
pub struct AudioSource(Arc<Shared>);

/// The non-cloneable half consumed by one host session.
pub struct AudioGrant(Arc<Shared>);

/// Internal drain handle owned solely by the active host session's dedicated
/// audio drain task. Dropping it does NOT revoke the grant; only dropping
/// [`AudioSource`] or [`AudioGrant`] revokes.
#[derive(Clone)]
pub(crate) struct AudioDrainer(Arc<Shared>);

impl AudioDrainer {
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

    pub(crate) fn mark_vo_adaptive_pcm(&self) {
        self.0.vo_adaptive_pcm.store(true, Ordering::Release);
    }

    pub(crate) fn set_adaptive_pcm_active(&self, active: bool) {
        self.0.adaptive_pcm_active.store(active, Ordering::Release);
    }

    pub(crate) fn revoke(&self) {
        self.0.revoke();
    }

    #[cfg(test)]
    pub(crate) fn drain(&self, session: &impl TransportSession) {
        drain_shared(
            &self.0,
            session,
            || true,
            || !session.network_path().is_relayed(),
        );
    }

    pub(crate) fn drain_paired(
        &self,
        tx_session: &impl TransportSession,
        other_session: &impl TransportSession,
    ) {
        drain_shared(
            &self.0,
            tx_session,
            || !other_session.is_closed(),
            || {
                !tx_session.network_path().is_relayed()
                    && !other_session.network_path().is_relayed()
            },
        );
    }
}

/// Host-side adaptive codec controller bridging `plugged-in` link state + 2 Hz `AFBK`
/// viewer telemetry onto `io-fabric-audio`'s [`io_fabric_audio::AdaptiveLinkController`].
///
/// Policy:
/// - **Direct LAN (`CarrierTier::DirectLan`, `!is_relayed`, RTT < 15 ms, 0% loss, low jitter)**
///   with bilateral `MAGIC_APCM`: selects lossless `Codec::PcmS16Le` (`LinkProfile::LanPcm`).
/// - **Wi-Fi jitter / direct WAN / Relay / any packet loss**: immediately drops to
///   `Codec::Opus` (+ `PIA2` redundancy when `MAGIC_ARED` negotiated), requiring 5 s of clean
///   Direct LAN recovery before climbing back to `Codec::PcmS16Le`.
pub struct HostAudioCodecController {
    inner: io_fabric_audio::AdaptiveLinkController,
}

impl Default for HostAudioCodecController {
    fn default() -> Self {
        Self::new()
    }
}

impl HostAudioCodecController {
    /// Construct a controller backed by `io-fabric-audio`'s [`AdaptiveLinkController`]
    /// with instant degradation (`upgrade_hold_ms = 0`) and 5 s clean recovery hold
    /// (`downgrade_hold_ms = 5_000`).
    pub fn new() -> Self {
        let cfg = io_fabric_audio::AdaptiveLinkConfig {
            wifi_loss_threshold_pct: 0.1,
            wifi_jitter_threshold_ms: 20.0,
            wan_loss_threshold_pct: 3.0,
            wan_jitter_threshold_ms: 50.0,
            upgrade_hold_ms: 0,
            downgrade_hold_ms: 5_000,
        };
        Self {
            inner: io_fabric_audio::AdaptiveLinkController::new(cfg),
        }
    }

    /// Observe one telemetry sample and return whether the host should transmit
    /// lossless `Codec::PcmS16Le` (`true`) or `Codec::Opus + PIA2` (`false`).
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        now_ms: u64,
        apcm_negotiated: bool,
        carrier_tier: plugged_in_protocol::CarrierTier,
        is_relayed: bool,
        rtt_ms: u32,
        missing_delta: u32,
        delivered_delta: u32,
        max_gap_us: u32,
    ) -> bool {
        let lan_eligible = !is_relayed
            && matches!(carrier_tier, plugged_in_protocol::CarrierTier::DirectLan)
            && rtt_ms < 15;
        let total = u64::from(missing_delta).saturating_add(u64::from(delivered_delta));
        let observed_loss_pct = if missing_delta > 0 {
            if total > 0 {
                ((missing_delta as f32) * 100.0 / (total as f32)).max(1.0)
            } else {
                100.0
            }
        } else {
            0.0
        };
        // Excess gap above the nominal 5 ms (5000 us) block period approximates peak jitter.
        let jitter_ms = (f64::from(max_gap_us.saturating_sub(5_000)) / 1_000.0) as f32;
        // Any non-LAN / relayed / RTT >= 15 ms observation injects a protective loss signal so
        // `AdaptiveLinkController` immediately leaves `LanPcm` and enforces its 5 s recovery hold.
        let effective_loss_pct = if lan_eligible {
            observed_loss_pct
        } else {
            observed_loss_pct.max(1.0)
        };
        let decision = self.inner.update(io_fabric_audio::LinkTelemetrySample {
            now_ms,
            loss_pct: effective_loss_pct,
            jitter_ms,
            rtt_ms: Some(rtt_ms as f32),
        });
        apcm_negotiated && lan_eligible && decision.profile == io_fabric_audio::LinkProfile::LanPcm
    }
}

impl AudioSource {
    /// Call only after local approval for this session and source. Create
    /// a fresh track generation on replacement or reconnect.
    pub fn grant(track: Track) -> (Self, AudioGrant) {
        let shared = Arc::new(Shared {
            track,
            state: Mutex::default(),
            ready: Notify::new(),
            pending: AtomicBool::new(false),
            vo_active: AtomicBool::new(false),
            vo_redundancy: AtomicBool::new(false),
            vo_adaptive_pcm: AtomicBool::new(false),
            adaptive_pcm_active: AtomicBool::new(false),
            route_check: Mutex::new(None),
            silence_blocks: AtomicU64::new(0),
            read_gaps: AtomicU64::new(0),
            drift_realigns: AtomicU64::new(0),
        });
        (Self(shared.clone()), AudioGrant(shared))
    }

    /// Attach a dormant track to a display session. No request can start a
    /// lease or queue samples until the host approves this exact source.
    pub fn pending(track: Track) -> (Self, AudioGrant) {
        let (source, grant) = Self::grant(track);
        source.0.state.lock().unwrap().awaiting_consent = true;
        (source, grant)
    }

    /// One-way transition. A dropped or previously approved grant cannot
    /// be rearmed, even if an old prompt succeeds after disconnect.
    pub fn authorise(&self) -> bool {
        let mut s = self.0.state.lock().unwrap();
        if s.revoked || !s.awaiting_consent {
            return false;
        }
        s.awaiting_consent = false;
        s.pending_hint = false;
        true
    }

    pub fn revoked(&self) -> bool {
        let s = self.0.state.lock().unwrap();
        s.revoked || s.until.is_some_and(|end| Instant::now() >= end)
    }

    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", test)),
        allow(dead_code)
    )]
    pub(crate) fn capture_failed(&self) {
        let mut s = self.0.state.lock().unwrap();
        if !s.revoked {
            s.failed = true;
            s.revoke();
            self.0.wake();
        }
    }

    pub fn requested(&self) -> bool {
        self.0
            .state
            .lock()
            .unwrap()
            .until
            .is_some_and(|end| Instant::now() < end)
    }

    /// True when both `VO` audio (`MAGIC_AUVO`) and `PIA2` piggyback redundancy
    /// (`MAGIC_ARED`) are negotiated for this session.
    pub fn redundancy_enabled(&self) -> bool {
        self.0.vo_active.load(Ordering::Acquire) && self.0.vo_redundancy.load(Ordering::Acquire)
    }

    /// True when both `VO` audio (`MAGIC_AUVO`) and adaptive lossless PCM (`MAGIC_APCM`)
    /// are negotiated for this session.
    pub fn adaptive_pcm_negotiated(&self) -> bool {
        self.0.vo_active.load(Ordering::Acquire) && self.0.vo_adaptive_pcm.load(Ordering::Acquire)
    }

    /// True when the host should transmit lossless `Codec::PcmS16Le` on this block
    /// (requires bilateral `MAGIC_APCM` and active clean Direct LAN `< 15 ms` RTT).
    pub fn prefer_pcm_s16le(&self) -> bool {
        self.adaptive_pcm_negotiated() && self.0.adaptive_pcm_active.load(Ordering::Acquire)
    }

    /// Submit a framed packet, stamped when the first samples were ready
    /// locally. Never wait for the network. A false result means discard.
    pub fn submit(&self, packet: Vec<u8>, captured: Instant) -> bool {
        self.submit_queued(packet, captured, None)
    }

    /// Submit a `PIA2` packet carrying a redundant previous block captured at
    /// `redundant_captured`, alongside a `PIA1` primary-only fallback so drain
    /// can strip expired redundancy (`>= MAX_AGE`) without dropping a fresh primary.
    pub fn submit_with_redundancy(
        &self,
        packet: Vec<u8>,
        captured: Instant,
        fallback_pia1: Vec<u8>,
        redundant_captured: Instant,
    ) -> bool {
        self.submit_queued(packet, captured, Some((redundant_captured, fallback_pia1)))
    }

    fn submit_queued(
        &self,
        packet: Vec<u8>,
        captured: Instant,
        fallback: Option<(Instant, Vec<u8>)>,
    ) -> bool {
        let mut s = self.0.state.lock().unwrap();
        let now = Instant::now();
        let parsed = if self.adaptive_pcm_negotiated() {
            self.0
                .track
                .parse_adaptive(&packet)
                .map(|(idx, _, payload)| (idx, payload))
        } else {
            self.0.track.parse(&packet)
        };
        let Some((primary_idx, primary_payload)) = parsed else {
            s.stats.rejected += 1;
            return false;
        };
        if s.until.is_none_or(|end| now >= end) || captured > now {
            s.stats.rejected += 1;
            return false;
        }
        let is_pia2 = packet.starts_with(b"PIA2");
        if is_pia2 && fallback.is_none() {
            s.stats.rejected += 1;
            return false;
        }
        if let Some((red_at, ref fb)) = fallback {
            let valid_fb = red_at <= captured
                && fb.starts_with(b"PIA1")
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
        let queued = match fallback {
            Some((red_at, fb)) if now.duration_since(red_at) >= MAX_AGE => QueuedPacket {
                captured,
                bytes: fb.into(),
                fallback: None,
            },
            Some((red_at, fb)) => QueuedPacket {
                captured,
                bytes: packet.into(),
                fallback: Some((red_at, fb.into())),
            },
            None => QueuedPacket {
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

    pub fn stats(&self) -> AudioStats {
        self.0.state.lock().unwrap().stats
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) fn record_silence_block(&self) {
        self.0.silence_blocks.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) fn record_read_gap(&self) {
        self.0.read_gaps.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) fn record_drift_realign(&self) {
        self.0.drift_realigns.fetch_add(1, Ordering::Relaxed);
    }

    /// No subsequent enqueue or network submission can cross this fence.
    pub fn revoke(&self) {
        self.0.revoke();
    }
}

impl Drop for AudioSource {
    fn drop(&mut self) {
        self.revoke();
    }
}
impl Drop for AudioGrant {
    fn drop(&mut self) {
        self.0.revoke();
    }
}

impl AudioGrant {
    #[cfg(test)]
    pub(crate) fn reader(&self) -> impl Fn(&[u8]) + Send + 'static + use<> {
        let shared = self.0.clone();
        move |d| {
            let _ = shared.renew(d, Instant::now(), true);
        }
    }

    /// Attach the live paired-leg directness check used by legacy `VI` drains
    /// inside `media_send.rs`. Cleared automatically on revocation or drop.
    pub(crate) fn set_route_check(&self, check: RouteCheck) {
        *self.0.route_check.lock().unwrap() = Some(check);
    }

    /// Renewal callback that validates both legs are open and direct and returns
    /// `true` iff `bytes` is a valid `PAQ1` renewal for this active grant.
    pub(crate) fn reader_paired(
        &self,
        both_direct: RouteCheck,
    ) -> impl Fn(&[u8]) -> bool + Send + 'static + use<> {
        let shared = self.0.clone();
        move |d| shared.renew(d, Instant::now(), both_direct())
    }

    pub(crate) fn revoke(&self) {
        self.0.revoke();
    }

    pub(crate) fn drainer(&self) -> AudioDrainer {
        AudioDrainer(self.0.clone())
    }

    pub(crate) fn snapshot(&self) -> crate::host_media_log::HostAudioSnapshot {
        let s = self.0.state.lock().unwrap();
        let now = Instant::now();
        crate::host_media_log::HostAudioSnapshot {
            sent: s.stats.sent,
            bytes: s.stats.bytes,
            expired: s.stats.expired,
            overflow: s.stats.overflow,
            rejected: s.stats.rejected,
            silence_blocks: self.0.silence_blocks.load(Ordering::Relaxed),
            read_gaps: self.0.read_gaps.load(Ordering::Relaxed),
            drift_realigns: self.0.drift_realigns.load(Ordering::Relaxed),
            lease_active: s.until.is_some_and(|end| now < end),
            revoked: s.revoked,
            failed: s.failed,
        }
    }

    /// Only the media sender (or its dedicated audio drain task) calls this.
    /// The same lock serialises the synchronous Quinn enqueue and revocation.
    /// No locks across awaits.
    pub(crate) fn drain(&self, session: &impl TransportSession) {
        // Dynamically skip legacy VI drains once AUVO is active on VO without
        // consuming `pending`, so `audio_tx_task` drains immediately on VO.
        if self.0.vo_active.load(Ordering::Acquire) {
            return;
        }
        let check = self.0.route_check.lock().unwrap().clone();
        drain_shared(
            &self.0,
            session,
            || check.as_ref().is_none_or(|f| f()),
            || !session.network_path().is_relayed(),
        );
    }
}

fn drain_shared(
    shared: &Shared,
    session: &impl TransportSession,
    other_open: impl Fn() -> bool,
    pcm_allowed: impl Fn() -> bool,
) {
    if !shared.pending.swap(false, Ordering::AcqRel) {
        return;
    }
    let mut s = shared.state.lock().unwrap();
    let now = Instant::now();
    if session.is_closed() || !other_open() || s.until.is_some_and(|end| now >= end) {
        s.revoke();
    }
    let notice = if std::mem::take(&mut s.send_stop) {
        Some(if s.failed {
            hint(shared.track, *b"PAE1")
        } else {
            message(shared.track, true)
        })
    } else if std::mem::take(&mut s.pending_hint) {
        Some(hint(shared.track, *b"PAW1"))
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
        let _ = session.send_raw_datagram(Bytes::copy_from_slice(&msg));
    }
    while let Some(QueuedPacket {
        captured: at,
        bytes,
        fallback,
    }) = s.queue.pop_front()
    {
        let now = Instant::now();
        if s.revoked || s.until.is_none_or(|end| now >= end) || session.is_closed() || !other_open()
        {
            s.revoke();
            if std::mem::take(&mut s.send_stop) {
                let stop_msg = if s.failed {
                    hint(shared.track, *b"PAE1")
                } else {
                    message(shared.track, true)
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
            Some((red_at, fb)) if now.saturating_duration_since(red_at) >= MAX_AGE => fb,
            _ => bytes,
        };
        let is_pcm = send_bytes.starts_with(b"PIA1") && send_bytes.get(4) == Some(&0);
        // Defense-in-depth: never transmit 1.5 Mbps raw PcmS16Le when either leg is relayed;
        // drop any queued pre-switch PCM packet and immediately step down to Opus without revoking.
        if is_pcm && !pcm_allowed() {
            shared.adaptive_pcm_active.store(false, Ordering::Release);
            s.stats.rejected += 1;
            continue;
        }
        let len = send_bytes.len();
        let fits_mtu = session.max_datagram_size().is_some_and(|mtu| len <= mtu);
        if is_pcm && !fits_mtu {
            shared.adaptive_pcm_active.store(false, Ordering::Release);
            s.stats.rejected += 1;
            continue;
        }
        if fits_mtu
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

/// Callbacks on the media reader must be fast. Queue locally and decode on
/// a worker. On mute or stop, immediately discard queued and device audio.
pub trait AudioSink: Send + Sync + 'static {
    /// True if the local playback worker exited unexpectedly.
    fn failed(&self) -> bool {
        false
    }
    /// True once local output hardware is warmed and ready for streaming.
    fn ready_for_stream(&self) -> bool {
        true
    }
    /// Ask the local sink to begin warming output hardware if currently idle.
    fn ensure_warm(&self) {}
    /// Single-clock receiver and device-clock playback telemetry, if supported.
    fn telemetry(&self) -> Option<plugged_in_media::audio::AudioPlaybackTelemetry> {
        None
    }
    /// Enable per-packet `PcmS16Le` <-> `Opus` switching on the active track generation
    /// after bilateral `MAGIC_APCM` negotiation.
    fn enable_adaptive_pcm(&self) {}
    /// Read and reset the worst inter-packet arrival gap (in microseconds) since the last
    /// feedback window. Returns `0` if no packets arrived in the window or unsupported.
    fn take_window_max_arrival_gap_us(&self) -> u64 {
        0
    }
    fn packet(&self, bytes: &[u8]);
    fn mute(&self, muted: bool);
    fn stop(&self);
}

/// Explicit opt-in for one viewer, independent of screen permission.
/// Read-only snapshot handle for live audio receiver and device-clock telemetry.
#[derive(Clone)]
pub struct AudioTelemetryHandle {
    sink: Arc<dyn AudioSink>,
}

impl AudioTelemetryHandle {
    #[must_use]
    pub fn snapshot(&self) -> Option<plugged_in_media::audio::AudioPlaybackTelemetry> {
        self.sink.telemetry()
    }
}

pub struct AudioPlayback {
    track: Track,
    pub(crate) sink: Arc<dyn AudioSink>,
    // Estimate media progress on the viewer clock. Delayed packets must
    // not buy another full lease just by arriving before the timeout.
    last: Option<Instant>,
    highest_index: u64,
    warming_since: Option<Instant>,
    waiting_since: Option<Instant>,
    last_hint: Option<Instant>,
    stopped: bool,
    muted: bool,
    opted_in: bool,
    request_issued: bool,
    adaptive_pcm: bool,
    pub(crate) status: SoundIndicator,
}

impl AudioPlayback {
    pub fn new(track: Track, sink: Arc<dyn AudioSink>) -> Self {
        Self {
            track,
            sink,
            last: None,
            highest_index: 0,
            warming_since: None,
            waiting_since: None,
            last_hint: None,
            stopped: false,
            muted: false,
            opted_in: true,
            request_issued: false,
            adaptive_pcm: false,
            status: SoundIndicator::new(SoundState::Waiting),
        }
    }

    /// Enable per-packet `PcmS16Le` <-> `Opus` switching after bilateral `MAGIC_APCM` negotiation.
    pub(crate) fn enable_adaptive_pcm(&mut self) {
        if !self.adaptive_pcm {
            self.adaptive_pcm = true;
            self.sink.enable_adaptive_pcm();
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_request_issued_for_test(&mut self) {
        self.request_issued = true;
    }

    /// Leave the device and network idle until the viewer explicitly opts in.
    pub fn wait_for_user(mut self) -> Self {
        self.opted_in = false;
        self.muted = true;
        self.status.set(SoundState::Off);
        self
    }

    pub(crate) fn stop(&mut self) {
        self.finish(SoundState::Stopped);
    }

    /// Snapshot single-clock receiver and device telemetry from the active sink.
    #[must_use]
    pub fn telemetry(&self) -> Option<plugged_in_media::audio::AudioPlaybackTelemetry> {
        self.sink.telemetry()
    }

    /// Read and reset the worst inter-packet arrival gap (in microseconds) observed
    /// since the last 2 Hz feedback window.
    #[must_use]
    pub(crate) fn take_window_max_arrival_gap_us(&self) -> u64 {
        self.sink.take_window_max_arrival_gap_us()
    }

    /// Return a read-only telemetry handle that remains readable after `AudioPlayback`
    /// is moved into the viewer session worker.
    #[must_use]
    pub fn telemetry_handle(&self) -> AudioTelemetryHandle {
        AudioTelemetryHandle {
            sink: Arc::clone(&self.sink),
        }
    }

    /// Bound stale playout and prevent automatic regrant across transport loss
    /// (including while session recovery replaces the QUIC pair).
    pub(crate) fn on_transport_loss(&mut self) {
        if self.stopped {
            return;
        }
        if self.last.is_some() {
            self.finish(SoundState::Interrupted);
        } else if self.opted_in {
            self.cancel(SoundState::Off);
        }
    }

    pub(crate) fn finish(&mut self, reason: SoundState) {
        if !self.stopped {
            self.stopped = true;
            self.request_issued = false;
            self.warming_since = None;
            self.status.set(reason);
            self.sink.stop();
        }
    }

    fn cancel(&mut self, state: SoundState) {
        self.opted_in = false;
        self.muted = true;
        self.request_issued = false;
        self.warming_since = None;
        self.waiting_since = None;
        self.last_hint = None;
        self.status.set(state);
        self.sink.mute(true);
    }

    pub(crate) fn cancel_request(&mut self) {
        if self.last.is_some() {
            // A first packet raced the click. Stop renewing the lease instead
            // of silently turning Cancel into a local mute.
            self.stop();
        } else if self.opted_in && !self.stopped {
            self.cancel(SoundState::Off);
        }
    }

    pub(crate) fn mute(&mut self, muted: bool) {
        if !self.stopped && self.muted != muted {
            if muted && self.last.is_none() {
                self.cancel(SoundState::Off);
                return;
            }
            self.muted = muted;
            self.opted_in = true;
            if muted {
                self.warming_since = None;
            }
            self.status.set(if muted {
                SoundState::Muted
            } else if self.last.is_some() {
                SoundState::Receiving
            } else {
                SoundState::Waiting
            });
            self.sink.mute(muted);
        }
    }

    pub(crate) fn tick_paired(
        &mut self,
        tx_session: &impl TransportSession,
        other_session: &impl TransportSession,
        now: Instant,
    ) {
        if self.stopped {
            return;
        }
        if tx_session.is_closed() || other_session.is_closed() {
            self.finish(SoundState::Unavailable);
            return;
        }
        self.tick(tx_session, now);
    }

    pub(crate) fn tick(&mut self, session: &impl TransportSession, now: Instant) {
        if self.stopped {
            return;
        }
        if session.is_closed() {
            self.finish(SoundState::Unavailable);
        } else if self.sink.failed() {
            self.finish(SoundState::OutputFailed);
        } else if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) >= LEASE)
        {
            self.finish(SoundState::Interrupted);
        } else if self.opted_in {
            if !self.muted {
                if !self.sink.ready_for_stream() {
                    self.sink.ensure_warm();
                    let since = *self.warming_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= WARM_TIMEOUT {
                        self.finish(SoundState::OutputFailed);
                        return;
                    }
                    self.status.set(SoundState::Waiting);
                    return;
                }
                self.warming_since = None;
            }
            if self.last.is_none() {
                let since = *self.waiting_since.get_or_insert(now);
                if now.saturating_duration_since(since) >= APPROVAL_TIMEOUT
                    || now.saturating_duration_since(self.last_hint.unwrap_or(since))
                        >= RESPONSE_TIMEOUT
                {
                    self.cancel(SoundState::TimedOut);
                    return;
                }
            }
            if session
                .send_raw_datagram(Bytes::copy_from_slice(&message(self.track, false)))
                .is_ok()
            {
                self.request_issued = true;
            }
        }
    }

    pub(crate) fn timer() -> tokio::time::Interval {
        let mut timer = tokio::time::interval(RENEW);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn receive(&mut self, bytes: &[u8], now: Instant) -> bool {
        self.receive_on_lane(bytes, now, true)
    }

    /// Receive an audio datagram on either the dedicated `VO` lane
    /// (`allow_redundancy = true`) or the legacy `VI` media lane
    /// (`allow_redundancy = false`). `PIA2` redundancy is accepted only on `VO`;
    /// a `PIA2` datagram arriving on `VI` is consumed without entering playback
    /// or advancing lease progress.
    pub(crate) fn receive_on_lane(
        &mut self,
        bytes: &[u8],
        now: Instant,
        allow_redundancy: bool,
    ) -> bool {
        if bytes == message(self.track, true) {
            self.stop();
            return true;
        }
        if bytes == hint(self.track, *b"PAE1") {
            self.finish(SoundState::CaptureFailed);
            return true;
        }
        if bytes == hint(self.track, *b"PAW1") {
            if !self.stopped && self.opted_in && self.last.is_none() {
                self.last_hint = Some(now);
                self.status.set(SoundState::AwaitingHost);
            }
            return true;
        }
        if !Track::is_audio(bytes) {
            return false;
        }
        if !self.request_issued {
            return true;
        }
        if !allow_redundancy && bytes.starts_with(b"PIA2") {
            return true;
        }
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) >= LEASE)
        {
            self.finish(SoundState::Interrupted);
        }
        let parsed_index = if self.adaptive_pcm && allow_redundancy {
            self.track.parse_adaptive(bytes).map(|(idx, _, _)| idx)
        } else {
            self.track.parse(bytes).map(|(idx, _)| idx)
        };
        if self.opted_in
            && !self.stopped
            && let Some(index) = parsed_index
        {
            // Anchor on first receipt, then advance at most one packet period
            // per source block, including skipped blocks. Allow 1000 ppm of
            // clock skew. Never bank future credit after a burst. Reordered
            // packets may still fill a jitter-buffer hole but cannot renew.
            let progress = match self.last {
                None => now,
                Some(last) => {
                    let blocks = index.saturating_sub(self.highest_index);
                    let period = plugged_in_media::audio::PERIOD_US;
                    let budget =
                        Duration::from_micros(blocks.saturating_mul(period + period / 1000));
                    last + budget.min(now.saturating_duration_since(last))
                }
            };
            self.highest_index = self.highest_index.max(index);
            self.last = Some(progress);
            self.waiting_since = None;
            self.last_hint = None;
            if !self.muted {
                if self.status.get() != SoundState::Receiving {
                    self.status.set(SoundState::Receiving);
                }
                self.sink.packet(bytes);
            }
        }
        true
    }
}
impl Drop for AudioPlayback {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_transport::{NetProfile, NetworkPath, SimSession};
    use std::num::NonZeroU64;

    const TRACK: Track = Track {
        generation: NonZeroU64::MIN,
        codec: Codec::Opus,
    };
    fn packet(id: u64) -> Vec<u8> {
        TRACK.packet(id, &[42]).unwrap()
    }

    #[derive(Default)]
    struct Sink(Mutex<Vec<&'static str>>);
    impl AudioSink for Sink {
        fn packet(&self, _: &[u8]) {
            self.0.lock().unwrap().push("packet");
        }
        fn mute(&self, muted: bool) {
            self.0
                .lock()
                .unwrap()
                .push(if muted { "mute" } else { "resume" });
        }
        fn stop(&self) {
            self.0.lock().unwrap().push("stop");
        }
    }

    #[test]
    fn desktop_audio_waits_for_a_local_click_and_stops_permanently() {
        assert_ne!(desktop_track("a").generation, desktop_track("b").generation);
        let sink = Arc::new(Sink::default());
        let mut a = AudioPlayback::new(TRACK, sink.clone()).wait_for_user();
        let now = Instant::now();
        assert!(a.receive(&packet(1), now));
        assert!(sink.0.lock().unwrap().is_empty());
        assert_eq!(a.status.get(), SoundState::Off);
        assert!(!a.opted_in);
        a.mute(false);
        assert!(a.opted_in);
        assert_eq!(a.status.get(), SoundState::Waiting);
        a.mark_request_issued_for_test();
        a.receive(&packet(2), now);
        assert_eq!(a.status.get(), SoundState::Receiving);
        a.mute(true);
        assert_eq!(a.status.get(), SoundState::Muted);
        a.receive(&packet(3), now);
        a.stop();
        a.mute(false);
        a.receive(&packet(4), now);
        assert_eq!(a.status.get(), SoundState::Stopped);
        assert_eq!(
            *sink.0.lock().unwrap(),
            ["resume", "packet", "mute", "stop"]
        );
    }

    #[test]
    fn queued_audio_after_host_loss_cannot_extend_playback_at_arrival_rate() {
        let start = Instant::now();
        let sink = Arc::new(Sink::default());
        let mut a = AudioPlayback::new(TRACK, sink.clone());
        a.mark_request_issued_for_test();
        // Samples of the reverse Boat crash trace, on the viewer clock.
        // Host killed at 3000848 us. Final packet arrived at 4326163 us.
        for (index, us) in [
            (189, 2534023),
            (205, 2650641),
            (225, 2755086),
            (242, 2862548),
            (253, 2973339),
            (274, 3083952),
            (291, 3387941),
            (304, 3522592),
            (328, 3732605),
            (360, 3868325),
            (369, 3968710),
            (394, 4068762),
            (411, 4169966),
        ] {
            a.receive(&packet(index), start + Duration::from_micros(us));
        }
        // With the 1000 ms lease, the 525 ms peak lag inside this short trace
        // stays alive instead of tripping on a Wi-Fi scan, but progress remains
        // capped strictly by source blocks rather than arrival rate.
        assert_eq!(a.status.get(), SoundState::Receiving);
        assert_eq!(a.last, Some(start + Duration::from_micros(3_645_133)));
        a.receive(&packet(460), start + Duration::from_micros(4_326_163));
        assert_eq!(a.last, Some(start + Duration::from_micros(3_890_378)));
        // Once arrival lag reaches LEASE despite continuing packets, playback stops.
        let cutoff = start + Duration::from_micros(3_890_378) + LEASE;
        a.receive(&packet(461), cutoff);
        assert_eq!(a.status.get(), SoundState::Interrupted);
        let before = sink.0.lock().unwrap().len();
        a.receive(&packet(462), cutoff + Duration::from_millis(50));
        assert_eq!(sink.0.lock().unwrap().len(), before);
        assert_eq!(sink.0.lock().unwrap().last(), Some(&"stop"));
    }

    #[test]
    fn reordering_duplicates_and_bursts_never_bank_extra_time() {
        let now = Instant::now();
        let sink = Arc::new(Sink::default());
        let mut a = AudioPlayback::new(TRACK, sink);
        a.mark_request_issued_for_test();
        a.receive(&packet(0), now);
        a.receive(&packet(200), now);
        a.receive(&packet(199), now + LEASE / 2);
        a.receive(&packet(200), now + LEASE / 2);
        assert_eq!(a.last, Some(now));
        a.receive(&packet(201), now + LEASE);
        assert_eq!(a.status.get(), SoundState::Interrupted);
    }

    #[test]
    fn healthy_audio_with_loss_and_clock_skew_keeps_playing() {
        let now = Instant::now();
        let mut a = AudioPlayback::new(TRACK, Arc::new(Sink::default()));
        a.mark_request_issued_for_test();
        for index in (0..240000).step_by(7) {
            a.receive(&packet(index), now + Duration::from_micros(index * 5004));
        }
        assert_eq!(a.status.get(), SoundState::Receiving);
    }

    #[test]
    fn cancellation_racing_first_packet_ends_playback() {
        let sink = Arc::new(Sink::default());
        let mut a = AudioPlayback::new(TRACK, sink.clone());
        a.mark_request_issued_for_test();
        a.receive(&packet(1), Instant::now());
        a.cancel_request();
        a.receive(&packet(2), Instant::now());
        assert_eq!(a.status.get(), SoundState::Stopped);
        assert_eq!(*sink.0.lock().unwrap(), ["packet", "stop"]);
    }

    #[test]
    fn permission_requires_explicit_matching_request_and_cannot_reopen() {
        let (source, grant) = AudioSource::grant(TRACK);
        let request = grant.reader();
        let other = Track {
            generation: NonZeroU64::new(2).unwrap(),
            ..TRACK
        };
        for msg in [
            &b"PAQ1"[..],
            &message(other, false),
            &message(TRACK, true),
            &message(
                Track {
                    codec: Codec::PcmS16Le,
                    ..TRACK
                },
                false,
            ),
        ] {
            request(msg);
            assert!(!source.requested());
            assert!(!source.submit(packet(0), Instant::now()));
        }
        request(&message(TRACK, false));
        assert!(source.requested());
        assert!(!source.submit(other.packet(1, &[42]).unwrap(), Instant::now()));
        assert!(source.submit(packet(1), Instant::now()));
        drop(grant);
        request(&message(TRACK, false));
        assert!(!source.requested());
        assert!(!source.submit(packet(2), Instant::now()));
        assert!(source.0.state.lock().unwrap().queue.is_empty());
    }

    #[test]
    fn mute_stop_and_stale_generation_fence_sink_callbacks() {
        let sink = Arc::new(Sink::default());
        let mut viewer = AudioPlayback::new(TRACK, sink.clone());
        viewer.mark_request_issued_for_test();
        let now = Instant::now();
        assert!(!viewer.receive(b"PIVD", now));
        assert!(viewer.receive(b"PIA1", now));
        viewer.receive(&packet(1), now);
        viewer.mute(true);
        viewer.mute(true);
        viewer.receive(&packet(2), now);
        viewer.mute(false);
        viewer.receive(
            &message(
                Track {
                    generation: NonZeroU64::new(2).unwrap(),
                    ..TRACK
                },
                true,
            ),
            now,
        );
        viewer.receive(&packet(3), now);
        viewer.receive(&message(TRACK, true), now);
        viewer.receive(&packet(4), now);
        viewer.mute(true);
        drop(viewer);
        assert_eq!(
            *sink.0.lock().unwrap(),
            ["packet", "mute", "resume", "packet", "stop"]
        );
    }

    #[tokio::test]
    async fn bounded_queue_rechecks_age_mtu_and_space() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 42);
        let (source, grant) = AudioSource::grant(TRACK);
        grant.reader()(&message(TRACK, false));
        assert!(!source.submit(packet(0), Instant::now() - MAX_AGE));
        let overflow_id = (CAPACITY as u64) + 1;
        for n in 1..=overflow_id {
            assert!(source.submit(packet(n), Instant::now()));
        }
        grant.drain(&tx);
        for id in 2..=overflow_id {
            let got = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, packet(id));
        }
        assert!(source.submit(packet(overflow_id + 1), Instant::now()));
        tx.set_datagram_send_buffer_space(0);
        grant.drain(&tx);
        assert!(source.submit(packet(overflow_id + 2), Instant::now()));
        tx.set_datagram_send_buffer_space(100);
        tx.set_max_datagram_size(21);
        grant.drain(&tx);
        assert!(source.submit(packet(overflow_id + 3), Instant::now()));
        source.0.state.lock().unwrap().queue[0].captured = Instant::now() - MAX_AGE;
        grant.drain(&tx);
        let stats = source.stats();
        assert_eq!(
            (
                stats.sent,
                stats.bytes,
                stats.expired,
                stats.overflow,
                stats.rejected
            ),
            (CAPACITY as u64, CAPACITY as u64 * 22, 2, 1, 2)
        );
    }

    #[tokio::test]
    async fn revoke_clears_queued_audio_and_retries_stop_after_loss() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 12);
        let (source, grant) = AudioSource::grant(TRACK);
        let request = grant.reader();
        request(&message(TRACK, false));
        assert!(source.submit(packet(0), Instant::now()));
        source.revoke();
        tx.set_datagram_send_buffer_space(0);
        grant.drain(&tx);
        tx.set_datagram_send_buffer_space(100);
        request(&message(TRACK, false));
        grant.drain(&tx);
        let d = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.as_ref(), message(TRACK, true));
        assert_eq!(source.stats().sent, 0);
        assert!(!source.requested());
    }

    #[tokio::test]
    async fn lost_stop_expires_and_closed_session_cannot_reopen() {
        let (tx, _) = SimSession::pair(NetProfile::LAN_CLEAN, 12);
        let now = Instant::now();
        let sink = Arc::new(Sink::default());
        let mut viewer = AudioPlayback::new(TRACK, sink.clone());
        viewer.mark_request_issued_for_test();
        viewer.receive(&packet(1), now);
        viewer.tick(&tx, now + LEASE);
        viewer.receive(&packet(2), now + LEASE);
        assert_eq!(*sink.0.lock().unwrap(), ["packet", "stop"]);
        let (source, grant) = AudioSource::grant(TRACK);
        grant.0.renew(&message(TRACK, false), now, true);
        grant.0.renew(&message(TRACK, false), now + LEASE, true);
        assert!(!source.requested());
        let (source, grant) = AudioSource::grant(TRACK);
        grant.reader()(&message(TRACK, false));
        assert!(source.submit(packet(0), Instant::now()));
        tx.close();
        grant.drain(&tx);
        grant.reader()(&message(TRACK, false));
        assert!(!source.requested());
        assert_eq!(source.stats().sent, 0);
    }

    #[tokio::test]
    async fn pending_requires_fresh_renewal_and_cannot_outlive_share() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 52);
        let (source, grant) = AudioSource::pending(TRACK);
        let request = grant.reader();
        request(&message(TRACK, false));
        assert!(!source.requested());
        assert!(!source.submit(packet(0), Instant::now()));
        grant.drain(&tx);
        let response = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.as_ref(), hint(TRACK, *b"PAW1"));
        assert!(source.authorise());
        assert!(!source.authorise());
        assert!(!source.requested());
        request(&message(TRACK, false));
        assert!(source.requested());
        drop(grant);
        assert!(source.revoked());
        let (source, grant) = AudioSource::pending(TRACK);
        drop(grant);
        assert!(!source.authorise());
    }

    #[tokio::test]
    async fn cancelled_request_ignores_late_packets_and_timeout_can_retry() {
        let (tx, _rx) = SimSession::pair(NetProfile::LAN_CLEAN, 22);
        let now = Instant::now();
        let sink = Arc::new(Sink::default());
        let mut a = AudioPlayback::new(TRACK, sink.clone());
        a.tick(&tx, now);
        a.receive(&hint(TRACK, *b"PAW1"), now);
        assert_eq!(a.status.get(), SoundState::AwaitingHost);
        a.mute(true);
        a.receive(&packet(1), now);
        a.receive(&hint(TRACK, *b"PAW1"), now);
        assert!(!a.opted_in);
        assert_eq!(a.status.get(), SoundState::Off);
        assert_eq!(*sink.0.lock().unwrap(), ["mute"]);
        a.mute(false);
        a.tick(&tx, now);
        a.tick(&tx, now + RESPONSE_TIMEOUT);
        assert_eq!(a.status.get(), SoundState::TimedOut);
        a.mute(false);
        a.tick(&tx, now);
        a.receive(&hint(TRACK, *b"PAW1"), now + APPROVAL_TIMEOUT);
        a.tick(&tx, now + APPROVAL_TIMEOUT);
        assert_eq!(a.status.get(), SoundState::TimedOut);
        a.mute(false);
        a.tick(&tx, now);
        a.receive(&packet(2), now);
        a.receive(&hint(TRACK, *b"PAW1"), now);
        assert_eq!(a.status.get(), SoundState::Receiving);
        a.tick(&tx, now + LEASE);
        assert_eq!(a.status.get(), SoundState::Interrupted);
    }

    #[tokio::test]
    async fn lost_capture_failure_is_retried_without_reopening() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 32);
        let (source, grant) = AudioSource::grant(TRACK);
        let request = grant.reader();
        request(&message(TRACK, false));
        source.capture_failed();
        tx.set_datagram_send_buffer_space(0);
        grant.drain(&tx);
        tx.set_datagram_send_buffer_space(100);
        request(&message(TRACK, false));
        grant.drain(&tx);
        let response = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        let mut a = AudioPlayback::new(TRACK, Arc::new(Sink::default()));
        a.receive(&response, Instant::now());
        a.receive(&packet(1), Instant::now());
        assert_eq!(a.status.get(), SoundState::CaptureFailed);
        assert!(!source.requested());
    }

    #[tokio::test]
    async fn abrupt_host_loss_stops_within_bound_with_zero_post_stop_audio_and_no_regrant() {
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 77);
        let now = Instant::now();
        let sink = Arc::new(Sink::default());
        let mut viewer = AudioPlayback::new(TRACK, sink.clone());
        viewer.mark_request_issued_for_test();

        // Steady stream, then host vanishes silently without sending PAX1 Stop.
        for i in 0..10u64 {
            viewer.receive(&packet(i), now + Duration::from_millis(i * 5));
        }
        assert_eq!(viewer.status.get(), SoundState::Receiving);
        let before_loss = sink.0.lock().unwrap().len();
        assert_eq!(before_loss, 10);

        // Renew ticks continue at 100 ms intervals with zero incoming packets.
        // Stop must occur strictly within 1.2 s (specifically at 1000 ms LEASE).
        let mut stopped_at = None;
        for step in 1..=12u64 {
            let t = now + Duration::from_millis(45 + step * 100);
            viewer.tick(&tx, t);
            if viewer.status.get() == SoundState::Interrupted {
                stopped_at = Some(t.duration_since(now + Duration::from_millis(45)));
                break;
            }
        }
        let elapsed = stopped_at.expect("host loss must trigger Interrupted");
        assert!(
            elapsed <= Duration::from_millis(1200),
            "expected stop <= 1.2 s, got {elapsed:?}"
        );
        assert_eq!(sink.0.lock().unwrap().last(), Some(&"stop"));
        let stop_events = sink.0.lock().unwrap().len();

        // Drain any renewal datagrams sent prior to stop, then confirm zero
        // renewals and zero audio callbacks occur after Stop (no regrant).
        while tokio::time::timeout(Duration::from_millis(10), rx.recv_raw_datagram())
            .await
            .is_ok()
        {}
        viewer.mute(false);
        viewer.tick(&tx, now + Duration::from_secs(2));
        viewer.receive(&packet(11), now + Duration::from_secs(2));
        viewer.receive(&hint(TRACK, *b"PAW1"), now + Duration::from_secs(2));
        assert_eq!(viewer.status.get(), SoundState::Interrupted);
        assert_eq!(sink.0.lock().unwrap().len(), stop_events);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                .await
                .is_err()
        );
    }

    #[test]
    fn transport_loss_stops_active_audio_and_prevents_automatic_regrant() {
        let now = Instant::now();
        let active_sink = Arc::new(Sink::default());
        let mut active = AudioPlayback::new(TRACK, active_sink.clone());
        active.mark_request_issued_for_test();
        active.receive(&packet(1), now);
        assert_eq!(active.status.get(), SoundState::Receiving);
        active.on_transport_loss();
        assert_eq!(active.status.get(), SoundState::Interrupted);
        // Post-loss packets and unmute attempts must not resume or regrant.
        active.mute(false);
        active.receive(&packet(2), now + Duration::from_millis(5));
        assert_eq!(active.status.get(), SoundState::Interrupted);
        assert_eq!(*active_sink.0.lock().unwrap(), ["packet", "stop"]);

        // Pending opt-in request is cancelled back to Off (no silent regrant).
        let pending_sink = Arc::new(Sink::default());
        let mut pending = AudioPlayback::new(TRACK, pending_sink.clone());
        pending.receive(&hint(TRACK, *b"PAW1"), now);
        assert_eq!(pending.status.get(), SoundState::AwaitingHost);
        pending.on_transport_loss();
        assert_eq!(pending.status.get(), SoundState::Off);
        assert!(!pending.opted_in);
        pending.receive(&packet(1), now + Duration::from_millis(5));
        assert_eq!(*pending_sink.0.lock().unwrap(), ["mute"]);
    }

    #[tokio::test]
    async fn tick_defers_paq1_until_sink_ready_and_fails_closed_on_warm_failure() {
        struct WarmingSink {
            ready: AtomicBool,
            failed: AtomicBool,
            events: Mutex<Vec<&'static str>>,
        }
        impl AudioSink for WarmingSink {
            fn failed(&self) -> bool {
                self.failed.load(Ordering::Acquire)
            }
            fn ready_for_stream(&self) -> bool {
                self.ready.load(Ordering::Acquire)
            }
            fn packet(&self, _: &[u8]) {
                self.events.lock().unwrap().push("packet");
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

        // Case 1: Defers PAQ1 until ready_for_stream flips true, and starts
        // waiting_since from readiness rather than warm-up start.
        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 301);
        let now = Instant::now();
        let sink = Arc::new(WarmingSink {
            ready: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            events: Mutex::new(Vec::new()),
        });
        let mut a = AudioPlayback::new(TRACK, sink.clone());
        a.tick(&tx, now);
        assert_eq!(a.status.get(), SoundState::Waiting);
        assert_eq!(a.waiting_since, None);
        assert_eq!(a.warming_since, Some(now));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                .await
                .is_err()
        );

        // Passing RESPONSE_TIMEOUT while still warming must not trip TimedOut.
        let ready_at = now + RESPONSE_TIMEOUT + Duration::from_millis(100);
        a.tick(&tx, ready_at);
        assert_eq!(a.status.get(), SoundState::Waiting);
        assert_eq!(a.waiting_since, None);

        sink.ready.store(true, Ordering::Release);
        a.tick(&tx, ready_at);
        assert_eq!(a.warming_since, None);
        assert_eq!(a.waiting_since, Some(ready_at));
        let paq = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(paq.as_ref(), message(TRACK, false));

        // RESPONSE_TIMEOUT runs from ready_at, not now.
        a.tick(&tx, ready_at + RESPONSE_TIMEOUT);
        assert_eq!(a.status.get(), SoundState::TimedOut);

        // Case 2: Sink failure during warm-up fails closed immediately.
        let (tx2, rx2) = SimSession::pair(NetProfile::LAN_CLEAN, 302);
        let sink2 = Arc::new(WarmingSink {
            ready: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            events: Mutex::new(Vec::new()),
        });
        let mut b = AudioPlayback::new(TRACK, sink2.clone());
        b.tick(&tx2, now);
        sink2.failed.store(true, Ordering::Release);
        b.tick(&tx2, now + Duration::from_millis(50));
        assert_eq!(b.status.get(), SoundState::OutputFailed);
        assert_eq!(*sink2.events.lock().unwrap(), ["stop"]);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx2.recv_raw_datagram())
                .await
                .is_err()
        );

        // Case 3: Stalled warm-up past WARM_TIMEOUT fails closed.
        let (tx3, rx3) = SimSession::pair(NetProfile::LAN_CLEAN, 303);
        let sink3 = Arc::new(WarmingSink {
            ready: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            events: Mutex::new(Vec::new()),
        });
        let mut c = AudioPlayback::new(TRACK, sink3.clone());
        c.tick(&tx3, now);
        c.tick(&tx3, now + WARM_TIMEOUT);
        assert_eq!(c.status.get(), SoundState::OutputFailed);
        assert_eq!(*sink3.events.lock().unwrap(), ["stop"]);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx3.recv_raw_datagram())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn unsolicited_audio_rejected_before_paq1_and_stalled_reopen_times_out() {
        struct ReopenWarmSink {
            ready: AtomicBool,
            ensure_warm_calls: AtomicU64,
            events: Mutex<Vec<&'static str>>,
        }
        impl AudioSink for ReopenWarmSink {
            fn ready_for_stream(&self) -> bool {
                self.ready.load(Ordering::Acquire)
            }
            fn ensure_warm(&self) {
                self.ensure_warm_calls.fetch_add(1, Ordering::AcqRel);
            }
            fn packet(&self, _: &[u8]) {
                self.events.lock().unwrap().push("packet");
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

        let (tx, rx) = SimSession::pair(NetProfile::LAN_CLEAN, 304);
        let now = Instant::now();
        let sink = Arc::new(ReopenWarmSink {
            ready: AtomicBool::new(false),
            ensure_warm_calls: AtomicU64::new(0),
            events: Mutex::new(Vec::new()),
        });
        let mut a = AudioPlayback::new(TRACK, sink.clone());

        // First tick starts warming and defers PAQ1.
        a.tick(&tx, now);
        assert_eq!(sink.ensure_warm_calls.load(Ordering::Acquire), 1);
        assert_eq!(a.warming_since, Some(now));
        assert!(!a.request_issued);
        assert_eq!(a.last, None);

        // Unsolicited audio arriving while warming must not clear warming_since,
        // set last, change status, or reach the sink.
        assert!(a.receive(&packet(0), now + Duration::from_millis(10)));
        assert_eq!(a.warming_since, Some(now));
        assert_eq!(a.last, None);
        assert_eq!(a.status.get(), SoundState::Waiting);
        assert!(sink.events.lock().unwrap().is_empty());

        // Even after readiness flips true, audio arriving before PAQ1 is sent is rejected.
        sink.ready.store(true, Ordering::Release);
        assert!(a.receive(&packet(1), now + Duration::from_millis(20)));
        assert_eq!(a.last, None);
        assert!(!a.request_issued);
        assert!(sink.events.lock().unwrap().is_empty());

        // Tick sends PAQ1 and opens request_issued; subsequent audio is accepted.
        let issued_at = now + Duration::from_millis(30);
        a.tick(&tx, issued_at);
        let paq = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(paq.as_ref(), message(TRACK, false));
        assert!(a.request_issued);
        assert_eq!(a.warming_since, None);
        assert!(a.receive(&packet(2), issued_at + Duration::from_millis(10)));
        assert_eq!(a.status.get(), SoundState::Receiving);
        assert_eq!(a.last, Some(issued_at + Duration::from_millis(10)));
        assert_eq!(*sink.events.lock().unwrap(), ["packet"]);

        // Post-idle device close: ready flips false while last is still Some.
        // Tick must request warm, defer PAQ1, keep warming_since intact even when
        // packets arrive, and fail closed with OutputFailed after WARM_TIMEOUT.
        sink.ready.store(false, Ordering::Release);
        let reopen_start = issued_at + Duration::from_millis(500);
        let before_warm_calls = sink.ensure_warm_calls.load(Ordering::Acquire);
        a.tick(&tx, reopen_start);
        assert!(sink.ensure_warm_calls.load(Ordering::Acquire) > before_warm_calls);
        assert_eq!(a.warming_since, Some(reopen_start));
        assert_eq!(a.status.get(), SoundState::Waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                .await
                .is_err()
        );

        let step = Duration::from_millis(500);
        for k in 1..20u32 {
            let t = reopen_start + step * k;
            assert!(a.receive(&packet(10 + u64::from(k) * 200), t));
            a.tick(&tx, t);
            assert_eq!(a.warming_since, Some(reopen_start));
            assert_eq!(a.status.get(), SoundState::Waiting);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx.recv_raw_datagram())
                .await
                .is_err()
        );

        a.tick(&tx, reopen_start + WARM_TIMEOUT);
        assert_eq!(a.status.get(), SoundState::OutputFailed);
        assert!(!a.request_issued);
        assert_eq!(*sink.events.lock().unwrap().last().unwrap(), "stop");
    }

    #[tokio::test]
    async fn auvo_routes_audio_over_vo_falls_back_to_vi_and_fails_closed_on_relay() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 101);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 102);
        let (source, grant) = AudioSource::grant(TRACK);
        let vo_renew = grant.reader();
        let vi_renew = grant.reader();
        let drainer = grant.drainer();
        let peer_supports_audio_vo = Arc::new(AtomicBool::new(false));
        let drain_use_vo = Arc::clone(&peer_supports_audio_vo);
        let h_vo = host_vo.clone();
        let h_vi = host_vi.clone();
        let drain_task = tokio::spawn(async move {
            loop {
                drainer.ready().await;
                if drain_use_vo.load(Ordering::Acquire) {
                    drainer.drain(&h_vo);
                } else {
                    drainer.drain(&h_vi);
                }
            }
        });

        let sink = Arc::new(Sink::default());
        let mut viewer = AudioPlayback::new(TRACK, sink.clone());

        // Phase 1: unnegotiated legacy peer — renewal and audio stay on VI.
        viewer.tick(&viewer_vi, Instant::now());
        let req_vi = tokio::time::timeout(Duration::from_secs(1), host_vi.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        vi_renew(&req_vi);
        assert!(source.submit(packet(1), Instant::now()));
        let got_vi = tokio::time::timeout(Duration::from_secs(1), viewer_vi.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_vi, packet(1));
        assert!(viewer.receive(&got_vi, Instant::now()));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), viewer_vo.recv_raw_datagram())
                .await
                .is_err()
        );

        // Phase 2: MAGIC_AUVO negotiated — renewals and audio move onto VO.
        viewer_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO))
            .unwrap();
        let cap = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cap.as_ref(), crate::MAGIC_AUVO);
        peer_supports_audio_vo.store(true, Ordering::Release);
        host_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO))
            .unwrap();
        let echo = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echo.as_ref(), crate::MAGIC_AUVO);

        viewer.tick(&viewer_vo, Instant::now());
        let req_vo = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        vo_renew(&req_vo);
        assert!(source.submit(packet(2), Instant::now()));
        let got_vo = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_vo, packet(2));
        assert!(viewer.receive(&got_vo, Instant::now()));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), viewer_vi.recv_raw_datagram())
                .await
                .is_err()
        );
        assert_eq!(viewer.status.get(), SoundState::Receiving);

        // Phase 3: relay on VO keeps Opus streaming alive (relayed Opus + PIA2 allowed),
        // while still revoking if the session closes.
        host_vo.set_network_path(NetworkPath::TailscalePeerRelay);
        viewer_vo.set_network_path(NetworkPath::TailscalePeerRelay);
        assert!(source.submit(packet(3), Instant::now()));
        let got_relayed =
            tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(got_relayed, packet(3));
        assert!(viewer.receive(&got_relayed, Instant::now()));
        viewer.tick(&viewer_vo, Instant::now());
        assert_eq!(viewer.status.get(), SoundState::Receiving);

        drain_task.abort();
    }

    #[tokio::test]
    async fn closed_other_leg_revokes_audio_and_skips_legacy_vi_when_vo_active() {
        let (host_vo, _viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 201);
        let (host_vi, viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 202);
        let (source, grant) = AudioSource::grant(TRACK);
        let both_open: RouteCheck = {
            let vo = host_vo.clone();
            let vi = host_vi.clone();
            Arc::new(move || !vo.is_closed() && !vi.is_closed())
        };
        grant.set_route_check(Arc::clone(&both_open));
        let renew = grant.reader_paired(Arc::clone(&both_open));
        assert!(renew(&message(TRACK, false)));
        assert!(source.submit(packet(1), Instant::now()));

        // When VO is active, legacy VI drain must NOT drain or consume pending.
        let drainer = grant.drainer();
        drainer.mark_vo_active();
        grant.drain(&host_vi);
        assert_eq!(source.stats().sent, 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), viewer_vi.recv_raw_datagram())
                .await
                .is_err()
        );

        // Closing the *other* leg (VI) revokes drain_paired on VO.
        host_vi.close();
        drainer.drain_paired(&host_vo, &host_vi);
        assert!(source.revoked());
        assert_eq!(source.stats().sent, 0);
        assert!(!renew(&message(TRACK, false)));
    }

    #[tokio::test]
    async fn ared_negotiates_pia2_recovers_50_percent_drop_and_keeps_opus_over_relay() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 311);
        let (host_vi, _viewer_vi) = SimSession::pair(NetProfile::LAN_CLEAN, 312);
        let (source, grant) = AudioSource::grant(TRACK);
        let drainer = grant.drainer();
        let both_open: RouteCheck = {
            let vo = host_vo.clone();
            let vi = host_vi.clone();
            Arc::new(move || !vo.is_closed() && !vi.is_closed())
        };
        let vo_renew = grant.reader_paired(Arc::clone(&both_open));
        let h_vo = host_vo.clone();
        let h_vi = host_vi.clone();
        let drain_task = tokio::spawn(async move {
            loop {
                drainer.ready().await;
                drainer.drain_paired(&h_vo, &h_vi);
            }
        });

        // Neither flag set -> redundancy off.
        assert!(!source.redundancy_enabled());

        // Negotiate AUVO + ARED on VO (mirroring host ctrl_task).
        viewer_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO))
            .unwrap();
        viewer_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_ARED))
            .unwrap();
        let cap1 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cap1.as_ref(), crate::MAGIC_AUVO);
        let host_drainer = grant.drainer();
        host_drainer.mark_vo_active();
        host_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO))
            .unwrap();
        // AUVO alone does not enable redundancy.
        assert!(!source.redundancy_enabled());

        let cap2 = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cap2.as_ref(), crate::MAGIC_ARED);
        host_drainer.mark_vo_redundancy();
        host_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_ARED))
            .unwrap();
        assert!(source.redundancy_enabled());

        // Drain the two echoed capability datagrams on viewer_vo.
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap()
                .as_ref(),
            crate::MAGIC_AUVO
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap()
                .as_ref(),
            crate::MAGIC_ARED
        );

        // Renew on VO and send 40 PIA2 packets over VO with 50% alternating drop.
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        struct CapturingSink(Arc<Mutex<Vec<Vec<u8>>>>);
        impl AudioSink for CapturingSink {
            fn packet(&self, bytes: &[u8]) {
                self.0.lock().unwrap().push(bytes.to_vec());
            }
            fn mute(&self, _: bool) {}
            fn stop(&self) {}
        }
        let mut viewer = AudioPlayback::new(TRACK, Arc::new(CapturingSink(Arc::clone(&received))));
        let t0 = Instant::now();
        viewer.tick_paired(&viewer_vo, &host_vi, t0);
        let req = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert!(vo_renew(&req));

        let payload = |id: u64| vec![id as u8, 0x5A];
        for id in 0..40u64 {
            let p = payload(id);
            let now = Instant::now();
            if id == 0 {
                let wire = TRACK.packet(id, &p).unwrap();
                assert!(source.submit(wire, now));
            } else {
                let prev = payload(id - 1);
                let wire = TRACK
                    .packet_with_redundancy(id, &p, &[(id - 1, &prev)])
                    .unwrap();
                let fb = TRACK.packet(id, &p).unwrap();
                assert!(source.submit_with_redundancy(
                    wire,
                    now,
                    fb,
                    now - Duration::from_millis(5)
                ));
            }
            let dgram = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
            // Drop every odd packet (50% alternating loss).
            if id % 2 == 0 {
                assert!(viewer.receive(&dgram, t0 + Duration::from_millis(id * 5)));
            }
        }
        assert_eq!(viewer.status.get(), SoundState::Receiving);
        // AudioPlayback::highest_index tracks primary_index strictly (38, last even id).
        assert_eq!(viewer.highest_index, 38);

        // Feed received datagrams through Playout and verify 100% recovery.
        let mut playout = plugged_in_media::audio::Playout::new(TRACK, 3).unwrap();
        let mut recovered = Vec::new();
        for (k, bytes) in received.lock().unwrap().iter().enumerate() {
            assert!(playout.push((k as u64) * 10_000, bytes));
            while let plugged_in_media::audio::Tick::Data(idx, data) =
                playout.pull_for_device(2 * plugged_in_media::audio::FRAMES)
            {
                assert_eq!(data, payload(idx));
                recovered.push(idx);
            }
        }
        while playout.has_pending() {
            if let plugged_in_media::audio::Tick::Data(idx, data) = playout.pull_for_device(0) {
                assert_eq!(data, payload(idx));
                recovered.push(idx);
            }
        }
        assert_eq!(recovered, (0..=38u64).collect::<Vec<_>>());
        assert_eq!(playout.counts().missing, 0);
        assert_eq!(playout.counts().late, 0);
        assert_eq!(playout.counts().duplicate, 0);

        // Relayed links keep Opus + PIA2 alive while strictly blocking raw PcmS16Le.
        host_vo.set_network_path(NetworkPath::TailscalePeerRelay);
        host_vi.set_network_path(NetworkPath::TailscalePeerRelay);
        assert!(source.submit(packet(40), Instant::now()));
        let relayed_opus =
            tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(relayed_opus, packet(40));
        assert!(!source.revoked());
        assert!(vo_renew(&message(TRACK, false)));
        viewer.tick_paired(&viewer_vo, &host_vi, t0 + Duration::from_millis(220));
        assert_eq!(viewer.status.get(), SoundState::Receiving);

        // Defense-in-depth: a queued PcmS16Le packet is dropped on relay without revoking Opus.
        host_drainer.mark_vo_adaptive_pcm();
        let pcm_track = Track {
            generation: TRACK.generation,
            codec: Codec::PcmS16Le,
        };
        let pcm_pkt = pcm_track
            .packet(41, &vec![0x11u8; plugged_in_media::audio::SAMPLES * 2])
            .unwrap();
        assert!(source.submit(pcm_pkt, Instant::now()));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), viewer_vo.recv_raw_datagram())
                .await
                .is_err(),
            "relayed leg must never transmit raw PcmS16Le"
        );
        assert!(!source.revoked());

        drain_task.abort();
    }

    #[test]
    fn host_audio_codec_controller_enforces_direct_lan_pcm_and_5s_recovery_hold() {
        use plugged_in_protocol::CarrierTier;

        let mut ctrl = HostAudioCodecController::new();
        // Legacy peer (no APCM) stays on Opus even on clean Direct LAN.
        assert!(!ctrl.observe(0, false, CarrierTier::DirectLan, false, 3, 0, 100, 5_000));
        // Clean Direct LAN (< 15 ms RTT, 0% loss) with APCM selects PcmS16Le.
        assert!(ctrl.observe(500, true, CarrierTier::DirectLan, false, 4, 0, 100, 5_000));
        // Relay immediately drops to Opus.
        assert!(!ctrl.observe(
            1_000,
            true,
            CarrierTier::TailscaleRelay,
            true,
            4,
            0,
            100,
            5_000
        ));
        // Returning to clean Direct LAN holds Opus for 5 s before climbing back to PCM.
        assert!(!ctrl.observe(2_000, true, CarrierTier::DirectLan, false, 4, 0, 100, 5_000));
        assert!(!ctrl.observe(5_500, true, CarrierTier::DirectLan, false, 4, 0, 100, 5_000));
        assert!(ctrl.observe(7_100, true, CarrierTier::DirectLan, false, 4, 0, 100, 5_000));
        // Any packet loss on Direct LAN drops immediately to Opus + PIA2.
        assert!(!ctrl.observe(7_600, true, CarrierTier::DirectLan, false, 4, 1, 99, 5_000));
        // Direct WAN (TailscaleDirect, IrohDirect, or RTT >= 15 ms) stays on Opus.
        assert!(!ctrl.observe(
            15_000,
            true,
            CarrierTier::TailscaleDirect,
            false,
            4,
            0,
            100,
            5_000
        ));
        assert!(!ctrl.observe(
            20_000,
            true,
            CarrierTier::IrohDirect,
            false,
            10,
            0,
            100,
            5_000
        ));
        assert!(!ctrl.observe(
            30_000,
            true,
            CarrierTier::DirectLan,
            false,
            15,
            0,
            100,
            5_000
        ));
    }

    #[test]
    fn pia2_rejected_on_vi_lane_without_advancing_lease_while_pia1_allowed() {
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        struct CapturingSink(Arc<Mutex<Vec<Vec<u8>>>>);
        impl AudioSink for CapturingSink {
            fn packet(&self, bytes: &[u8]) {
                self.0.lock().unwrap().push(bytes.to_vec());
            }
            fn mute(&self, _: bool) {}
            fn stop(&self) {}
        }
        let mut viewer = AudioPlayback::new(TRACK, Arc::new(CapturingSink(Arc::clone(&received))));
        viewer.mark_request_issued_for_test();
        let t0 = Instant::now();

        let pia2 = TRACK
            .packet_with_redundancy(5, &[0xAA, 0xBB], &[(4, &[0x11, 0x22])])
            .unwrap();
        assert!(pia2.starts_with(b"PIA2"));

        // On VI (`allow_redundancy = false`), PIA2 is consumed (does not leak to
        // video reassembly) but must NOT reach playback or advance lease state.
        assert!(viewer.receive_on_lane(&pia2, t0, false));
        assert!(received.lock().unwrap().is_empty());
        assert_eq!(viewer.highest_index, 0);
        assert!(viewer.last.is_none());
        assert_eq!(viewer.status.get(), SoundState::Waiting);

        // Legacy PIA1 on VI still works normally.
        let pia1 = TRACK.packet(1, &[0xCC, 0xDD]).unwrap();
        assert!(viewer.receive_on_lane(&pia1, t0 + Duration::from_millis(5), false));
        assert_eq!(received.lock().unwrap().len(), 1);
        assert_eq!(viewer.highest_index, 1);
        assert_eq!(viewer.status.get(), SoundState::Receiving);

        // PIA2 on VO (`allow_redundancy = true`) is accepted and advances to primary_index 5.
        assert!(viewer.receive_on_lane(&pia2, t0 + Duration::from_millis(10), true));
        assert_eq!(received.lock().unwrap().len(), 2);
        assert_eq!(viewer.highest_index, 5);
    }

    #[tokio::test]
    async fn expired_redundancy_stripped_to_pia1_on_drain_when_primary_fresh() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 301);
        let (source, grant) = AudioSource::grant(TRACK);
        let renew = grant.reader_paired(Arc::new(|| true));
        assert!(renew(&message(TRACK, false)));

        let now = Instant::now();
        let primary_captured = now - Duration::from_millis(20); // fresh (< 35 ms)
        let redundant_captured = now - Duration::from_millis(30); // fresh at submit, expires after 8 ms sleep

        let pia2 = TRACK
            .packet_with_redundancy(10, &[0xDE, 0xAD], &[(9, &[0xBE, 0xEF])])
            .unwrap();
        let pia1 = TRACK.packet(10, &[0xDE, 0xAD]).unwrap();
        assert!(pia2.starts_with(b"PIA2"));
        assert!(pia1.starts_with(b"PIA1"));

        assert!(source.submit_with_redundancy(
            pia2.clone(),
            primary_captured,
            pia1.clone(),
            redundant_captured
        ));

        // Wait 8 ms so redundant_captured is >= 38 ms (> MAX_AGE 35 ms) while
        // primary_captured is ~28 ms (< MAX_AGE 35 ms).
        tokio::time::sleep(Duration::from_millis(8)).await;
        grant.drain(&host_vo);

        let sent = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            sent.as_ref(),
            pia1.as_slice(),
            "drain must strip expired redundancy and transmit the fresh PIA1 primary"
        );
        assert_eq!(source.stats().sent, 1);
        assert_eq!(source.stats().expired, 0);

        // Also verify already-expired redundancy is stripped immediately at submit time.
        let now2 = Instant::now();
        assert!(source.submit_with_redundancy(
            pia2,
            now2 - Duration::from_millis(5),
            pia1.clone(),
            now2 - Duration::from_millis(40)
        ));
        grant.drain(&host_vo);
        let sent2 = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sent2.as_ref(), pia1.as_slice());

        // Public `submit()` must reject PIA2 without validated fallback metadata.
        let now3 = Instant::now();
        let pia2_plain = TRACK
            .packet_with_redundancy(11, &[0x11, 0x22], &[(10, &[0xDE, 0xAD])])
            .unwrap();
        let rejected_before = source.stats().rejected;
        assert!(!source.submit(pia2_plain.clone(), now3));
        assert_eq!(source.stats().rejected, rejected_before + 1);
        // Mismatched fallback primary index must also be rejected.
        let wrong_fb = TRACK.packet(12, &[0x11, 0x22]).unwrap();
        assert!(!source.submit_with_redundancy(
            pia2_plain,
            now3,
            wrong_fb,
            now3 - Duration::from_millis(5)
        ));
        assert_eq!(source.stats().rejected, rejected_before + 2);
    }

    #[tokio::test]
    async fn dropped_initial_ared_keeps_retrying_after_auvo_ack_until_host_echoes_ared() {
        let (host_vo, viewer_vo) = SimSession::pair(NetProfile::LAN_CLEAN, 302);
        let (source, grant) = AudioSource::grant(TRACK);
        let drainer = grant.drainer();

        // Host unsolicited connect advertisement sends ONLY AUVO (never ARED).
        host_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO))
            .unwrap();
        // Viewer sends initial AUVO + ARED; simulate initial ARED lost in transit.
        viewer_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO))
            .unwrap();
        let cap = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cap.as_ref(), crate::MAGIC_AUVO);
        drainer.mark_vo_active();
        host_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_AUVO))
            .unwrap();

        // Viewer receives both AUVO messages (unsolicited + echo).
        let mut host_supports_audio_vo = false;
        let mut host_supports_audio_red = false;
        for _ in 0..2 {
            let msg = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
            if msg.as_ref() == crate::MAGIC_AUVO {
                host_supports_audio_vo = true;
            } else if msg.as_ref() == crate::MAGIC_ARED {
                host_supports_audio_red = true;
            }
        }
        assert!(host_supports_audio_vo);
        assert!(
            !host_supports_audio_red,
            "unsolicited host connect advertisement must not falsely acknowledge ARED"
        );
        assert!(!source.redundancy_enabled());

        // Viewer's independent retry tick sees !host_supports_audio_red and retransmits ARED.
        viewer_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_ARED))
            .unwrap();
        let retry = tokio::time::timeout(Duration::from_secs(1), host_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retry.as_ref(), crate::MAGIC_ARED);
        drainer.mark_vo_redundancy();
        host_vo
            .send_raw_datagram(Bytes::from_static(&crate::MAGIC_ARED))
            .unwrap();

        let ack = tokio::time::timeout(Duration::from_secs(1), viewer_vo.recv_raw_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ack.as_ref(), crate::MAGIC_ARED);
        assert!(source.redundancy_enabled());
    }
}
