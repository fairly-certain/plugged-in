//! Optional stereo on a single bound Quinn media connection. Audio is
//! independent of input permission. Both endpoints must explicitly choose
//! the same track. Never open a device on the basis of a peer request.
//!
//! The viewer renews a short lease on the media leg. An old host already
//! discards unknown viewer datagrams. An old viewer never asks, so receives
//! no audio traffic. Stop is terminal even if a renewal arrives out of order.
use bytes::Bytes;
use plugged_in_media::audio::{Codec, Track};
use plugged_in_transport::TransportSession;
use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::sync::atomic::AtomicU8;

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
}

#[derive(Clone)]
pub(crate) struct SoundIndicator(Arc<AtomicU8>);

impl SoundIndicator {
    fn set(&self, value: SoundState) {
        self.0.store(value as u8, Ordering::Release);
    }

    pub(crate) fn get(&self) -> SoundState {
        match self.0.load(Ordering::Acquire) {
            0 => SoundState::Off,
            1 => SoundState::Waiting,
            2 => SoundState::Receiving,
            3 => SoundState::Muted,
            _ => SoundState::Stopped,
        }
    }
}
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const RENEW: Duration = Duration::from_millis(100);
const LEASE: Duration = Duration::from_millis(500);
const MAX_AGE: Duration = Duration::from_millis(10);
const CAPACITY: usize = 2;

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

#[derive(Default)]
struct State {
    until: Option<Instant>,
    queue: VecDeque<(Instant, Bytes)>,
    revoked: bool,
    send_stop: bool,
    stats: AudioStats,
}

impl State {
    fn revoke(&mut self) {
        self.revoked = true;
        self.queue.clear();
        self.send_stop = self.until.take().is_some();
    }
}

struct Shared {
    track: Track,
    state: Mutex<State>,
    ready: Notify,
    pending: AtomicBool,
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
    }

    fn renew(&self, bytes: &[u8], now: Instant) {
        if bytes != message(self.track, false) {
            return;
        }
        let mut s = self.state.lock().unwrap();
        if s.until.is_some_and(|end| now >= end) {
            s.revoke();
        }
        if s.revoked {
            // Retry lost Stop on the next viewer renewal.
            s.send_stop = true;
            self.wake();
        } else {
            s.until = Some(now + LEASE);
        }
    }
}

/// Producer for a single explicitly authorised track. Dropping it revokes
/// the grant. Use from an encoder worker, never a hardware callback.
pub struct AudioSource(Arc<Shared>);

/// The non-cloneable half consumed by one host session.
pub struct AudioGrant(Arc<Shared>);

impl AudioSource {
    /// Call only after local approval for this session and source. Create
    /// a fresh track generation on replacement or reconnect.
    pub fn grant(track: Track) -> (Self, AudioGrant) {
        let shared = Arc::new(Shared {
            track,
            state: Mutex::default(),
            ready: Notify::new(),
            pending: AtomicBool::new(false),
        });
        (Self(shared.clone()), AudioGrant(shared))
    }

    pub fn requested(&self) -> bool {
        self.0
            .state
            .lock()
            .unwrap()
            .until
            .is_some_and(|end| Instant::now() < end)
    }

    /// Submit a framed packet, stamped when the first samples were ready
    /// locally. Never wait for the network. A false result means discard.
    pub fn submit(&self, packet: Vec<u8>, captured: Instant) -> bool {
        let mut s = self.0.state.lock().unwrap();
        let now = Instant::now();
        if s.until.is_none_or(|end| now >= end)
            || captured > now
            || self.0.track.parse(&packet).is_none()
        {
            s.stats.rejected += 1;
            return false;
        }
        if now.duration_since(captured) >= MAX_AGE {
            s.stats.expired += 1;
            return false;
        }
        if s.queue.len() == CAPACITY {
            s.queue.pop_front();
            s.stats.overflow += 1;
        }
        s.queue.push_back((captured, packet.into()));
        self.0.wake();
        true
    }

    pub fn stats(&self) -> AudioStats {
        self.0.state.lock().unwrap().stats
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
    pub(crate) fn reader(&self) -> impl Fn(&[u8]) + Send + 'static + use<> {
        let shared = self.0.clone();
        move |d| shared.renew(d, Instant::now())
    }

    pub(crate) async fn ready(grant: Option<&Self>) {
        match grant {
            Some(g) => g.0.ready.notified().await,
            None => std::future::pending().await,
        }
    }

    /// Only the media sender calls this. The same lock serialises the
    /// synchronous Quinn enqueue and revocation. No locks across awaits.
    pub(crate) fn drain(&self, session: &impl TransportSession) {
        if !self.0.pending.swap(false, Ordering::AcqRel) {
            return;
        }
        let mut s = self.0.state.lock().unwrap();
        let now = Instant::now();
        if s.until
            .is_some_and(|end| now >= end || session.network_path().is_relayed())
        {
            s.revoke();
        }
        if std::mem::take(&mut s.send_stop) {
            let stop = message(self.0.track, true);
            if session.datagram_send_buffer_space() >= stop.len() {
                let _ = session.send_raw_datagram(Bytes::copy_from_slice(&stop));
            }
        }
        while let Some((at, bytes)) = s.queue.pop_front() {
            if at.elapsed() >= MAX_AGE {
                s.stats.expired += 1;
                continue;
            }
            let len = bytes.len();
            if session.max_datagram_size().is_some_and(|mtu| len <= mtu)
                && session.datagram_send_buffer_space() >= len
                && session.send_raw_datagram(bytes).is_ok()
            {
                s.stats.sent += 1;
                s.stats.bytes += len as u64;
            } else {
                s.stats.rejected += 1;
            }
        }
    }
}

/// Callbacks on the media reader must be fast. Queue locally and decode on
/// a worker. On mute or stop, immediately discard queued and device audio.
pub trait AudioSink: Send + Sync + 'static {
    fn packet(&self, bytes: &[u8]);
    fn mute(&self, muted: bool);
    fn stop(&self);
}

/// Explicit opt-in for one viewer, independent of screen permission.
pub struct AudioPlayback {
    track: Track,
    sink: Arc<dyn AudioSink>,
    last: Option<Instant>,
    stopped: bool,
    muted: bool,
    opted_in: bool,
    pub(crate) status: SoundIndicator,
}

impl AudioPlayback {
    pub fn new(track: Track, sink: Arc<dyn AudioSink>) -> Self {
        Self {
            track,
            sink,
            last: None,
            stopped: false,
            muted: false,
            opted_in: true,
            status: SoundIndicator(Arc::new(AtomicU8::new(SoundState::Waiting as u8))),
        }
    }

    /// Leave the device and network idle until the viewer explicitly opts in.
    pub fn wait_for_user(mut self) -> Self {
        self.opted_in = false;
        self.muted = true;
        self.status.set(SoundState::Off);
        self
    }

    pub(crate) fn stop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            self.status.set(SoundState::Stopped);
            self.sink.stop();
        }
    }

    pub(crate) fn mute(&mut self, muted: bool) {
        if !self.stopped && self.muted != muted {
            self.muted = muted;
            self.opted_in = true;
            self.status.set(if muted {
                SoundState::Muted
            } else {
                SoundState::Waiting
            });
            self.sink.mute(muted);
        }
    }

    pub(crate) fn tick(&mut self, session: &impl TransportSession, now: Instant) {
        if self
            .last
            .is_some_and(|last| now.duration_since(last) >= LEASE)
            || session.network_path().is_relayed()
        {
            self.stop();
        }
        if self.opted_in && !self.stopped {
            let _ = session.send_raw_datagram(Bytes::copy_from_slice(&message(self.track, false)));
        }
    }

    pub(crate) fn timer() -> tokio::time::Interval {
        let mut timer = tokio::time::interval(RENEW);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer
    }

    pub(crate) fn receive(&mut self, bytes: &[u8], now: Instant) -> bool {
        if bytes == message(self.track, true) {
            self.stop();
            return true;
        }
        if !Track::is_audio(bytes) {
            return false;
        }
        if self
            .last
            .is_some_and(|last| now.duration_since(last) >= LEASE)
        {
            self.stop();
        }
        if self.opted_in && !self.stopped && self.track.parse(bytes).is_some() {
            self.last = Some(now);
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
        for n in 1..=3 {
            assert!(source.submit(packet(n), Instant::now()));
        }
        grant.drain(&tx);
        for id in 2..=3 {
            let got = tokio::time::timeout(Duration::from_secs(1), rx.recv_raw_datagram())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, packet(id));
        }
        assert!(source.submit(packet(4), Instant::now()));
        tx.set_datagram_send_buffer_space(0);
        grant.drain(&tx);
        assert!(source.submit(packet(5), Instant::now()));
        tx.set_datagram_send_buffer_space(100);
        tx.set_max_datagram_size(21);
        grant.drain(&tx);
        assert!(source.submit(packet(6), Instant::now()));
        source.0.state.lock().unwrap().queue[0].0 = Instant::now() - MAX_AGE;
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
            (2, 44, 2, 1, 2)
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
    async fn lost_stop_expires_and_relay_cannot_reopen() {
        let (tx, _) = SimSession::pair(NetProfile::LAN_CLEAN, 12);
        let now = Instant::now();
        let sink = Arc::new(Sink::default());
        let mut viewer = AudioPlayback::new(TRACK, sink.clone());
        viewer.receive(&packet(1), now);
        viewer.tick(&tx, now + LEASE);
        viewer.receive(&packet(2), now + LEASE);
        assert_eq!(*sink.0.lock().unwrap(), ["packet", "stop"]);
        let (source, grant) = AudioSource::grant(TRACK);
        grant.0.renew(&message(TRACK, false), now);
        grant.0.renew(&message(TRACK, false), now + LEASE);
        assert!(!source.requested());
        let (source, grant) = AudioSource::grant(TRACK);
        grant.reader()(&message(TRACK, false));
        assert!(source.submit(packet(0), Instant::now()));
        tx.set_network_path(NetworkPath::TailscalePeerRelay);
        grant.drain(&tx);
        tx.set_network_path(NetworkPath::DirectLan);
        grant.reader()(&message(TRACK, false));
        assert!(!source.requested());
        assert_eq!(source.stats().sent, 0);
    }
}
