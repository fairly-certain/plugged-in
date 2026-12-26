//! macOS host desktop audio capture driven by `ScreenCaptureKit` and `OpusEncoder`.
//!
//! Waits until the viewer explicitly requests the authorised track before starting
//! `MacAudioCapturer` so macOS shows no audio capture indicator while sound sharing
//! is off, and drops the capturer immediately on revocation or handle drop.
#![forbid(unsafe_code)]

use crate::audio::capture::{BlockAssembler, pack_audio_packet, submit_packed};
use crate::audio::{AudioSource, MAX_AGE};
use plugged_in_media::audio::{Codec, SAMPLES, Track};
use plugged_in_media::mac_audio::OpusEncoder;
use plugged_in_media::macos::audio_capture::MacAudioCapturer;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Handle owning a macOS desktop audio capture worker for one authorised session.
///
/// Holding a grant alone never starts `ScreenCaptureKit` audio capture; both the
/// local grant and a live matching viewer request are required.
pub struct MacAudioCapture {
    source: Arc<AudioSource>,
    stopped: Arc<AtomicBool>,
    started: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl MacAudioCapture {
    pub fn started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

impl Drop for MacAudioCapture {
    fn drop(&mut self) {
        // Revoke synchronously so no further packets can cross the fence, and
        // detach the background worker so native ScreenCaptureKit startup/stop
        // waits never block a Tokio runtime worker past the 1.2 s shutdown budget.
        self.stopped.store(true, Ordering::Release);
        self.source.revoke();
        drop(self.worker.take());
    }
}

/// Start a macOS desktop audio capture worker bound to `source` and `track`.
///
/// Supports `Codec::Opus` (including adaptive mid-stream `PcmS16Le` when `MAGIC_APCM`
/// is negotiated on clean Direct LAN) and explicit `Codec::PcmS16Le`.
pub fn start(source: AudioSource, track: Track) -> Result<MacAudioCapture, String> {
    let source = Arc::new(source);
    let stopped = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));

    let sender = Arc::clone(&source);
    let cancel = Arc::clone(&stopped);
    let ready = Arc::clone(&started);
    let error_flag = Arc::clone(&failed);

    let worker = thread::Builder::new()
        .name("plugged-in-mac-audio-capture".into())
        .spawn(move || {
            while !cancel.load(Ordering::Acquire) && !sender.revoked() && !sender.requested() {
                thread::sleep(Duration::from_millis(10));
            }
            if !cancel.load(Ordering::Acquire)
                && !sender.revoked()
                && sender.requested()
                && let Err(error) = record(&sender, track, &cancel, &ready)
            {
                error_flag.store(true, Ordering::Release);
                sender.capture_failed();
                eprintln!("[plugged-in] system sound unavailable: {error}");
            }
            sender.revoke();
        })
        .map_err(|e| e.to_string())?;

    Ok(MacAudioCapture {
        source,
        stopped,
        started,
        failed,
        worker: Some(worker),
    })
}

fn is_chunk_expired(captured: Instant, now: Instant) -> bool {
    now.saturating_duration_since(captured) >= MAX_AGE
}

fn record(
    source: &AudioSource,
    track: Track,
    cancel: &AtomicBool,
    started: &AtomicBool,
) -> Result<(), String> {
    let mut encoder = if track.codec == Codec::Opus {
        Some(OpusEncoder::stereo()?)
    } else {
        None
    };
    let is_cancelled = || cancel.load(Ordering::Acquire) || source.revoked() || !source.requested();
    if is_cancelled() {
        return Ok(());
    }
    let capturer = match MacAudioCapturer::start_with_cancel(is_cancelled) {
        Ok(capturer) => capturer,
        Err(_) if is_cancelled() => return Ok(()),
        Err(err) => return Err(err),
    };
    let mut assembler = BlockAssembler::new(Instant::now());
    let mut pcm = [0i16; SAMPLES];
    let silence_pcm = [0i16; SAMPLES];
    let silence_le_bytes = [0u8; SAMPLES * 2];
    let mut pcm_le_bytes = [0u8; SAMPLES * 2];
    let mut packet = [0u8; SAMPLES * 2];
    let mut prev_opus: Option<(u64, Instant, Vec<u8>)> = None;
    let pcm_track = Track {
        generation: track.generation,
        codec: Codec::PcmS16Le,
    };

    while !cancel.load(Ordering::Acquire) && !source.revoked() && source.requested() {
        match capturer.recv_timeout(Duration::from_millis(5)) {
            Ok(chunk) => {
                if chunk.pcm.is_empty() {
                    continue;
                }
                let now = Instant::now();
                if is_chunk_expired(chunk.captured, now) {
                    assembler.drop_stale_partial(now, MAX_AGE);
                    continue;
                }
                assembler.drop_stale_partial(now, MAX_AGE);
                let prev_gaps = assembler.read_gaps;
                let prev_realigns = assembler.drift_realigns;
                for (index, first, block) in assembler.push(&chunk.pcm, chunk.captured) {
                    if is_chunk_expired(first, Instant::now()) {
                        continue;
                    }
                    let use_pcm = track.codec == Codec::PcmS16Le || source.prefer_pcm_s16le();
                    if use_pcm {
                        prev_opus = None;
                        for (dst, src) in pcm_le_bytes
                            .as_chunks_mut::<2>()
                            .0
                            .iter_mut()
                            .zip(block.as_chunks::<2>().0)
                        {
                            *dst = i16::from_ne_bytes(*src).to_le_bytes();
                        }
                        let framed = pcm_track
                            .packet(index, &pcm_le_bytes)
                            .ok_or("invalid PCM block")?;
                        if source.submit(framed, first) {
                            started.store(true, Ordering::Release);
                        }
                    } else if let Some(enc) = &mut encoder {
                        for (sample, bytes) in pcm.iter_mut().zip(block.as_chunks::<2>().0) {
                            *sample = i16::from_ne_bytes(*bytes);
                        }
                        let count = enc.encode(&pcm, &mut packet)?;
                        let framed = pack_audio_packet(
                            track,
                            index,
                            first,
                            &packet[..count],
                            &mut prev_opus,
                            source.redundancy_enabled(),
                        )
                        .ok_or("invalid Opus block")?;
                        if submit_packed(source, framed, first) {
                            started.store(true, Ordering::Release);
                        }
                    }
                }
                for _ in prev_gaps..assembler.read_gaps {
                    source.record_read_gap();
                }
                for _ in prev_realigns..assembler.drift_realigns {
                    source.record_drift_realign();
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if let Some(err) = capturer.last_error() {
                    return Err(err);
                }
                let now = Instant::now();
                let prev_gaps = assembler.read_gaps;
                let prev_realigns = assembler.drift_realigns;
                for index in assembler.poll_silence(now) {
                    if cancel.load(Ordering::Acquire) || source.revoked() || !source.requested() {
                        break;
                    }
                    let captured = Instant::now();
                    let use_pcm = track.codec == Codec::PcmS16Le || source.prefer_pcm_s16le();
                    if use_pcm {
                        prev_opus = None;
                        let framed = pcm_track
                            .packet(index, &silence_le_bytes)
                            .ok_or("invalid PCM block")?;
                        if source.submit(framed, captured) {
                            started.store(true, Ordering::Release);
                            source.record_silence_block();
                        }
                    } else if let Some(enc) = &mut encoder {
                        let count = enc.encode(&silence_pcm, &mut packet)?;
                        let framed = pack_audio_packet(
                            track,
                            index,
                            captured,
                            &packet[..count],
                            &mut prev_opus,
                            source.redundancy_enabled(),
                        )
                        .ok_or("invalid Opus block")?;
                        if submit_packed(source, framed, captured) {
                            started.store(true, Ordering::Release);
                            source.record_silence_block();
                        }
                    }
                }
                for _ in prev_gaps..assembler.read_gaps {
                    source.record_read_gap();
                }
                for _ in prev_realigns..assembler.drift_realigns {
                    source.record_drift_realign();
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(capturer
                    .last_error()
                    .unwrap_or_else(|| "audio capturer disconnected".into()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;

    #[test]
    fn accepts_pcm_track_and_stays_idle_until_requested() {
        let track = Track {
            codec: Codec::PcmS16Le,
            generation: NonZeroU64::MIN,
        };
        let (source, _grant) = AudioSource::pending(track);
        let capture = start(source, track).expect("spawn idle PCM capture worker");
        assert!(!capture.started());
        assert!(!capture.failed());
    }

    #[test]
    fn pending_source_stops_cleanly_without_opening_capturer() {
        let track = Track {
            codec: Codec::Opus,
            generation: NonZeroU64::MIN,
        };
        let (source, _grant) = AudioSource::pending(track);
        let capture = start(source, track).expect("spawn idle capture worker");
        assert!(!capture.started());
        assert!(!capture.failed());
        let before = Instant::now();
        drop(capture);
        assert!(
            before.elapsed() < Duration::from_millis(50),
            "Drop must revoke synchronously without blocking"
        );
    }

    #[test]
    fn expired_capture_chunks_are_discarded_at_max_age() {
        let now = Instant::now();
        assert!(!is_chunk_expired(now, now));
        assert!(!is_chunk_expired(now - Duration::from_millis(10), now));
        assert!(is_chunk_expired(now - MAX_AGE, now));
        assert!(is_chunk_expired(now - Duration::from_millis(50), now));
    }
}
