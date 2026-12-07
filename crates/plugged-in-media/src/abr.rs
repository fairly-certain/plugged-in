//! Pure, clock-parameterised Adaptive Bitrate (`VirtualAbrV4`) and live `VideoAck`
//! rate/keyframe recovery controller shared across `plugged-in-media`, `plugged-in-desktop`,
//! and `plugged-in-bench` (both live QUIC and 4-axis domain-randomized simulator).

use std::collections::VecDeque;

/// Clock-parameterised Adaptive Bitrate controller (`VirtualAbrV4`) shared directly with
/// `diagnose.rs::VideoAbrV4`, `sim_gen.rs`, and live hardware encoders (zero `Instant::now()`,
/// deterministic `u64` microseconds).
#[derive(Clone, Debug)]
pub struct VirtualAbrV4 {
    pub current_mbps: f64,
    pub min_mbps: f64,
    pub max_mbps: f64,
    in_startup: bool,
    min_rtt_window: VecDeque<(u64, f64)>,
    ema_queue_ms: f64,
    ema_jitter_ms: f64,
    hold_until_us: u64,
    clean_ticks: u32,
    prev_ce: u64,
    elevated_since_us: Option<u64>,
    last_cliff_cut_us: u64,
    stress_until_us: u64,
}

impl VirtualAbrV4 {
    pub fn new(min_mbps: f64, max_mbps: f64) -> Self {
        Self {
            current_mbps: 6.0f64.clamp(min_mbps, max_mbps),
            min_mbps,
            max_mbps,
            in_startup: true,
            min_rtt_window: VecDeque::with_capacity(64),
            ema_queue_ms: 0.0,
            ema_jitter_ms: 0.0,
            hold_until_us: 0,
            clean_ticks: 0,
            prev_ce: 0,
            elevated_since_us: None,
            last_cliff_cut_us: 0,
            stress_until_us: 0,
        }
    }

    pub fn is_stressed(&self, now_us: u64) -> bool {
        now_us < self.stress_until_us
    }

    pub fn min_rtt(&self) -> f64 {
        self.min_rtt_window
            .iter()
            .map(|&(_, v)| v)
            .fold(f64::INFINITY, f64::min)
    }

    pub fn ema_queue_ms(&self) -> f64 {
        self.ema_queue_ms
    }

    pub fn ema_jitter_ms(&self) -> f64 {
        self.ema_jitter_ms
    }

    /// 10 ms fast cliff detector shared by `diagnose.rs::VideoAbrV4`, `sim_gen`, and live video.
    pub fn check_fast_cliff(
        &mut self,
        now_us: u64,
        latest_rtt_ms: Option<f64>,
        silence_ms: f64,
    ) -> Option<u64> {
        let min_rtt = self.min_rtt();
        if !min_rtt.is_finite()
            || (self.last_cliff_cut_us != 0
                && now_us.saturating_sub(self.last_cliff_cut_us) < 60_000)
        {
            return None;
        }
        // Subtract measured radio jitter spread from instantaneous spike so single-packet
        // Wi-Fi/LTE jitter does not false-trigger a 65% emergency cliff cut.
        let q_inst = latest_rtt_ms
            .map(|r| (r - min_rtt - self.ema_jitter_ms).max(0.0))
            .unwrap_or(0.0);
        let cliff_q = (0.8 * min_rtt).max(35.0);
        let cliff_silence = min_rtt + (0.6 * min_rtt).max(45.0);

        if q_inst > cliff_q || silence_ms > cliff_silence {
            self.in_startup = false;
            self.clean_ticks = 0;
            self.last_cliff_cut_us = now_us;
            self.stress_until_us = now_us.saturating_add(1_500_000);
            let eff_q = q_inst.max(silence_ms - min_rtt).max(35.0);
            let severe = q_inst > cliff_q * 1.4 || silence_ms > cliff_silence;
            let ratio = if severe {
                (min_rtt / (min_rtt + eff_q * 1.6)).clamp(0.12, 0.35)
            } else {
                (min_rtt / (min_rtt + eff_q)).clamp(0.18, 0.48)
            };
            self.current_mbps = (self.current_mbps * ratio).max(self.min_mbps);
            let hold_ms = (2.0 * min_rtt).clamp(200.0, 450.0) as u64;
            self.hold_until_us = now_us.saturating_add(hold_ms * 1_000);
            let drain_ms = if severe {
                (eff_q * 0.90).clamp(40.0, 100.0) as u64
            } else {
                (eff_q * 0.75).clamp(25.0, 75.0) as u64
            };
            return Some(drain_ms);
        }
        None
    }

    /// 50 ms normal ABR tick shared by `diagnose.rs::VideoAbrV4`, `sim_gen`, and live video.
    pub fn on_tick(
        &mut self,
        now_us: u64,
        batch: &[f64],
        silence_ms: f64,
        congestion_events: u64,
    ) -> f64 {
        let delta_ce = congestion_events.saturating_sub(self.prev_ce);
        self.prev_ce = congestion_events;

        if !batch.is_empty() {
            let batch_min = batch.iter().copied().fold(f64::INFINITY, f64::min);
            let batch_max = batch.iter().copied().fold(0.0f64, f64::max);
            let spread = (batch_max - batch_min).max(0.0);
            self.ema_jitter_ms = if self.ema_jitter_ms == 0.0 {
                spread
            } else {
                0.85 * self.ema_jitter_ms + 0.15 * spread
            };

            self.min_rtt_window.push_back((now_us, batch_min));
            while let Some(&(ts_us, _)) = self.min_rtt_window.front() {
                if now_us.saturating_sub(ts_us) > 10_000_000 {
                    self.min_rtt_window.pop_front();
                } else {
                    break;
                }
            }

            let mut min_rtt = self.min_rtt();

            // Path-handoff `min_rtt` re-anchoring (e.g., 5G -> elevator base RTT jump).
            if batch_min > min_rtt + 40.0 && self.current_mbps <= self.min_mbps * 1.5 {
                let since = *self.elevated_since_us.get_or_insert(now_us);
                if now_us.saturating_sub(since) > 600_000 {
                    self.min_rtt_window.clear();
                    self.min_rtt_window.push_back((now_us, batch_min));
                    min_rtt = batch_min;
                    self.ema_queue_ms = 0.0;
                    self.elevated_since_us = None;
                }
            } else {
                self.elevated_since_us = None;
            }

            let q = (batch_min - min_rtt).max(0.0);
            self.ema_queue_ms = 0.70 * self.ema_queue_ms + 0.30 * q;
            let excess_q = (self.ema_queue_ms - 0.5 * self.ema_jitter_ms).max(0.0);
            if self.ema_jitter_ms > 8.0 {
                self.stress_until_us = self.stress_until_us.max(now_us.saturating_add(400_000));
            }

            if excess_q > 22.0 || (delta_ce > 0 && excess_q > 12.0) {
                self.in_startup = false;
                self.clean_ticks = 0;
                self.stress_until_us = now_us.saturating_add(1_200_000);
                let beta = if excess_q > 40.0 { 0.50 } else { 0.78 };
                self.current_mbps = (self.current_mbps * beta).max(self.min_mbps);
                let hold_ms = (2.0 * min_rtt).clamp(180.0, 400.0) as u64;
                self.hold_until_us = now_us.saturating_add(hold_ms * 1_000);
            } else if now_us >= self.hold_until_us && excess_q < 10.0 {
                self.clean_ticks += 1;
                if self.in_startup && self.clean_ticks >= 2 {
                    self.clean_ticks = 0;
                    self.current_mbps = (self.current_mbps * 1.25).min(self.max_mbps);
                } else if !self.in_startup && excess_q < 6.0 && self.clean_ticks >= 3 {
                    self.clean_ticks = 0;
                    let step = (0.12 * self.current_mbps).clamp(0.6, 1.5);
                    self.current_mbps = (self.current_mbps + step).min(self.max_mbps);
                }
            }
        } else {
            let min_rtt = self.min_rtt();
            let grace_ms = if min_rtt.is_finite() {
                (min_rtt * 1.6).max(120.0)
            } else {
                160.0
            };
            if silence_ms > grace_ms {
                self.in_startup = false;
                self.clean_ticks = 0;
                self.stress_until_us = now_us.saturating_add(1_500_000);
                self.current_mbps = (self.current_mbps * 0.50).max(self.min_mbps);
                self.hold_until_us = now_us.saturating_add(250_000);
            }
        }

        self.current_mbps
    }

    pub fn select_fps(&self, target_fps: u32, encode_ms: f64) -> u32 {
        let abr_fps = if self.current_mbps >= 10.0 {
            120
        } else if self.current_mbps >= 4.0 {
            60
        } else {
            30
        };
        let thermal_cap = if encode_ms > 12.5 { 60 } else { 120 };
        abr_fps.min(target_fps).min(thermal_cap)
    }

    /// Adaptive video FEC parity percentage in `{0, 5, 10, 20}` driven by causal jitter/stress.
    pub fn select_fec_pct(&self, now_us: u64) -> u8 {
        if self.is_stressed(now_us) && self.ema_jitter_ms > 12.0 {
            10
        } else if self.is_stressed(now_us) || self.ema_jitter_ms > 6.0 {
            5
        } else {
            0
        }
    }

    /// Convert causal `select_fec_pct` into a `SliceConfig::fec_group_size` (`0` = disabled,
    /// `8` = 12.5%, `16` = 6.25%).
    pub fn select_fec_group_size(&self, now_us: u64) -> usize {
        match self.select_fec_pct(now_us) {
            0 => 0,
            1..=7 => 16,
            _ => 8,
        }
    }
}

/// Output produced by [`LiveVideoAbr`] for the encoder owner thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveAbrAction {
    /// Latest target encoder bitrate in kbps (only emitted when it changed by >= 5% or >= 250 kbps).
    pub set_bitrate_kbps: Option<u32>,
    /// True when the encoder must immediately emit a fresh IDR keyframe (bypasses idle gate).
    pub force_keyframe: bool,
    /// Suggested proactive XOR FEC group size (`0` = off, `8` = 12.5%, `16` = 6.25%).
    pub fec_group_size: usize,
    /// Optional drain pause duration in ms after a severe cliff cut.
    pub drain_pause_ms: Option<u64>,
}

/// Live sender-side ABR + IDR recovery coordinator wrapping [`VirtualAbrV4`].
///
/// Consumes receiver `VideoAck` feedback, distinguishes an idle desktop (`0.0 Mbps`) from
/// missing ACKs, coalesces bitrate updates to the latest value, and latches/coalesces
/// IDR keyframe recovery until the receiver confirms a decoded recovery frame.
#[derive(Clone, Debug)]
pub struct LiveVideoAbr {
    inner: VirtualAbrV4,
    stream_gen: u32,
    last_applied_kbps: u32,
    last_ack_us: u64,
    last_tick_us: u64,
    rtt_batch: Vec<f64>,
    prev_dropped: u32,
    prev_fec_recovered: u32,
    keyframe_latched: bool,
    pending_recovery_frame_id: Option<u32>,
    last_idr_sent_us: u64,
    idr_retry_cooldown_us: u64,
    congestion_events: u64,
}

impl LiveVideoAbr {
    pub fn new(stream_gen: u32, initial_kbps: u32, min_kbps: u32, max_kbps: u32) -> Self {
        let min_mbps = (min_kbps.max(750) as f64) / 1_000.0;
        let max_mbps = (max_kbps.max(min_kbps.max(750)) as f64) / 1_000.0;
        let mut inner = VirtualAbrV4::new(min_mbps, max_mbps);
        inner.current_mbps = ((initial_kbps as f64) / 1_000.0).clamp(min_mbps, max_mbps);
        Self {
            inner,
            stream_gen,
            last_applied_kbps: initial_kbps.clamp(min_kbps.max(750), max_kbps.max(750)),
            last_ack_us: 0,
            last_tick_us: 0,
            rtt_batch: Vec::with_capacity(16),
            prev_dropped: 0,
            prev_fec_recovered: 0,
            keyframe_latched: false,
            pending_recovery_frame_id: None,
            last_idr_sent_us: 0,
            idr_retry_cooldown_us: 150_000, // coalesce IDR retries to at most 1 per 150 ms
            congestion_events: 0,
        }
    }

    pub fn current_kbps(&self) -> u32 {
        (self.inner.current_mbps * 1_000.0).round() as u32
    }

    pub fn min_rtt_ms(&self) -> f64 {
        self.inner.min_rtt()
    }

    pub fn is_keyframe_pending(&self) -> bool {
        self.keyframe_latched
    }

    /// Record a QUIC congestion event counter snapshot (distinct from reassembly drops).
    pub fn set_quic_congestion_events(&mut self, ce: u64) {
        self.congestion_events = ce;
    }

    /// Ingest a receiver `VideoAck` arriving at monotonic timestamp `now_us`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_video_ack(
        &mut self,
        now_us: u64,
        stream_gen: u32,
        last_decoded_frame: u32,
        frames_fec_recovered: u32,
        frames_dropped: u32,
        needs_keyframe: bool,
        echo_probe_us: u64,
        receiver_hold_us: u32,
    ) -> Option<u64> {
        if stream_gen != self.stream_gen {
            return None;
        }
        self.last_ack_us = now_us;

        let latest_rtt_ms = if echo_probe_us > 0 && now_us >= echo_probe_us {
            let raw_us = now_us.saturating_sub(echo_probe_us);
            let net_us = raw_us.saturating_sub(receiver_hold_us as u64);
            let rtt_ms = (net_us as f64) / 1_000.0;
            self.rtt_batch.push(rtt_ms);
            Some(rtt_ms)
        } else {
            None
        };

        let delta_drop = frames_dropped.saturating_sub(self.prev_dropped);
        self.prev_dropped = frames_dropped;
        let _delta_fec = frames_fec_recovered.saturating_sub(self.prev_fec_recovered);
        self.prev_fec_recovered = frames_fec_recovered;

        if needs_keyframe || delta_drop > 0 {
            self.keyframe_latched = true;
            // Severe post-FEC drop: trim bitrate conservatively (separate from QUIC CE).
            if delta_drop > 0 {
                self.inner.current_mbps =
                    (self.inner.current_mbps * 0.85).max(self.inner.min_mbps);
            }
        }

        // Clear recovery latch ONLY once the receiver confirms it decoded at or past the
        // recovery IDR frame AND no longer reports `needs_keyframe`.
        if let Some(rec_id) = self.pending_recovery_frame_id
            && last_decoded_frame >= rec_id
            && !needs_keyframe
        {
            self.keyframe_latched = false;
            self.pending_recovery_frame_id = None;
        }

        self.inner.check_fast_cliff(now_us, latest_rtt_ms, 0.0)
    }

    /// Record that the encoder just emitted a recovery IDR with `frame_id`.
    pub fn note_keyframe_sent(&mut self, now_us: u64, frame_id: u32) {
        self.last_idr_sent_us = now_us;
        if self.keyframe_latched {
            self.pending_recovery_frame_id = Some(frame_id);
        }
    }

    /// Run periodic ABR evaluation (`is_desktop_idle`: true when sender intentionally skipped
    /// sending frames at `0.0 Mbps`, preventing false silence cuts).
    pub fn poll_action(&mut self, now_us: u64, is_desktop_idle: bool) -> LiveAbrAction {
        let silence_ms = if is_desktop_idle || self.last_ack_us == 0 {
            0.0
        } else {
            now_us.saturating_sub(self.last_ack_us) as f64 / 1_000.0
        };

        let drain_pause_ms = if !is_desktop_idle && self.last_ack_us > 0 {
            self.inner.check_fast_cliff(now_us, None, silence_ms)
        } else {
            None
        };

        if self.last_tick_us == 0 || now_us.saturating_sub(self.last_tick_us) >= 50_000 {
            self.last_tick_us = now_us;
            let batch = std::mem::take(&mut self.rtt_batch);
            if !is_desktop_idle || !batch.is_empty() {
                self.inner
                    .on_tick(now_us, &batch, silence_ms, self.congestion_events);
            }
        }

        let target_kbps = self.current_kbps();
        let diff = target_kbps.abs_diff(self.last_applied_kbps);
        let pct_threshold = (self.last_applied_kbps / 20).max(250);
        let set_bitrate_kbps = if diff >= pct_threshold {
            self.last_applied_kbps = target_kbps;
            Some(target_kbps)
        } else {
            None
        };

        let force_keyframe = self.keyframe_latched
            && (self.last_idr_sent_us == 0
                || now_us.saturating_sub(self.last_idr_sent_us) >= self.idr_retry_cooldown_us);

        LiveAbrAction {
            set_bitrate_kbps,
            force_keyframe,
            fec_group_size: self.inner.select_fec_group_size(now_us),
            drain_pause_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_abr_cuts_on_cliff_and_respects_idle_desktop() {
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        // Baseline 4 ms LAN RTT samples across 3 ticks.
        for i in 1..=6u64 {
            let now = i * 50_000;
            abr.on_video_ack(now, 1, i as u32, 0, 0, false, now - 4_200, 200);
            let _ = abr.poll_action(now, false);
        }
        assert!((abr.min_rtt_ms() - 4.0).abs() < 0.5);

        // Idle desktop for 1 second with zero ACKs must NOT collapse bitrate.
        let before_idle = abr.current_kbps();
        let act_idle = abr.poll_action(1_300_000, true);
        assert_eq!(abr.current_kbps(), before_idle);
        assert!(act_idle.drain_pause_ms.is_none());

        // Active sudden 90 ms RTT cliff must immediately cut bitrate and emit drain pause.
        let drain = abr.on_video_ack(1_360_000, 1, 7, 0, 0, false, 1_360_000 - 90_000, 0);
        assert!(drain.is_some());
        let act = abr.poll_action(1_360_000, false);
        assert!(act.set_bitrate_kbps.is_some());
        assert!(abr.current_kbps() < before_idle / 2);
    }

    #[test]
    fn keyframe_recovery_coalesces_and_clears_only_on_decoded_ack() {
        let mut abr = LiveVideoAbr::new(3, 18_000, 750, 35_000);
        // Wrong stream_gen ignored.
        abr.on_video_ack(100_000, 99, 10, 0, 1, true, 96_000, 0);
        assert!(!abr.is_keyframe_pending());

        // Matching stream_gen latches keyframe.
        abr.on_video_ack(100_000, 3, 10, 0, 1, true, 96_000, 0);
        assert!(abr.is_keyframe_pending());
        let a1 = abr.poll_action(100_000, false);
        assert!(a1.force_keyframe);
        abr.note_keyframe_sent(100_000, 15);

        // Within 150 ms cooldown, retry is coalesced (does not spam IDR every frame).
        let a2 = abr.poll_action(140_000, false);
        assert!(!a2.force_keyframe);

        // ACK still before frame 15 does not clear latch.
        abr.on_video_ack(180_000, 3, 14, 0, 1, false, 176_000, 0);
        assert!(abr.is_keyframe_pending());

        // ACK confirming frame 15 decoded clears latch.
        abr.on_video_ack(200_000, 3, 15, 0, 1, false, 196_000, 0);
        assert!(!abr.is_keyframe_pending());
        assert!(!abr.poll_action(300_000, false).force_keyframe);
    }
}
