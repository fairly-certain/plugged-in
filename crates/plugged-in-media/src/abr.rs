//! Pure, clock-parameterised Adaptive Bitrate (`VirtualAbrV4`) and live `VideoAck`
//! rate/keyframe recovery controller shared across `plugged-in-media`, `plugged-in-desktop`,
//! and `plugged-in-bench` (both live QUIC and 4-axis domain-randomized simulator).

use std::collections::VecDeque;

/// RFC 1982 serial number greater-than check (`a > b` modulo `2^32`).
#[inline]
const fn serial_gt(a: u32, b: u32) -> bool {
    let diff = a.wrapping_sub(b);
    diff > 0 && diff < (1u32 << 31)
}

/// RFC 1982 serial number greater-or-equal check (`a >= b` modulo `2^32`).
#[inline]
const fn serial_ge(a: u32, b: u32) -> bool {
    a == b || serial_gt(a, b)
}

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
    min_rtt_provisional: bool,
    ema_rtt_reset_on_next_batch: bool,
    prev_path_rtt_ms: Option<f64>,
    ema_queue_ms: f64,
    ema_jitter_ms: f64,
    ema_rtt_ms: f64,
    ema_loss_rate: f64,
    loss_frames_seen: u32,
    hold_until_us: u64,
    clean_ticks: u32,
    elevated_queue_ticks: u32,
    prev_ce: u64,
    elevated_since_us: Option<u64>,
    last_queue_cut_us: Option<u64>,
    stress_until_us: u64,
    jitter_until_us: u64,
    low_fps_floor_until_us: u64,
    pacing_fps: Option<u32>,
}

impl VirtualAbrV4 {
    pub fn new(min_mbps: f64, max_mbps: f64) -> Self {
        let lo = min_mbps.max(0.1);
        let hi = max_mbps.max(lo);
        Self {
            current_mbps: 6.0f64.clamp(lo, hi),
            min_mbps: lo,
            max_mbps: hi,
            in_startup: true,
            min_rtt_window: VecDeque::with_capacity(64),
            min_rtt_provisional: false,
            ema_rtt_reset_on_next_batch: false,
            prev_path_rtt_ms: None,
            ema_queue_ms: 0.0,
            ema_jitter_ms: 0.0,
            ema_rtt_ms: 0.0,
            ema_loss_rate: 0.0,
            loss_frames_seen: 0,
            hold_until_us: 0,
            clean_ticks: 0,
            elevated_queue_ticks: 0,
            prev_ce: 0,
            elevated_since_us: None,
            last_queue_cut_us: None,
            stress_until_us: 0,
            jitter_until_us: 0,
            low_fps_floor_until_us: 0,
            pacing_fps: None,
        }
    }

    /// True while the link is in a real congestion / cliff / silence stress window.
    /// High radio jitter alone is tracked separately by [`Self::is_jittery`] so jittery
    /// cellular links boost FEC without locking frame rate to 30 fps.
    pub fn is_stressed(&self, now_us: u64) -> bool {
        now_us < self.stress_until_us
    }

    /// True while radio jitter is elevated (`ema_jitter_ms > 8 ms`) to boost proactive FEC.
    pub fn is_jittery(&self, now_us: u64) -> bool {
        self.ema_jitter_ms > 8.0 || now_us < self.jitter_until_us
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

    pub fn excess_queue_ms(&self) -> f64 {
        (self.ema_queue_ms - 0.5 * self.ema_jitter_ms).max(0.0)
    }

    pub fn ema_jitter_ms(&self) -> f64 {
        self.ema_jitter_ms
    }

    pub fn ema_rtt_ms(&self) -> f64 {
        self.ema_rtt_ms
    }

    pub fn ema_loss_rate(&self) -> f64 {
        self.ema_loss_rate
    }

    /// Record per-ACK frame delivery vs drop/FEC-recovery counts to update smoothed loss rate.
    pub fn observe_frame_loss(&mut self, frames_total: u32, frames_lost_or_fec: u32) {
        let count = frames_total.max(frames_lost_or_fec).max(1);
        self.loss_frames_seen = self.loss_frames_seen.saturating_add(count);
        let sample = (frames_lost_or_fec as f64 / count as f64).clamp(0.0, 1.0);
        // Adaptive warmup window (`70..=125` frames): prevents a single isolated frame event from
        // over-escalating to heavy 25% FEC (`1/70 = 1.43% < 1.5%`), while converging quickly on
        // sustained 1% (0.65%..1.45% -> 12.5% FEC) vs >=1.5% (2% -> 25% FEC) loss regimes.
        let per_frame_alpha = 1.0 / f64::from(self.loss_frames_seen.clamp(70, 125));
        let alpha = 1.0 - (1.0 - per_frame_alpha).powi(count.min(200) as i32);
        self.ema_loss_rate = (1.0 - alpha) * self.ema_loss_rate + alpha * sample;
    }

    /// Explicit network path switch (e.g. `DirectLan` 5 ms -> `TailscaleDirect` 30 ms).
    ///
    /// Drops the old path's `min_rtt` window so the new base RTT is not read as standing
    /// queue. A finite, positive `new_baseline_rtt_ms` seeds the window; otherwise the old
    /// `ema_rtt_ms` is retained until the first non-empty `on_tick` batch (preventing a
    /// mid-rebind FEC blackout) and snaps cleanly to that first batch's RTT. Re-arms startup
    /// probing when switching to a strictly lower-RTT path (`new_rtt < old_rtt * 0.6`).
    pub fn on_path_switch(&mut self, now_us: u64, new_baseline_rtt_ms: Option<f64>) {
        let old_min = self.min_rtt();
        let old_rtt = if old_min.is_finite() {
            old_min
        } else if self.ema_rtt_ms > 0.0 {
            self.ema_rtt_ms
        } else {
            0.0
        };
        self.min_rtt_window.clear();
        self.min_rtt_provisional = false;
        if let Some(rtt) = new_baseline_rtt_ms
            && rtt.is_finite()
            && rtt > 0.0
        {
            self.min_rtt_window.push_back((now_us, rtt));
            self.ema_rtt_ms = rtt;
            self.ema_rtt_reset_on_next_batch = false;
            self.prev_path_rtt_ms = None;
            if old_rtt > 0.0 && rtt < old_rtt * 0.6 {
                self.in_startup = true;
            }
        } else {
            // Retain `ema_rtt_ms` across the rebind gap to avoid a WAN FEC blackout, then
            // snap to the new path's first RTT sample in `on_tick`.
            self.ema_rtt_reset_on_next_batch = true;
            self.prev_path_rtt_ms = (old_rtt > 0.0).then_some(old_rtt);
        }
        self.ema_queue_ms = 0.0;
        self.ema_loss_rate = 0.0;
        self.loss_frames_seen = 0;
        self.elevated_since_us = None;
        self.clean_ticks = 0;
        self.elevated_queue_ticks = 0;
        self.last_queue_cut_us = None;
        self.hold_until_us = self.hold_until_us.min(now_us);
        self.jitter_until_us = self.jitter_until_us.min(now_us);
        if self.current_mbps < 1.8 || now_us < self.low_fps_floor_until_us {
            // A path switch restarts AdaptiveFps's 500 ms promotion hold after the 250 ms
            // rebind grace, so preserve the 165 ms floor until promotion can complete.
            self.low_fps_floor_until_us = self
                .low_fps_floor_until_us
                .max(now_us.saturating_add(AdaptiveFps::HOLD_US + 350_000));
        }
    }

    /// Record a genuine unrecovered frame drop (`delta_drop > 0`): exit startup, reset
    /// `clean_ticks = 0`, and enforce a post-loss hold window so fast multiplicative recovery
    /// cannot turn a 15% loss cut into a net bitrate increase two clean ticks later.
    pub fn on_genuine_drop(&mut self, now_us: u64) {
        self.in_startup = false;
        self.clean_ticks = 0;
        let min_rtt = self.min_rtt();
        let hold_ms = if min_rtt.is_finite() {
            (2.0 * min_rtt.min(200.0)).clamp(150.0, 400.0) as u64
        } else {
            200
        };
        self.hold_until_us = self
            .hold_until_us
            .max(now_us.saturating_add(hold_ms * 1_000));
    }

    // Both detectors observe the same queue. Allow two round trips for a cut
    // to reach the bottleneck and return feedback before cutting again.
    fn queue_cut_delay_us(min_rtt: f64) -> u64 {
        ((2.0 * min_rtt).clamp(180.0, 400.0) * 1_000.0) as u64
    }

    fn queue_cut_pending(&self, now_us: u64, min_rtt: f64) -> bool {
        self.last_queue_cut_us
            .is_some_and(|cut| now_us.saturating_sub(cut) < Self::queue_cut_delay_us(min_rtt))
    }

    /// Record current active pacing FPS when known so the 20 fps silence floor matches live
    /// pacing even if promotion hold is extended above 1.8 Mbps.
    pub fn set_pacing_fps(&mut self, fps: u32) {
        self.pacing_fps = Some(fps);
    }

    fn note_low_fps_window(&mut self, now_us: u64) {
        if self.current_mbps < 1.8 {
            // Retain the 165 ms floor across both the stress window and `AdaptiveFps::HOLD_US`
            // (500 ms) so promotion from 20 fps to 30 fps can complete above 1.8 Mbps without
            // 130-150 ms inter-frame polls cutting back to 750 kbps.
            self.low_fps_floor_until_us = self.low_fps_floor_until_us.max(
                self.stress_until_us
                    .max(now_us)
                    .saturating_add(AdaptiveFps::HOLD_US + 100_000),
            );
        }
    }

    /// Silence floor (ms): raise from 120 ms to 165 ms while paced at `<= 20 fps`, below
    /// `1.8 Mbps`, or during the post-low-rate `AdaptiveFps` promotion hold so 3 frame periods
    /// at 20 fps (> `is_paced_capture_idle`'s 125 ms) never false-cut.
    #[inline]
    fn silence_floor_ms(&self, now_us: u64) -> f64 {
        let low_fps = self.pacing_fps.is_some_and(|f| f <= 20)
            || self.current_mbps < 1.8
            || now_us < self.low_fps_floor_until_us;
        if low_fps {
            LOW_FPS_SILENCE_FLOOR_MS
        } else {
            DTIM_SILENCE_FLOOR_MS
        }
    }

    /// 10 ms fast cliff detector shared by `diagnose.rs::VideoAbrV4`, `sim_gen`, and live video.
    pub fn check_fast_cliff(
        &mut self,
        now_us: u64,
        latest_rtt_ms: Option<f64>,
        silence_ms: f64,
    ) -> Option<u64> {
        let min_rtt = self.min_rtt();
        if !min_rtt.is_finite() {
            return None;
        }
        if self.queue_cut_pending(now_us, min_rtt) {
            return None;
        }
        // Subtract measured radio jitter spread from instantaneous spike so single-packet
        // Wi-Fi/LTE jitter does not false-trigger a 65% emergency cliff cut.
        let q_inst = latest_rtt_ms
            // A delayed reply may still describe a probe sent before the cut.
            .filter(|r| {
                self.last_queue_cut_us
                    .is_none_or(|cut| now_us.saturating_sub(cut) > (*r * 1_000.0) as u64)
            })
            .map(|r| (r - min_rtt - self.ema_jitter_ms).max(0.0))
            .unwrap_or(0.0);
        self.note_low_fps_window(now_us);
        let cliff_q = (0.8 * min_rtt).max(35.0);
        let cliff_silence = (2.2 * min_rtt + 45.0).max(self.silence_floor_ms(now_us));
        // Do not compound a silence cliff cut while an `on_tick` silence hold is active.
        let silence_tripped = silence_ms > cliff_silence && now_us >= self.hold_until_us;

        if q_inst > cliff_q || silence_tripped {
            self.in_startup = false;
            self.clean_ticks = 0;
            self.last_queue_cut_us = Some(now_us);
            self.stress_until_us = now_us.saturating_add(1_500_000);
            let eff_q = q_inst.max(silence_ms - min_rtt).max(35.0);
            let severe = q_inst > cliff_q * 1.4 || silence_tripped;
            let ratio = if min_rtt < LAN_RTT_THRESHOLD_MS {
                // On LAN links (`min_rtt < 12 ms`), avoid collapsing bitrate by 88% during a
                // transient 100-180 ms Wi-Fi background scan pause.
                if severe {
                    (min_rtt / (min_rtt + eff_q * 1.6)).clamp(0.35, 0.55)
                } else {
                    (min_rtt / (min_rtt + eff_q)).clamp(0.45, 0.65)
                }
            } else if severe {
                (min_rtt / (min_rtt + eff_q * 1.6)).clamp(0.12, 0.35)
            } else {
                (min_rtt / (min_rtt + eff_q)).clamp(0.18, 0.48)
            };
            self.current_mbps = (self.current_mbps * ratio).max(self.min_mbps);
            self.note_low_fps_window(now_us);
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
        self.note_low_fps_window(now_us);

        if !batch.is_empty() {
            let batch_min = batch.iter().copied().fold(f64::INFINITY, f64::min);
            let batch_max = batch.iter().copied().fold(0.0f64, f64::max);
            if self.min_rtt_provisional {
                self.min_rtt_window.clear();
                self.min_rtt_provisional = false;
                self.ema_rtt_ms = batch_min;
                self.ema_queue_ms = 0.0;
            }
            if self.ema_rtt_reset_on_next_batch {
                self.ema_rtt_ms = batch_min;
                self.ema_rtt_reset_on_next_batch = false;
                if let Some(old_rtt) = self.prev_path_rtt_ms.take()
                    && batch_min < old_rtt * 0.6
                {
                    self.in_startup = true;
                }
            } else {
                // Smooth the batch floor so an isolated jitter spike does not turn on WAN FEC.
                self.ema_rtt_ms = if self.ema_rtt_ms == 0.0 {
                    batch_min
                } else {
                    0.85 * self.ema_rtt_ms + 0.15 * batch_min
                };
            }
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
            let excess_q = self.excess_queue_ms();
            if self.ema_jitter_ms > 8.0 {
                self.jitter_until_us = self.jitter_until_us.max(now_us.saturating_add(400_000));
            }

            let queue_cut_ms = (22.0 + 0.25 * self.ema_jitter_ms).min(40.0);
            let ce_queue_ms = (15.0 + 0.25 * self.ema_jitter_ms).min(28.0);
            // On LAN (`min_rtt < 12 ms`), widen recovery tolerance only for low-rate
            // congestion-free recovery so normal 7->16.5 ms Wi-Fi jitter does not endlessly reset
            // `clean_ticks = 0`, without accelerating high-rate streams with standing queues.
            let recovery_ms =
                if min_rtt < LAN_RTT_THRESHOLD_MS && self.current_mbps < 4.0 && delta_ce == 0 {
                    (10.0 + 0.3 * self.ema_jitter_ms).clamp(10.0, 18.0)
                } else {
                    (8.0 + 0.2 * self.ema_jitter_ms).min(15.0)
                };

            if q > recovery_ms {
                self.elevated_queue_ticks = self.elevated_queue_ticks.saturating_add(1);
            } else {
                self.elevated_queue_ticks = 0;
            }
            let queue_confirmed = delta_ce > 0 || self.elevated_queue_ticks >= 2;

            // Do not cut on the tail of the EMA once the batch floor has recovered, and defer
            // zero-loss batch queue cuts until elevated queue persists across multiple ticks.
            if q > recovery_ms
                && queue_confirmed
                && (excess_q > queue_cut_ms || (delta_ce > 0 && excess_q > ce_queue_ms))
                && !self.queue_cut_pending(now_us, min_rtt)
            {
                self.last_queue_cut_us = Some(now_us);
                self.in_startup = false;
                self.clean_ticks = 0;
                self.stress_until_us = now_us.saturating_add(1_200_000);
                let beta = if excess_q > 40.0 { 0.50 } else { 0.78 };
                self.current_mbps = (self.current_mbps * beta).max(self.min_mbps);
                self.hold_until_us = self
                    .hold_until_us
                    .max(now_us.saturating_add(Self::queue_cut_delay_us(min_rtt)));
            } else if now_us >= self.hold_until_us && excess_q < recovery_ms {
                self.clean_ticks = self.clean_ticks.saturating_add(1);
                // On heavily jittery cellular links (`ema_jitter_ms > 20 ms`), stay in gentle
                // additive probing rather than multiplicative jumps so a narrow ~1.2 Mbps
                // bottleneck stays below wire saturation without sawtooth tail-drop bursts.
                // Once jitter clears, allow multiplicative recovery to rebound <= 5 s.
                let fast_recovery_ticks = if min_rtt > 150.0 { 10 } else { 6 };
                // Probes are spaced 100 ms apart. Scale the step down when two
                // round trips no longer fit, retaining at least 10% recovery.
                let gain = 1.0 + 0.25 * (50.0 / self.ema_rtt_ms).clamp(0.4, 1.0);
                if self.in_startup {
                    if self.clean_ticks.is_multiple_of(2) {
                        self.current_mbps = (self.current_mbps * gain).min(self.max_mbps);
                    }
                } else if self.ema_jitter_ms > 20.0 {
                    if self.clean_ticks >= 4 && self.clean_ticks.is_multiple_of(4) {
                        let step = (0.08 * self.current_mbps).clamp(0.08, 0.5);
                        self.current_mbps = (self.current_mbps + step).min(self.max_mbps);
                    }
                } else if self.clean_ticks >= fast_recovery_ticks {
                    // Rapid multiplicative recovery after >= 300-500 ms below recovery threshold
                    // so transient congestion rebounds to 15-35 Mbps <= 5 s.
                    if (self.clean_ticks - fast_recovery_ticks).is_multiple_of(2) {
                        self.current_mbps = (self.current_mbps * gain).min(self.max_mbps);
                    }
                } else if self.clean_ticks == 3 {
                    let step = (0.12 * self.current_mbps).clamp(0.15, 1.5);
                    self.current_mbps = (self.current_mbps + step).min(self.max_mbps);
                }
            } else if excess_q >= recovery_ms {
                self.clean_ticks = 0;
            }
        } else {
            self.elevated_queue_ticks = 0;
            let min_rtt = self.min_rtt();
            let grace_ms = if min_rtt.is_finite() {
                (2.2 * min_rtt + 45.0).max(self.silence_floor_ms(now_us))
            } else {
                160.0f64.max(self.silence_floor_ms(now_us))
            };
            let in_hold = now_us < self.hold_until_us || self.queue_cut_pending(now_us, min_rtt);
            if !in_hold && silence_ms > grace_ms {
                self.in_startup = false;
                self.clean_ticks = 0;
                self.stress_until_us = now_us.saturating_add(1_500_000);
                self.current_mbps = (self.current_mbps * 0.50).max(self.min_mbps);
                self.note_low_fps_window(now_us);
                let hold_us = if min_rtt.is_finite() {
                    ((2.0 * min_rtt).clamp(200.0, 450.0) * 1_000.0) as u64
                } else {
                    250_000
                };
                self.hold_until_us = now_us.saturating_add(hold_us);
            }
        }

        self.current_mbps
    }

    pub fn select_fps(&self, target_fps: u32, encode_ms: f64) -> u32 {
        let abr_fps = if self.current_mbps >= 10.0 {
            120
        } else if self.current_mbps >= 4.0 {
            60
        } else if self.current_mbps >= 1.2 {
            30
        } else {
            20
        };
        let thermal_cap = if encode_ms > 12.5 { 60 } else { 120 };
        abr_fps.min(target_fps).min(thermal_cap)
    }

    /// Nominal parity percentage scaled by observed frame-loss / FEC-recovery pressure,
    /// radio jitter, congestion stress, and RTT:
    /// - Heavy loss (`>= 1.5%` sustained): `25%` (`fec_group_size = 4`)
    /// - Moderate loss (`>= 0.2%`) or high jitter (`> 12 ms`): `12%` (`fec_group_size = 8`)
    /// - Clean WAN (`ema_rtt_ms >= 20 ms`) or mild stress/jitter: `6%` (`fec_group_size = 16`)
    /// - Clean LAN (`ema_rtt_ms < 20 ms`, no loss/jitter/stress): `0%`
    pub fn select_fec_pct(&self, now_us: u64) -> u8 {
        if self.ema_loss_rate >= 0.015 {
            25
        } else if self.ema_loss_rate >= 0.002
            || self.ema_jitter_ms > 12.0
            || (self.is_stressed(now_us) && self.ema_jitter_ms > 6.0)
        {
            12
        } else if self.is_stressed(now_us)
            || self.is_jittery(now_us)
            || self.ema_jitter_ms > 6.0
            || self.ema_rtt_ms >= 20.0
        {
            6
        } else {
            0
        }
    }

    /// Convert causal `select_fec_pct` into a `SliceConfig::fec_group_size` (`0` = disabled,
    /// `4` = 25%, `8` = 12.5%, `16` = 6.25%).
    pub fn select_fec_group_size(&self, now_us: u64) -> usize {
        match self.select_fec_pct(now_us) {
            0 => 0,
            1..=7 => 16,
            8..=19 => 8,
            _ => 4,
        }
    }
}

/// Output produced by [`LiveVideoAbr`] for the encoder owner thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveAbrAction {
    /// Latest target encoder bitrate in kbps (emitted when target changed by >= 5% or >= 250 kbps).
    pub set_bitrate_kbps: Option<u32>,
    /// True when the encoder must immediately emit a fresh IDR keyframe (bypasses idle gate).
    pub force_keyframe: bool,
    /// Suggested proactive XOR FEC group size (`0` = off, `8` = 12.5%, `16` = 6.25%).
    pub fec_group_size: usize,
    /// Optional drain pause duration in ms after a severe cliff cut.
    pub drain_pause_ms: Option<u64>,
}

/// Idle-to-active resume grace window (250 ms) protecting the first Wi-Fi / RRC wake frames
/// from tripping a severe ABR cliff cut.
const IDLE_RESUME_GRACE_US: u64 = 250_000;
/// Consecutive elevated RTT/silence samples required before `LiveVideoAbr` applies a severe
/// zero-loss cliff cut (filters isolated single-sample beacon/jitter spikes).
const CLIFF_CONFIRM_SAMPLES: u32 = 2;
/// Minimum receive-time separation (12 ms) required between the first and second elevated
/// zero-loss ACKs so back-to-back ACKs flushed from the same Wi-Fi micro-pause cannot
/// self-confirm `CLIFF_CONFIRM_SAMPLES`.
const MIN_CLIFF_CONFIRM_SPACING_US: u64 = 12_000;
/// Maximum age (350 ms) of a pending RTT or silence confirmation sample before it expires
/// and a subsequent elevated observation must start a fresh confirmation.
const CLIFF_CONFIRM_EXPIRY_US: u64 = 350_000;
/// Silence threshold (ms) for `LiveVideoAbr` zero-loss fast cliff detection: sits just above
/// one 102.4 ms 802.11 DTIM beacon sleep interval (matching `VirtualAbrV4::on_tick`'s 120 ms
/// silence grace) so periodic 100 ms Wi-Fi power-save holds don't false-trigger a blackout cut.
const DTIM_SILENCE_FLOOR_MS: f64 = 120.0;
/// Silence floor (ms) when `current_mbps < 1.8` (20 fps, 50 ms frame spacing, including
/// `AdaptiveFps`'s 1_500 kbps promotion hysteresis and `resolve_active_fps`'s 1_800 kbps
/// threshold): exceeds 3 frame periods and sits strictly above `is_paced_capture_idle`'s 125 ms.
const LOW_FPS_SILENCE_FLOOR_MS: f64 = 165.0;
/// RTT threshold (ms) below which a link is classified as LAN for Wi-Fi scan protection.
const LAN_RTT_THRESHOLD_MS: f64 = 12.0;
/// Window (250 ms) after a zero-loss cut during which a return to `min_rtt + 15 ms` triggers
/// fast false-alarm bitrate recovery.
const FALSE_ALARM_RECOVERY_WINDOW_US: u64 = 250_000;
/// Extended recovery window (350 ms) for brief LAN Wi-Fi scans with 1-2 dropped frames.
const LAN_FALSE_ALARM_RECOVERY_WINDOW_US: u64 = 350_000;
/// Margin above `min_rtt` considered "recovered to baseline" for fast false-alarm recovery.
const FALSE_ALARM_RTT_MARGIN_MS: f64 = 15.0;
/// Fraction of pre-cut bitrate restored upon fast false-alarm recovery.
const FALSE_ALARM_RESTORE_RATIO: f64 = 0.80;

/// Longest silence (1 s) still read as a radio that left its channel. A longer one is an outage.
const ABSENCE_MAX_US: u64 = 1_000_000;
/// How long (300 ms) after feedback resumes the round trip may take to return to its baseline. A
/// link that is still slow by then was congested, not absent.
const ABSENCE_SETTLE_US: u64 = 300_000;
/// A queue-driven cut this soon (1 s) after an absence restored the rate means it was too high.
const ABSENCE_PROBATION_US: u64 = 1_000_000;
/// How long (10 s) absences are read as congestion after one was restored wrongly.
const ABSENCE_DISTRUST_US: u64 = 10_000_000;

/// A LAN that went from an empty queue to complete silence. A congested link slows down before it
/// goes quiet; a radio scanning other channels is simply gone, and comes back as it was. What was
/// lost meanwhile says nothing about how much the link carries.
#[derive(Clone, Copy, Debug)]
struct RadioAbsence {
    pre_mbps: f64,
    last_heard_us: u64,
    resumed_us: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
struct FalseAlarmRecovery {
    pre_cut_mbps: f64,
    cut_at_us: u64,
    drops_in_window: u32,
}

/// Live sender-side ABR + IDR recovery coordinator wrapping [`VirtualAbrV4`].
///
/// Consumes receiver `VideoAck` feedback with strict `ack_seq` anti-replay, single-use
/// `echo_probe_us` RTT extraction (rejecting cross-clock/stale `hold >= raw`), idle-to-active
/// silence reset + 250 ms resume grace window, 2-sample DTIM cliff confirmation with fast
/// false-alarm recovery, latest-value bitrate coalescing, and earliest-recovery-ID IDR latching.
#[derive(Clone, Debug)]
pub struct LiveVideoAbr {
    inner: VirtualAbrV4,
    stream_gen: u32,
    last_ack_seq: Option<u32>,
    max_echo_probe_us: u64,
    last_valid_rtt_us: Option<u64>,
    last_applied_kbps: u32,
    last_media_progress_us: u64,
    last_tick_us: u64,
    was_idle: bool,
    resume_grace_until_us: u64,
    rtt_confirm_count: u32,
    /// `(echo_probe_us, rx_us)` of the previous elevated zero-loss ACK in the current spike.
    rtt_elevated_anchor: Option<(u64, u64)>,
    silence_confirm_count: u32,
    /// Receive timestamp (`now_us`) of the previous silence poll exceeding `cliff_silence`.
    silence_confirm_at_us: Option<u64>,
    prev_decoded_frame: Option<u32>,
    prev_fec_recovered: u32,
    prev_ack_ce: u64,
    prev_tick_ce: u64,
    saw_loss_since_tick: bool,
    pending_false_alarm: Option<FalseAlarmRecovery>,
    rtt_batch: Vec<f64>,
    prev_dropped: u32,
    keyframe_latched: bool,
    /// Earliest outstanding recovery IDR frame ID for the current loss episode.
    pending_recovery_frame_id: Option<u32>,
    last_idr_sent_us: u64,
    congestion_events: u64,
    lan_window_drops: u32,
    lan_window_start_us: u64,
    absence: Option<RadioAbsence>,
    /// When an absence last restored the rate, while that is still on probation.
    absence_restored_us: Option<u64>,
    absence_distrusted_until_us: u64,
    /// Monotonic timestamps of sent frames still awaiting acknowledgement (`echo_probe_us >= ts`).
    /// Prevents quiet inter-repaint desktop gaps (e.g. 80–99 ms at 12–19 fps) from inflating
    /// network `silence_ms` when no frame was actually in flight.
    unacked_sends: VecDeque<u64>,
    /// Number of `note_frame_sent` calls observed; once `>= 2`, callers are tracking per-frame
    /// sends and `silence_ms` is measured from the oldest unacknowledged frame in `unacked_sends`.
    send_events_seen: u32,
}

impl LiveVideoAbr {
    pub fn new(stream_gen: u32, initial_kbps: u32, min_kbps: u32, max_kbps: u32) -> Self {
        let lo = min_kbps.max(750);
        let hi = max_kbps.max(lo);
        let clamped_init = initial_kbps.clamp(lo, hi);
        let min_mbps = (lo as f64) / 1_000.0;
        let max_mbps = (hi as f64) / 1_000.0;
        let mut inner = VirtualAbrV4::new(min_mbps, max_mbps);
        inner.current_mbps = (clamped_init as f64) / 1_000.0;
        Self {
            inner,
            stream_gen,
            last_ack_seq: None,
            max_echo_probe_us: 0,
            last_valid_rtt_us: None,
            last_applied_kbps: clamped_init,
            last_media_progress_us: 0,
            last_tick_us: 0,
            was_idle: false,
            resume_grace_until_us: 0,
            rtt_confirm_count: 0,
            rtt_elevated_anchor: None,
            silence_confirm_count: 0,
            silence_confirm_at_us: None,
            absence: None,
            absence_restored_us: None,
            absence_distrusted_until_us: 0,
            prev_decoded_frame: None,
            prev_fec_recovered: 0,
            prev_ack_ce: 0,
            prev_tick_ce: 0,
            saw_loss_since_tick: false,
            pending_false_alarm: None,
            rtt_batch: Vec::with_capacity(16),
            prev_dropped: 0,
            keyframe_latched: false,
            pending_recovery_frame_id: None,
            last_idr_sent_us: 0,
            congestion_events: 0,
            lan_window_drops: 0,
            lan_window_start_us: 0,
            unacked_sends: VecDeque::with_capacity(64),
            send_events_seen: 0,
        }
    }

    /// Protect the first frame using the media handshake, without starting the
    /// media silence timer or replacing an RTT already supplied by feedback.
    /// Marks `min_rtt_window` provisional so the first real `VACK` RTT replaces it cleanly.
    pub fn seed_initial_rtt_ms(&mut self, rtt_ms: f64, now_us: u64) {
        if self.last_valid_rtt_us.is_none() && rtt_ms.is_finite() && rtt_ms > 0.0 {
            self.inner.min_rtt_window.clear();
            self.inner.min_rtt_window.push_back((now_us, rtt_ms));
            self.inner.min_rtt_provisional = true;
            self.inner.ema_rtt_ms = rtt_ms;
            self.last_valid_rtt_us = Some(now_us);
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

    /// `true` while the ABR is inside a congestion stress window (read-only, for bulk yield
    /// pressure and `AdaptiveFps` demotion).
    pub fn is_stressed(&self, now_us: u64) -> bool {
        self.inner.is_stressed(now_us)
    }

    /// `true` while radio jitter is elevated (`ema_jitter_ms > 8 ms`) for FEC boosting.
    pub fn is_jittery(&self, now_us: u64) -> bool {
        self.inner.is_jittery(now_us)
    }

    /// Smoothed queueing-delay estimate in milliseconds (read-only, for bulk yield pressure).
    pub fn ema_queue_ms(&self) -> f64 {
        self.inner.ema_queue_ms()
    }

    pub fn ema_rtt_ms(&self) -> f64 {
        self.inner.ema_rtt_ms()
    }

    pub fn ema_jitter_ms(&self) -> f64 {
        self.inner.ema_jitter_ms()
    }

    pub fn ema_loss_rate(&self) -> f64 {
        self.inner.ema_loss_rate()
    }

    pub fn select_fec_pct(&self, now_us: u64) -> u8 {
        self.inner.select_fec_pct(now_us)
    }

    /// Jitter-adjusted excess queueing-delay estimate in milliseconds.
    pub fn excess_queue_ms(&self) -> f64 {
        self.inner.excess_queue_ms()
    }

    /// Dynamic IDR retry cooldown scaled to `(srtt + 30 ms).clamp(60 ms, 180 ms)`
    /// (falling back to `150 ms` when RTT is unknown).
    pub fn idr_retry_cooldown_us(&self) -> u64 {
        let srtt_ms = if self.inner.ema_rtt_ms > 0.0 && self.inner.ema_rtt_ms.is_finite() {
            self.inner.ema_rtt_ms
        } else {
            let min_rtt = self.inner.min_rtt();
            if min_rtt.is_finite() && min_rtt > 0.0 {
                min_rtt
            } else {
                return 150_000;
            }
        };
        ((srtt_ms + 30.0).clamp(60.0, 180.0) * 1_000.0).round() as u64
    }

    /// Explicit network path switch: re-anchor `min_rtt` on the new path (see
    /// [`VirtualAbrV4::on_path_switch`]), drop old-path RTT samples and cliff/false-alarm
    /// state, and open a 250 ms grace window against transient rebind jitter. Keeps the
    /// current bitrate, keyframe latch, and anti-replay state.
    pub fn on_path_switch(&mut self, now_us: u64, new_baseline_rtt_ms: Option<f64>) {
        // The generation gate also supplies the initial path through this API.
        // Before media starts there is no old path or rebind grace to apply.
        if let Some(rtt_ms) = new_baseline_rtt_ms
            && self.last_tick_us == 0
            && self.last_media_progress_us == 0
            && self.last_ack_seq.is_none()
            && self.last_valid_rtt_us.is_none()
        {
            self.seed_initial_rtt_ms(rtt_ms, now_us);
            return;
        }
        self.absence = None;
        self.absence_restored_us = None;
        self.absence_distrusted_until_us = 0;
        self.inner.on_path_switch(now_us, new_baseline_rtt_ms);
        self.last_valid_rtt_us = None;
        self.rtt_batch.clear();
        self.rtt_confirm_count = 0;
        self.rtt_elevated_anchor = None;
        self.silence_confirm_count = 0;
        self.silence_confirm_at_us = None;
        self.pending_false_alarm = None;
        self.saw_loss_since_tick = false;
        self.lan_window_drops = 0;
        self.lan_window_start_us = 0;
        self.unacked_sends.clear();
        self.last_media_progress_us = now_us;
        self.resume_grace_until_us = now_us.saturating_add(IDLE_RESUME_GRACE_US);
    }

    /// Record a QUIC congestion event counter snapshot (distinct from reassembly drops).
    pub fn set_quic_congestion_events(&mut self, ce: u64) {
        self.congestion_events = ce;
    }

    /// True from the silence that began a radio absence until the link is back at its baseline.
    pub fn is_radio_absent(&self) -> bool {
        self.absence.is_some()
    }

    /// Note that confirmed silence is about to cut the rate from `pre_mbps`.
    fn note_silence_cut(&mut self, now_us: u64, pre_mbps: f64, queue_ms: f64) {
        let min_rtt = self.inner.min_rtt();
        if self.absence.is_none()
            && min_rtt.is_finite()
            && min_rtt < LAN_RTT_THRESHOLD_MS
            && queue_ms <= FALSE_ALARM_RTT_MARGIN_MS
            && now_us >= self.absence_distrusted_until_us
        {
            let last_heard_us = if self.send_events_seen >= 2 {
                self.unacked_sends
                    .front()
                    .copied()
                    .unwrap_or(self.last_media_progress_us)
            } else {
                self.last_media_progress_us
            };
            self.absence = Some(RadioAbsence {
                pre_mbps,
                last_heard_us,
                resumed_us: None,
            });
        }
    }

    /// End an absence that lasted too long, or whose link came back slow.
    fn expire_absence(&mut self, now_us: u64) {
        let over = self.absence.is_some_and(|a| match a.resumed_us {
            Some(resumed) => now_us.saturating_sub(resumed) > ABSENCE_SETTLE_US,
            None => now_us.saturating_sub(a.last_heard_us) > ABSENCE_MAX_US,
        });
        if over {
            self.absence = None;
        }
    }

    /// Return to the rate from before the absence: the link is back at its baseline.
    fn restore_after_absence(&mut self, now_us: u64, absence: RadioAbsence) {
        self.absence = None;
        self.absence_restored_us = Some(now_us);
        self.pending_false_alarm = None;
        self.inner.current_mbps = self
            .inner
            .current_mbps
            .max(absence.pre_mbps)
            .min(self.inner.max_mbps);
        self.inner.hold_until_us = now_us;
        self.inner.stress_until_us = now_us;
        self.inner.low_fps_floor_until_us = now_us;
        self.inner.last_queue_cut_us = None;
        self.inner.ema_queue_ms = 0.0;
        self.inner.clean_ticks = 0;
        self.rtt_confirm_count = 0;
        self.rtt_elevated_anchor = None;
        self.rtt_batch.clear();
        self.saw_loss_since_tick = false;
        self.lan_window_drops = 0;
        self.lan_window_start_us = 0;
        self.unacked_sends.clear();
    }

    /// A queue cut soon after a restored rate shows the link could not carry it after all.
    fn judge_restored_rate(&mut self, now_us: u64) {
        if self
            .absence_restored_us
            .take()
            .is_some_and(|at| now_us.saturating_sub(at) <= ABSENCE_PROBATION_US)
        {
            self.absence_distrusted_until_us = now_us.saturating_add(ABSENCE_DISTRUST_US);
        }
    }

    fn false_alarm_window_us(&self) -> u64 {
        let min_rtt = self.inner.min_rtt();
        if min_rtt.is_finite() && min_rtt < LAN_RTT_THRESHOLD_MS {
            LAN_FALSE_ALARM_RECOVERY_WINDOW_US
        } else {
            FALSE_ALARM_RECOVERY_WINDOW_US
        }
    }

    /// Record a transmitted frame at `now_us`. Anchors the initial silence timer on frame #1 and
    /// tracks unacknowledged in-flight frames so quiet inter-repaint desktop gaps do not trigger
    /// false network silence cuts.
    pub fn note_frame_sent(&mut self, now_us: u64) {
        self.send_events_seen = self.send_events_seen.saturating_add(1);
        if self.last_media_progress_us == 0 {
            self.last_media_progress_us = now_us;
        }
        if self.unacked_sends.len() == 64 {
            self.unacked_sends.pop_front();
        }
        self.unacked_sends.push_back(now_us);
    }

    fn acknowledge_sends_through(&mut self, echo_probe_us: u64) {
        while self
            .unacked_sends
            .front()
            .is_some_and(|&sent_us| sent_us <= echo_probe_us)
        {
            self.unacked_sends.pop_front();
        }
    }

    /// Ingest a receiver `VideoAck` arriving at monotonic timestamp `now_us`.
    ///
    /// Rejects mismatched `stream_gen` and stale/duplicate `ack_seq` (RFC 1982), accepts each
    /// `echo_probe_us` at most once (preventing media-blackout phantom RTTs), and rejects any
    /// sample where `receiver_hold_us >= raw_rtt_us`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_video_ack(
        &mut self,
        now_us: u64,
        stream_gen: u32,
        ack_seq: u32,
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
        if let Some(prev_seq) = self.last_ack_seq
            && !serial_gt(ack_seq, prev_seq)
        {
            // Ignore reordered or duplicate ACK datagram.
            return None;
        }
        self.last_ack_seq = Some(ack_seq);

        // Expire any stale false-alarm recovery window before evaluating this ACK.
        let fa_window_us = self.false_alarm_window_us();
        if let Some(fa) = self.pending_false_alarm
            && now_us.saturating_sub(fa.cut_at_us) > fa_window_us
        {
            self.pending_false_alarm = None;
        }

        let delta_drop = frames_dropped.saturating_sub(self.prev_dropped);
        self.prev_dropped = frames_dropped;
        let delta_fec = frames_fec_recovered.saturating_sub(self.prev_fec_recovered);
        self.prev_fec_recovered = frames_fec_recovered;
        let delta_ce = self.congestion_events.saturating_sub(self.prev_ack_ce);
        self.prev_ack_ce = self.congestion_events;

        let delta_decoded = match self.prev_decoded_frame {
            Some(prev) if serial_gt(last_decoded_frame, prev) => {
                last_decoded_frame.wrapping_sub(prev)
            }
            Some(_) => 0,
            None => u32::from(last_decoded_frame > 0),
        };
        if self
            .prev_decoded_frame
            .is_none_or(|prev| serial_gt(last_decoded_frame, prev))
        {
            self.prev_decoded_frame = Some(last_decoded_frame);
        }
        let delta_loss_or_fec = delta_drop.saturating_add(delta_fec);
        self.expire_absence(now_us);
        if let Some(absence) = &mut self.absence
            && echo_probe_us > self.max_echo_probe_us
        {
            absence.resumed_us.get_or_insert(now_us);
            let absence = *absence;
            // Everything up to the first frame that crossed in its usual time was sent into the
            // absence, so its losses and delays are the absence's.
            self.max_echo_probe_us = echo_probe_us;
            self.last_media_progress_us = now_us;
            self.acknowledge_sends_through(echo_probe_us);
            self.silence_confirm_count = 0;
            self.silence_confirm_at_us = None;
            if needs_keyframe || delta_drop > 0 {
                self.keyframe_latched = true;
            }
            if let Some(rec_id) = self.pending_recovery_frame_id
                && serial_ge(last_decoded_frame, rec_id)
                && !needs_keyframe
            {
                self.keyframe_latched = false;
                self.pending_recovery_frame_id = None;
            }
            let rtt_ms = now_us
                .saturating_sub(echo_probe_us)
                .saturating_sub(u64::from(receiver_hold_us)) as f64
                / 1_000.0;
            if rtt_ms <= self.inner.min_rtt() + FALSE_ALARM_RTT_MARGIN_MS {
                self.last_valid_rtt_us = Some(now_us);
                self.restore_after_absence(now_us, absence);
            }
            return None;
        }
        if delta_decoded > 0 || delta_loss_or_fec > 0 {
            let frames_total = delta_decoded.saturating_add(delta_drop).max(1);
            self.inner
                .observe_frame_loss(frames_total, delta_loss_or_fec);
        }

        // Never treat FEC-repaired loss (`delta_fec > 0 && delta_drop == 0`) or an isolated
        // `delta_ce == 1` as `genuine_loss` bypassing cliff confirmation, resume grace, or
        // fast false-alarm recovery. On LAN (`min_rtt < 12 ms`), allow at most 2 cumulative
        // dropped frames across the 350 ms recovery window so a brief Wi-Fi background scan
        // keeps fast recovery armed while sustained 1-drop-per-ACK congestion cancels it.
        let min_rtt_before = self.inner.min_rtt();
        let is_lan = min_rtt_before.is_finite() && min_rtt_before < LAN_RTT_THRESHOLD_MS;
        let ce_loss = delta_ce >= 2 && self.inner.excess_queue_ms() > 15.0;
        let genuine_loss = delta_drop > 0 || ce_loss;
        if self.lan_window_drops > 0
            && now_us.saturating_sub(self.lan_window_start_us) > LAN_FALSE_ALARM_RECOVERY_WINDOW_US
        {
            self.lan_window_drops = 0;
            self.lan_window_start_us = 0;
        }
        if is_lan && delta_drop > 0 {
            if self.lan_window_drops == 0 {
                self.lan_window_start_us = now_us;
            }
            self.lan_window_drops = self.lan_window_drops.saturating_add(delta_drop);
        } else if !is_lan {
            self.lan_window_drops = 0;
            self.lan_window_start_us = 0;
        }
        let lan_brief_drop = if let Some(fa) = &mut self.pending_false_alarm {
            // Anchor the 2-drop cumulative budget directly to the active recovery
            // window so an earlier pre-cliff drop timestamp can never expire and
            // refill the budget mid-recovery.
            if is_lan && delta_drop > 0 && !ce_loss {
                fa.drops_in_window = fa.drops_in_window.saturating_add(delta_drop);
                fa.drops_in_window <= 2
            } else {
                false
            }
        } else {
            is_lan && delta_drop > 0 && !ce_loss && self.lan_window_drops <= 2
        };
        if genuine_loss {
            self.saw_loss_since_tick = true;
            if !lan_brief_drop {
                self.pending_false_alarm = None;
            }
        }

        // Extract RTT ONLY when the receiver echoed a strictly newer sender probe timestamp
        // (monotonic watermark) and `receiver_hold_us < raw_us` (never clamp to 0.0 ms!).
        let fresh_probe = echo_probe_us > self.max_echo_probe_us;
        let latest_rtt_ms = if fresh_probe && now_us > echo_probe_us {
            self.max_echo_probe_us = echo_probe_us;
            self.last_media_progress_us = now_us;
            self.acknowledge_sends_through(echo_probe_us);
            self.silence_confirm_count = 0;
            self.silence_confirm_at_us = None;
            let raw_us = now_us - echo_probe_us;
            let hold_us = u64::from(receiver_hold_us);
            if hold_us < raw_us {
                let net_us = raw_us - hold_us;
                Some((net_us as f64) / 1_000.0)
            } else {
                None
            }
        } else {
            None
        };

        let pre_ack_mbps = self.inner.current_mbps;
        if needs_keyframe || delta_drop > 0 {
            self.keyframe_latched = true;
            if delta_drop > 0 {
                self.inner.current_mbps = (self.inner.current_mbps * 0.85).max(self.inner.min_mbps);
                self.inner.on_genuine_drop(now_us);
            }
        }

        // Clear recovery latch ONLY once a fresh ACK confirms decoding at or past the earliest
        // outstanding recovery IDR frame AND no longer reports `needs_keyframe`.
        if let Some(rec_id) = self.pending_recovery_frame_id
            && serial_ge(last_decoded_frame, rec_id)
            && !needs_keyframe
        {
            self.keyframe_latched = false;
            self.pending_recovery_frame_id = None;
        }

        let rtt_ms = latest_rtt_ms?;
        self.last_valid_rtt_us = Some(now_us);
        // Replace any provisional handshake RTT seed on the first real VACK RTT so an
        // optimistic handshake RTT never poisons `min_rtt_window` for 10 s.
        if self.inner.min_rtt_provisional {
            self.inner.min_rtt_window.clear();
            self.inner.min_rtt_window.push_back((now_us, rtt_ms));
            self.inner.min_rtt_provisional = false;
            self.inner.ema_rtt_ms = rtt_ms;
            self.inner.ema_queue_ms = 0.0;
        }
        let min_rtt = self.inner.min_rtt();
        let in_resume_grace = now_us < self.resume_grace_until_us;

        // Fast false-alarm recovery: if a recent cliff/silence cut was triggered by an isolated
        // DTIM beacon hold or brief LAN Wi-Fi scan (1-2 dropped frames) and RTT snaps back
        // within `min_rtt + 15 ms` with zero drops and no keyframe request, restore 80% of
        // pre-cut bitrate and clear post-cut hold/queue state.
        if let Some(fa) = self.pending_false_alarm
            && !genuine_loss
            && !needs_keyframe
            && min_rtt.is_finite()
            && rtt_ms <= min_rtt + FALSE_ALARM_RTT_MARGIN_MS
        {
            let restored = (fa.pre_cut_mbps * FALSE_ALARM_RESTORE_RATIO)
                .clamp(self.inner.min_mbps, self.inner.max_mbps);
            if restored > self.inner.current_mbps {
                self.inner.current_mbps = restored;
            }
            self.inner.hold_until_us = now_us;
            self.inner.ema_queue_ms = 0.0;
            self.inner.clean_ticks = 0;
            self.pending_false_alarm = None;
            self.rtt_confirm_count = 0;
            self.rtt_elevated_anchor = None;
            self.silence_confirm_count = 0;
            self.silence_confirm_at_us = None;
            self.lan_window_drops = 0;
            self.lan_window_start_us = 0;
        }

        if !min_rtt.is_finite() {
            self.rtt_batch.push(rtt_ms);
            return None;
        }
        let suppress_grace_spike =
            in_resume_grace && !genuine_loss && rtt_ms > min_rtt + FALSE_ALARM_RTT_MARGIN_MS;
        let q_inst = (rtt_ms - min_rtt - self.inner.ema_jitter_ms).max(0.0);
        let cliff_q = (0.8 * min_rtt).max(35.0);

        if q_inst > cliff_q {
            if in_resume_grace && !genuine_loss {
                return None;
            }
            if genuine_loss {
                self.rtt_confirm_count = self.rtt_confirm_count.saturating_add(1);
                self.rtt_elevated_anchor = Some((echo_probe_us, now_us));
            } else {
                match self.rtt_elevated_anchor {
                    Some((prev_probe_us, prev_rx_us))
                        if now_us.saturating_sub(prev_rx_us) <= CLIFF_CONFIRM_EXPIRY_US =>
                    {
                        let min_probe_sep_us = (min_rtt.clamp(1.0, 12.0) * 1_000.0) as u64;
                        let distinct = echo_probe_us > prev_probe_us
                            && echo_probe_us.saturating_sub(prev_probe_us) >= min_probe_sep_us
                            && now_us.saturating_sub(prev_rx_us) >= MIN_CLIFF_CONFIRM_SPACING_US;
                        if !distinct {
                            return None;
                        }
                        self.rtt_confirm_count = self.rtt_confirm_count.saturating_add(1);
                        self.rtt_elevated_anchor = Some((echo_probe_us, now_us));
                    }
                    _ => {
                        // Fresh first elevated sample (or prior anchor expired > 350 ms ago).
                        self.rtt_confirm_count = 1;
                        self.rtt_elevated_anchor = Some((echo_probe_us, now_us));
                    }
                }
            }
            if genuine_loss || self.rtt_confirm_count >= CLIFF_CONFIRM_SAMPLES {
                self.rtt_batch.push(rtt_ms);
                let pre_cut_mbps = self.inner.current_mbps;
                let drain = self.inner.check_fast_cliff(now_us, Some(rtt_ms), 0.0);
                if drain.is_some() {
                    self.judge_restored_rate(now_us);
                }
                if drain.is_some()
                    && (!genuine_loss || lan_brief_drop)
                    && self.inner.current_mbps < pre_ack_mbps
                {
                    let restore_base = if lan_brief_drop {
                        pre_ack_mbps
                    } else {
                        pre_cut_mbps
                    };
                    self.pending_false_alarm
                        .get_or_insert_with(|| FalseAlarmRecovery {
                            pre_cut_mbps: restore_base,
                            cut_at_us: now_us,
                            drops_in_window: if lan_brief_drop {
                                self.lan_window_drops.max(delta_drop)
                            } else {
                                0
                            },
                        });
                }
                return drain;
            }
            None
        } else {
            // Suppress wake-up RTT spike pollution during the idle-to-active resume grace window.
            if !suppress_grace_spike {
                self.rtt_batch.push(rtt_ms);
            }
            self.rtt_confirm_count = 0;
            self.rtt_elevated_anchor = None;
            None
        }
    }

    /// Record that the encoder just emitted a recovery IDR with `frame_id`.
    /// Preserves the *earliest* outstanding recovery ID for the current loss episode so
    /// periodic IDR retries never push the clear target past an already-in-flight recovery IDR.
    pub fn note_keyframe_sent(&mut self, now_us: u64, frame_id: u32) {
        self.last_idr_sent_us = now_us;
        if self.keyframe_latched {
            let _ = self.pending_recovery_frame_id.get_or_insert(frame_id);
        }
    }

    /// Run periodic ABR evaluation (`is_desktop_idle`: true when sender intentionally skipped
    /// sending frames at `0.0 Mbps`, preventing false silence cuts both during idle and on
    /// the idle -> active resume edge).
    pub fn poll_action(&mut self, now_us: u64, is_desktop_idle: bool) -> LiveAbrAction {
        if is_desktop_idle {
            self.was_idle = true;
            self.unacked_sends.clear();
            self.rtt_confirm_count = 0;
            self.rtt_elevated_anchor = None;
            self.silence_confirm_count = 0;
            self.silence_confirm_at_us = None;
        } else if self.was_idle {
            // Leaving intentional idle: reset active silence clock and open a 250 ms wake-up
            // grace window so Wi-Fi/RRC wake latency on the first frame does not trip a cliff cut.
            self.was_idle = false;
            self.last_media_progress_us = now_us;
            self.resume_grace_until_us = now_us.saturating_add(IDLE_RESUME_GRACE_US);
            self.rtt_confirm_count = 0;
            self.rtt_elevated_anchor = None;
            self.silence_confirm_count = 0;
            self.silence_confirm_at_us = None;
        }

        let fa_window_us = self.false_alarm_window_us();
        if let Some(fa) = self.pending_false_alarm
            && now_us.saturating_sub(fa.cut_at_us) > fa_window_us
        {
            self.pending_false_alarm = None;
        }
        let tick_delta_ce = self.congestion_events.saturating_sub(self.prev_tick_ce);
        let tick_ce_loss = tick_delta_ce >= 2 && self.inner.excess_queue_ms() > 15.0;
        if tick_ce_loss {
            self.saw_loss_since_tick = true;
            self.pending_false_alarm = None;
        }

        self.expire_absence(now_us);
        let in_resume_grace = now_us < self.resume_grace_until_us;
        let silence_ms = if is_desktop_idle || self.last_media_progress_us == 0 {
            0.0
        } else if self.send_events_seen >= 2 {
            // Once the caller tracks per-frame sends, measure how long the oldest unacknowledged
            // frame has actually waited in flight (0 ms when no frame is unacknowledged).
            self.unacked_sends.front().map_or(0.0, |&oldest_us| {
                now_us.saturating_sub(oldest_us) as f64 / 1_000.0
            })
        } else {
            now_us.saturating_sub(self.last_media_progress_us) as f64 / 1_000.0
        };

        // Do not fire silence cliff cuts before the first real `VACK` arrives.
        let drain_pause_ms =
            if !is_desktop_idle && self.last_media_progress_us > 0 && self.last_ack_seq.is_some() {
                let min_rtt = self.inner.min_rtt();
                let cliff_silence = if min_rtt.is_finite() {
                    let base = (2.2 * min_rtt + 45.0).max(self.inner.silence_floor_ms(now_us));
                    if self.keyframe_latched {
                        base + min_rtt
                    } else {
                        base
                    }
                } else {
                    160.0f64.max(self.inner.silence_floor_ms(now_us))
                };
                if silence_ms > cliff_silence {
                    if in_resume_grace && !self.saw_loss_since_tick {
                        None
                    } else {
                        match self.silence_confirm_at_us {
                            Some(prev_at_us)
                                if now_us.saturating_sub(prev_at_us) <= CLIFF_CONFIRM_EXPIRY_US =>
                            {
                                self.silence_confirm_count =
                                    self.silence_confirm_count.saturating_add(1);
                            }
                            _ => {
                                // Fresh first silence poll (or prior poll expired > 350 ms ago).
                                self.silence_confirm_count = 1;
                            }
                        }
                        self.silence_confirm_at_us = Some(now_us);
                        if self.saw_loss_since_tick
                            || self.silence_confirm_count >= CLIFF_CONFIRM_SAMPLES
                        {
                            let pre_cut_mbps = self.inner.current_mbps;
                            let queue_ms = self.inner.excess_queue_ms();
                            let drain = self.inner.check_fast_cliff(now_us, None, silence_ms);
                            if drain.is_some() {
                                self.note_silence_cut(now_us, pre_cut_mbps, queue_ms);
                            }
                            if drain.is_some()
                                && !self.saw_loss_since_tick
                                && self.inner.current_mbps < pre_cut_mbps
                            {
                                self.pending_false_alarm.get_or_insert(FalseAlarmRecovery {
                                    pre_cut_mbps,
                                    cut_at_us: now_us,
                                    drops_in_window: 0,
                                });
                            }
                            drain
                        } else {
                            None
                        }
                    }
                } else {
                    self.silence_confirm_count = 0;
                    self.silence_confirm_at_us = None;
                    None
                }
            } else {
                None
            };

        if self.last_tick_us == 0 || now_us.saturating_sub(self.last_tick_us) >= 50_000 {
            self.last_tick_us = now_us;
            let batch = std::mem::take(&mut self.rtt_batch);
            let had_loss = self.saw_loss_since_tick || tick_ce_loss;
            self.saw_loss_since_tick = false;
            self.prev_tick_ce = self.congestion_events;
            if (!is_desktop_idle && !(in_resume_grace && !had_loss && batch.is_empty()))
                || !batch.is_empty()
            {
                let pre_tick_mbps = self.inner.current_mbps;
                let min_rtt = self.inner.min_rtt();
                let silence_confirmed =
                    had_loss || self.silence_confirm_count >= CLIFF_CONFIRM_SAMPLES;
                let eff_silence = if self.last_ack_seq.is_none()
                    || (in_resume_grace && !had_loss)
                    || !silence_confirmed
                {
                    0.0
                } else if self.keyframe_latched && min_rtt.is_finite() {
                    (silence_ms - min_rtt).max(0.0)
                } else {
                    silence_ms
                };
                self.inner
                    .on_tick(now_us, &batch, eff_silence, self.congestion_events);
                if !had_loss && self.inner.current_mbps < pre_tick_mbps {
                    self.pending_false_alarm.get_or_insert(FalseAlarmRecovery {
                        pre_cut_mbps: pre_tick_mbps,
                        cut_at_us: now_us,
                        drops_in_window: 0,
                    });
                }
            }
        }

        let target_kbps = self.current_kbps();
        let diff = target_kbps.abs_diff(self.last_applied_kbps);
        // Emit whenever target moved by >= 5% OR >= 250 kbps (use `.min(250)` so low bitrates
        // like 2_000 kbps still react to 100 kbps cuts cleanly).
        let threshold = (self.last_applied_kbps / 20).clamp(50, 250);
        let set_bitrate_kbps = if diff >= threshold {
            self.last_applied_kbps = target_kbps;
            Some(target_kbps)
        } else {
            None
        };

        let force_keyframe = self.keyframe_latched
            && (self.last_idr_sent_us == 0
                || now_us.saturating_sub(self.last_idr_sent_us) >= self.idr_retry_cooldown_us());

        LiveAbrAction {
            set_bitrate_kbps,
            force_keyframe,
            // Never strip WAN FEC from a forced recovery keyframe even when the desktop was
            // briefly idle right before the IDR fires; idle keepalives still disable FEC.
            fec_group_size: if is_desktop_idle && !force_keyframe {
                0
            } else {
                self.inner.select_fec_group_size(now_us)
            },
            drain_pause_ms,
        }
    }

    /// Return the active non-idle FEC group size for keyframes forced outside `poll_action`
    /// (e.g. initial frame #1, codec heal, or explicit stress/manual keyframes).
    #[inline]
    #[must_use]
    pub fn select_fec_group_size(&self, now_us: u64) -> usize {
        self.inner.select_fec_group_size(now_us)
    }
}

/// Per-encoder ceiling. This never requests frames or changes the bitrate controller.
/// Sample cumulative feedback so a 50 ms ABR tick cannot consume a loss before pacing sees it.
#[derive(Debug)]
pub struct AdaptiveFps {
    max: u32,
    active: u32,
    clean_since_us: Option<u64>,
    last_mild_loss_us: Option<u64>,
    last_fec_recovery_us: Option<u64>,
    previous_kbps: u32,
    loss_counters: (u64, u32, u32),
}

impl AdaptiveFps {
    const HOLD_US: u64 = 500_000;

    pub fn new(negotiated_max_fps: u32) -> Self {
        let max = negotiated_max_fps.clamp(30, 120);
        Self {
            max,
            active: max.min(60),
            clean_since_us: None,
            last_mild_loss_us: None,
            last_fec_recovery_us: None,
            previous_kbps: 0,
            loss_counters: (0, 0, 0),
        }
    }

    pub fn ceiling(&self) -> u32 {
        self.active
    }

    /// Require fresh feedback for promotion. Missing capture buffers alone are not loss:
    /// a 30 Hz source regularly times out a 20 ms receive.
    pub fn update(&mut self, abr: &LiveVideoAbr, now_us: u64, relayed: bool, idle: bool) {
        if abr.is_radio_absent() && !relayed {
            // Fewer frames do not bring a radio back sooner. Judge the link once it is back.
            self.loss_counters = (
                abr.congestion_events,
                abr.prev_dropped,
                abr.prev_fec_recovered,
            );
            return;
        }
        let kbps = abr.current_kbps();
        let counters = (
            abr.congestion_events,
            abr.prev_dropped,
            abr.prev_fec_recovered,
        );
        let prev_kbps = self.previous_kbps;
        let cut = kbps < prev_kbps;
        let (ce, dropped, recovered) = self.loss_counters;
        let losses = abr
            .congestion_events
            .saturating_sub(ce)
            .max(u64::from(abr.prev_dropped.saturating_sub(dropped)));
        let delta_fec = abr.prev_fec_recovered.saturating_sub(recovered);
        let fec = delta_fec > 0;
        // Allow at most one isolated FEC-recovered frame per second (with zero unrecovered
        // frame drops) to hold an already-active >60 fps stream; a second FEC recovery within
        // 1.0 s, a burst (`delta_fec >= 2`), or any unrecovered loss immediately demotes to 60.
        let isolated_fec_hold = delta_fec == 1
            && losses == 0
            && self
                .last_fec_recovery_us
                .is_none_or(|prev| now_us.saturating_sub(prev) >= 1_000_000);
        let fec_demotes_high_fps = fec && !isolated_fec_hold;
        if fec {
            self.last_fec_recovery_us = Some(now_us);
        }
        // Count a loss at 120 too, so another on the next sample steps down again.
        let repeated = losses > 1
            || self
                .last_mild_loss_us
                .is_some_and(|prev| now_us.saturating_sub(prev) <= 1_000_000);
        if losses > 0 {
            self.last_mild_loss_us = Some(now_us);
        }
        self.previous_kbps = kbps;
        self.loss_counters = counters;
        let queue = abr.excess_queue_ms();
        let min_rtt = abr.min_rtt_ms();
        let fresh_window_us = if min_rtt.is_finite() {
            ((2.5 * min_rtt).clamp(250.0, 750.0) * 1_000.0).round() as u64
        } else {
            250_000
        };
        let fresh = abr
            .last_valid_rtt_us
            .is_some_and(|ts| now_us.saturating_sub(ts) <= fresh_window_us);
        // A single isolated UDP packet drop on WAN/4G trims bitrate by 15% in on_video_ack
        // (e.g. 20 -> 17 Mbps or 8 -> 6.8 Mbps) without queue buildup; hold 60 fps once per
        // second when headroom stays >= 5 Mbps, while any steeper cut (>20%) or second loss demotes.
        let mild_isolated_loss = losses == 1
            && !repeated
            && self.active == 60
            && kbps >= 5_000
            && queue < 8.0
            && !abr.is_stressed(now_us);
        let severe_cut = cut && !(mild_isolated_loss && kbps * 5 >= prev_kbps * 4);
        if !relayed && kbps < 1_200 {
            self.active = 20;
        } else if relayed || queue >= 16.0 {
            self.active = 30;
        } else if kbps < 4_000 {
            if self.active > 30 {
                self.active = 30;
            } else if self.active < 30 {
                // Promote 20 -> 30 once direct bandwidth clears hysteresis (>= 1_500 kbps) cleanly.
                if kbps >= 1_500
                    && !idle
                    && fresh
                    && losses == 0
                    && !severe_cut
                    && queue < 8.0
                    && !abr.is_stressed(now_us)
                {
                    let since = *self.clean_since_us.get_or_insert(now_us);
                    if now_us.saturating_sub(since) < Self::HOLD_US {
                        return;
                    }
                    self.active = 30;
                } else if idle {
                    return;
                }
            }
        } else if severe_cut
            || queue >= 8.0
            || abr.is_stressed(now_us)
            || (losses > 0 && !mild_isolated_loss)
        {
            self.active = if self.active > 60 {
                60
            } else {
                self.active.min(30)
            };
        } else if (fec && (self.active == 60 || (self.active > 60 && fec_demotes_high_fps)))
            || losses > 0
            || !fresh
            || (kbps < 12_000 && self.active >= 60)
        {
            self.active = self.active.min(60);
        } else if !idle && self.active < self.max {
            let since = *self.clean_since_us.get_or_insert(now_us);
            if now_us.saturating_sub(since) < Self::HOLD_US {
                return;
            }
            self.active = if self.active < 30 {
                30
            } else if self.active < 60 {
                self.max.min(60)
            } else {
                self.max
            };
        } else if idle {
            return;
        }
        self.clean_since_us = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_and_batched_feedback_share_one_queue_cut() {
        let mut abr = VirtualAbrV4::new(0.75, 30.0);
        abr.on_tick(50_000, &[30.0], 0.0, 0);
        assert!(abr.check_fast_cliff(100_000, Some(90.0), 0.0).is_some());
        let cut = abr.current_mbps;
        for t in [150_000, 200_000, 250_000] {
            abr.on_tick(t, &[120.0], 0.0, 1);
            assert_eq!(abr.current_mbps, cut);
        }
        // The queue estimate still lags behind the now clear link.
        abr.on_tick(300_000, &[30.0], 0.0, 2);
        assert!(abr.excess_queue_ms() > 25.0);
        assert_eq!(abr.current_mbps, cut);
        // The first reply was sent before the cut. The second proves fresh congestion.
        assert!(abr.check_fast_cliff(310_000, Some(220.0), 0.0).is_none());
        assert!(abr.check_fast_cliff(320_000, Some(90.0), 0.0).is_some());
        assert!(abr.current_mbps < cut);
    }

    #[test]
    fn batch_cut_suppresses_duplicate_cliff_until_path_change() {
        let mut abr = VirtualAbrV4::new(0.75, 30.0);
        abr.on_tick(50_000, &[30.0], 0.0, 0);
        assert!(abr.on_tick(100_000, &[120.0], 0.0, 1) < 6.0);
        assert!(abr.check_fast_cliff(120_000, Some(90.0), 0.0).is_none());
        abr.on_path_switch(130_000, Some(30.0));
        assert!(abr.check_fast_cliff(140_000, Some(90.0), 0.0).is_some());
    }

    #[test]
    fn long_rtt_probes_grow_more_gently_than_lan_probes() {
        for (rtt, expected) in [(10.0, 7.5), (100.0, 6.75), (250.0, 6.6)] {
            let mut abr = VirtualAbrV4::new(0.75, 30.0);
            abr.on_tick(50_000, &[rtt], 0.0, 0);
            let rate = abr.on_tick(100_000, &[rtt], 0.0, 0);
            assert!((rate - expected).abs() < 1e-6);
        }
    }

    fn sample_fps(fps: &mut AdaptiveFps, abr: &mut LiveVideoAbr, now: u64) -> u32 {
        abr.last_valid_rtt_us = Some(now);
        fps.update(abr, now, false, false);
        fps.ceiling()
    }

    #[test]
    fn fec_only_holds_sixty_and_restarts_promotion() {
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        let mut fps = AdaptiveFps::new(120);
        assert_eq!(sample_fps(&mut fps, &mut abr, 1), 60);
        abr.on_video_ack(500_001, 1, 1, 1, 1, 0, false, 495_001, 0);
        assert_eq!(sample_fps(&mut fps, &mut abr, 500_001), 60);
        assert_eq!(sample_fps(&mut fps, &mut abr, 500_002), 60);
        assert_eq!(sample_fps(&mut fps, &mut abr, 1_000_002), 120);
    }

    #[test]
    fn either_fec_or_loss_immediately_ends_120() {
        // Real `on_video_ack`: a single isolated FEC-recovered frame (even though `on_video_ack`
        // bumps `ema_loss_rate` on a 1-frame ACK) holds 120 fps, a subsequent isolated FEC
        // recovery >= 1.0 s later still holds 120 fps, and a second FEC recovery within 1.0 s
        // immediately demotes 120 -> 60.
        {
            let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
            let mut fps = AdaptiveFps::new(120);
            abr.on_video_ack(10_000, 1, 1, 1, 0, 0, false, 5_000, 0);
            fps.update(&abr, 10_000, false, false);
            assert_eq!(fps.ceiling(), 60);
            abr.on_video_ack(510_000, 1, 2, 31, 0, 0, false, 505_000, 0);
            fps.update(&abr, 510_000, false, false);
            assert_eq!(fps.ceiling(), 120);

            // 1st isolated FEC-recovered frame via `on_video_ack` holds 120 fps.
            abr.on_video_ack(600_000, 1, 3, 32, 1, 0, false, 595_000, 0);
            assert!(
                abr.inner.ema_loss_rate() > 0.005,
                "single-frame ACK raises ema_loss_rate above 0.5%"
            );
            fps.update(&abr, 600_000, false, false);
            assert_eq!(fps.ceiling(), 120);

            // Another isolated FEC recovery >= 1.0 s later also holds 120 fps.
            abr.on_video_ack(1_600_000, 1, 4, 152, 2, 0, false, 1_595_000, 0);
            fps.update(&abr, 1_600_000, false, false);
            assert_eq!(fps.ceiling(), 120);

            // A 2nd FEC recovery within 1.0 s (999_999 us later) immediately demotes 120 -> 60.
            abr.on_video_ack(2_599_999, 1, 5, 271, 3, 0, false, 2_594_999, 0);
            fps.update(&abr, 2_599_999, false, false);
            assert_eq!(fps.ceiling(), 60);
        }

        // Burst FEC recovery (>= 2 frames) or any unrecovered frame drop via `on_video_ack`
        // immediately ends 120 fps.
        for case in ["fec_burst", "loss"] {
            let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
            let mut fps = AdaptiveFps::new(120);
            abr.on_video_ack(10_000, 1, 1, 1, 0, 0, false, 5_000, 0);
            fps.update(&abr, 10_000, false, false);
            assert_eq!(fps.ceiling(), 60);
            abr.on_video_ack(510_000, 1, 2, 31, 0, 0, false, 505_000, 0);
            fps.update(&abr, 510_000, false, false);
            assert_eq!(fps.ceiling(), 120);
            match case {
                "fec_burst" => {
                    abr.on_video_ack(520_000, 1, 3, 33, 2, 0, false, 515_000, 0);
                }
                _ => {
                    abr.on_video_ack(520_000, 1, 3, 32, 0, 1, true, 515_000, 0);
                }
            }
            fps.update(&abr, 520_000, false, false);
            assert_eq!(fps.ceiling(), 60, "case={case}");
        }
    }

    #[test]
    fn isolated_loss_restarts_hold_and_second_loss_inclusive_at_one_second_demotes() {
        for (gap, expected) in [(999_999, 30), (1_000_000, 30), (1_000_001, 60)] {
            let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
            let mut fps = AdaptiveFps::new(120);
            assert_eq!(sample_fps(&mut fps, &mut abr, 1), 60);
            // Isolate pacing from the independent bitrate cut in on_video_ack.
            abr.prev_dropped += 1;
            assert_eq!(sample_fps(&mut fps, &mut abr, 500_001), 60);
            assert_eq!(sample_fps(&mut fps, &mut abr, 500_002), 60);
            abr.set_quic_congestion_events(1);
            assert_eq!(sample_fps(&mut fps, &mut abr, 500_001 + gap), expected);
        }
    }

    #[test]
    fn single_dropped_frame_ack_holds_sixty_while_relay_and_steep_cuts_demote() {
        // Real on_video_ack with 1 dropped frame trims 20 -> 17 Mbps (-15%) and holds 60 fps.
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        let mut fps = AdaptiveFps::new(120);
        assert_eq!(sample_fps(&mut fps, &mut abr, 1), 60);
        abr.on_video_ack(500_001, 1, 1, 1, 0, 1, false, 495_001, 0);
        assert_eq!(sample_fps(&mut fps, &mut abr, 500_001), 60);
        assert_eq!(sample_fps(&mut fps, &mut abr, 500_002), 60);
        assert_eq!(sample_fps(&mut fps, &mut abr, 1_000_001), 60);
        assert_eq!(sample_fps(&mut fps, &mut abr, 1_000_002), 120);

        // Clean 6 Mbps WAN link stays at 60 fps (does not collapse to 30 fps).
        let mut clean_6m = LiveVideoAbr::new(1, 6_000, 750, 35_000);
        let mut fps_6m = AdaptiveFps::new(120);
        assert_eq!(sample_fps(&mut fps_6m, &mut clean_6m, 1), 60);
        assert_eq!(sample_fps(&mut fps_6m, &mut clean_6m, 2_000_000), 60);

        // Relay or a steeper (>20%) bitrate cut still demotes 60 -> 30 immediately.
        for relay in [true, false] {
            let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
            let mut fps = AdaptiveFps::new(120);
            assert_eq!(sample_fps(&mut fps, &mut abr, 1), 60);
            abr.set_quic_congestion_events(1);
            if !relay {
                abr.inner.current_mbps = 14.0;
            }
            fps.update(&abr, 2, relay, false);
            assert_eq!(fps.ceiling(), 30);
        }
    }

    #[test]
    fn handshake_rtt_seeds_first_frame_fec_only_once() {
        for (rtt, group) in [(56.0, 16), (0.5, 0)] {
            let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
            for invalid in [0.0, -1.0, f64::NAN, f64::INFINITY] {
                abr.seed_initial_rtt_ms(invalid, 1);
            }
            abr.seed_initial_rtt_ms(rtt, 2);
            abr.seed_initial_rtt_ms(10.0, 3);
            assert_eq!(abr.last_valid_rtt_us, Some(2));
            assert_eq!(abr.min_rtt_ms(), rtt);
            assert_eq!(abr.poll_action(4, false).fec_group_size, group);
        }
    }

    #[test]
    fn feedback_rtt_wins_even_before_first_tick() {
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        rtt_ack(&mut abr, 100_000, 1, 56_000);
        abr.seed_initial_rtt_ms(0.5, 100_001);
        assert_eq!(abr.last_valid_rtt_us, Some(100_000));
        assert_eq!(abr.poll_action(100_002, false).fec_group_size, 16);
        assert_eq!(abr.min_rtt_ms(), 56.0);
    }

    #[test]
    fn adaptive_fps_requires_clean_feedback_per_rung_and_respects_relay() {
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        let mut fps = AdaptiveFps::new(144);
        let mut sample = |now, ce, relay| {
            abr.last_valid_rtt_us = Some(now);
            abr.set_quic_congestion_events(ce);
            fps.update(&abr, now, relay, false);
            fps.ceiling()
        };
        assert_eq!(sample(10, 0, false), 60);
        assert_eq!(sample(500_009, 0, false), 60);
        assert_eq!(sample(500_010, 0, false), 120);
        assert_eq!(sample(500_011, 1, false), 60);
        assert_eq!(sample(500_012, 2, false), 30);
        assert_eq!(sample(1_000_000, 2, false), 30);
        assert_eq!(sample(1_500_000, 2, false), 60);
        assert_eq!(sample(1_500_001, 2, false), 60);
        assert_eq!(sample(2_000_001, 2, false), 120);
        assert_eq!(sample(2_000_002, 2, true), 30);
        assert_eq!(sample(2_000_003, 2, false), 30);
    }

    #[test]
    fn adaptive_fps_preserves_idle_and_restarts_hold_on_pressure() {
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        let mut fps = AdaptiveFps::new(90);
        for now in [1, 2_000_000] {
            let action = abr.poll_action(now, true);
            fps.update(&abr, now, false, true);
            assert!(!action.force_keyframe);
            assert_eq!(action.fec_group_size, 0);
            assert_eq!(fps.ceiling(), 60);
        }
        abr.last_valid_rtt_us = Some(3_000_000);
        fps.update(&abr, 3_000_001, false, false);
        abr.last_valid_rtt_us = Some(3_500_000);
        fps.update(&abr, 3_500_001, false, false);
        assert_eq!(fps.ceiling(), 90);
        abr.inner.current_mbps = 18.0;
        fps.update(&abr, 3_500_002, false, false);
        assert_eq!(fps.ceiling(), 60);
        abr.inner.ema_queue_ms = 8.0;
        fps.update(&abr, 3_500_003, false, false);
        assert_eq!(fps.ceiling(), 30);
        assert_eq!(AdaptiveFps::new(10).ceiling(), 30);
    }

    #[test]
    fn feedback_gaps_drops_and_path_switch_restart_the_hold() {
        let mut abr = LiveVideoAbr::new(1, 12_000, 750, 12_000);
        let mut fps = AdaptiveFps::new(120);
        for seq in 1..=32 {
            let now = u64::from(seq) * 50_000;
            rtt_ack(&mut abr, now, seq, 5_000);
            abr.poll_action(now, false);
            fps.update(&abr, now, false, false);
        }
        assert_eq!(fps.ceiling(), 120);
        abr.on_path_switch(1_610_000, Some(5.0));
        fps.update(&abr, 1_610_000, false, false);
        assert_eq!(fps.ceiling(), 60);
        abr.on_video_ack(1_620_000, 1, 33, 33, 0, 1, false, 1_615_000, 0);
        fps.update(&abr, 1_620_000, false, false);
        assert_eq!(fps.ceiling(), 60);
        abr.on_video_ack(1_625_000, 1, 34, 34, 0, 2, false, 1_620_000, 0);
        fps.update(&abr, 1_625_000, false, false);
        assert_eq!(fps.ceiling(), 30);
        fps.update(&abr, 1_630_000, false, false);
        fps.update(&abr, 3_130_000, false, false);
        assert_eq!(fps.ceiling(), 30);
    }

    #[test]
    fn clean_wan_fec_tracks_rtt_and_resets_on_path_switch() {
        let mut abr = LiveVideoAbr::new(1, 6000, 750, 35000);
        for (rtt, group) in [(19.99, 0), (20.0, 16), (62.0, 16), (5.0, 0)] {
            abr.on_path_switch(1, None);
            abr.inner.on_tick(2, &[rtt], 0.0, 0);
            assert_eq!(abr.poll_action(3, false).fec_group_size, group);
            assert_eq!(abr.poll_action(4, true).fec_group_size, 0);
        }
        abr.inner.on_path_switch(5, Some(62.0));
        abr.inner.stress_until_us = 100;
        abr.inner.ema_jitter_ms = 13.0;
        assert_eq!(abr.inner.select_fec_group_size(6), 8);

        // A recovery keyframe forced while the desktop is briefly idle must still carry WAN FEC.
        abr.keyframe_latched = true;
        let idle_idr = abr.poll_action(7, true);
        assert!(idle_idr.force_keyframe);
        assert_eq!(idle_idr.fec_group_size, 8);
    }

    #[test]
    fn live_abr_cuts_on_cliff_and_respects_idle_to_active_resume() {
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            abr.on_video_ack(now, 1, i as u32, i as u32, 0, 0, false, now - 4_200, 200);
            let _ = abr.poll_action(now, false);
        }
        assert!((abr.min_rtt_ms() - 4.0).abs() < 0.5);

        // Idle desktop for 3 seconds with zero ACKs, then resume active: must NOT collapse!
        let before_idle = abr.current_kbps();
        let act_idle = abr.poll_action(3_300_000, true);
        assert_eq!(abr.current_kbps(), before_idle);
        assert!(act_idle.drain_pause_ms.is_none());

        let act_resume = abr.poll_action(3_316_000, false);
        assert_eq!(abr.current_kbps(), before_idle);
        assert!(act_resume.drain_pause_ms.is_none());

        // Bogus cross-clock hold >= raw must be rejected and NOT pin min_rtt to 0.0 ms.
        abr.on_video_ack(3_360_000, 1, 7, 7, 0, 0, false, 3_360_000 - 4_000, 60_000);
        let _ = abr.poll_action(3_360_000, false);
        assert!((abr.min_rtt_ms() - 4.0).abs() < 0.5);

        // Wake-up RTT spike INSIDE the 250 ms idle-resume grace window must NOT trip a cliff cut!
        let drain_grace = abr.on_video_ack(3_420_000, 1, 8, 8, 0, 0, false, 3_420_000 - 90_000, 0);
        assert!(drain_grace.is_none());
        let _ = abr.poll_action(3_420_000, false);
        assert_eq!(abr.current_kbps(), before_idle);

        // After the 250 ms resume grace window expires (3_316_000 + 250_000 = 3_566_000):
        // 1st isolated 90 ms RTT sample (0 drops) waits for confirmation; 2nd consecutive elevated
        // sample immediately cuts bitrate and emits drain pause!
        let drain_first = abr.on_video_ack(3_600_000, 1, 9, 9, 0, 0, false, 3_600_000 - 90_000, 0);
        assert!(drain_first.is_none());
        let drain_second =
            abr.on_video_ack(3_616_000, 1, 10, 10, 0, 0, false, 3_616_000 - 95_000, 0);
        assert!(drain_second.is_some());
        let act = abr.poll_action(3_616_000, false);
        assert!(act.set_bitrate_kbps.is_some());
        assert!(abr.current_kbps() < before_idle / 2);
    }

    #[test]
    fn live_abr_survives_periodic_dtim_100ms_spikes_but_cuts_on_sustained_collapse() {
        // Part A: Periodic 100 ms DTIM beacon spikes every 500 ms with 0% loss starting at 20 Mbps.
        // Simulate 60 Hz (~16.67 ms) frame ACKs over 6 seconds (12 DTIM cycles).
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        let mut ack_seq: u32 = 0;
        let mut frame_id: u32 = 0;
        let mut min_kbps_seen = u32::MAX;
        let step_us: u64 = 16_667;

        for tick in 1..=360u64 {
            let now_us = tick * step_us;
            let phase_ms = (now_us / 1_000) % 500;
            // Warm up cleanly for first 300 ms, then apply 100 ms radio hold every 500 ms ([400..500)).
            let in_hold = now_us >= 300_000 && phase_ms >= 400;
            if !in_hold {
                ack_seq += 1;
                frame_id += 1;
                // First ACK right after waking from hold sees the ~100 ms held probe RTT;
                // subsequent ACKs snap right back to base 8 ms RTT with 0% loss.
                let rtt_us = if now_us >= 500_000 && phase_ms < 25 {
                    108_000
                } else {
                    8_000
                };
                let probe_us = now_us.saturating_sub(rtt_us);
                abr.on_video_ack(now_us, 1, ack_seq, frame_id, 0, 0, false, probe_us, 0);
            }
            let _ = abr.poll_action(now_us, false);
            if now_us >= 500_000 {
                min_kbps_seen = min_kbps_seen.min(abr.current_kbps());
            }
        }
        let end_kbps = abr.current_kbps();
        assert!(
            end_kbps >= 10_000,
            "periodic 100 ms DTIM spikes with 0% loss must NOT collapse LiveVideoAbr (end={end_kbps} kbps, min_during={min_kbps_seen} kbps)"
        );

        // Part B: Real sustained capacity collapse (persistent 110 ms queue + packet drops).
        let mut collapse_abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        let mut c_seq: u32 = 0;
        let mut c_drops: u32 = 0;
        for tick in 1..=120u64 {
            let now_us = tick * step_us;
            c_seq += 1;
            let (rtt_us, needs_kf) = if tick <= 30 {
                (8_000, false)
            } else {
                if tick.is_multiple_of(4) {
                    c_drops += 1;
                }
                (110_000, c_drops > 0)
            };
            collapse_abr.on_video_ack(
                now_us,
                1,
                c_seq,
                c_seq,
                0,
                c_drops,
                needs_kf,
                now_us.saturating_sub(rtt_us),
                0,
            );
            let _ = collapse_abr.poll_action(now_us, false);
        }
        let collapsed_kbps = collapse_abr.current_kbps();
        println!(
            "ABR DTIM test: periodic_100ms_dtim end={end_kbps} kbps (min={min_kbps_seen} kbps from 20000 kbps), sustained_collapse={collapsed_kbps} kbps"
        );
        assert!(
            collapsed_kbps < 5_000,
            "sustained capacity collapse with high queue + loss must step bitrate down sharply (got {collapsed_kbps} kbps)"
        );
    }

    #[test]
    fn keyframe_recovery_keeps_earliest_id_and_rejects_reordered_acks() {
        let mut abr = LiveVideoAbr::new(3, 18_000, 750, 35_000);
        // Inverted min/max bounds must not panic.
        let _safe = LiveVideoAbr::new(1, 20_000, 35_000, 750);

        // Wrong stream_gen ignored.
        abr.on_video_ack(100_000, 99, 1, 10, 0, 1, true, 96_000, 0);
        assert!(!abr.is_keyframe_pending());

        // Matching stream_gen latches keyframe.
        abr.on_video_ack(100_000, 3, 2, 10, 0, 1, true, 96_000, 0);
        assert!(abr.is_keyframe_pending());
        assert!(abr.poll_action(100_000, false).force_keyframe);
        abr.note_keyframe_sent(100_000, 15);

        // Within 150 ms cooldown, retry is coalesced.
        assert!(!abr.poll_action(140_000, false).force_keyframe);

        // Retry IDR at frame 20 must NOT overwrite earliest pending recovery ID (15).
        assert!(abr.poll_action(260_000, false).force_keyframe);
        abr.note_keyframe_sent(260_000, 20);

        // ACK confirming frame 15 decoded clears latch immediately!
        abr.on_video_ack(270_000, 3, 3, 15, 0, 1, false, 266_000, 0);
        assert!(!abr.is_keyframe_pending());

        // Reordered older ACK (seq 2) with stale needs_keyframe=true must be ignored!
        let kbps_before = abr.current_kbps();
        abr.on_video_ack(280_000, 3, 2, 10, 0, 1, true, 96_000, 0);
        assert!(!abr.is_keyframe_pending());
        assert_eq!(abr.current_kbps(), kbps_before);
    }

    /// `VirtualAbrV4` driven like `transport_gate::abr_path_switch_reanchor`: 2 s on LAN
    /// (5 ms), then 3 s on Tailscale (30 ms). Returns (phase-1 Mbps, phase-2 trough Mbps,
    /// first phase-2 tick where `min_rtt ≈ 30 ms`, max phase-2 `ema_queue_ms`, any cliff cut).
    fn drive_lan_to_tailscale(explicit_switch: bool) -> (f64, f64, Option<u64>, f64, bool) {
        let mut abr = VirtualAbrV4::new(0.75, 35.0);
        for tick in 1..=40u64 {
            abr.on_tick(tick * 50_000, &[5.0, 5.3, 5.1], 0.0, 0);
        }
        assert!((abr.min_rtt() - 5.0).abs() < 0.01);
        let phase1_mbps = abr.current_mbps;
        if explicit_switch {
            abr.on_path_switch(40 * 50_000 + 10_000, None);
            assert!(abr.min_rtt().is_infinite());
            assert_eq!(abr.ema_queue_ms(), 0.0);
            assert_eq!(abr.current_mbps, phase1_mbps);
        }
        let mut trough = f64::INFINITY;
        let mut reanchor_tick = None;
        let mut max_queue = 0.0f64;
        let mut cliff = false;
        for tick in 41..=100u64 {
            let now_us = tick * 50_000;
            cliff |= abr.check_fast_cliff(now_us, Some(30.4), 0.0).is_some();
            abr.on_tick(now_us, &[30.0, 30.4, 30.2], 0.0, 0);
            trough = trough.min(abr.current_mbps);
            max_queue = max_queue.max(abr.ema_queue_ms());
            if reanchor_tick.is_none() && (abr.min_rtt() - 30.0).abs() < 1.0 {
                reanchor_tick = Some(tick);
            }
        }
        (phase1_mbps, trough, reanchor_tick, max_queue, cliff)
    }

    #[test]
    fn virtual_abr_path_switch_reanchors_min_rtt_without_false_queue_clamp() {
        // Control: without `on_path_switch`, the +25 ms base-RTT step reads as standing queue
        // (`excess_q ≈ 25 ms > 22 ms`) and clamps bitrate down (implicit behaviour preserved).
        let (p1_ctrl, trough_ctrl, reanchor_ctrl, queue_ctrl, _) = drive_lan_to_tailscale(false);
        assert!(
            p1_ctrl >= 30.0,
            "LAN phase must ramp up (got {p1_ctrl} Mbps)"
        );
        assert!(
            trough_ctrl < p1_ctrl * 0.5,
            "control must show the false clamp (trough {trough_ctrl} from {p1_ctrl} Mbps)"
        );
        assert!(reanchor_ctrl.is_none());
        assert!(queue_ctrl > 22.0);

        // Explicit switch: re-anchors on the first Tailscale tick with zero false cuts.
        let (p1, trough, reanchor, max_queue, cliff) = drive_lan_to_tailscale(true);
        assert_eq!(p1, p1_ctrl);
        assert_eq!(
            reanchor,
            Some(41),
            "min_rtt must re-anchor on the first 30 ms tick"
        );
        assert!(
            max_queue < 1.0,
            "ema_queue_ms must stay ~0 ms (max {max_queue})"
        );
        assert!(!cliff, "no fast-cliff cut on a clean path switch");
        assert!(
            trough >= p1,
            "bitrate must stay high across the switch (trough {trough} from {p1} Mbps)"
        );
    }

    #[test]
    fn virtual_abr_path_switch_seeds_explicit_baseline_and_ignores_invalid_values() {
        let lan = |abr: &mut VirtualAbrV4| {
            for tick in 1..=20u64 {
                abr.on_tick(tick * 50_000, &[5.0, 5.2], 0.0, 0);
            }
            assert!((abr.min_rtt() - 5.0).abs() < 0.01);
        };

        // `Some(30.0)` seeds the window immediately.
        let mut seeded = VirtualAbrV4::new(0.75, 35.0);
        lan(&mut seeded);
        let mbps = seeded.current_mbps;
        seeded.on_path_switch(1_010_000, Some(30.0));
        assert_eq!(seeded.min_rtt(), 30.0);
        assert_eq!(seeded.ema_queue_ms(), 0.0);
        assert_eq!(seeded.current_mbps, mbps);
        seeded.on_tick(1_050_000, &[31.0, 31.4], 0.0, 0);
        assert_eq!(seeded.min_rtt(), 30.0);
        assert!(seeded.ema_queue_ms() < 1.0);
        // A lower real sample still wins over the hint.
        seeded.on_tick(1_100_000, &[28.0, 28.3], 0.0, 0);
        assert_eq!(seeded.min_rtt(), 28.0);

        // `None` leaves the window empty until the next non-empty batch seeds it.
        let mut next_sample = VirtualAbrV4::new(0.75, 35.0);
        lan(&mut next_sample);
        next_sample.on_path_switch(1_010_000, None);
        assert!(next_sample.min_rtt().is_infinite());
        next_sample.on_tick(1_050_000, &[], 10.0, 0);
        assert!(next_sample.min_rtt().is_infinite());
        next_sample.on_tick(1_100_000, &[30.2, 30.6], 0.0, 0);
        assert_eq!(next_sample.min_rtt(), 30.2);
        assert_eq!(next_sample.ema_queue_ms(), 0.0);

        // NaN, infinite, zero and negative hints behave like `None`.
        for bad in [f64::NAN, f64::INFINITY, 0.0, -5.0] {
            let mut abr = VirtualAbrV4::new(0.75, 35.0);
            lan(&mut abr);
            abr.on_path_switch(1_010_000, Some(bad));
            assert!(abr.min_rtt().is_infinite(), "hint {bad} must be ignored");
            abr.on_tick(1_050_000, &[30.0], 0.0, 0);
            assert_eq!(abr.min_rtt(), 30.0);
        }

        // The switch expires an outstanding post-cut hold so clean ticks resume at once.
        let mut held = VirtualAbrV4::new(0.75, 35.0);
        lan(&mut held);
        held.on_tick(1_050_000, &[60.0, 60.2], 0.0, 0);
        held.on_tick(1_100_000, &[60.0, 60.2], 0.0, 0);
        held.on_tick(1_150_000, &[60.0, 60.2], 0.0, 0);
        let cut = held.current_mbps;
        assert!(cut < mbps, "queue build-up must cut ({cut} vs {mbps})");
        assert!(held.hold_until_us > 1_160_000);
        held.on_path_switch(1_160_000, Some(60.0));
        assert_eq!(held.hold_until_us, 1_160_000);
        assert_eq!(held.current_mbps, cut);
    }

    fn rtt_ack(abr: &mut LiveVideoAbr, now_us: u64, seq: u32, rtt_us: u64) -> Option<u64> {
        abr.on_video_ack(now_us, 1, seq, seq, 0, 0, false, now_us - rtt_us, 0)
    }

    /// 60 Hz `LiveVideoAbr` ACKs: 2 s on LAN (5 ms), then 2 s on Tailscale (30 ms). Returns
    /// (pre-switch kbps, phase-2 trough kbps, any drain pause, next ack seq, end time).
    fn drive_live_lan_to_tailscale(
        abr: &mut LiveVideoAbr,
        switch: Option<Option<f64>>,
    ) -> (u32, u32, bool, u32, u64) {
        let step_us: u64 = 16_667;
        let mut seq: u32 = 0;
        for tick in 1..=120u64 {
            let now_us = tick * step_us;
            seq += 1;
            rtt_ack(abr, now_us, seq, 5_000);
            let _ = abr.poll_action(now_us, false);
        }
        assert!((abr.min_rtt_ms() - 5.0).abs() < 0.1);
        let pre_kbps = abr.current_kbps();
        let switch_us = 120 * step_us + 8_000;
        if let Some(hint) = switch {
            abr.on_path_switch(switch_us, hint);
            assert_eq!(abr.current_kbps(), pre_kbps);
        }
        let mut trough = u32::MAX;
        let mut drained = false;
        let mut end_us = switch_us;
        for tick in 121..=240u64 {
            let now_us = tick * step_us;
            seq += 1;
            drained |= rtt_ack(abr, now_us, seq, 30_000).is_some();
            drained |= abr.poll_action(now_us, false).drain_pause_ms.is_some();
            trough = trough.min(abr.current_kbps());
            end_us = now_us;
        }
        (pre_kbps, trough, drained, seq, end_us)
    }

    #[test]
    fn live_abr_path_switch_keeps_bitrate_then_cuts_on_real_tailscale_congestion() {
        // Control: no explicit switch -> false standing-queue clamp on the +25 ms step.
        let mut ctrl = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        let (ctrl_pre, ctrl_trough, _, _, _) = drive_live_lan_to_tailscale(&mut ctrl, None);
        assert!(
            ctrl_trough < ctrl_pre / 2,
            "control must show the false clamp (trough {ctrl_trough} from {ctrl_pre} kbps)"
        );

        for hint in [None, Some(30.0)] {
            let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
            let (pre, trough, drained, mut seq, end_us) =
                drive_live_lan_to_tailscale(&mut abr, Some(hint));
            assert!(pre >= 30_000, "LAN phase must ramp up (got {pre} kbps)");
            assert!(
                !drained,
                "no false cliff cut after the switch (hint {hint:?})"
            );
            assert!(
                trough >= pre,
                "bitrate preserved across switch (trough {trough} from {pre} kbps, hint {hint:?})"
            );
            assert!(
                (abr.min_rtt_ms() - 30.0).abs() < 0.1,
                "min_rtt must re-anchor to ~30 ms (got {}, hint {hint:?})",
                abr.min_rtt_ms()
            );

            // Real congestion on Tailscale (95 ms RTT): 1st elevated sample waits for
            // confirmation, 2nd cuts and emits a drain pause. Advance past the previous probe
            // timestamp (`end_us - 30_000`) so the monotonic probe watermark accepts it.
            let t1 = end_us + 95_000;
            seq += 1;
            assert!(rtt_ack(&mut abr, t1, seq, 95_000).is_none());
            let t2 = t1 + 16_667;
            seq += 1;
            assert!(
                rtt_ack(&mut abr, t2, seq, 95_000).is_some(),
                "real congestion after the switch must still trip the cliff (hint {hint:?})"
            );
            let act = abr.poll_action(t2, false);
            assert!(act.set_bitrate_kbps.is_some());
            assert!(abr.current_kbps() < pre / 2);
        }
    }

    #[test]
    fn live_abr_path_switch_opens_grace_and_resets_silence_clock() {
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut abr, now, i as u32, 5_000);
            let _ = abr.poll_action(now, false);
        }
        let pre = abr.current_kbps();
        // Path switch after a 200 ms rebind gap: silence clock restarts at the switch.
        abr.on_path_switch(500_000, Some(30.0));
        let act = abr.poll_action(510_000, false);
        assert!(act.drain_pause_ms.is_none());
        assert_eq!(abr.current_kbps(), pre);
        // Transient rebind jitter inside the 250 ms grace window does not cut.
        assert!(rtt_ack(&mut abr, 600_000, 7, 120_000).is_none());
        assert!(rtt_ack(&mut abr, 620_000, 8, 120_000).is_none());
        let act = abr.poll_action(620_000, false);
        assert!(act.drain_pause_ms.is_none());
        assert_eq!(abr.current_kbps(), pre);
        assert_eq!(abr.min_rtt_ms(), 30.0);
    }

    #[test]
    fn repeated_echo_probe_during_media_blackout_triggers_silence_cut() {
        let mut abr = LiveVideoAbr::new(1, 25_000, 750, 35_000);
        for i in 1..=4u64 {
            let now = i * 50_000;
            abr.on_video_ack(now, 1, i as u32, i as u32, 0, 0, false, now - 5_000, 0);
            let _ = abr.poll_action(now, false);
        }
        let baseline = abr.current_kbps();
        // Media stops after t=200ms; receiver keeps echoing old probe 195_000 with growing hold.
        for i in 5..=12u64 {
            let now = i * 50_000;
            let hold = (now - 200_000) as u32;
            abr.on_video_ack(now, 1, i as u32, 4, 0, 0, false, 195_000, hold);
            let _ = abr.poll_action(now, false);
        }
        assert!(
            abr.current_kbps() < baseline / 2,
            "media blackout with repeated echo must cut bitrate (got {}, baseline {})",
            abr.current_kbps(),
            baseline
        );
    }

    #[test]
    fn provisional_handshake_rtt_and_wan_ce_plus_idr_recovery_holds_bitrate() {
        // Scenario (a): 55 ms Tailscale WAN with optimistic 20 ms handshake seed, 1-2% QUIC
        // congestion events, FEC-repaired frames, and a 1-frame IDR recovery gap must hold
        // >= 12 Mbps with zero 750 kbps collapse.
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        abr.seed_initial_rtt_ms(20.0, 1_000);
        abr.note_frame_sent(1_000);
        // First-frame WAN FEC is armed immediately, and no silence cut fires before first VACK.
        assert_eq!(abr.poll_action(1_500, false).fec_group_size, 16);
        for t in [60_000u64, 120_000, 220_000] {
            let act = abr.poll_action(t, false);
            assert!(act.drain_pause_ms.is_none());
            assert_eq!(abr.current_kbps(), 20_000);
        }

        // First real VACK at 55 ms RTT replaces provisional 20 ms seed cleanly.
        let step_us: u64 = 16_667;
        let mut now_us: u64 = 250_000;
        let mut seq: u32 = 1;
        let mut frame_id: u32 = 1;
        abr.on_video_ack(now_us, 1, seq, frame_id, 0, 0, false, now_us - 55_000, 0);
        assert!(
            (abr.min_rtt_ms() - 55.0).abs() < 0.1,
            "first real VACK must replace provisional 20 ms seed (got {})",
            abr.min_rtt_ms()
        );
        let _ = abr.poll_action(now_us, false);

        // Stream 60 Hz for 4 s on 55 ms WAN with ~1.5% QUIC CE + occasional FEC-repaired frames.
        let mut ce: u64 = 0;
        let mut fec_rec: u32 = 0;
        let mut drops: u32 = 0;
        let mut min_kbps = abr.current_kbps();
        for tick in 1..=240u64 {
            now_us += step_us;
            // Inject a single dropped frame + 160 ms recovery IDR gap around t = 2.0 s.
            if tick == 120 {
                seq += 1;
                drops += 1;
                abr.on_video_ack(
                    now_us,
                    1,
                    seq,
                    frame_id,
                    fec_rec,
                    drops,
                    true,
                    now_us - 56_000,
                    0,
                );
                let act = abr.poll_action(now_us, false);
                assert!(act.force_keyframe);
                let recovery_idr_id = frame_id + 1;
                abr.note_keyframe_sent(now_us, recovery_idr_id);
                // 160 ms gap while recovery IDR crosses the 55 ms WAN and decodes.
                for wait_step in 1..=9u64 {
                    now_us += step_us;
                    let wait_act = abr.poll_action(now_us, false);
                    assert!(
                        wait_act.drain_pause_ms.is_none(),
                        "in-flight 55 ms WAN IDR must not trigger a false silence cliff at step {wait_step}"
                    );
                    min_kbps = min_kbps.min(abr.current_kbps());
                }
                seq += 1;
                frame_id = recovery_idr_id;
                abr.on_video_ack(
                    now_us,
                    1,
                    seq,
                    frame_id,
                    fec_rec,
                    drops,
                    false,
                    now_us - 58_000,
                    0,
                );
                assert!(!abr.is_keyframe_pending());
                let _ = abr.poll_action(now_us, false);
                min_kbps = min_kbps.min(abr.current_kbps());
                continue;
            }

            // 1-2% QUIC congestion events (~1 every 60 frames) and FEC-repaired frames.
            if tick.is_multiple_of(60) {
                ce += 1;
                abr.set_quic_congestion_events(ce);
            }
            if tick.is_multiple_of(90) {
                fec_rec += 1;
            }
            seq += 1;
            frame_id += 1;
            let jitter_us = (tick % 5) * 1_000; // 55..59 ms
            abr.on_video_ack(
                now_us,
                1,
                seq,
                frame_id,
                fec_rec,
                drops,
                false,
                now_us - (55_000 + jitter_us),
                0,
            );
            let _ = abr.poll_action(now_us, false);
            min_kbps = min_kbps.min(abr.current_kbps());
        }

        assert!(
            min_kbps >= 12_000,
            "55 ms WAN with 1-2% QUIC CE and 1-frame IDR recovery must hold >= 12 Mbps (min={min_kbps}, end={})",
            abr.current_kbps()
        );
        assert!(
            abr.current_kbps() >= 15_000,
            "55 ms WAN should recover smoothly after IDR (end={})",
            abr.current_kbps()
        );
    }

    #[test]
    fn constrained_4g_lte_with_20ms_jitter_and_1pct_loss_holds_bitrate_and_60fps() {
        // Scenario (b): Constrained 4G/LTE (100 ms RTT, 20 ms jitter spread, 1% FEC-repaired loss,
        // 8 Mbps link cap) must hold 5-10 Mbps, boost FEC to group 8, and keep 60 fps instead of
        // locking to 30 fps on jitter.
        let mut abr = LiveVideoAbr::new(1, 7_500, 750, 9_500);
        let mut fps = AdaptiveFps::new(60);
        let step_us: u64 = 16_667;
        let mut fec_rec: u32 = 0;
        let mut fec_group_seen = 0usize;

        for tick in 1..=300u64 {
            let now_us = 1_000_000 + tick * step_us;
            // 1% packet loss repaired by 12.5% FEC (1 frame every 100 frames).
            if tick.is_multiple_of(100) {
                fec_rec += 1;
            }
            // 100 ms base RTT with deterministic 20 ms radio jitter spread per 50 ms batch.
            let jitter_us = match tick % 3 {
                0 => 0,
                1 => 10_000,
                _ => 20_000,
            };
            let rtt_us = 100_000 + jitter_us;
            abr.on_video_ack(
                now_us,
                1,
                tick as u32,
                tick as u32,
                fec_rec,
                0,
                false,
                now_us - rtt_us,
                0,
            );
            let act = abr.poll_action(now_us, false);
            fps.update(&abr, now_us, false, false);
            if tick >= 60 {
                fec_group_seen = act.fec_group_size;
                assert!(
                    !abr.is_stressed(now_us),
                    "20 ms radio jitter alone must not set congestion stress at tick {tick}"
                );
                assert!(
                    abr.is_jittery(now_us),
                    "20 ms radio jitter must mark link jittery for FEC boost at tick {tick}"
                );
                assert_eq!(
                    fps.ceiling(),
                    60,
                    "4G/LTE with 20 ms jitter and 1% FEC-repaired loss must hold 60 fps (tick={tick}, kbps={})",
                    abr.current_kbps()
                );
            }
        }

        let end_kbps = abr.current_kbps();
        assert!(
            (5_000..=10_000).contains(&end_kbps),
            "4G/LTE should hold 5-10 Mbps (got {end_kbps} kbps)"
        );
        assert_eq!(
            fec_group_seen, 8,
            "4G/LTE with 20 ms jitter / 1% loss should select 12.5% FEC (group 8)"
        );
    }

    #[test]
    fn near_3g_stabilizes_at_20_to_30_fps_and_recovers_within_5s() {
        // Scenario (c): Near-3G mobile (230 ms RTT, 40 ms jitter, 2% loss, 1.2 Mbps bottleneck)
        // stabilizes cleanly at 20-30 fps with 25% FEC (group 4), scaled 180 ms IDR retry
        // cooldown, and recovers to >= 15 Mbps within <= 5 s once bandwidth opens up.
        let mut abr = LiveVideoAbr::new(1, 6_000, 750, 35_000);
        let mut fps = AdaptiveFps::new(60);
        let step_us: u64 = 33_333; // ~30 Hz ACK cadence on 3G
        let mut now_us: u64 = 1_000_000;
        let mut seq: u32 = 0;
        let mut decoded: u32 = 0;
        let mut fec_rec: u32 = 0;
        let mut drops: u32 = 0;
        let mut queue_ms: f64 = 0.0;

        // Phase 1: 6 seconds on constrained 1.2 Mbps Near-3G link (230 ms RTT, 40 ms jitter, 2% loss).
        for tick in 1..=180u64 {
            now_us += step_us;
            seq += 1;
            let send_mbps = (abr.current_kbps() as f64) / 1_000.0;
            let cap_mbps = 1.2;
            // Simple token-bucket queue model at 1.2 Mbps bottleneck.
            let delta_q = ((send_mbps - cap_mbps) / cap_mbps) * 33.3;
            queue_ms = (queue_ms + delta_q).clamp(0.0, 260.0);

            let jitter_ms = match tick % 3 {
                0 => 0.0,
                1 => 20.0,
                _ => 40.0,
            };
            let rtt_us = ((230.0 + queue_ms + jitter_ms) * 1_000.0) as u64;
            if tick.is_multiple_of(50) {
                fec_rec += 1;
            }
            if tick.is_multiple_of(100) && queue_ms > 40.0 {
                drops += 1;
            } else {
                decoded += 1;
            }
            abr.on_video_ack(
                now_us,
                1,
                seq,
                decoded,
                fec_rec,
                drops,
                false,
                now_us - rtt_us,
                0,
            );
            let _ = abr.poll_action(now_us, false);
            fps.update(&abr, now_us, false, false);
        }

        let phase1_kbps = abr.current_kbps();
        let phase1_fps = fps.ceiling();
        let phase1_act = abr.poll_action(now_us, false);
        assert!(
            phase1_kbps <= 2_500,
            "Near-3G 1.2 Mbps cap must bring bitrate down near link capacity (got {phase1_kbps} kbps)"
        );
        assert!(
            phase1_fps == 20 || phase1_fps == 30,
            "Near-3G must stabilize at 20 or 30 fps (got {phase1_fps} fps at {phase1_kbps} kbps)"
        );
        assert_eq!(
            phase1_act.fec_group_size,
            4,
            "Near-3G >= 1.5% loss must escalate to 25% FEC (group 4, loss_rate={:.4})",
            abr.inner.ema_loss_rate()
        );
        assert_eq!(
            abr.idr_retry_cooldown_us(),
            180_000,
            "230 ms RTT must clamp IDR retry cooldown to 180 ms"
        );

        // Verify direct < 1_200 kbps explicitly selects the 20 fps rung.
        abr.inner.current_mbps = 1.0;
        fps.update(&abr, now_us + 1_000, false, false);
        assert_eq!(fps.ceiling(), 20);

        // Phase 2: Bandwidth returns (clean link, 0 queue, 0 loss) — even starting at 750 kbps
        // without a path switch, bitrate must recover to >= 15 Mbps within <= 5 seconds.
        abr.inner.current_mbps = 0.75;
        let recovery_start_us = now_us + 50_000;
        let mut t = recovery_start_us;
        while t <= recovery_start_us + 5_000_000 {
            seq += 1;
            decoded += 1;
            abr.on_video_ack(t, 1, seq, decoded, fec_rec, drops, false, t - 230_000, 0);
            let _ = abr.poll_action(t, false);
            fps.update(&abr, t, false, false);
            t += 25_000;
        }
        assert!(
            abr.current_kbps() >= 15_000,
            "ABR must recover from 750 kbps to >= 15 Mbps within 5 s once bandwidth returns (got {} kbps)",
            abr.current_kbps()
        );
    }

    #[test]
    fn path_switch_none_avoids_fec_blackout_and_lower_rtt_rearms_startup() {
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        for tick in 1..=10u64 {
            let now = 1_000_000 + tick * 50_000;
            rtt_ack(&mut abr, now, tick as u32, 60_000);
            let _ = abr.poll_action(now, false);
        }
        assert_eq!(abr.poll_action(1_510_000, false).fec_group_size, 16);
        assert_eq!(abr.idr_retry_cooldown_us(), 90_000); // 60 + 30 ms

        // `on_path_switch(..., None)` retains WAN FEC across the rebind gap (no FEC blackout).
        abr.on_path_switch(1_520_000, None);
        assert_eq!(abr.poll_action(1_530_000, false).fec_group_size, 16);

        // Switching from 60 ms -> 5 ms (< 60 * 0.6) snaps ema_rtt_ms on first batch and re-arms
        // startup probing for rapid ramp-up.
        abr.inner.in_startup = false;
        abr.inner.current_mbps = 2.0;
        rtt_ack(&mut abr, 1_580_000, 11, 5_000);
        let act = abr.poll_action(1_580_000, false);
        assert_eq!(act.fec_group_size, 0);
        assert!(abr.inner.in_startup);
        assert_eq!(abr.idr_retry_cooldown_us(), 60_000); // clamped (5 + 30 -> 60 ms)
    }

    #[test]
    fn lan_wifi_scan_with_one_lost_frame_uses_gentler_floor_and_recovers_to_80pct() {
        // Part A: VirtualAbrV4 LAN cliff floor (`min_rtt = 3 ms`, 150 ms scan queue) clamps to
        // 0.35x instead of collapsing by 88% to 0.12x; WAN (`min_rtt = 30 ms`) keeps 0.12x.
        let mut lan = VirtualAbrV4::new(0.75, 50.0);
        lan.current_mbps = 40.0;
        lan.on_tick(50_000, &[3.0], 0.0, 0);
        assert!(lan.check_fast_cliff(100_000, Some(153.0), 0.0).is_some());
        assert!(
            lan.current_mbps >= 14.0 - 1e-6,
            "3 ms LAN severe cliff cut must floor at 0.35x (got {} Mbps from 40 Mbps)",
            lan.current_mbps
        );

        let mut wan = VirtualAbrV4::new(0.75, 50.0);
        wan.current_mbps = 40.0;
        wan.on_tick(50_000, &[30.0], 0.0, 0);
        assert!(wan.check_fast_cliff(100_000, Some(1_030.0), 0.0).is_some());
        assert!(
            (wan.current_mbps - 4.8).abs() < 1e-6,
            "WAN severe cliff cut must keep 0.12x floor (got {} Mbps)",
            wan.current_mbps
        );

        // Part B: LiveVideoAbr 3 ms LAN streaming at 40 Mbps hits a 150 ms Wi-Fi background scan
        // with 1 dropped frame (both cliff-cut-on-ACK and silence-cut-before-ACK paths), then
        // recovers to >= 80% (32 Mbps) promptly once ACKs return to baseline RTT with 0 drops.
        let mut abr = LiveVideoAbr::new(1, 40_000, 750, 50_000);
        let mut now_us: u64 = 0;
        let mut seq: u32 = 0;
        for _ in 1..=10 {
            now_us += 16_667;
            seq += 1;
            abr.on_video_ack(now_us, 1, seq, seq, 0, 0, false, now_us - 3_000, 0);
            let _ = abr.poll_action(now_us, false);
        }
        let pre_scan_kbps = abr.current_kbps();
        assert!((abr.min_rtt_ms() - 3.0).abs() < 0.1);

        // 150 ms Wi-Fi scan pause returns with 1 lost frame and 152 ms fresh held probe RTT.
        now_us += 150_000;
        seq += 1;
        let drain = abr.on_video_ack(now_us, 1, seq, seq - 1, 0, 1, true, now_us - 152_000, 0);
        assert!(drain.is_some());
        let cut_kbps = abr.current_kbps();
        assert!(
            cut_kbps >= (pre_scan_kbps as f64 * 0.29) as u32,
            "LAN scan cut must not collapse by 88% (cut={cut_kbps}, pre={pre_scan_kbps})"
        );
        let _ = abr.poll_action(now_us, false);

        // Subsequent ACK still waiting for keyframe must NOT restore early.
        now_us += 16_667;
        seq += 1;
        abr.on_video_ack(now_us, 1, seq, seq - 1, 0, 1, true, now_us - 3_500, 0);
        assert_eq!(abr.current_kbps(), cut_kbps);

        // Recovery ACK ~300 ms after cut (inside 350 ms LAN window, past 250 ms WAN window):
        // zero new drops, !needs_keyframe, baseline RTT -> restores to >= 80% of pre-scan bitrate.
        now_us += 280_000;
        seq += 1;
        abr.on_video_ack(now_us, 1, seq, seq, 0, 1, false, now_us - 3_500, 0);
        let restored_kbps = abr.current_kbps();
        assert!(
            restored_kbps >= (pre_scan_kbps as f64 * 0.80).round() as u32,
            "LAN Wi-Fi scan with 1 lost frame must recover to >= 80% (restored={restored_kbps}, pre={pre_scan_kbps})"
        );

        // Part B2: Silence cut fires during the scan before the ACK with 1 lost frame arrives.
        let mut sc = LiveVideoAbr::new(1, 40_000, 750, 50_000);
        let mut s_now: u64 = 0;
        let mut s_seq: u32 = 0;
        for _ in 1..=10 {
            s_now += 16_667;
            s_seq += 1;
            sc.on_video_ack(s_now, 1, s_seq, s_seq, 0, 0, false, s_now - 3_000, 0);
            let _ = sc.poll_action(s_now, false);
        }
        let s_pre = sc.current_kbps();
        s_now += 130_000;
        let _ = sc.poll_action(s_now, false);
        s_now += 16_667;
        let _ = sc.poll_action(s_now, false);
        assert!(sc.current_kbps() < s_pre, "silence cut should have fired");
        // First post-scan ACK reports 1 dropped frame + normal RTT, then next clean ACK restores.
        s_now += 10_000;
        s_seq += 1;
        sc.on_video_ack(s_now, 1, s_seq, s_seq - 1, 0, 1, true, s_now - 3_500, 0);
        s_now += 16_667;
        s_seq += 1;
        sc.on_video_ack(s_now, 1, s_seq, s_seq, 0, 1, false, s_now - 3_500, 0);
        assert!(
            sc.current_kbps() >= (s_pre as f64 * 0.80).round() as u32,
            "silence-cut LAN scan with 1 lost frame must recover to >= 80% (got {}, pre={s_pre})",
            sc.current_kbps()
        );

        // Part C: Heavy burst (> 2 drops) on LAN still clears pending_false_alarm permanently.
        let mut burst = LiveVideoAbr::new(1, 40_000, 750, 50_000);
        let mut b_now: u64 = 0;
        let mut b_seq: u32 = 0;
        for _ in 1..=10 {
            b_now += 16_667;
            b_seq += 1;
            burst.on_video_ack(b_now, 1, b_seq, b_seq, 0, 0, false, b_now - 3_000, 0);
            let _ = burst.poll_action(b_now, false);
        }
        let b_pre = burst.current_kbps();
        b_now += 150_000;
        b_seq += 1;
        let _ = burst.on_video_ack(b_now, 1, b_seq, b_seq - 3, 0, 3, true, b_now - 152_000, 0);
        let b_cut = burst.current_kbps();
        assert!(b_cut < b_pre / 2);
        b_now += 16_667;
        b_seq += 1;
        burst.on_video_ack(b_now, 1, b_seq, b_seq, 0, 3, false, b_now - 3_500, 0);
        assert_eq!(burst.current_kbps(), b_cut);

        // Part D: Three consecutive 1-drop ACKs on LAN exceed the 2-drop cumulative budget
        // across the recovery window and cancel pending_false_alarm so a later clean ACK
        // neither restores 80% nor clears the congestion hold.
        let mut rep = LiveVideoAbr::new(1, 40_000, 750, 50_000);
        let mut r_now: u64 = 0;
        let mut r_seq: u32 = 0;
        for _ in 1..=10 {
            r_now += 16_667;
            r_seq += 1;
            rep.on_video_ack(r_now, 1, r_seq, r_seq, 0, 0, false, r_now - 3_000, 0);
            let _ = rep.poll_action(r_now, false);
        }
        // Drop #1 with cliff spike arms pending_false_alarm (1/2 cumulative drops).
        r_now += 150_000;
        r_seq += 1;
        let _ = rep.on_video_ack(r_now, 1, r_seq, r_seq - 1, 0, 1, true, r_now - 152_000, 0);
        assert!(rep.pending_false_alarm.is_some());
        // Drop #2 (2/2 cumulative drops).
        r_now += 20_000;
        r_seq += 1;
        let _ = rep.on_video_ack(r_now, 1, r_seq, r_seq - 2, 0, 2, true, r_now - 50_000, 0);
        assert!(rep.pending_false_alarm.is_some());
        // Drop #3 (3 > 2 cumulative drops) cancels pending_false_alarm.
        r_now += 20_000;
        r_seq += 1;
        let _ = rep.on_video_ack(r_now, 1, r_seq, r_seq - 3, 0, 3, true, r_now - 40_000, 0);
        assert!(rep.pending_false_alarm.is_none());
        let r_cut = rep.current_kbps();
        let hold_before_clean = rep.inner.hold_until_us;
        // Subsequent clean ACK must NOT restore 80% or cancel the hold window.
        r_now += 20_000;
        r_seq += 1;
        rep.on_video_ack(r_now, 1, r_seq, r_seq, 0, 3, false, r_now - 3_500, 0);
        assert_eq!(rep.current_kbps(), r_cut);
        assert_eq!(rep.inner.hold_until_us, hold_before_clean);

        // Part E: Boundary case — an isolated drop at t=0 starts the pre-cliff window, a
        // cliff+drop at t=340 ms arms recovery, then drops at t=360 ms and t=380 ms (past
        // t=0 + 350 ms) must NOT reset the active recovery window's drop budget.
        let mut bnd = LiveVideoAbr::new(1, 40_000, 750, 50_000);
        let mut t_us: u64 = 1_000_000;
        let mut t_seq: u32 = 0;
        for _ in 1..=10 {
            t_us += 16_667;
            t_seq += 1;
            bnd.on_video_ack(t_us, 1, t_seq, t_seq, 0, 0, false, t_us - 3_000, 0);
            let _ = bnd.poll_action(t_us, false);
        }
        // t = +0 ms: isolated drop #1 (no cliff) starts lan_window_start_us.
        let drop0_us = t_us + 20_000;
        t_seq += 1;
        bnd.on_video_ack(
            drop0_us,
            1,
            t_seq,
            t_seq - 1,
            0,
            1,
            false,
            drop0_us - 3_000,
            0,
        );
        // t = +340 ms: cliff + drop #2 arms pending_false_alarm (drops_in_window = 2).
        let cliff_us = drop0_us + 340_000;
        t_seq += 1;
        let _ = bnd.on_video_ack(
            cliff_us,
            1,
            t_seq,
            t_seq - 2,
            0,
            2,
            true,
            cliff_us - 152_000,
            0,
        );
        assert!(bnd.pending_false_alarm.is_some());
        // t = +360 ms (past drop0_us + 350 ms!): drop #3 MUST cancel pending_false_alarm.
        let d3_us = drop0_us + 360_000;
        t_seq += 1;
        let _ = bnd.on_video_ack(d3_us, 1, t_seq, t_seq - 3, 0, 3, true, d3_us - 40_000, 0);
        assert!(bnd.pending_false_alarm.is_none());
        let bnd_cut = bnd.current_kbps();
        // t = +380 ms: drop #4 keeps pending_false_alarm cleared; clean ACK at +400 ms cannot restore.
        let d4_us = drop0_us + 380_000;
        t_seq += 1;
        let _ = bnd.on_video_ack(d4_us, 1, t_seq, t_seq - 4, 0, 4, true, d4_us - 40_000, 0);
        assert!(bnd.pending_false_alarm.is_none());
        let bnd_after_d4 = bnd.current_kbps();
        assert!(bnd_after_d4 <= bnd_cut);
        let clean_us = drop0_us + 400_000;
        t_seq += 1;
        bnd.on_video_ack(clean_us, 1, t_seq, t_seq, 0, 4, false, clean_us - 3_500, 0);
        assert_eq!(bnd.current_kbps(), bnd_after_d4);
    }

    #[test]
    fn repeated_genuine_drops_cut_and_hold_instead_of_ratcheting_upward_while_fec_only_recovers() {
        // Prime ABR out of startup with clean_ticks >= 6 (active multiplicative recovery regime)
        // at 10 Mbps on a clean 20 ms RTT path (low queue delay).
        let mut abr = LiveVideoAbr::new(1, 10_000, 750, 35_000);
        abr.inner.in_startup = false;
        let mut now_us: u64 = 1_000_000;
        let mut seq: u32 = 0;
        let mut decoded: u32 = 0;
        for _ in 0..8 {
            now_us += 50_000;
            seq += 1;
            decoded += 3;
            abr.on_video_ack(now_us, 1, seq, decoded, 0, 0, false, now_us - 20_000, 0);
            let _ = abr.poll_action(now_us, false);
        }
        assert!(
            abr.inner.clean_ticks >= 6,
            "expected active multiplicative recovery before drops (clean_ticks={})",
            abr.inner.clean_ticks
        );
        let pre_drop_kbps = abr.current_kbps();

        // Inject genuine frame drops every 150 ms with zero queue buildup (`rtt == min_rtt`).
        // Without resetting `clean_ticks` + setting `hold_until_us`, a 0.85x cut followed by
        // 2 clean ticks of 1.25x multiplicative recovery would ratchet bitrate UP (+6.25%/drop).
        let mut drops: u32 = 0;
        let mut prev_drop_kbps = pre_drop_kbps;
        for round in 1..=5u32 {
            now_us += 50_000;
            seq += 1;
            drops += 1;
            abr.on_video_ack(now_us, 1, seq, decoded, 0, drops, false, now_us - 20_000, 0);
            assert_eq!(abr.inner.clean_ticks, 0);
            assert!(abr.inner.hold_until_us >= now_us + 150_000);
            let _ = abr.poll_action(now_us, false);
            let after_drop_kbps = abr.current_kbps();
            assert!(
                after_drop_kbps < prev_drop_kbps,
                "round {round}: genuine drop must strictly reduce bitrate ({after_drop_kbps} vs {prev_drop_kbps})"
            );

            // Two clean 50 ms ticks inside the 150 ms hold window must NOT ramp bitrate back up.
            for _ in 0..2 {
                now_us += 50_000;
                seq += 1;
                decoded += 3;
                abr.on_video_ack(now_us, 1, seq, decoded, 0, drops, false, now_us - 20_000, 0);
                let _ = abr.poll_action(now_us, false);
                assert!(
                    abr.current_kbps() <= after_drop_kbps,
                    "round {round}: hold window must prevent upward ratchet during post-drop ticks ({} > {after_drop_kbps})",
                    abr.current_kbps()
                );
            }
            prev_drop_kbps = abr.current_kbps();
        }
        assert!(
            abr.current_kbps() < pre_drop_kbps / 2,
            "5 genuine drops must cut bitrate significantly below pre-drop ({} vs {pre_drop_kbps})",
            abr.current_kbps()
        );

        // Verify FEC-only recovery (`delta_fec > 0 && delta_drop == 0`) still preserves normal
        // upward recovery without cutting bitrate or resetting `clean_ticks`.
        let mut fec_abr = LiveVideoAbr::new(1, 10_000, 750, 35_000);
        fec_abr.inner.in_startup = false;
        let mut fec_now: u64 = 1_000_000;
        let mut fec_seq: u32 = 0;
        let mut fec_decoded: u32 = 0;
        let mut fec_recovered: u32 = 0;
        for tick in 1..=10u32 {
            fec_now += 50_000;
            fec_seq += 1;
            fec_decoded += 3;
            if tick.is_multiple_of(3) {
                fec_recovered += 1;
            }
            fec_abr.on_video_ack(
                fec_now,
                1,
                fec_seq,
                fec_decoded,
                fec_recovered,
                0,
                false,
                fec_now - 20_000,
                0,
            );
            let _ = fec_abr.poll_action(fec_now, false);
        }
        assert!(
            fec_abr.current_kbps() > 10_000,
            "FEC-only repaired loss must preserve normal bitrate recovery (got {} kbps)",
            fec_abr.current_kbps()
        );
        assert!(fec_abr.inner.clean_ticks >= 6);
    }

    #[test]
    fn same_burst_elevated_acks_do_not_false_cut_while_spaced_spikes_still_confirm() {
        let mut abr = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        let mut now_us: u64 = 1_000_000;
        let mut seq: u32 = 0;
        for i in 1..=6u64 {
            now_us += 16_667;
            seq += 1;
            let rtt_us = if i.is_multiple_of(2) { 7_500 } else { 7_000 };
            abr.on_video_ack(now_us, 1, seq, seq, 0, 0, false, now_us - rtt_us, 0);
            let _ = abr.poll_action(now_us, false);
        }
        assert!((abr.min_rtt_ms() - 7.0).abs() < 0.1);
        let baseline = abr.current_kbps();

        // Sync tick boundary cleanly so `t1..t4` stay inside one 50 ms tick and test cliff
        // confirmation directly rather than `on_tick`.
        now_us += 50_000;
        seq += 1;
        abr.on_video_ack(now_us, 1, seq, seq, 0, 0, false, now_us - 7_000, 0);
        let _ = abr.poll_action(now_us, false);

        // First elevated ACK (90 ms RTT, 0 loss) arms CLIFF_CONFIRM_SAMPLES (1/2).
        // Advance `t1` past the previous probe timestamp so the monotonic watermark accepts it.
        let t1 = now_us + 90_000;
        seq += 1;
        let p1 = t1 - 90_000;
        assert!(
            abr.on_video_ack(t1, 1, seq, seq, 0, 0, false, p1, 0)
                .is_none()
        );
        assert_eq!(abr.rtt_confirm_count, 1);
        assert_eq!(abr.current_kbps(), baseline);

        // Second elevated ACK arriving 3 ms later with a closely spaced pre-pause probe (+2 ms)
        // must NOT self-confirm the cliff cut.
        let t2 = t1 + 3_000;
        seq += 1;
        let p2 = p1 + 2_000;
        assert!(
            abr.on_video_ack(t2, 1, seq, seq, 0, 0, false, p2, 0)
                .is_none()
        );
        assert_eq!(abr.rtt_confirm_count, 1);
        assert_eq!(abr.current_kbps(), baseline);

        // Second burst ACK 8 ms after first with probe +16 ms (same flush window < 12 ms rx)
        // must also NOT self-confirm.
        let t3 = t1 + 8_000;
        seq += 1;
        let p3 = p1 + 16_000;
        assert!(
            abr.on_video_ack(t3, 1, seq, seq, 0, 0, false, p3, 0)
                .is_none()
        );
        assert_eq!(abr.rtt_confirm_count, 1);
        assert_eq!(abr.current_kbps(), baseline);

        // Poll with silence below cliff between ACKs must NOT wipe out the pending elevated RTT
        // anchor, so the genuinely spaced follow-up ACK below still confirms cleanly.
        assert!(abr.poll_action(t3 + 1_000, false).drain_pause_ms.is_none());
        assert_eq!(abr.rtt_confirm_count, 1);

        // Genuinely spaced elevated ACK (>= 16 ms after t1 with probe >= 16 ms past p1) confirms
        // and triggers the cliff cut.
        let t4 = t1 + 16_667;
        seq += 1;
        let p4 = p1 + 16_667;
        assert!(
            abr.on_video_ack(t4, 1, seq, seq, 0, 0, false, p4, 0)
                .is_some()
        );
        assert!(
            abr.current_kbps() < baseline,
            "spaced elevated cliff spike must still cut (got {} vs {baseline})",
            abr.current_kbps()
        );
    }

    #[test]
    fn empty_batch_on_tick_does_not_bypass_cliff_confirm_with_unconfirmed_silence_cut() {
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut abr, now, i as u32, 7_000);
            let _ = abr.poll_action(now, false);
        }
        let baseline = abr.current_kbps();

        // First poll past 120 ms silence (135 ms) lands on a 50 ms tick boundary with an empty
        // batch: must neither fire check_fast_cliff nor let VirtualAbrV4::on_tick cut 0.50x.
        let t_first = 300_000 + 135_000;
        let act1 = abr.poll_action(t_first, false);
        assert!(act1.drain_pause_ms.is_none());
        assert_eq!(
            abr.current_kbps(),
            baseline,
            "unconfirmed single silence sample must not trigger 0.50x on_tick cut"
        );

        // If feedback/media resumes before a second silence sample, `consecutive_elevated` resets
        // so a later isolated 135 ms blip does not accumulate to 2 and false-cut.
        let t_ok = t_first + 20_000;
        let act_ok = abr.poll_action(t_ok, false); // wait: still no ACK yet, so silence = 155 ms
        assert!(act_ok.drain_pause_ms.is_some());
        assert!(abr.current_kbps() < baseline);

        // Verify isolated silence reset: fresh instance sees 135 ms silence, then progress resets
        // silence below cliff, then another isolated 135 ms silence still does NOT cut.
        let mut reset_abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut reset_abr, now, i as u32, 7_000);
            let _ = reset_abr.poll_action(now, false);
        }
        let r_base = reset_abr.current_kbps();
        assert!(
            reset_abr
                .poll_action(435_000, false)
                .drain_pause_ms
                .is_none()
        );
        assert_eq!(reset_abr.silence_confirm_count, 1);
        assert_eq!(reset_abr.current_kbps(), r_base);
        // Progress arrives (non-elevated RTT) -> wait, simulate silence clearing via progress
        // timestamp advance without ACK so we specifically exercise poll_action's else branch.
        reset_abr.last_media_progress_us = 450_000;
        assert!(
            reset_abr
                .poll_action(460_000, false)
                .drain_pause_ms
                .is_none()
        );
        assert_eq!(reset_abr.silence_confirm_count, 0);
        assert!(
            reset_abr
                .poll_action(595_000, false)
                .drain_pause_ms
                .is_none()
        );
        assert_eq!(reset_abr.silence_confirm_count, 1);
        assert_eq!(reset_abr.current_kbps(), r_base);
    }

    #[test]
    fn low_bitrate_20fps_raises_silence_floor_above_150ms_but_still_cuts_blackout() {
        // At 0.75-1.1 Mbps (20 fps, 50 ms spacing), 130-150 ms gaps must not cut even across
        // repeated polls; > 165 ms / 500 ms blackouts must still cut.
        for init_kbps in [750u32, 1_100u32] {
            let mut abr = LiveVideoAbr::new(1, init_kbps, 500, 35_000);
            for i in 1..=6u64 {
                let now = i * 50_000;
                rtt_ack(&mut abr, now, i as u32, 7_000);
                let _ = abr.poll_action(now, false);
            }
            // Pin bitrate to the 20 fps rung after startup warmup ramps past 1.2 Mbps.
            abr.inner.current_mbps = f64::from(init_kbps) / 1_000.0;
            let base = abr.current_kbps();
            // 130 ms and 150 ms silence polls must NOT trip a silence cut.
            for t in [430_000u64, 450_000u64] {
                let act = abr.poll_action(t, false);
                assert!(
                    act.drain_pause_ms.is_none(),
                    "init={init_kbps}: silence {} ms must not trip cliff at 20 fps",
                    (t - 300_000) / 1_000
                );
                assert_eq!(abr.current_kbps(), base);
            }
            // Genuine 500 ms blackout (with 2 confirming polls past 165 ms) still cuts.
            let _ = abr.poll_action(480_000, false);
            let act_cut = abr.poll_action(800_000, false);
            assert!(
                act_cut.drain_pause_ms.is_some(),
                "init={init_kbps}: 500 ms blackout must still trip cliff cut"
            );
            // `LiveVideoAbr::new` enforces a 750 kbps floor, so 750 stays clamped while 1_100 cuts.
            if init_kbps > 750 {
                assert!(abr.current_kbps() < base);
            } else {
                assert_eq!(abr.current_kbps(), 750);
            }
        }

        // Direct VirtualAbrV4::on_tick empty-batch check at 1.0 Mbps.
        let mut inner = VirtualAbrV4::new(0.5, 35.0);
        inner.current_mbps = 1.0;
        inner.on_tick(50_000, &[7.0], 0.0, 0);
        assert_eq!(inner.on_tick(200_000, &[], 150.0, 0), 1.0);
        assert!(inner.on_tick(350_000, &[], 200.0, 0) < 1.0);
    }

    #[test]
    fn lan_075mbps_with_15_to_16ms_rtt_jitter_still_increments_clean_ticks_and_recovers() {
        let mut abr = VirtualAbrV4::new(0.75, 35.0);
        abr.current_mbps = 0.75;
        abr.in_startup = false;
        // Anchor LAN baseline at 6 ms RTT.
        abr.on_tick(50_000, &[6.0, 7.0], 0.0, 0);
        assert!((abr.min_rtt() - 6.0).abs() < 0.01);

        // Simulate 1.2 s of 15-16 ms LAN Wi-Fi jitter (no congestion, 0 loss).
        // Low-rate LAN (`< 4.0 Mbps`) increments `clean_ticks` and climbs past 4.0 Mbps,
        // where the stricter high-rate `recovery_ms` takes over.
        let mut saw_clean_tick_below_4m = false;
        for tick in 2..=25u64 {
            let now_us = tick * 50_000;
            let batch = if tick.is_multiple_of(2) {
                [15.0, 16.0]
            } else {
                [15.5, 16.5]
            };
            let was_low_rate = abr.current_mbps < 4.0;
            abr.on_tick(now_us, &batch, 0.0, 0);
            if was_low_rate && abr.clean_ticks > 0 {
                saw_clean_tick_below_4m = true;
            }
        }
        assert!(
            saw_clean_tick_below_4m,
            "LAN 0.75 Mbps with 15-16 ms RTT jitter must increment clean_ticks below 4 Mbps"
        );
        assert!(
            abr.current_mbps >= 4.0,
            "LAN 0.75 Mbps with 15-16 ms RTT jitter must recover upward (got {} Mbps)",
            abr.current_mbps
        );
    }

    #[test]
    fn blackout_after_path_switch_none_cuts_down_after_grace() {
        let mut abr = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut abr, now, i as u32, 7_000);
            let _ = abr.poll_action(now, false);
        }
        assert_eq!(abr.current_kbps(), 35_000);

        let switch_us = 320_000;
        abr.on_path_switch(switch_us, None);
        assert!(abr.min_rtt_ms().is_infinite());

        // 2 seconds without any feedback: grace holds for 250 ms, then the finite 160 ms
        // fallback cuts bitrate down steeply.
        let mut now_us = switch_us;
        for _ in 0..40 {
            now_us += 50_000;
            let _ = abr.poll_action(now_us, false);
        }
        assert!(
            abr.current_kbps() <= 1_000,
            "2 s blackout after on_path_switch(None) must cut down (got {} kbps)",
            abr.current_kbps()
        );
    }

    #[test]
    fn isolated_150ms_ack_does_not_batch_cut_while_sustained_or_loss_cuts() {
        // LiveVideoAbr: single isolated 150 ms ACK against 7 ms baseline with 0 loss must NOT
        // enter rtt_batch and trigger a 0.50x cut (35 -> 17.50 Mbps).
        let mut live = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut live, now, i as u32, 7_000);
            let _ = live.poll_action(now, false);
        }
        let baseline = live.current_kbps();
        assert_eq!(baseline, 35_000);
        // Probe timestamp `300_000` is strictly newer than the last baseline probe (`293_000`).
        assert!(rtt_ack(&mut live, 450_000, 7, 150_000).is_none());
        let _ = live.poll_action(450_000, false);
        assert_eq!(
            live.current_kbps(),
            baseline,
            "isolated 150 ms ACK with 0 loss must not batch-cut"
        );
        // Recovery back to 7 ms leaves bitrate untouched.
        assert!(rtt_ack(&mut live, 500_000, 8, 7_000).is_none());
        let _ = live.poll_action(500_000, false);
        assert_eq!(live.current_kbps(), baseline);

        // Direct VirtualAbrV4::on_tick: single isolated 150 ms batch with 0 CE does not cut,
        // while a second consecutive elevated tick cuts promptly.
        let mut inner = VirtualAbrV4::new(0.75, 35.0);
        inner.current_mbps = 35.0;
        inner.on_tick(50_000, &[7.0], 0.0, 0);
        assert_eq!(inner.on_tick(100_000, &[150.0], 0.0, 0), 35.0);
        assert!(inner.on_tick(150_000, &[150.0], 0.0, 0) < 35.0);

        // Genuine loss still cuts promptly on the first elevated ACK.
        let mut loss_live = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut loss_live, now, i as u32, 7_000);
            let _ = loss_live.poll_action(now, false);
        }
        assert!(
            loss_live
                .on_video_ack(450_000, 1, 7, 6, 0, 1, true, 450_000 - 150_000, 0)
                .is_some()
        );
        assert!(loss_live.current_kbps() < baseline);
    }

    #[test]
    fn silence_poll_does_not_combine_with_delayed_ack_and_stale_anchor_expires() {
        // Part A: 125 ms silence poll followed 1 ms later by a delayed ACK must NOT cut
        // 35 -> 12.25 Mbps.
        let mut abr = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut abr, now, i as u32, 7_000);
            let _ = abr.poll_action(now, false);
        }
        assert_eq!(abr.current_kbps(), 35_000);
        assert!(abr.poll_action(425_000, false).drain_pause_ms.is_none());
        assert_eq!(abr.silence_confirm_count, 1);
        assert_eq!(abr.rtt_confirm_count, 0);
        assert!(rtt_ack(&mut abr, 426_000, 7, 130_000).is_none());
        assert_eq!(abr.rtt_confirm_count, 1);
        assert_eq!(
            abr.current_kbps(),
            35_000,
            "silence poll + delayed ACK 1 ms later must not bypass 2-sample confirmation"
        );
        let _ = abr.poll_action(426_000, false);
        assert_eq!(abr.current_kbps(), 35_000);
        assert_eq!(abr.silence_confirm_count, 0);

        // Part B: Elevated RTT anchor followed by 2 seconds of invalid holds expires and does
        // NOT confirm a single isolated spike 2 seconds later.
        let mut stale = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut stale, now, i as u32, 7_000);
            let _ = stale.poll_action(now, false);
        }
        assert!(rtt_ack(&mut stale, 420_000, 7, 120_000).is_none());
        assert_eq!(stale.rtt_confirm_count, 1);

        let mut seq = 7u32;
        for step in 1..=20u64 {
            let now = 420_000 + step * 100_000;
            seq += 1;
            // hold_us (60_000) >= raw_us (4_000): invalid hold sample.
            stale.on_video_ack(now, 1, seq, seq, 0, 0, false, now - 4_000, 60_000);
            let _ = stale.poll_action(now, false);
        }
        assert_eq!(stale.current_kbps(), 35_000);
        // Probe timestamp `2_425_000` is strictly newer than the last invalid hold (`2_416_000`).
        let later = 420_000 + 2_125_000;
        seq += 1;
        assert!(rtt_ack(&mut stale, later, seq, 120_000).is_none());
        assert_eq!(
            stale.rtt_confirm_count, 1,
            "stale RTT anchor must expire after 2 s and restart confirmation"
        );
        assert_eq!(stale.current_kbps(), 35_000);
    }

    #[test]
    fn alternating_older_echo_probes_do_not_prevent_blackout_cut() {
        let mut abr = LiveVideoAbr::new(1, 25_000, 750, 35_000);
        for i in 1..=4u64 {
            let now = i * 50_000;
            abr.on_video_ack(now, 1, i as u32, i as u32, 0, 0, false, now - 5_000, 0);
            let _ = abr.poll_action(now, false);
        }
        let baseline = abr.current_kbps();
        // Media stops after t=200ms; receiver alternates between older probes 190_000 and 195_000.
        for i in 5..=14u64 {
            let now = i * 50_000;
            let probe = if i.is_multiple_of(2) {
                195_000
            } else {
                190_000
            };
            let hold = (now - 200_000) as u32;
            abr.on_video_ack(now, 1, i as u32, 4, 0, 0, false, probe, hold);
            let _ = abr.poll_action(now, false);
        }
        assert!(
            abr.current_kbps() < baseline / 2,
            "alternating older echo probes must not prevent blackout silence cut (got {}, baseline {})",
            abr.current_kbps(),
            baseline
        );
    }

    #[test]
    fn silence_floor_covers_1400kbps_20fps_hysteresis_range() {
        let mut abr = LiveVideoAbr::new(1, 1_400, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut abr, now, i as u32, 7_000);
            let _ = abr.poll_action(now, false);
        }
        // Pin at 1_400 kbps (still 20 fps under AdaptiveFps hysteresis and < 1_800 kbps).
        abr.inner.current_mbps = 1.4;
        assert_eq!(abr.current_kbps(), 1_400);

        for t in [430_000u64, 450_000u64] {
            let act = abr.poll_action(t, false);
            assert!(
                act.drain_pause_ms.is_none(),
                "1_400 kbps (20 fps): silence {} ms must not cut",
                (t - 300_000) / 1_000
            );
            assert_eq!(abr.current_kbps(), 1_400);
        }

        // Blackout past 165 ms with confirming polls still cuts.
        let _ = abr.poll_action(480_000, false);
        let act_cut = abr.poll_action(530_000, false);
        assert!(act_cut.drain_pause_ms.is_some());
        assert!(abr.current_kbps() < 1_400);
    }

    #[test]
    fn lan_high_rate_with_steady_9ms_queue_and_ce_does_not_accelerate_to_35mbps() {
        let mut abr = VirtualAbrV4::new(0.75, 35.0);
        abr.current_mbps = 10.0;
        abr.in_startup = false;
        abr.on_tick(50_000, &[6.0], 0.0, 0);

        // 1.05 s (21 ticks) of steady 9 ms queue (RTT = 15 ms vs 6 ms baseline) with continuing CE.
        for tick in 2..=22u64 {
            abr.on_tick(tick * 50_000, &[15.0], 0.0, tick - 1);
        }
        assert!(
            abr.current_mbps < 20.0,
            "10 Mbps LAN stream with steady 9 ms queue and continuing CE must not accelerate to 35 Mbps in 1 s (got {} Mbps)",
            abr.current_mbps
        );
    }

    #[test]
    fn fresh_ack_clears_silence_confirmation_between_two_125ms_gaps() {
        let mut abr = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut abr, now, i as u32, 7_000);
            let _ = abr.poll_action(now, false);
        }
        assert_eq!(abr.current_kbps(), 35_000);

        // First 125 ms silence poll sets silence_confirm_count = 1.
        let t1 = 425_000;
        let act1 = abr.poll_action(t1, false);
        assert!(act1.drain_pause_ms.is_none());
        assert_eq!(abr.current_kbps(), 35_000);

        // Healthy fresh 7 ms ACK arrives -> must clear silence confirmation.
        let t_ack = 430_000;
        rtt_ack(&mut abr, t_ack, 7, 7_000);

        // Second separate 125 ms silence gap must start fresh at count 1, NOT cut 35 -> 12.25.
        let t2 = t_ack + 125_000;
        let act2 = abr.poll_action(t2, false);
        assert!(act2.drain_pause_ms.is_none());
        assert_eq!(
            abr.current_kbps(),
            35_000,
            "healthy ACK between two 125 ms gaps must clear silence confirmation"
        );
    }

    #[test]
    fn empty_ticks_reset_elevated_queue_ticks_before_isolated_spike() {
        let mut abr = VirtualAbrV4::new(0.75, 35.0);
        abr.current_mbps = 35.0;
        abr.in_startup = false;
        abr.on_tick(50_000, &[7.0], 0.0, 0);

        // One tick with a mild 9 ms queue (RTT = 16 ms), followed by two empty ticks.
        abr.on_tick(100_000, &[16.0], 0.0, 0);
        abr.on_tick(150_000, &[], 50.0, 0);
        abr.on_tick(200_000, &[], 100.0, 0);

        // Single isolated 150 ms sample after empty ticks must NOT cut 35 -> 17.5 Mbps.
        abr.on_tick(250_000, &[150.0], 0.0, 0);
        assert_eq!(
            abr.current_mbps, 35.0,
            "empty ticks must reset elevated_queue_ticks before an isolated spike"
        );
    }

    #[test]
    fn silence_floor_persists_through_adaptive_fps_promotion_hold_above_1800kbps() {
        let mut abr = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        let mut afps = AdaptiveFps::new(60);
        for i in 1..=6u64 {
            let now = i * 50_000;
            rtt_ack(&mut abr, now, i as u32, 6_000);
            let _ = abr.poll_action(now, false);
            afps.update(&abr, now, false, false);
        }

        // Drop into 20 fps territory (< 1.2 Mbps) and run a tick so the low-fps hold window arms.
        abr.inner.current_mbps = 1.0;
        abr.inner.in_startup = false;
        let t_low = 350_000;
        rtt_ack(&mut abr, t_low, 7, 6_000);
        let _ = abr.poll_action(t_low, false);
        afps.update(&abr, t_low, false, false);
        assert_eq!(afps.ceiling(), 20);

        // Bitrate climbs past 1.8 Mbps while AdaptiveFps is still inside its 500 ms promotion hold.
        abr.inner.current_mbps = 1.953;
        let t_climb = 450_000;
        rtt_ack(&mut abr, t_climb, 8, 6_000);
        let _ = abr.poll_action(t_climb, false);
        afps.update(&abr, t_climb, false, false);
        assert_eq!(afps.ceiling(), 20);
        let before_silence = abr.current_kbps();
        assert!(before_silence >= 1_953);

        // Two silence polls at 130 ms and 150 ms must NOT cut back to 750 kbps during promotion hold.
        for delta in [130_000u64, 150_000u64] {
            let act = abr.poll_action(t_climb + delta, false);
            assert!(
                act.drain_pause_ms.is_none(),
                "silence {} ms during 20 fps promotion hold at {} kbps must not cut",
                delta / 1_000,
                before_silence
            );
            assert_eq!(abr.current_kbps(), before_silence);
        }

        // A path switch while AdaptiveFps is still at 20 fps restarts the 500 ms promotion hold:
        // after the 250 ms rebind grace, 130 ms and 150 ms polls still must NOT cut.
        let t_switch = t_climb + 200_000;
        abr.on_path_switch(t_switch, Some(6.0));
        rtt_ack(&mut abr, t_switch + 260_000, 9, 6_000);
        let _ = abr.poll_action(t_switch + 260_000, false);
        let before_rebind_silence = abr.current_kbps();
        for delta in [130_000u64, 150_000u64] {
            let act = abr.poll_action(t_switch + 260_000 + delta, false);
            assert!(
                act.drain_pause_ms.is_none(),
                "post-rebind silence {} ms during 20 fps hold must not cut",
                delta / 1_000
            );
            assert_eq!(abr.current_kbps(), before_rebind_silence);
        }
    }

    /// What a sender does over a link that falls silent for `stall_ms` every `period_ms`, holding
    /// what it is given and delivering it in one burst, less the first `lost` frames of each stall.
    struct StallRun {
        /// Mean target while the link was open, as a share of the target before the stalls.
        open_share: f64,
        /// Share of the open time spent at 60 fps.
        open_at_60: f64,
        end_kbps: u32,
    }

    fn run_stalls(stalls: u64, period_ms: u64, stall_ms: u64, lost: u32) -> StallRun {
        const HALF_RTT_US: u64 = 2_500;
        let mut abr = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        let mut fps = AdaptiveFps::new(60);
        // Frames under way: when each is acknowledged, its ID, when it was sent, lost, keyframe.
        let mut pipe: VecDeque<(u64, u32, u64, bool, bool)> = VecDeque::new();
        let (mut frame, mut ack_seq, mut dropped, mut decoded) = (0u32, 0u32, 0u32, 0u32);
        let (mut needs_keyframe, mut send_keyframe) = (false, false);
        let (mut next_send, mut drain_until) = (0u64, 0u64);
        let warm_us = 2_000_000;
        let end_us = warm_us + stalls * period_ms * 1_000;
        let stall = |t: u64| {
            let since = t.checked_sub(warm_us)?;
            let start = warm_us + since / (period_ms * 1_000) * (period_ms * 1_000);
            (t < end_us && t < start + stall_ms * 1_000)
                .then_some((start, start + stall_ms * 1_000))
        };
        let (mut open, mut sum, mut at_60, mut before) = (0u64, 0.0, 0u64, 0u32);
        for now in (0..end_us + 1_000_000).step_by(1_000) {
            while pipe.front().is_some_and(|f| f.0 <= now) {
                let (at, id, sent, gone, key) = pipe.pop_front().unwrap();
                if gone {
                    dropped += 1;
                    needs_keyframe = true;
                    continue;
                }
                if key {
                    needs_keyframe = false;
                }
                if !needs_keyframe {
                    decoded = id;
                }
                ack_seq += 1;
                let drain =
                    abr.on_video_ack(at, 1, ack_seq, decoded, 0, dropped, needs_keyframe, sent, 0);
                drain_until = drain_until.max(at + drain.unwrap_or(0) * 1_000);
            }
            if now % 10_000 == 0 {
                let act = abr.poll_action(now, false);
                fps.update(&abr, now, false, false);
                send_keyframe |= act.force_keyframe;
                drain_until = drain_until.max(now + act.drain_pause_ms.unwrap_or(0) * 1_000);
            }
            if now >= next_send && now >= drain_until {
                frame += 1;
                let (arrives, gone) = match stall(now) {
                    Some((start, end)) => {
                        let nth = pipe.iter().filter(|f| f.2 >= start).count() as u32;
                        (end + u64::from(nth) * 500, nth < lost)
                    }
                    None => (now + HALF_RTT_US, false),
                };
                pipe.push_back((arrives + HALF_RTT_US, frame, now, gone, send_keyframe));
                if std::mem::take(&mut send_keyframe) {
                    abr.note_keyframe_sent(now, frame);
                }
                next_send = now + 1_000_000 / u64::from(fps.ceiling());
            }
            if now == warm_us - 1_000 {
                before = abr.current_kbps();
            }
            if (warm_us..end_us).contains(&now) && stall(now).is_none() {
                open += 1;
                sum += f64::from(abr.current_kbps());
                at_60 += u64::from(fps.ceiling() >= 60);
            }
        }
        StallRun {
            open_share: sum / open as f64 / f64::from(before),
            open_at_60: at_60 as f64 / open as f64,
            end_kbps: abr.current_kbps(),
        }
    }

    /// Measured on a home router: every ten minutes it leaves its channel for 350 ms, eighteen
    /// times, 820 ms apart. Each absence was read as congestion and cut the rate again, so a link
    /// that was open more than half the time carried 1 of its 35 Mbps for fifteen seconds.
    #[test]
    fn a_router_channel_scan_keeps_its_rate_and_frame_rate_between_absences() {
        for lost in [0, 4, 8] {
            let run = run_stalls(18, 820, 350, lost);
            assert!(
                run.open_share >= 0.80 && run.open_at_60 >= 0.80,
                "{lost} lost: rate {:.2}, at 60 fps {:.2}, ended at {} kbps",
                run.open_share,
                run.open_at_60,
                run.end_kbps
            );
        }
    }

    /// Drives a clean 5 ms LAN at 35 Mbps into 350 ms of silence, then hears acknowledgements
    /// again with each of `rtts_ms`, 10 ms apart.
    fn silence_then(rtts_ms: &[u64]) -> LiveVideoAbr {
        let mut abr = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        let mut now = 1_000_000;
        for seq in 1..=60 {
            now += 16_667;
            abr.on_video_ack(now, 1, seq, seq, 0, 0, false, now - 5_000, 0);
            abr.poll_action(now, false);
        }
        for _ in 0..35 {
            now += 10_000;
            abr.poll_action(now, false);
        }
        assert!(abr.is_radio_absent() && abr.current_kbps() < 20_000);
        for (seq, rtt) in (61..).zip(rtts_ms) {
            now += 10_000;
            abr.on_video_ack(now, 1, seq, seq, 0, 0, false, now - rtt * 1_000, 0);
            abr.poll_action(now, false);
        }
        abr
    }

    #[test]
    fn a_link_that_comes_back_slow_keeps_its_cut() {
        let back = silence_then(&[340, 200, 60, 6]);
        assert_eq!(
            back.current_kbps(),
            35_000,
            "the radio was away, the link is as it was"
        );
        let slow = silence_then(&[80; 60]);
        assert!(!slow.is_radio_absent());
        assert!(slow.current_kbps() < 15_000, "{}", slow.current_kbps());
    }

    #[test]
    fn a_restored_rate_the_link_cannot_carry_is_not_restored_again() {
        let mut rtts = vec![340, 6];
        rtts.extend([90; 20]);
        let mut abr = silence_then(&rtts);
        let mut now = abr.last_media_progress_us;
        assert!(
            now < abr.absence_distrusted_until_us,
            "the rate was too high"
        );
        for seq in 1_000..1_060 {
            now += 16_667;
            abr.on_video_ack(now, 1, seq, seq, 0, 0, false, now - 5_000, 0);
            abr.poll_action(now, false);
        }
        for _ in 0..35 {
            now += 10_000;
            abr.poll_action(now, false);
        }
        assert!(!abr.is_radio_absent(), "this silence counts as congestion");
    }

    /// Reproduces the live 12–19 fps desktop cadence where 85–95 ms pauses between repaints stay
    /// below `is_paced_capture_idle`'s 100 ms threshold. Because every prior frame is already
    /// acknowledged, no frame is waiting in flight and `silence_ms` must stay 0 (zero 35 -> 12.25
    /// Mbps false cliff drops), while a genuine blackout on an unacknowledged frame still cuts.
    #[test]
    fn intermittent_desktop_gaps_do_not_trigger_false_silence_cliffs_but_real_blackout_does() {
        let mut abr = LiveVideoAbr::new(1, 35_000, 750, 35_000);
        let mut now = 1_000_000u64;
        let mut seq = 0u32;

        // Warm baseline at 5 ms RTT with steady 60 fps sends.
        for _ in 0..10 {
            now += 16_667;
            abr.note_frame_sent(now);
            let probe_us = now + 200; // host send_ts_us slightly after encode note_frame_sent
            seq += 1;
            abr.on_video_ack(probe_us + 5_000, 1, seq, seq, 0, 0, false, probe_us, 0);
            let act = abr.poll_action(probe_us + 5_000, false);
            assert!(act.drain_pause_ms.is_none());
        }
        assert_eq!(abr.current_kbps(), 35_000);

        // Intermittent desktop cadence: 90 ms quiet gaps (still non-idle) followed by a frame
        // whose VACK arrives 38 ms later (38 + 90 = 128 ms since previous VACK > 120 ms floor!).
        for _ in 0..20 {
            // Poll at 20 ms intervals across the 90 ms quiet gap with is_desktop_idle = false.
            for _ in 0..4 {
                now += 20_000;
                let act = abr.poll_action(now, false);
                assert!(
                    act.drain_pause_ms.is_none(),
                    "quiet gap with no unacked frame must never fire silence cliff at {now}"
                );
                assert_eq!(abr.current_kbps(), 35_000);
                assert!(!abr.is_stressed(now));
            }
            now += 10_000; // 90 ms total gap since previous frame
            abr.note_frame_sent(now);
            let probe_us = now + 200;
            // Poll 35 ms later while VACK is still in flight (125 ms since prior VACK, only 35 ms since send).
            let mid = now + 35_000;
            let mid_act = abr.poll_action(mid, false);
            assert!(
                mid_act.drain_pause_ms.is_none(),
                "35 ms in-flight wait must not inherit prior 90 ms quiet gap"
            );
            assert_eq!(abr.current_kbps(), 35_000);
            assert!(!abr.is_stressed(mid));

            // VACK arrives at +38 ms with 8 ms network RTT + 30 ms viewer hold.
            now += 38_000;
            seq += 1;
            abr.on_video_ack(now, 1, seq, seq, 0, 0, false, probe_us, 30_000);
            let ack_act = abr.poll_action(now, false);
            assert!(ack_act.drain_pause_ms.is_none());
            assert_eq!(abr.current_kbps(), 35_000);
        }

        // Now simulate a genuine blackout while frames ARE being sent and never ACKed.
        let mut cut_seen = false;
        let blackout_start = now;
        while now < blackout_start + 300_000 {
            now += 20_000;
            if (now - blackout_start).is_multiple_of(40_000) {
                abr.note_frame_sent(now);
            }
            if abr.poll_action(now, false).drain_pause_ms.is_some() {
                cut_seen = true;
            }
        }
        assert!(
            cut_seen,
            "real blackout with unacked frames must fire silence cliff"
        );
        assert!(
            abr.current_kbps() < 20_000,
            "got {} kbps",
            abr.current_kbps()
        );
    }
}
