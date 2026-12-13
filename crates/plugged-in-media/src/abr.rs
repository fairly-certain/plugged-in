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
    ema_queue_ms: f64,
    ema_jitter_ms: f64,
    ema_rtt_ms: f64,
    hold_until_us: u64,
    clean_ticks: u32,
    prev_ce: u64,
    elevated_since_us: Option<u64>,
    last_cliff_cut_us: u64,
    stress_until_us: u64,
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
            ema_queue_ms: 0.0,
            ema_jitter_ms: 0.0,
            ema_rtt_ms: 0.0,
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

    /// Explicit network path switch (e.g. `DirectLan` 5 ms -> `TailscaleDirect` 30 ms).
    ///
    /// Drops the old path's `min_rtt` window so the new base RTT is not read as standing
    /// queue. A finite, positive `new_baseline_rtt_ms` seeds the window; otherwise the next
    /// non-empty `on_tick` batch seeds it. Clears queue/elevation/clean-tick state and expires
    /// any post-cut hold, but keeps `current_mbps` so normal ABR adapts to real congestion on
    /// the new path. Callers that never invoke this keep the implicit re-anchor unchanged.
    pub fn on_path_switch(&mut self, now_us: u64, new_baseline_rtt_ms: Option<f64>) {
        self.min_rtt_window.clear();
        self.ema_rtt_ms = 0.0;
        if let Some(rtt) = new_baseline_rtt_ms
            && rtt.is_finite()
            && rtt > 0.0
        {
            self.min_rtt_window.push_back((now_us, rtt));
            self.ema_rtt_ms = rtt;
        }
        self.ema_queue_ms = 0.0;
        self.elevated_since_us = None;
        self.clean_ticks = 0;
        self.hold_until_us = self.hold_until_us.min(now_us);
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
            // Smooth the batch floor so an isolated jitter spike does not turn on WAN FEC.
            self.ema_rtt_ms = if self.ema_rtt_ms == 0.0 {
                batch_min
            } else {
                0.85 * self.ema_rtt_ms + 0.15 * batch_min
            };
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

    /// Nominal parity percentage. Clean WAN paths keep one parity slice per 16 data slices.
    pub fn select_fec_pct(&self, now_us: u64) -> u8 {
        if self.is_stressed(now_us) && self.ema_jitter_ms > 12.0 {
            10
        } else if self.is_stressed(now_us) || self.ema_jitter_ms > 6.0 {
            5
        } else if self.ema_rtt_ms >= 20.0 {
            6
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
/// Silence threshold (ms) for `LiveVideoAbr` zero-loss fast cliff detection: sits just above
/// one 102.4 ms 802.11 DTIM beacon sleep interval (matching `VirtualAbrV4::on_tick`'s 120 ms
/// silence grace) so periodic 100 ms Wi-Fi power-save holds don't false-trigger a blackout cut.
const DTIM_SILENCE_FLOOR_MS: f64 = 120.0;
/// Window (250 ms) after a zero-loss cut during which a return to `min_rtt + 15 ms` triggers
/// fast false-alarm bitrate recovery.
const FALSE_ALARM_RECOVERY_WINDOW_US: u64 = 250_000;
/// Margin above `min_rtt` considered "recovered to baseline" for fast false-alarm recovery.
const FALSE_ALARM_RTT_MARGIN_MS: f64 = 15.0;
/// Fraction of pre-cut bitrate restored upon fast false-alarm recovery.
const FALSE_ALARM_RESTORE_RATIO: f64 = 0.80;

#[derive(Clone, Copy, Debug)]
struct FalseAlarmRecovery {
    pre_cut_mbps: f64,
    cut_at_us: u64,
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
    last_echo_probe_us: u64,
    last_valid_rtt_us: Option<u64>,
    last_applied_kbps: u32,
    last_media_progress_us: u64,
    last_tick_us: u64,
    was_idle: bool,
    resume_grace_until_us: u64,
    consecutive_elevated: u32,
    prev_fec_recovered: u32,
    prev_live_ce: u64,
    saw_loss_since_tick: bool,
    pending_false_alarm: Option<FalseAlarmRecovery>,
    rtt_batch: Vec<f64>,
    prev_dropped: u32,
    keyframe_latched: bool,
    /// Earliest outstanding recovery IDR frame ID for the current loss episode.
    pending_recovery_frame_id: Option<u32>,
    last_idr_sent_us: u64,
    idr_retry_cooldown_us: u64,
    congestion_events: u64,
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
            last_echo_probe_us: 0,
            last_valid_rtt_us: None,
            last_applied_kbps: clamped_init,
            last_media_progress_us: 0,
            last_tick_us: 0,
            was_idle: false,
            resume_grace_until_us: 0,
            consecutive_elevated: 0,
            prev_fec_recovered: 0,
            prev_live_ce: 0,
            saw_loss_since_tick: false,
            pending_false_alarm: None,
            rtt_batch: Vec::with_capacity(16),
            prev_dropped: 0,
            keyframe_latched: false,
            pending_recovery_frame_id: None,
            last_idr_sent_us: 0,
            idr_retry_cooldown_us: 150_000, // coalesce IDR retries to at most 1 per 150 ms
            congestion_events: 0,
        }
    }

    /// Protect the first frame using the media handshake, without starting the
    /// media silence timer or replacing an RTT already supplied by feedback.
    pub fn seed_initial_rtt_ms(&mut self, rtt_ms: f64, now_us: u64) {
        if self.last_valid_rtt_us.is_none() && rtt_ms.is_finite() && rtt_ms > 0.0 {
            self.inner.min_rtt_window.push_back((now_us, rtt_ms));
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

    /// `true` while the ABR is inside a stress window (read-only, for bulk yield pressure).
    pub fn is_stressed(&self, now_us: u64) -> bool {
        self.inner.is_stressed(now_us)
    }

    /// Smoothed queueing-delay estimate in milliseconds (read-only, for bulk yield pressure).
    pub fn ema_queue_ms(&self) -> f64 {
        self.inner.ema_queue_ms()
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
        self.inner.on_path_switch(now_us, new_baseline_rtt_ms);
        self.last_valid_rtt_us = None;
        self.rtt_batch.clear();
        self.consecutive_elevated = 0;
        self.pending_false_alarm = None;
        self.saw_loss_since_tick = false;
        self.last_media_progress_us = now_us;
        self.resume_grace_until_us = now_us.saturating_add(IDLE_RESUME_GRACE_US);
    }

    /// Record a QUIC congestion event counter snapshot (distinct from reassembly drops).
    pub fn set_quic_congestion_events(&mut self, ce: u64) {
        self.congestion_events = ce;
    }

    /// Anchor the active-send silence timer on first transmitted frame so a total initial
    /// blackout still triggers silence detection even if zero ACKs ever return.
    pub fn note_frame_sent(&mut self, now_us: u64) {
        if self.last_media_progress_us == 0 {
            self.last_media_progress_us = now_us;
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
        if let Some(fa) = self.pending_false_alarm
            && now_us.saturating_sub(fa.cut_at_us) > FALSE_ALARM_RECOVERY_WINDOW_US
        {
            self.pending_false_alarm = None;
        }

        let delta_drop = frames_dropped.saturating_sub(self.prev_dropped);
        self.prev_dropped = frames_dropped;
        let delta_fec = frames_fec_recovered.saturating_sub(self.prev_fec_recovered);
        self.prev_fec_recovered = frames_fec_recovered;
        let delta_ce = self.congestion_events.saturating_sub(self.prev_live_ce);
        let genuine_loss = delta_drop > 0 || delta_fec > 0 || delta_ce > 0;
        if genuine_loss {
            self.saw_loss_since_tick = true;
            self.pending_false_alarm = None;
        }

        // Extract RTT ONLY when the receiver echoed a NEW sender probe timestamp and
        // `receiver_hold_us < raw_us` (never clamp to 0.0 ms!).
        let fresh_probe = echo_probe_us > 0 && echo_probe_us != self.last_echo_probe_us;
        let latest_rtt_ms = if fresh_probe && now_us > echo_probe_us {
            self.last_echo_probe_us = echo_probe_us;
            self.last_media_progress_us = now_us;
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

        if needs_keyframe || delta_drop > 0 {
            self.keyframe_latched = true;
            if delta_drop > 0 {
                self.inner.current_mbps = (self.inner.current_mbps * 0.85).max(self.inner.min_mbps);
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
        let min_rtt = self.inner.min_rtt();
        let in_resume_grace = now_us < self.resume_grace_until_us;

        // Fast false-alarm recovery: if a recent zero-loss cliff/silence cut was triggered by an
        // isolated 100 ms DTIM beacon hold and RTT snaps back within `min_rtt + 15 ms` with zero
        // loss within 250 ms, restore 80% of pre-cut bitrate and clear post-cut hold/queue state.
        if let Some(fa) = self.pending_false_alarm
            && !genuine_loss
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
            self.consecutive_elevated = 0;
        }

        // Suppress wake-up RTT spike pollution during the idle-to-active resume grace window.
        if !(in_resume_grace
            && !genuine_loss
            && min_rtt.is_finite()
            && rtt_ms > min_rtt + FALSE_ALARM_RTT_MARGIN_MS)
        {
            self.rtt_batch.push(rtt_ms);
        }

        if !min_rtt.is_finite() {
            return None;
        }
        let q_inst = (rtt_ms - min_rtt - self.inner.ema_jitter_ms).max(0.0);
        let cliff_q = (0.8 * min_rtt).max(35.0);

        if q_inst > cliff_q {
            if in_resume_grace && !genuine_loss {
                return None;
            }
            self.consecutive_elevated = self.consecutive_elevated.saturating_add(1);
            if genuine_loss || self.consecutive_elevated >= CLIFF_CONFIRM_SAMPLES {
                let pre_cut_mbps = self.inner.current_mbps;
                let drain = self.inner.check_fast_cliff(now_us, Some(rtt_ms), 0.0);
                if drain.is_some() && !genuine_loss && self.inner.current_mbps < pre_cut_mbps {
                    self.pending_false_alarm.get_or_insert(FalseAlarmRecovery {
                        pre_cut_mbps,
                        cut_at_us: now_us,
                    });
                }
                return drain;
            }
            None
        } else {
            self.consecutive_elevated = 0;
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
            self.consecutive_elevated = 0;
        } else if self.was_idle {
            // Leaving intentional idle: reset active silence clock and open a 250 ms wake-up
            // grace window so Wi-Fi/RRC wake latency on the first frame does not trip a cliff cut.
            self.was_idle = false;
            self.last_media_progress_us = now_us;
            self.resume_grace_until_us = now_us.saturating_add(IDLE_RESUME_GRACE_US);
            self.consecutive_elevated = 0;
        }

        if let Some(fa) = self.pending_false_alarm
            && now_us.saturating_sub(fa.cut_at_us) > FALSE_ALARM_RECOVERY_WINDOW_US
        {
            self.pending_false_alarm = None;
        }
        if self.congestion_events > self.prev_live_ce {
            self.saw_loss_since_tick = true;
            self.pending_false_alarm = None;
        }

        let in_resume_grace = now_us < self.resume_grace_until_us;
        let silence_ms = if is_desktop_idle || self.last_media_progress_us == 0 {
            0.0
        } else {
            now_us.saturating_sub(self.last_media_progress_us) as f64 / 1_000.0
        };

        let drain_pause_ms = if !is_desktop_idle && self.last_media_progress_us > 0 {
            let min_rtt = self.inner.min_rtt();
            let cliff_silence = if min_rtt.is_finite() {
                let base = min_rtt + (0.6 * min_rtt).max(45.0);
                if self.saw_loss_since_tick {
                    base
                } else {
                    base.max(DTIM_SILENCE_FLOOR_MS)
                }
            } else {
                f64::INFINITY
            };
            if silence_ms > cliff_silence {
                if in_resume_grace && !self.saw_loss_since_tick {
                    None
                } else {
                    self.consecutive_elevated = self.consecutive_elevated.saturating_add(1);
                    if self.saw_loss_since_tick
                        || self.consecutive_elevated >= CLIFF_CONFIRM_SAMPLES
                    {
                        let pre_cut_mbps = self.inner.current_mbps;
                        let drain = self.inner.check_fast_cliff(now_us, None, silence_ms);
                        if drain.is_some()
                            && !self.saw_loss_since_tick
                            && self.inner.current_mbps < pre_cut_mbps
                        {
                            self.pending_false_alarm.get_or_insert(FalseAlarmRecovery {
                                pre_cut_mbps,
                                cut_at_us: now_us,
                            });
                        }
                        drain
                    } else {
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        if self.last_tick_us == 0 || now_us.saturating_sub(self.last_tick_us) >= 50_000 {
            self.last_tick_us = now_us;
            let batch = std::mem::take(&mut self.rtt_batch);
            let had_loss = self.saw_loss_since_tick || self.congestion_events > self.prev_live_ce;
            self.saw_loss_since_tick = false;
            self.prev_live_ce = self.congestion_events;
            if (!is_desktop_idle && !(in_resume_grace && !had_loss && batch.is_empty()))
                || !batch.is_empty()
            {
                let pre_tick_mbps = self.inner.current_mbps;
                let eff_silence = if in_resume_grace && !had_loss {
                    0.0
                } else {
                    silence_ms
                };
                self.inner
                    .on_tick(now_us, &batch, eff_silence, self.congestion_events);
                if !had_loss && self.inner.current_mbps < pre_tick_mbps {
                    self.pending_false_alarm.get_or_insert(FalseAlarmRecovery {
                        pre_cut_mbps: pre_tick_mbps,
                        cut_at_us: now_us,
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
                || now_us.saturating_sub(self.last_idr_sent_us) >= self.idr_retry_cooldown_us);

        LiveAbrAction {
            set_bitrate_kbps,
            force_keyframe,
            fec_group_size: if is_desktop_idle {
                0
            } else {
                self.inner.select_fec_group_size(now_us)
            },
            drain_pause_ms,
        }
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
    previous_kbps: u32,
    loss_counters: (u64, u32, u32),
}

impl AdaptiveFps {
    const HOLD_US: u64 = 1_500_000;

    pub fn new(negotiated_max_fps: u32) -> Self {
        let max = negotiated_max_fps.clamp(30, 120);
        Self {
            max,
            active: max.min(60),
            clean_since_us: None,
            last_mild_loss_us: None,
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
        let fec = abr.prev_fec_recovered > recovered;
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
        let queue = abr.ema_queue_ms();
        let fresh = abr
            .last_valid_rtt_us
            .is_some_and(|ts| now_us.saturating_sub(ts) <= 250_000);
        // A single isolated UDP packet drop on WAN trims bitrate by 15% in on_video_ack
        // (e.g. 20 -> 17 Mbps) without queue buildup; hold 60 fps once per second when
        // headroom stays >= 8 Mbps, while any steeper cut (>20%) or second loss demotes.
        let mild_isolated_loss = losses == 1
            && !repeated
            && self.active == 60
            && kbps >= 8_000
            && queue < 8.0
            && !abr.is_stressed(now_us);
        let severe_cut = cut && !(mild_isolated_loss && kbps * 5 >= prev_kbps * 4);
        if relayed || kbps < 4_000 || queue >= 16.0 {
            self.active = 30;
        } else if severe_cut
            || queue >= 8.0
            || abr.is_stressed(now_us)
            || (losses > 0 && !mild_isolated_loss)
        {
            self.active = if self.active > 60 { 60 } else { 30 };
        } else if fec || losses > 0 || !fresh || (kbps < 12_000 && self.active >= 60) {
            self.active = self.active.min(60);
        } else if !idle && self.active < self.max {
            let since = *self.clean_since_us.get_or_insert(now_us);
            if now_us.saturating_sub(since) < Self::HOLD_US {
                return;
            }
            self.active = if self.active < 60 {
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
        abr.on_video_ack(1_500_001, 1, 1, 1, 1, 0, false, 1_495_001, 0);
        assert_eq!(sample_fps(&mut fps, &mut abr, 1_500_001), 60);
        assert_eq!(sample_fps(&mut fps, &mut abr, 1_500_002), 60);
        assert_eq!(sample_fps(&mut fps, &mut abr, 3_000_002), 120);
    }

    #[test]
    fn either_fec_or_loss_immediately_ends_120() {
        for fec in [true, false] {
            let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
            let mut fps = AdaptiveFps::new(120);
            assert_eq!(sample_fps(&mut fps, &mut abr, 1), 60);
            assert_eq!(sample_fps(&mut fps, &mut abr, 1_500_001), 120);
            if fec {
                abr.prev_fec_recovered += 1;
            } else {
                abr.prev_dropped += 1;
            }
            assert_eq!(sample_fps(&mut fps, &mut abr, 1_500_002), 60);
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
            assert_eq!(sample_fps(&mut fps, &mut abr, 1_500_001), 60);
            assert_eq!(sample_fps(&mut fps, &mut abr, 1_500_002), 60);
            abr.set_quic_congestion_events(1);
            assert_eq!(sample_fps(&mut fps, &mut abr, 1_500_001 + gap), expected);
        }
    }

    #[test]
    fn single_dropped_frame_ack_holds_sixty_while_relay_and_steep_cuts_demote() {
        // Real on_video_ack with 1 dropped frame trims 20 -> 17 Mbps (-15%) and holds 60 fps.
        let mut abr = LiveVideoAbr::new(1, 20_000, 750, 35_000);
        let mut fps = AdaptiveFps::new(120);
        assert_eq!(sample_fps(&mut fps, &mut abr, 1), 60);
        abr.on_video_ack(1_500_001, 1, 1, 1, 0, 1, false, 1_495_001, 0);
        assert_eq!(sample_fps(&mut fps, &mut abr, 1_500_001), 60);
        assert_eq!(sample_fps(&mut fps, &mut abr, 1_500_002), 60);
        assert_eq!(sample_fps(&mut fps, &mut abr, 3_000_001), 60);
        assert_eq!(sample_fps(&mut fps, &mut abr, 3_000_002), 120);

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
        assert_eq!(sample(1_500_009, 0, false), 60);
        assert_eq!(sample(1_500_010, 0, false), 120);
        assert_eq!(sample(1_500_011, 1, false), 60);
        assert_eq!(sample(1_500_012, 2, false), 30);
        assert_eq!(sample(2_000_000, 2, false), 30);
        assert_eq!(sample(3_500_000, 2, false), 60);
        assert_eq!(sample(3_500_001, 2, false), 60);
        assert_eq!(sample(5_000_001, 2, false), 120);
        assert_eq!(sample(5_000_002, 2, true), 30);
        assert_eq!(sample(5_000_003, 2, false), 30);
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
        abr.last_valid_rtt_us = Some(4_500_000);
        fps.update(&abr, 4_500_001, false, false);
        assert_eq!(fps.ceiling(), 90);
        abr.inner.current_mbps = 18.0;
        fps.update(&abr, 4_500_002, false, false);
        assert_eq!(fps.ceiling(), 60);
        abr.inner.ema_queue_ms = 8.0;
        fps.update(&abr, 4_500_003, false, false);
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
            // confirmation, 2nd cuts and emits a drain pause.
            let t1 = end_us + 16_667;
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
}
