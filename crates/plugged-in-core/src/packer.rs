//! Two-lane zero-allocation datagram packer (`#![forbid(unsafe_code)]`).
//!
//! Separates **continuous idempotent pointer state** (`MouseAbs`, `MouseAccum`) from
//! **discrete state transitions** (`KeyDown`, `KeyUp`, `MouseButton`, `Scroll*`,
//! `FocusEnter`, `FocusLeave`, `ReleaseAll`):
//!
//! 1. Pure pointer motion emits a compact **32-byte** single-event datagram instead of
//!    quadrupling wire traffic to 128 bytes with stale pointer positions (saving 4× airtime
//!    and cutting high-rate Wi-Fi `AC_VO` P99 latency).
//! 2. Continuous mouse bursts **never evict** discrete key/click/focus transitions from the
//!    4× stride-interleaved `[0, 1, 3, 6]` FEC history window.
//! 3. When fresh discrete events (`< discrete_ttl_us` old in the same epoch) exist, pointer
//!    packets piggyback up to 3 of them for free, reinforcing key/click reliability under
//!    burst Wi-Fi loss without any extra packets.

use plugged_in_protocol::{InputEvent, InputKind};

/// Maximum lifetime a discrete event stays eligible for piggybacking onto continuous mouse
/// datagrams (`80 ms` covers the full 60 ms Markov burst-loss FEC horizon).
pub const DEFAULT_DISCRETE_PIGGYBACK_TTL_US: u64 = 80_000;

/// Zero-allocation two-lane bundle packer for `run_sender_pump_core`.
#[derive(Clone, Debug)]
pub struct TwoLanePacker {
    discrete_history: [Option<InputEvent>; 7],
    discrete_epoch: u32,
    piggyback_ttl_us: u64,
}

impl Default for TwoLanePacker {
    fn default() -> Self {
        Self::new(DEFAULT_DISCRETE_PIGGYBACK_TTL_US)
    }
}

impl TwoLanePacker {
    pub const fn new(piggyback_ttl_us: u64) -> Self {
        Self {
            discrete_history: [None; 7],
            discrete_epoch: 0,
            piggyback_ttl_us,
        }
    }

    /// Clear discrete FEC history (called on reconnect or session reset).
    pub fn reset(&mut self) {
        self.discrete_history = [None; 7];
        self.discrete_epoch = 0;
    }

    /// Returns `true` for continuous idempotent/cumulative pointer events that should never
    /// occupy discrete FEC slots or be re-sent as stale copies.
    #[inline]
    pub const fn is_continuous_pointer(kind: InputKind) -> bool {
        matches!(kind, InputKind::MouseAbs | InputKind::MouseAccum)
    }

    /// Pack `ev` into `out[..n]` (`1 <= n <= 4`, `32..=128` bytes) with zero heap allocations.
    ///
    /// - Continuous pointer events (`MouseAbs` / `MouseAccum`):
    ///   Never modify `discrete_history`. Emit `[ev]` (32 B) when no fresh discrete event is
    ///   active, or `[ev, d0, d1, d3]` when recent (`< ttl`) same-epoch discrete events exist.
    /// - Discrete events (`KeyDown`, `KeyUp`, `MouseButton`, `FocusEnter`, `FocusLeave`,
    ///   `ReleaseAll`, `Scroll*`):
    ///   Insert into `discrete_history` and emit stride-interleaved `[0, 1, 3, 6]`.
    pub fn pack(&mut self, ev: InputEvent, now_us: u64, out: &mut [InputEvent; 4]) -> usize {
        if Self::is_continuous_pointer(ev.kind) {
            out[0] = ev;
            let mut n = 1usize;
            if self.discrete_epoch == ev.epoch {
                for offset in [0, 1, 3] {
                    if let Some(d) = self.discrete_history[offset] {
                        let fresh =
                            d.ts_us == 0 || now_us.saturating_sub(d.ts_us) <= self.piggyback_ttl_us;
                        if fresh && d.epoch == ev.epoch {
                            out[n] = d;
                            n += 1;
                        }
                    }
                }
            }
            return n;
        }

        // Epoch boundary on FocusEnter resets older-epoch discrete history so stale keys from
        // a closed epoch never ride along into the new epoch.
        if ev.kind == InputKind::FocusEnter && ev.epoch != self.discrete_epoch {
            self.discrete_history = [None; 7];
            self.discrete_epoch = ev.epoch;
        } else if self.discrete_epoch == 0 && ev.epoch != 0 {
            self.discrete_epoch = ev.epoch;
        }

        for i in (1..7).rev() {
            self.discrete_history[i] = self.discrete_history[i - 1];
        }
        self.discrete_history[0] = Some(ev);

        let mut n = 0usize;
        for offset in [0, 1, 3, 6] {
            if let Some(item) = self.discrete_history[offset] {
                out[n] = item;
                n += 1;
            }
        }
        n
    }

    /// Inspect current discrete history slots (used by unit tests & regression oracles).
    pub const fn discrete_history(&self) -> &[Option<InputEvent>; 7] {
        &self.discrete_history
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continuous_mouse_stays_32b_and_never_evicts_discrete_keys() {
        let mut packer = TwoLanePacker::default();
        let mut buf = [InputEvent::new(0, 0, InputKind::Ping, 0, 0, 0); 4];

        // 1. KeyDown at t=1ms enters discrete_history
        let key_ev = InputEvent::new_in_epoch(1, 1_000, 1, InputKind::KeyDown, 0x04, 0, 0);
        let n_key = packer.pack(key_ev, 1_000, &mut buf);
        assert_eq!(n_key, 1);

        // 2. Immediate mouse move at t=5ms piggybacks fresh KeyDown (64B) without evicting it!
        let m1 = InputEvent::new_in_epoch(2, 5_000, 1, InputKind::MouseAbs, 0, 30_000, 30_000);
        let n_m1 = packer.pack(m1, 5_000, &mut buf);
        assert_eq!(n_m1, 2);
        assert_eq!(buf[0].kind, InputKind::MouseAbs);
        assert_eq!(buf[1].kind, InputKind::KeyDown);

        // 3. 100 rapid mouse moves after TTL expires -> pure 32B (n == 1) AND KeyDown STILL in slot 0!
        for i in 3..103u64 {
            let t = 100_000 + i * 1_000;
            let m = InputEvent::new_in_epoch(
                i,
                t,
                1,
                InputKind::MouseAbs,
                0,
                30_000 + i as i32,
                30_000,
            );
            let n = packer.pack(m, t, &mut buf);
            assert_eq!(n, 1, "pure mouse motion after TTL must be 1x 32B");
            assert_eq!(buf[0].seq, i);
        }
        assert_eq!(
            packer.discrete_history()[0].map(|e| e.seq),
            Some(1),
            "mouse burst must NEVER evict discrete KeyDown from FEC history"
        );
    }
}
