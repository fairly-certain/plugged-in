//! Reliable UTF-8 text-commit chunking, host-side deduplication, and viewer-side retry queue.

use std::collections::VecDeque;

use crate::control::{MAX_TEXT_COMMIT_UTF8_BYTES, TextCommitAckData, TextCommitData};

/// Maximum number of queued text chunks retained by [`TextCommitReliabilityQueue`] (including
/// any currently in-flight chunk; `64 * 512 = 32 KiB`).
pub const MAX_QUEUED_TEXT_CHUNKS: usize = 64;

/// Delay between retransmissions of an unacknowledged [`TextCommitData`] chunk (`60 ms`).
pub const TEXT_COMMIT_RETRY_INTERVAL_US: u64 = 60_000;

/// Maximum number of retries before aborting an unacknowledged chunk and all remaining
/// dependent queued chunks.
pub const TEXT_COMMIT_MAX_RETRIES: u8 = 8;

/// Strips NUL (`'\0'`), normalises `\r\n` and standalone `\r` to `\n`, preserves `'\x08'`
/// (ASCII Backspace), `'\x7f'` (ASCII DEL / forward delete), `'\n'`, and `'\t'`, and splits
/// strictly on UTF-8 scalar boundaries into chunks of at most `max_bytes` bytes.
///
/// Returns `None` immediately as soon as the normalised output would exceed `max_chunks` chunks
/// (avoiding unbounded allocation for oversized inputs). Returns `Some(Vec::new())` if
/// `max_bytes < 4` or no valid characters remain after stripping NUL.
#[must_use]
pub fn try_normalize_and_chunk_utf8(
    text: &str,
    max_bytes: usize,
    max_chunks: usize,
) -> Option<Vec<String>> {
    if max_bytes < 4 || text.is_empty() {
        return Some(Vec::new());
    }

    let mut chunks = Vec::new();
    let mut current = String::new();
    let mut prev_cr = false;

    for ch in text.chars() {
        if ch == '\0' {
            continue;
        }
        let out_ch = if prev_cr && ch == '\n' {
            prev_cr = false;
            continue;
        } else if ch == '\r' {
            prev_cr = true;
            '\n'
        } else {
            prev_cr = false;
            ch
        };

        if max_chunks == 0 {
            return None;
        }

        let ch_len = out_ch.len_utf8();
        if !current.is_empty() && current.len() + ch_len > max_bytes {
            if chunks.len().saturating_add(1) >= max_chunks {
                return None;
            }
            chunks.push(std::mem::take(&mut current));
        }
        current.push(out_ch);
    }

    if !current.is_empty() {
        chunks.push(current);
    }

    Some(chunks)
}

/// Strips NUL (`'\0'`), normalises `\r\n` and standalone `\r` to `\n`, preserves `'\x08'`
/// (ASCII Backspace), `'\x7f'` (ASCII DEL / forward delete), `'\n'`, and `'\t'`, and splits
/// strictly on UTF-8 scalar boundaries into chunks of at most `max_bytes` bytes.
///
/// Returns an empty `Vec` if `max_bytes < 4` or no valid characters remain after stripping NUL.
#[must_use]
pub fn normalize_and_chunk_utf8(text: &str, max_bytes: usize) -> Vec<String> {
    try_normalize_and_chunk_utf8(text, max_bytes, usize::MAX).unwrap_or_default()
}

/// Disposition returned by [`TextCommitDeduper::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextCommitDecision {
    /// New strictly monotonic sequence number; inject text and call
    /// [`TextCommitDeduper::record_outcome`].
    Accept,
    /// Previously seen sequence number; re-ACK with the cached `accepted` outcome without
    /// double-typing.
    Duplicate { accepted: bool },
    /// Invalid sequence number (`0`); reject without injecting.
    Rejected,
}

/// Host-side deduplicator enforcing strict monotonic single-in-flight `TextCommit` sequencing
/// while caching the exact acceptance outcome of the highest processed sequence number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextCommitDeduper {
    highest_seq: u64,
    highest_accepted: bool,
}

impl TextCommitDeduper {
    /// Creates a new deduper expecting sequence numbers starting at `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest_seq: 0,
            highest_accepted: false,
        }
    }

    /// Returns the highest processed sequence number (`0` before any recorded outcome).
    #[must_use]
    pub const fn highest_seq(&self) -> u64 {
        self.highest_seq
    }

    /// Evaluates an incoming `seq` without mutating state.
    #[must_use]
    pub fn check(&self, seq: u64) -> TextCommitDecision {
        if seq == 0 {
            TextCommitDecision::Rejected
        } else if seq > self.highest_seq {
            TextCommitDecision::Accept
        } else if seq == self.highest_seq {
            TextCommitDecision::Duplicate {
                accepted: self.highest_accepted,
            }
        } else {
            TextCommitDecision::Duplicate { accepted: false }
        }
    }

    /// Records the injection outcome for `seq` when `seq > highest_seq`.
    pub fn record_outcome(&mut self, seq: u64, accepted: bool) {
        if seq > self.highest_seq {
            self.highest_seq = seq;
            self.highest_accepted = accepted;
        }
    }

    /// Advances the deduper fence so any delayed chunk with `seq <= fence_seq` returns
    /// `Duplicate { accepted: false }` and is never injected into a newly focused window.
    pub fn advance_fence(&mut self, fence_seq: u64) {
        if fence_seq > self.highest_seq {
            self.highest_seq = fence_seq;
            self.highest_accepted = false;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InFlightTextCommit {
    seq: u64,
    text: String,
    retries: u8,
    next_resend_us: u64,
}

/// Viewer-side single-in-flight reliable FIFO queue for [`TextCommitData`] chunks.
///
/// Sequence numbers start at `1` and stay strictly monotonic even across
/// [`Self::cancel_all`] so stale ACKs never collide with new chunks.
#[derive(Clone, Debug)]
pub struct TextCommitReliabilityQueue {
    queued: VecDeque<(u64, String)>,
    next_seq: u64,
    in_flight: Option<InFlightTextCommit>,
}

impl Default for TextCommitReliabilityQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl TextCommitReliabilityQueue {
    /// Creates an empty queue with `next_seq` starting at `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            queued: VecDeque::new(),
            next_seq: 1,
            in_flight: None,
        }
    }

    /// Returns the total number of retained chunks, including any currently in-flight chunk.
    #[must_use]
    pub fn len_including_in_flight(&self) -> usize {
        usize::from(self.in_flight.is_some()) + self.queued.len()
    }

    /// Atomically normalises and chunks `text` (at [`MAX_TEXT_COMMIT_UTF8_BYTES`]) and appends all
    /// chunks only if the entire normalised input fits within the remaining capacity up to
    /// [`MAX_QUEUED_TEXT_CHUNKS`] (including any in-flight chunk).
    ///
    /// Returns `true` when at least one chunk was enqueued, or `false` when the input was empty,
    /// NUL-only, or would overflow capacity (leaving the queue unchanged).
    pub fn enqueue(&mut self, text: &str) -> bool {
        let avail = MAX_QUEUED_TEXT_CHUNKS.saturating_sub(self.len_including_in_flight());
        let Some(chunks) = try_normalize_and_chunk_utf8(text, MAX_TEXT_COMMIT_UTF8_BYTES, avail)
        else {
            return false;
        };
        if chunks.is_empty() {
            return false;
        }

        for chunk in chunks {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.queued.push_back((seq, chunk));
        }

        true
    }

    /// Returns the next [`TextCommitData`] chunk to transmit or retransmit at `now_us`.
    ///
    /// Aborts the in-flight chunk and all remaining dependent queued chunks (preserving monotonic
    /// `next_seq`) once [`TEXT_COMMIT_MAX_RETRIES`] retransmissions time out.
    pub fn poll_transmit(&mut self, now_us: u64) -> Option<TextCommitData> {
        if let Some(ref mut inflight) = self.in_flight {
            if now_us < inflight.next_resend_us {
                return None;
            }
            if inflight.retries < TEXT_COMMIT_MAX_RETRIES {
                inflight.retries = inflight.retries.saturating_add(1);
                inflight.next_resend_us = now_us.saturating_add(TEXT_COMMIT_RETRY_INTERVAL_US);
                return Some(TextCommitData {
                    seq: inflight.seq,
                    text: inflight.text.clone(),
                });
            }
            self.cancel_all();
            return None;
        }

        let (seq, text) = self.queued.pop_front()?;
        self.in_flight = Some(InFlightTextCommit {
            seq,
            text: text.clone(),
            retries: 0,
            next_resend_us: now_us.saturating_add(TEXT_COMMIT_RETRY_INTERVAL_US),
        });
        Some(TextCommitData { seq, text })
    }

    /// Processes an incoming acknowledgement matching the in-flight chunk.
    ///
    /// - When `ack.accepted` is `true`, clears the in-flight chunk and returns `true` so the
    ///   caller can drain the next queued chunk.
    /// - When `ack.accepted` is `false`, aborts all remaining dependent queued chunks via
    ///   [`Self::cancel_all`] (preserving monotonic `next_seq`) and returns `false`.
    /// - Stale or mismatched ACKs are ignored and return `false`.
    pub fn on_ack(&mut self, ack: TextCommitAckData) -> bool {
        if self.in_flight.as_ref().is_some_and(|f| f.seq == ack.seq) {
            if ack.accepted {
                self.in_flight = None;
                true
            } else {
                self.cancel_all();
                false
            }
        } else {
            false
        }
    }

    /// Returns the next monotonic wake-up deadline in microseconds, `Some(0)` if a queued chunk
    /// is ready immediately, or `None` when idle.
    #[must_use]
    pub fn next_deadline_us(&self) -> Option<u64> {
        if let Some(ref inflight) = self.in_flight {
            Some(inflight.next_resend_us)
        } else if !self.queued.is_empty() {
            Some(0)
        } else {
            None
        }
    }

    /// Drops all queued and in-flight chunks while preserving monotonic `next_seq`.
    pub fn cancel_all(&mut self) {
        self.in_flight = None;
        self.queued.clear();
    }

    /// Returns `true` when there is neither an in-flight chunk nor any queued chunk.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.in_flight.is_none() && self.queued.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_and_chunk_preserves_irish_polish_and_emoji_boundaries() {
        let irish = "Micheál Ó Súilleabháin";
        let polish = "Zażółć gęślą jaźń";
        assert_eq!(normalize_and_chunk_utf8(irish, 16).concat(), irish);
        assert_eq!(normalize_and_chunk_utf8(polish, 16).concat(), polish);

        for chunk in normalize_and_chunk_utf8(irish, 5)
            .into_iter()
            .chain(normalize_and_chunk_utf8(polish, 5))
        {
            assert!(chunk.len() <= 5);
            assert!(!chunk.is_empty());
        }

        // 4-byte emoji right across chunk boundary must never split.
        let emoji_input = "abc🚀def🚀";
        let chunks = normalize_and_chunk_utf8(emoji_input, 5);
        assert_eq!(chunks, vec!["abc", "🚀d", "ef", "🚀"]);
        assert_eq!(chunks.concat(), emoji_input);

        // Edge cases: max_bytes < 4 or empty/all-NUL.
        assert!(normalize_and_chunk_utf8("abc", 3).is_empty());
        assert!(normalize_and_chunk_utf8("", 16).is_empty());
        assert!(normalize_and_chunk_utf8("\0\0", 16).is_empty());
    }

    #[test]
    fn normalize_strips_nul_preserves_backspace_forward_delete_and_normalizes_crlf_and_cr() {
        let raw = "\x08\x08\x7fa\0b\r\nc\rd\r\r\ne\r\0\nf\r\t\x7f";
        let chunks = normalize_and_chunk_utf8(raw, MAX_TEXT_COMMIT_UTF8_BYTES);
        assert_eq!(chunks, vec!["\x08\x08\x7fab\nc\nd\n\ne\nf\n\t\x7f"]);
    }

    #[test]
    fn deduper_advance_fence_rejects_fenced_seqs_and_accepts_next() {
        let mut deduper = TextCommitDeduper::new();
        deduper.record_outcome(2, true);
        deduper.advance_fence(5);
        assert_eq!(deduper.highest_seq(), 5);
        assert_eq!(
            deduper.check(2),
            TextCommitDecision::Duplicate { accepted: false }
        );
        assert_eq!(
            deduper.check(5),
            TextCommitDecision::Duplicate { accepted: false }
        );
        assert_eq!(deduper.check(6), TextCommitDecision::Accept);

        // Advancing backwards or to the same seq is a no-op (keeps cached accepted outcome).
        deduper.record_outcome(6, true);
        deduper.advance_fence(4);
        deduper.advance_fence(6);
        assert_eq!(deduper.highest_seq(), 6);
        assert_eq!(
            deduper.check(6),
            TextCommitDecision::Duplicate { accepted: true }
        );
    }

    #[test]
    fn try_normalize_and_chunk_bounds_output_before_overflow() {
        assert_eq!(
            try_normalize_and_chunk_utf8("abcdefghij", 5, 2),
            Some(vec!["abcde".to_string(), "fghij".to_string()])
        );
        assert_eq!(try_normalize_and_chunk_utf8("abcdefghijk", 5, 2), None);
        assert_eq!(try_normalize_and_chunk_utf8("a", 5, 0), None);
        assert_eq!(try_normalize_and_chunk_utf8("\0\0", 5, 0), Some(Vec::new()));
        assert_eq!(try_normalize_and_chunk_utf8("", 5, 0), Some(Vec::new()));
    }

    #[test]
    fn deduper_caches_exact_outcome_and_rejects_zero() {
        let mut deduper = TextCommitDeduper::new();
        assert_eq!(deduper.check(0), TextCommitDecision::Rejected);
        assert_eq!(deduper.check(1), TextCommitDecision::Accept);
        // check() must not mutate state before record_outcome().
        assert_eq!(deduper.highest_seq(), 0);

        // Failed outcome for seq 1 re-ACKs Duplicate { accepted: false }.
        deduper.record_outcome(1, false);
        assert_eq!(deduper.highest_seq(), 1);
        assert_eq!(
            deduper.check(1),
            TextCommitDecision::Duplicate { accepted: false }
        );

        // Successful outcome for seq 5 re-ACKs Duplicate { accepted: true }, older seqs false.
        assert_eq!(deduper.check(5), TextCommitDecision::Accept);
        deduper.record_outcome(5, true);
        assert_eq!(deduper.highest_seq(), 5);
        assert_eq!(
            deduper.check(5),
            TextCommitDecision::Duplicate { accepted: true }
        );
        assert_eq!(
            deduper.check(3),
            TextCommitDecision::Duplicate { accepted: false }
        );
        // Older record_outcome never overwrites newer highest_seq.
        deduper.record_outcome(3, true);
        assert_eq!(deduper.highest_seq(), 5);
        assert_eq!(
            deduper.check(5),
            TextCommitDecision::Duplicate { accepted: true }
        );
    }

    #[test]
    fn queue_retries_timeout_aborts_dependents_and_preserves_seq() {
        let mut q = TextCommitReliabilityQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.next_deadline_us(), None);

        let long_text = format!("{}{}", "a".repeat(MAX_TEXT_COMMIT_UTF8_BYTES), "b");
        assert!(q.enqueue(&long_text));
        assert_eq!(q.next_deadline_us(), Some(0));

        // Initial transmission of chunk 1.
        let mut now = 1_000_000u64;
        let first = q.poll_transmit(now).unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(first.text.len(), MAX_TEXT_COMMIT_UTF8_BYTES);
        assert_eq!(
            q.next_deadline_us(),
            Some(now + TEXT_COMMIT_RETRY_INTERVAL_US)
        );
        // Before deadline, nothing is sent.
        assert_eq!(q.poll_transmit(now + 10_000), None);

        // Retries 1..=TEXT_COMMIT_MAX_RETRIES re-send seq 1.
        for retry in 1..=TEXT_COMMIT_MAX_RETRIES {
            now += TEXT_COMMIT_RETRY_INTERVAL_US;
            let resent = q.poll_transmit(now).unwrap();
            assert_eq!(resent.seq, 1, "retry {retry} should resend seq 1");
            assert_eq!(resent.text, first.text);
        }

        // Next timeout aborts seq 1 AND remaining dependent chunk seq 2 while preserving next_seq.
        now += TEXT_COMMIT_RETRY_INTERVAL_US;
        assert_eq!(q.poll_transmit(now), None);
        assert!(q.is_empty());
        assert_eq!(q.next_deadline_us(), None);

        // Stale ACK for seq 1 or seq 2 is ignored.
        assert!(!q.on_ack(TextCommitAckData {
            seq: 1,
            accepted: true,
        }));
        assert!(!q.on_ack(TextCommitAckData {
            seq: 2,
            accepted: true,
        }));

        // New enqueue starts at seq 3 (monotonic past aborted 1 and 2).
        assert!(q.enqueue("fresh"));
        let next = q.poll_transmit(now + 1_000).unwrap();
        assert_eq!(next.seq, 3);
        assert_eq!(next.text, "fresh");
        assert!(q.on_ack(TextCommitAckData {
            seq: 3,
            accepted: true,
        }));
        assert!(q.is_empty());
    }

    #[test]
    fn queue_nack_aborts_remaining_dependents_and_preserves_seq() {
        let mut q = TextCommitReliabilityQueue::new();
        let two_chunks = format!("{}{}", "a".repeat(MAX_TEXT_COMMIT_UTF8_BYTES), "b");
        assert!(q.enqueue(&two_chunks));
        assert!(q.enqueue("trailing"));

        let first = q.poll_transmit(100).unwrap();
        assert_eq!(first.seq, 1);

        // Matching ACK with accepted=false aborts all dependent queued chunks.
        assert!(!q.on_ack(TextCommitAckData {
            seq: 1,
            accepted: false,
        }));
        assert!(q.is_empty());
        assert_eq!(q.next_deadline_us(), None);

        // Next enqueue continues monotonically at seq 4.
        assert!(q.enqueue("after nack"));
        let next = q.poll_transmit(200).unwrap();
        assert_eq!(next.seq, 4);
        assert_eq!(next.text, "after nack");
    }

    #[test]
    fn queue_rejects_overflow_atomically_and_preserves_seq_across_cancel_all() {
        let mut q = TextCommitReliabilityQueue::new();
        let too_huge = "x".repeat(MAX_TEXT_COMMIT_UTF8_BYTES * (MAX_QUEUED_TEXT_CHUNKS + 1));
        assert!(!q.enqueue(&too_huge));
        assert!(q.is_empty());
        assert_eq!(q.next_deadline_us(), None);

        // Exact capacity succeeds atomically; any further chunk is rejected.
        let exact = "x".repeat(MAX_TEXT_COMMIT_UTF8_BYTES * MAX_QUEUED_TEXT_CHUNKS);
        assert!(q.enqueue(&exact));
        assert!(!q.enqueue("extra"));
        assert!(!q.enqueue(""));
        assert!(!q.enqueue("\0\0"));

        let first = q.poll_transmit(100).unwrap();
        assert_eq!(first.seq, 1);

        // Cancel drops all in-flight and queued chunks but keeps next_seq monotonic.
        q.cancel_all();
        assert!(q.is_empty());
        assert_eq!(q.next_deadline_us(), None);

        // Stale ACK for seq 1 must not match anything after cancel.
        assert!(!q.on_ack(TextCommitAckData {
            seq: 1,
            accepted: true,
        }));

        assert!(q.enqueue("after cancel"));
        let next = q.poll_transmit(200).unwrap();
        assert_eq!(next.seq, (MAX_QUEUED_TEXT_CHUNKS as u64) + 1);
        assert_eq!(next.text, "after cancel");
    }
}
