//! Deadline queue for one authorised 48 kHz stereo track. Does not grant
//! capture or playback. The session owns the track generation and must
//! close it on revocation. No clock synchronisation between peers is assumed.

use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Each packet covers exactly 5 ms, indexed from the start of this track.
pub const FRAMES: usize = 240;
pub const PERIOD_US: u64 = 5_000;
pub const SAMPLES: usize = 2 * FRAMES;
const HEADER: usize = 21;
const RED_HEADER: usize = 24;
pub const MAX_DATAGRAM: usize = HEADER + SAMPLES * 2;
const MAGIC: &[u8; 4] = b"PIA1";
const MAGIC_RED: &[u8; 4] = b"PIA2";
const MAX_RED_BLOCKS: usize = 2;
const LIMIT: usize = 16;

/// Uplink microphone constants: 48 kHz mono 5 ms blocks.
pub const MIC_CHANNELS: usize = 1;
pub const MIC_FRAMES: usize = FRAMES;
pub const MIC_SAMPLES: usize = MIC_CHANNELS * MIC_FRAMES;
pub const MIC_PCM_BYTES: usize = MIC_SAMPLES * 2;
pub const MAGIC_MIC1: [u8; 4] = *b"MIC1";
pub const MAGIC_MIC2: [u8; 4] = *b"MIC2";
pub const MAX_MIC_RED_BLOCKS: usize = 2;
pub const MAX_MIC_DATAGRAM: usize = HEADER + MIC_PCM_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Codec {
    PcmS16Le,
    Opus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Track {
    pub generation: NonZeroU64,
    pub codec: Codec,
}

impl Track {
    fn valid_for_codec(codec: Codec, index: u64, len: usize) -> bool {
        index <= u64::MAX / FRAMES as u64
            && match codec {
                Codec::PcmS16Le => len == SAMPLES * 2,
                Codec::Opus => (1..=SAMPLES * 2).contains(&len),
            }
    }

    fn valid(self, index: u64, len: usize) -> bool {
        Self::valid_for_codec(self.codec, index, len)
    }

    /// The caller must also respect the media leg's current datagram limit.
    pub fn packet(self, index: u64, data: &[u8]) -> Option<Vec<u8>> {
        if !self.valid(index, data.len()) {
            return None;
        }
        let mut bytes = Vec::with_capacity(HEADER + data.len());
        bytes.extend_from_slice(MAGIC);
        bytes.push(match self.codec {
            Codec::PcmS16Le => 0,
            Codec::Opus => 1,
        });
        bytes.extend_from_slice(&self.generation.get().to_le_bytes());
        bytes.extend_from_slice(&index.to_le_bytes());
        bytes.extend_from_slice(data);
        Some(bytes)
    }

    /// Encode an Opus `PIA2` datagram piggybacking up to 2 immediately preceding
    /// redundant blocks (`primary_index - 1`, `primary_index - 2`). Falls back to
    /// standard `PIA1` when codec is non-Opus, `redundant` is empty, indices are
    /// non-contiguous, or the combined wire length would exceed [`MAX_DATAGRAM`].
    pub fn packet_with_redundancy(
        self,
        primary_index: u64,
        primary_data: &[u8],
        redundant: &[(u64, &[u8])],
    ) -> Option<Vec<u8>> {
        if !self.valid(primary_index, primary_data.len()) {
            return None;
        }
        if self.codec != Codec::Opus || redundant.is_empty() || primary_index == 0 {
            return self.packet(primary_index, primary_data);
        }
        let mut accepted: Vec<(u64, &[u8])> = Vec::with_capacity(MAX_RED_BLOCKS);
        let mut red_bytes = 0usize;
        for (k, &(ridx, rdata)) in redundant.iter().take(MAX_RED_BLOCKS).enumerate() {
            let expected = primary_index.checked_sub((k + 1) as u64);
            if Some(ridx) != expected || !self.valid(ridx, rdata.len()) {
                break;
            }
            let next_count = accepted.len() + 1;
            let next_red_bytes = red_bytes.checked_add(rdata.len())?;
            let total = RED_HEADER + 2 * next_count + primary_data.len() + next_red_bytes;
            if total > MAX_DATAGRAM {
                break;
            }
            accepted.push((ridx, rdata));
            red_bytes = next_red_bytes;
        }
        if accepted.is_empty() {
            return self.packet(primary_index, primary_data);
        }
        let total = RED_HEADER + 2 * accepted.len() + primary_data.len() + red_bytes;
        let mut bytes = Vec::with_capacity(total);
        bytes.extend_from_slice(MAGIC_RED);
        bytes.push(1);
        bytes.extend_from_slice(&self.generation.get().to_le_bytes());
        bytes.extend_from_slice(&primary_index.to_le_bytes());
        bytes.push(accepted.len() as u8);
        bytes.extend_from_slice(&(primary_data.len() as u16).to_le_bytes());
        for &(_, rdata) in &accepted {
            bytes.extend_from_slice(&(rdata.len() as u16).to_le_bytes());
        }
        bytes.extend_from_slice(primary_data);
        for &(_, rdata) in &accepted {
            bytes.extend_from_slice(rdata);
        }
        debug_assert!(bytes.len() <= MAX_DATAGRAM);
        Some(bytes)
    }

    pub fn is_audio(bytes: &[u8]) -> bool {
        bytes.starts_with(MAGIC) || bytes.starts_with(MAGIC_RED)
    }

    fn parse_pia1_any_codec(self, bytes: &[u8]) -> Option<(u64, Codec, &[u8])> {
        if !bytes.starts_with(MAGIC) {
            return None;
        }
        let data = bytes.get(HEADER..)?;
        let codec = match bytes[4] {
            0 => Codec::PcmS16Le,
            1 => Codec::Opus,
            _ => return None,
        };
        let generation = u64::from_le_bytes(bytes[5..13].try_into().ok()?);
        let index = u64::from_le_bytes(bytes[13..HEADER].try_into().ok()?);
        (generation == self.generation.get() && Self::valid_for_codec(codec, index, data.len()))
            .then_some((index, codec, data))
    }

    fn parse_pia1(self, bytes: &[u8]) -> Option<(u64, &[u8])> {
        let (index, codec, data) = self.parse_pia1_any_codec(bytes)?;
        (codec == self.codec).then_some((index, data))
    }

    /// Adaptive parser accepting either `Codec::PcmS16Le` (`PIA1`, wire byte `0`)
    /// or `Codec::Opus` (`PIA1`/`PIA2`, wire byte `1`) on the same `generation`.
    pub fn parse_adaptive(self, bytes: &[u8]) -> Option<(u64, Codec, &[u8])> {
        if bytes.starts_with(MAGIC) {
            return self.parse_pia1_any_codec(bytes);
        }
        let (idx, data) = Track {
            generation: self.generation,
            codec: Codec::Opus,
        }
        .parse(bytes)?;
        Some((idx, Codec::Opus, data))
    }

    /// Adaptive parser returning `(primary_index, primary_codec, primary_data, redundant)`
    /// for sessions that negotiated bilateral `MAGIC_APCM` lossless/Opus switching.
    #[allow(clippy::type_complexity)]
    pub fn parse_adaptive_with_redundancy(
        self,
        bytes: &[u8],
    ) -> Option<(u64, Codec, &[u8], Vec<(u64, &[u8])>)> {
        if bytes.starts_with(MAGIC) {
            let (idx, codec, data) = self.parse_pia1_any_codec(bytes)?;
            return Some((idx, codec, data, Vec::new()));
        }
        let (idx, data, redundant) = Track {
            generation: self.generation,
            codec: Codec::Opus,
        }
        .parse_with_redundancy(bytes)?;
        Some((idx, Codec::Opus, data, redundant))
    }

    /// Validate a `PIA1` or `PIA2` datagram and return `(primary_index, primary_data, redundant)`.
    /// Rejects non-Opus `PIA2`, invalid lengths, out-of-range `red_count`, underflowing indices,
    /// oversize datagrams (> [`MAX_DATAGRAM`]), and any trailing garbage bytes.
    #[allow(clippy::type_complexity)]
    pub fn parse_with_redundancy(self, bytes: &[u8]) -> Option<(u64, &[u8], Vec<(u64, &[u8])>)> {
        if bytes.starts_with(MAGIC) {
            let (idx, data) = self.parse_pia1(bytes)?;
            return Some((idx, data, Vec::new()));
        }
        if !bytes.starts_with(MAGIC_RED) || bytes.len() > MAX_DATAGRAM || bytes.len() < RED_HEADER {
            return None;
        }
        if bytes[4] != 1 || self.codec != Codec::Opus {
            return None;
        }
        let generation = u64::from_le_bytes(bytes[5..13].try_into().ok()?);
        if generation != self.generation.get() {
            return None;
        }
        let primary_index = u64::from_le_bytes(bytes[13..21].try_into().ok()?);
        let red_count = usize::from(bytes[21]);
        if !(1..=MAX_RED_BLOCKS).contains(&red_count) {
            return None;
        }
        let primary_len = usize::from(u16::from_le_bytes(bytes[22..24].try_into().ok()?));
        if !self.valid(primary_index, primary_len) {
            return None;
        }
        let len_table_end = RED_HEADER + 2 * red_count;
        if bytes.len() < len_table_end {
            return None;
        }
        let mut cursor = len_table_end.checked_add(primary_len)?;
        let mut red_meta = [(0u64, 0usize); MAX_RED_BLOCKS];
        for (k, slot) in red_meta.iter_mut().take(red_count).enumerate() {
            let off = RED_HEADER + 2 * k;
            let rlen = usize::from(u16::from_le_bytes(bytes[off..off + 2].try_into().ok()?));
            let ridx = primary_index.checked_sub((k + 1) as u64)?;
            if !self.valid(ridx, rlen) {
                return None;
            }
            cursor = cursor.checked_add(rlen)?;
            *slot = (ridx, rlen);
        }
        if cursor != bytes.len() {
            return None;
        }
        let primary_end = len_table_end + primary_len;
        let primary_data = &bytes[len_table_end..primary_end];
        let mut offset = primary_end;
        let mut redundant = Vec::with_capacity(red_count);
        for &(ridx, rlen) in red_meta.iter().take(red_count) {
            redundant.push((ridx, &bytes[offset..offset + rlen]));
            offset += rlen;
        }
        Some((primary_index, primary_data, redundant))
    }

    /// Validate framing before copying. The decoder must separately check
    /// that an Opus payload actually yields exactly FRAMES stereo frames.
    /// Accepts both `PIA1` and `PIA2`, returning the primary block.
    pub fn parse(self, bytes: &[u8]) -> Option<(u64, &[u8])> {
        if bytes.starts_with(MAGIC) {
            return self.parse_pia1(bytes);
        }
        if !bytes.starts_with(MAGIC_RED) || bytes.len() > MAX_DATAGRAM || bytes.len() < RED_HEADER {
            return None;
        }
        if bytes[4] != 1 || self.codec != Codec::Opus {
            return None;
        }
        let generation = u64::from_le_bytes(bytes[5..13].try_into().ok()?);
        if generation != self.generation.get() {
            return None;
        }
        let primary_index = u64::from_le_bytes(bytes[13..21].try_into().ok()?);
        let red_count = usize::from(bytes[21]);
        if !(1..=MAX_RED_BLOCKS).contains(&red_count) {
            return None;
        }
        let primary_len = usize::from(u16::from_le_bytes(bytes[22..24].try_into().ok()?));
        if !self.valid(primary_index, primary_len) {
            return None;
        }
        let len_table_end = RED_HEADER + 2 * red_count;
        if bytes.len() < len_table_end {
            return None;
        }
        let mut cursor = len_table_end.checked_add(primary_len)?;
        for k in 0..red_count {
            let off = RED_HEADER + 2 * k;
            let rlen = usize::from(u16::from_le_bytes(bytes[off..off + 2].try_into().ok()?));
            let ridx = primary_index.checked_sub((k + 1) as u64)?;
            if !self.valid(ridx, rlen) {
                return None;
            }
            cursor = cursor.checked_add(rlen)?;
        }
        if cursor != bytes.len() {
            return None;
        }
        Some((
            primary_index,
            &bytes[len_table_end..len_table_end + primary_len],
        ))
    }
}

/// Separate framing track for 48 kHz mono 5 ms uplink microphone audio (`MIC1`/`MIC2`).
/// Uses distinct magic tags so [`Track::is_audio`] and [`MicTrack::is_mic`] never collide.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MicTrack {
    pub generation: NonZeroU64,
    pub codec: Codec,
}

impl MicTrack {
    fn valid(self, index: u64, len: usize) -> bool {
        index <= u64::MAX / MIC_FRAMES as u64
            && match self.codec {
                Codec::PcmS16Le => len == MIC_PCM_BYTES,
                Codec::Opus => (1..=MIC_PCM_BYTES).contains(&len),
            }
    }

    /// Encode a `MIC1` uplink datagram (`21`-byte header + payload).
    pub fn packet(self, index: u64, data: &[u8]) -> Option<Vec<u8>> {
        if !self.valid(index, data.len()) {
            return None;
        }
        let mut bytes = Vec::with_capacity(HEADER + data.len());
        bytes.extend_from_slice(&MAGIC_MIC1);
        bytes.push(match self.codec {
            Codec::PcmS16Le => 0,
            Codec::Opus => 1,
        });
        bytes.extend_from_slice(&self.generation.get().to_le_bytes());
        bytes.extend_from_slice(&index.to_le_bytes());
        bytes.extend_from_slice(data);
        Some(bytes)
    }

    /// Encode an Opus `MIC2` datagram piggybacking up to 2 immediately preceding
    /// redundant blocks (`primary_index - 1`, `primary_index - 2`). Falls back to
    /// `MIC1` when codec is non-Opus, `redundant` is empty, indices are non-contiguous,
    /// or the combined wire length would exceed [`MAX_MIC_DATAGRAM`].
    pub fn packet_with_redundancy(
        self,
        primary_index: u64,
        primary_data: &[u8],
        redundant: &[(u64, &[u8])],
    ) -> Option<Vec<u8>> {
        if !self.valid(primary_index, primary_data.len()) {
            return None;
        }
        if self.codec != Codec::Opus || redundant.is_empty() || primary_index == 0 {
            return self.packet(primary_index, primary_data);
        }
        let mut accepted: Vec<(u64, &[u8])> = Vec::with_capacity(MAX_MIC_RED_BLOCKS);
        let mut red_bytes = 0usize;
        for (k, &(ridx, rdata)) in redundant.iter().take(MAX_MIC_RED_BLOCKS).enumerate() {
            let expected = primary_index.checked_sub((k + 1) as u64);
            if Some(ridx) != expected || !self.valid(ridx, rdata.len()) {
                break;
            }
            let next_count = accepted.len() + 1;
            let next_red_bytes = red_bytes.checked_add(rdata.len())?;
            let total = RED_HEADER + 2 * next_count + primary_data.len() + next_red_bytes;
            if total > MAX_MIC_DATAGRAM {
                break;
            }
            accepted.push((ridx, rdata));
            red_bytes = next_red_bytes;
        }
        if accepted.is_empty() {
            return self.packet(primary_index, primary_data);
        }
        let total = RED_HEADER + 2 * accepted.len() + primary_data.len() + red_bytes;
        let mut bytes = Vec::with_capacity(total);
        bytes.extend_from_slice(&MAGIC_MIC2);
        bytes.push(1);
        bytes.extend_from_slice(&self.generation.get().to_le_bytes());
        bytes.extend_from_slice(&primary_index.to_le_bytes());
        bytes.push(accepted.len() as u8);
        bytes.extend_from_slice(&(primary_data.len() as u16).to_le_bytes());
        for &(_, rdata) in &accepted {
            bytes.extend_from_slice(&(rdata.len() as u16).to_le_bytes());
        }
        bytes.extend_from_slice(primary_data);
        for &(_, rdata) in &accepted {
            bytes.extend_from_slice(rdata);
        }
        debug_assert!(bytes.len() <= MAX_MIC_DATAGRAM);
        Some(bytes)
    }

    pub fn is_mic(bytes: &[u8]) -> bool {
        bytes.starts_with(&MAGIC_MIC1) || bytes.starts_with(&MAGIC_MIC2)
    }

    fn parse_mic1(self, bytes: &[u8]) -> Option<(u64, &[u8])> {
        if !bytes.starts_with(&MAGIC_MIC1) || bytes.len() > MAX_MIC_DATAGRAM {
            return None;
        }
        let data = bytes.get(HEADER..)?;
        let codec = match bytes[4] {
            0 => Codec::PcmS16Le,
            1 => Codec::Opus,
            _ => return None,
        };
        let generation = u64::from_le_bytes(bytes[5..13].try_into().ok()?);
        let index = u64::from_le_bytes(bytes[13..HEADER].try_into().ok()?);
        (generation == self.generation.get()
            && codec == self.codec
            && self.valid(index, data.len()))
        .then_some((index, data))
    }

    /// Validate a `MIC1` or `MIC2` datagram and return `(primary_index, primary_data, redundant)`.
    /// Rejects non-Opus `MIC2`, invalid lengths, out-of-range `red_count`, underflowing indices,
    /// oversize datagrams (> [`MAX_MIC_DATAGRAM`]), and any trailing bytes.
    #[allow(clippy::type_complexity)]
    pub fn parse_with_redundancy(self, bytes: &[u8]) -> Option<(u64, &[u8], Vec<(u64, &[u8])>)> {
        if bytes.starts_with(&MAGIC_MIC1) {
            let (idx, data) = self.parse_mic1(bytes)?;
            return Some((idx, data, Vec::new()));
        }
        if !bytes.starts_with(&MAGIC_MIC2)
            || bytes.len() > MAX_MIC_DATAGRAM
            || bytes.len() < RED_HEADER
        {
            return None;
        }
        if bytes[4] != 1 || self.codec != Codec::Opus {
            return None;
        }
        let generation = u64::from_le_bytes(bytes[5..13].try_into().ok()?);
        if generation != self.generation.get() {
            return None;
        }
        let primary_index = u64::from_le_bytes(bytes[13..21].try_into().ok()?);
        let red_count = usize::from(bytes[21]);
        if !(1..=MAX_MIC_RED_BLOCKS).contains(&red_count) {
            return None;
        }
        let primary_len = usize::from(u16::from_le_bytes(bytes[22..24].try_into().ok()?));
        if !self.valid(primary_index, primary_len) {
            return None;
        }
        let len_table_end = RED_HEADER + 2 * red_count;
        if bytes.len() < len_table_end {
            return None;
        }
        let mut cursor = len_table_end.checked_add(primary_len)?;
        let mut red_meta = [(0u64, 0usize); MAX_MIC_RED_BLOCKS];
        for (k, slot) in red_meta.iter_mut().take(red_count).enumerate() {
            let off = RED_HEADER + 2 * k;
            let rlen = usize::from(u16::from_le_bytes(bytes[off..off + 2].try_into().ok()?));
            let ridx = primary_index.checked_sub((k + 1) as u64)?;
            if !self.valid(ridx, rlen) {
                return None;
            }
            cursor = cursor.checked_add(rlen)?;
            *slot = (ridx, rlen);
        }
        if cursor != bytes.len() {
            return None;
        }
        let primary_end = len_table_end + primary_len;
        let primary_data = &bytes[len_table_end..primary_end];
        let mut offset = primary_end;
        let mut redundant = Vec::with_capacity(red_count);
        for &(ridx, rlen) in red_meta.iter().take(red_count) {
            redundant.push((ridx, &bytes[offset..offset + rlen]));
            offset += rlen;
        }
        Some((primary_index, primary_data, redundant))
    }

    /// Validate framing and return the primary `(index, payload)` for either `MIC1` or `MIC2`.
    pub fn parse(self, bytes: &[u8]) -> Option<(u64, &[u8])> {
        let (idx, primary, _) = self.parse_with_redundancy(bytes)?;
        Some((idx, primary))
    }
}

/// Reorder and redundancy jitter queue for one authorised 48 kHz mono 5 ms mic track.
pub struct MicPlayout {
    track: MicTrack,
    delay: u64,
    started: bool,
    next: u64,
    queue: VecDeque<(u64, u64, Vec<u8>)>,
    closed: bool,
    counts: Counts,
}

impl MicPlayout {
    pub fn new(track: MicTrack, delay_blocks: u8) -> Option<Self> {
        if usize::from(delay_blocks) >= LIMIT {
            return None;
        }
        Some(Self {
            track,
            delay: u64::from(delay_blocks) * PERIOD_US,
            started: false,
            next: 0,
            queue: VecDeque::with_capacity(LIMIT),
            closed: false,
            counts: Counts::default(),
        })
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    pub fn has_pending(&self) -> bool {
        !self.queue.is_empty()
    }

    pub fn oldest_rx_us(&self) -> Option<u64> {
        self.queue.iter().map(|(_, rx_us, _)| *rx_us).min()
    }

    pub fn flush_preserving_fence(&mut self) {
        if let Some((last, _, _)) = self.queue.back() {
            self.next = self.next.max(last.saturating_add(1));
        }
        self.queue.clear();
        self.started = false;
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.started = false;
        self.queue.clear();
    }

    pub fn push(&mut self, bytes: &[u8]) -> bool {
        self.push_at(bytes, 0)
    }

    pub fn push_at(&mut self, bytes: &[u8], rx_us: u64) -> bool {
        if self.closed {
            return false;
        }
        let Some((index, data, redundant)) = self.track.parse_with_redundancy(bytes) else {
            self.counts.invalid += 1;
            return false;
        };
        let mut inserted = self.push_primary(index, rx_us, data);
        for (ridx, rdata) in redundant {
            if self.push_redundant_at(ridx, rx_us, rdata) {
                inserted = true;
            }
        }
        inserted
    }

    fn push_primary(&mut self, index: u64, rx_us: u64, data: &[u8]) -> bool {
        if index < self.next {
            self.counts.late += 1;
            return false;
        }
        if !self.started {
            self.next = index;
            self.started = true;
        }
        if index - self.next >= LIMIT as u64 {
            let resume = index - self.delay / PERIOD_US;
            self.skip_to(resume);
        }
        let pos = self.queue.partition_point(|(seq, _, _)| *seq < index);
        if self.queue.get(pos).is_some_and(|(seq, _, _)| *seq == index) {
            self.counts.duplicate += 1;
            return false;
        }
        self.queue.insert(pos, (index, rx_us, data.to_vec()));
        self.counts.peak = self.counts.peak.max(self.queue.len());
        true
    }

    pub fn push_redundant(&mut self, index: u64, data: &[u8]) -> bool {
        self.push_redundant_at(index, 0, data)
    }

    fn push_redundant_at(&mut self, index: u64, rx_us: u64, data: &[u8]) -> bool {
        if self.closed || !self.started || !self.track.valid(index, data.len()) {
            return false;
        }
        if index < self.next || index.saturating_sub(self.next) >= LIMIT as u64 {
            return false;
        }
        let pos = self.queue.partition_point(|(seq, _, _)| *seq < index);
        if self.queue.get(pos).is_some_and(|(seq, _, _)| *seq == index) {
            return false;
        }
        self.queue.insert(pos, (index, rx_us, data.to_vec()));
        self.counts.peak = self.counts.peak.max(self.queue.len());
        true
    }

    fn skip_to(&mut self, resume: u64) {
        self.counts.skipped = self.counts.skipped.saturating_add(resume - self.next);
        self.next = resume;
        while self.queue.front().is_some_and(|(i, _, _)| *i < resume) {
            self.queue.pop_front();
        }
    }

    pub fn pull_for_device(&mut self, buffered_samples: usize) -> Tick {
        self.pull_for_device_with_rx(buffered_samples).0
    }

    pub fn pull_for_device_with_rx(&mut self, buffered_samples: usize) -> (Tick, Option<u64>) {
        let Some(&(first, _, _)) = self.queue.front() else {
            return (Tick::Wait, None);
        };
        let target = (self.delay / PERIOD_US) as usize + 1;
        let in_device = buffered_samples / MIC_SAMPLES;
        if self.queue.len() + in_device > 2 * target {
            let retain = target.saturating_sub(in_device).max(1);
            self.skip_to(self.queue[self.queue.len() - retain].0);
        } else if first > self.next
            && buffered_samples >= 2 * MIC_SAMPLES
            && self.queue.len() < target
        {
            return (Tick::Wait, None);
        }
        let first = self.queue[0].0;
        if first.saturating_sub(self.next) > self.delay / PERIOD_US {
            self.skip_to(first);
        }
        let id = self.next;
        self.next = self.next.saturating_add(1);
        if let Some((_, rx_us, data)) = self.queue.pop_front_if(|(i, _, _)| *i == id) {
            self.counts.delivered += 1;
            (Tick::Data(id, data), Some(rx_us))
        } else {
            self.counts.missing += 1;
            if self.queue.is_empty() {
                self.started = false;
                self.counts.rebuffered += 1;
            }
            (Tick::Gap(id), None)
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub invalid: u64,
    pub duplicate: u64,
    pub late: u64,
    pub skipped: u64,
    pub missing: u64,
    pub rebuffered: u64,
    pub delivered: u64,
    pub peak: usize,
}

/// Lock-free hardware-clock playback counters collected on the receiver's
/// single monotonic clock (`crate::now_monotonic_us`). Priming waits,
/// intentional mute, and shutdown are accounted separately and never
/// increment `underruns`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DeviceClockStats {
    pub consumed_frames: u64,
    pub priming_pulls: u64,
    pub silenced_pulls: u64,
    pub underruns: u64,
    pub underrun_frames: u64,
    pub rejected_writes: u64,
    pub concealed_blocks: u64,
    pub device_restarts: u64,
    pub last_pull_us: u64,
    pub last_underrun_us: u64,
    /// Live OS HAL output hardware latency in tenths of a millisecond (0 when unknown).
    pub hardware_output_latency_tenths_ms: u32,
}

impl DeviceClockStats {
    /// Live OS HAL output hardware latency in milliseconds (`0.0` when unknown).
    #[must_use]
    pub fn hardware_output_latency_ms(self) -> f64 {
        f64::from(self.hardware_output_latency_tenths_ms) / 10.0
    }
}

/// Wait-free atomic backing for [`DeviceClockStats`], safe to update from a
/// real-time audio render callback and read concurrently from any thread.
#[derive(Debug, Default)]
pub struct DeviceClockMetrics {
    consumed_frames: AtomicU64,
    priming_pulls: AtomicU64,
    silenced_pulls: AtomicU64,
    underruns: AtomicU64,
    underrun_frames: AtomicU64,
    rejected_writes: AtomicU64,
    concealed_blocks: AtomicU64,
    device_restarts: AtomicU64,
    last_pull_us: AtomicU64,
    last_underrun_us: AtomicU64,
    hardware_output_latency_tenths_ms: AtomicU32,
}

impl DeviceClockMetrics {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn record_priming_pull(&self, now_us: u64) {
        self.priming_pulls.fetch_add(1, Ordering::Relaxed);
        self.last_pull_us.store(now_us, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_silenced_pull(&self, now_us: u64) {
        self.silenced_pulls.fetch_add(1, Ordering::Relaxed);
        self.last_pull_us.store(now_us, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_consumed(&self, frames: usize, now_us: u64) {
        self.consumed_frames
            .fetch_add(frames as u64, Ordering::Relaxed);
        self.last_pull_us.store(now_us, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_underrun(&self, consumed: usize, missing: usize, now_us: u64) {
        if consumed > 0 {
            self.consumed_frames
                .fetch_add(consumed as u64, Ordering::Relaxed);
        }
        self.underruns.fetch_add(1, Ordering::Relaxed);
        self.underrun_frames
            .fetch_add(missing as u64, Ordering::Relaxed);
        self.last_pull_us.store(now_us, Ordering::Relaxed);
        self.last_underrun_us.store(now_us, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_rejected_write(&self) {
        self.rejected_writes.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_concealed_block(&self) {
        self.concealed_blocks.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_device_restart(&self) {
        self.device_restarts.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_hardware_output_latency_ms(&self, latency_ms: f64) {
        let tenths = if latency_ms.is_finite() && latency_ms > 0.0 {
            (latency_ms * 10.0).round().clamp(0.0, f64::from(u32::MAX)) as u32
        } else {
            0
        };
        self.hardware_output_latency_tenths_ms
            .store(tenths, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> DeviceClockStats {
        DeviceClockStats {
            consumed_frames: self.consumed_frames.load(Ordering::Relaxed),
            priming_pulls: self.priming_pulls.load(Ordering::Relaxed),
            silenced_pulls: self.silenced_pulls.load(Ordering::Relaxed),
            underruns: self.underruns.load(Ordering::Relaxed),
            underrun_frames: self.underrun_frames.load(Ordering::Relaxed),
            rejected_writes: self.rejected_writes.load(Ordering::Relaxed),
            concealed_blocks: self.concealed_blocks.load(Ordering::Relaxed),
            device_restarts: self.device_restarts.load(Ordering::Relaxed),
            last_pull_us: self.last_pull_us.load(Ordering::Relaxed),
            last_underrun_us: self.last_underrun_us.load(Ordering::Relaxed),
            hardware_output_latency_tenths_ms: self
                .hardware_output_latency_tenths_ms
                .load(Ordering::Relaxed),
        }
    }
}

/// Single-clock receiver telemetry separating channel discards, arrival gaps,
/// playout queue decisions, host-loss stale flushes, and device starvation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AudioPlaybackTelemetry {
    pub packets_received: u64,
    pub channel_dropped_full: u64,
    pub channel_dropped_stale: u64,
    pub channel_dropped_muted: u64,
    pub arrival_gaps: u64,
    pub max_arrival_gap_us: u64,
    pub last_packet_us: u64,
    pub stale_flushes: u64,
    pub playout: Counts,
    pub device: DeviceClockStats,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Tick {
    Wait,
    /// Render exactly one period of concealment or silence.
    Gap(u64),
    Data(u64, Vec<u8>),
    /// Uncompressed 48 kHz stereo S16LE block (`SAMPLES * 2` bytes) received on an
    /// adaptive `Opus` track that negotiated `MAGIC_APCM`.
    Pcm(u64, Vec<u8>),
}

// Only populated after the device's old PCM has been discarded. The sender
// may have kept producing blocks through a network stall, or paused as well.
struct Recovery {
    last_us: u64,
    prior_next: u64,
    first_us: Option<u64>,
}

/// Use on a decoder worker, never on a hardware callback. All times are
/// microseconds from the same receiver-local monotonic clock.
pub struct Playout {
    track: Track,
    allow_adaptive_pcm: bool,
    delay: u64,
    due: Option<u64>,
    next: u64,
    queue: VecDeque<(u64, Codec, Vec<u8>)>,
    recovery: Option<Recovery>,
    closed: bool,
    counts: Counts,
}

impl Playout {
    pub fn new(track: Track, delay_blocks: u8) -> Option<Self> {
        if usize::from(delay_blocks) >= LIMIT {
            return None;
        }
        Some(Self {
            track,
            allow_adaptive_pcm: false,
            delay: u64::from(delay_blocks) * PERIOD_US,
            due: None,
            next: 0,
            queue: VecDeque::with_capacity(LIMIT),
            recovery: None,
            closed: false,
            counts: Counts::default(),
        })
    }

    /// Enable or disable per-packet `Codec::PcmS16Le` <-> `Codec::Opus` switching on
    /// this track's generation (negotiated bilaterally via `MAGIC_APCM`).
    pub fn set_allow_adaptive_pcm(&mut self, allow: bool) {
        self.allow_adaptive_pcm = allow;
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }
    pub fn deadline_us(&self) -> Option<u64> {
        self.due
    }

    /// Drop any queued stale audio while preserving the sequence high-water mark so
    /// delayed or reordered packets from before the flush cannot reprime the ring.
    pub fn flush_preserving_fence(&mut self) {
        self.flush_preserving_fence_at(0);
    }

    /// Drop queued stale audio and advance the sequence fence to at least `min_next`
    /// (covering validated packets discarded upstream before reaching `Playout`).
    pub fn flush_preserving_fence_at(&mut self, min_next: u64) {
        self.recovery = None;
        self.next = self.next.max(min_next);
        if let Some((last, _, _)) = self.queue.back() {
            self.next = self.next.max(last.saturating_add(1));
        }
        self.queue.clear();
        self.due = None;
    }

    /// After an active delivery outage, keep the same replay fence as a mute.
    /// Use the pre-outage queue position (never an upstream discard) to estimate
    /// the live edge. The device worker must use `pull_for_device_at`.
    pub fn flush_after_gap_at(&mut self, min_next: u64, last_us: u64) {
        self.flush_preserving_fence();
        self.recovery = Some(Recovery {
            last_us,
            prior_next: self.next,
            first_us: None,
        });
        self.next = self.next.max(min_next);
    }

    /// Irreversible. Create a new instance and generation for a new grant.
    pub fn close(&mut self) {
        self.closed = true;
        self.due = None;
        self.queue.clear();
    }

    pub fn push(&mut self, now: u64, bytes: &[u8]) -> bool {
        if self.closed {
            return false;
        }
        let parsed = if self.allow_adaptive_pcm {
            self.track.parse_adaptive_with_redundancy(bytes)
        } else {
            self.track
                .parse_with_redundancy(bytes)
                .map(|(idx, data, red)| (idx, self.track.codec, data, red))
        };
        let Some((index, codec, data, redundant)) = parsed else {
            self.counts.invalid += 1;
            return false;
        };
        let mut inserted = self.push_primary(now, index, codec, data);
        for (ridx, rdata) in redundant {
            if self.push_redundant(ridx, rdata) {
                inserted = true;
            }
        }
        inserted
    }

    fn push_primary(&mut self, now: u64, index: u64, codec: Codec, data: &[u8]) -> bool {
        if index < self.next {
            self.counts.late += 1;
            return false;
        }
        if self.due.is_none() {
            self.next = index;
            self.due = Some(now.saturating_add(self.delay));
        }
        if index - self.next >= LIMIT as u64 {
            // Recover from a stopped consumer without replaying the backlog.
            let resume = index - self.delay / PERIOD_US;
            self.skip_to(resume);
            self.due = Some(now);
        }
        let pos = self.queue.partition_point(|(seq, _, _)| *seq < index);
        if self.queue.get(pos).is_some_and(|(seq, _, _)| *seq == index) {
            self.counts.duplicate += 1;
            return false;
        }
        self.queue.insert(pos, (index, codec, data.to_vec()));
        if let Some(recovery) = &mut self.recovery {
            recovery.first_us.get_or_insert(now);
        }
        self.counts.peak = self.counts.peak.max(self.queue.len());
        true
    }

    /// Silently insert a piggybacked redundant block if its slot is still
    /// missing and inside the reorder window. Never increments `counts.late`
    /// or `counts.duplicate` when the slot is already played or queued.
    pub fn push_redundant(&mut self, index: u64, data: &[u8]) -> bool {
        if self.closed
            || self.due.is_none()
            || self.track.codec != Codec::Opus
            || !Track::valid_for_codec(Codec::Opus, index, data.len())
        {
            return false;
        }
        if index < self.next || index.saturating_sub(self.next) >= LIMIT as u64 {
            return false;
        }
        let pos = self.queue.partition_point(|(seq, _, _)| *seq < index);
        if self.queue.get(pos).is_some_and(|(seq, _, _)| *seq == index) {
            return false;
        }
        self.queue.insert(pos, (index, Codec::Opus, data.to_vec()));
        self.counts.peak = self.counts.peak.max(self.queue.len());
        true
    }

    fn skip_to(&mut self, resume: u64) {
        self.counts.skipped = self.counts.skipped.saturating_add(resume - self.next);
        self.next = resume;
        while self.queue.front().is_some_and(|(i, _, _)| *i < resume) {
            self.queue.pop_front();
        }
    }

    /// A device-paced worker only needs a timer while holding packets.
    pub fn has_pending(&self) -> bool {
        !self.queue.is_empty()
    }

    /// A delayed burst can begin with hundreds of milliseconds of old packets.
    /// Coalesce only while behind the estimated live edge, for at most the
    /// configured priming delay. A paused source then resumes from actual data
    /// without advancing its sequence fence to an invented future index.
    pub fn pull_for_device_at(&mut self, buffered_frames: usize, now_us: u64) -> Tick {
        self.pull_for_device_at_with_target(buffered_frames, now_us, 0)
    }

    /// Variant of [`Self::pull_for_device_at`] that aligns the backlog ceiling
    /// and retention floor with the sink's active protected reserve target.
    pub fn pull_for_device_at_with_target(
        &mut self,
        buffered_frames: usize,
        now_us: u64,
        target_blocks: usize,
    ) -> Tick {
        if let Some(r) = &self.recovery
            && let Some(start) = r.first_us
            && let Some(&(last, _, _)) = self.queue.back()
        {
            let advance = last.saturating_sub(r.prior_next).saturating_add(1);
            let behind = now_us
                .saturating_sub(r.last_us)
                .saturating_sub(advance.saturating_mul(PERIOD_US));
            // Allow two blocks of arrival jitter beyond the priming reserve.
            // Waiting for exact alignment would needlessly extend the silence.
            if behind > self.delay + 2 * PERIOD_US && now_us.saturating_sub(start) < self.delay {
                return Tick::Wait;
            }
            self.recovery = None;
            let oldest = last.saturating_sub(self.delay / PERIOD_US);
            let pos = self.queue.partition_point(|(seq, _, _)| *seq < oldest);
            self.skip_to(self.queue[pos].0);
        }
        self.pull_for_device_with_target(buffered_frames, target_blocks)
    }

    /// Alternative to tick for hardware-clocked sinks. The device holds
    /// the jitter reserve. A late worker wake must not discard audio the
    /// device still needs, or invent loss when no successor has arrived.
    pub fn pull_for_device(&mut self, buffered_frames: usize) -> Tick {
        self.pull_for_device_with_target(buffered_frames, 0)
    }

    /// Variant of [`Self::pull_for_device`] that widens the `2 * target`
    /// backlog cap and `retain` floor when the sink raises its protected
    /// reserve target above `delay_blocks + 1`.
    pub fn pull_for_device_with_target(
        &mut self,
        buffered_frames: usize,
        target_blocks: usize,
    ) -> Tick {
        let Some(&(first, _, _)) = self.queue.front() else {
            return Tick::Wait;
        };
        let target = ((self.delay / PERIOD_US) as usize + 1).max(target_blocks.min(LIMIT));
        // Count both queues. Allow bursts up to twice the reserve, then
        // shed old encoded packets before decoding. Never replay a stall.
        let in_device = buffered_frames / FRAMES;
        if self.queue.len() + in_device > 2 * target {
            let retain = target.saturating_sub(in_device).max(1);
            self.skip_to(self.queue[self.queue.len() - retain].0);
        } else if first > self.next && buffered_frames >= 2 * FRAMES && self.queue.len() < target {
            // Leave time for reordering while the device has headroom.
            return Tick::Wait;
        }
        let first = self.queue[0].0;
        if first.saturating_sub(self.next) > self.delay / PERIOD_US {
            // A long outage should resume at live audio, not a PLC backlog.
            self.skip_to(first);
        }
        self.pop_next()
    }

    /// A delayed worker emits at most one current block. Never fill a
    /// device queue with all the periods that elapsed while it was asleep.
    pub fn tick(&mut self, now: u64) -> Tick {
        let Some(due) = self.due else {
            return Tick::Wait;
        };
        if now < due {
            return Tick::Wait;
        }
        let elapsed = (now - due) / PERIOD_US;
        // The source may have paused too. Never discard an arbitrary
        // number of *future* packets based only on our elapsed wall time.
        let limit = self.queue.back().map_or(self.next, |(seq, _, _)| seq + 1);
        self.skip_to(self.next.saturating_add(elapsed).min(limit));
        // A late burst after an underrun can permanently anchor the new
        // clock to the oldest packet of the burst. Shed excess whole blocks
        // once, at a tick boundary. Allow one packet of arrival jitter and
        // count actual buffered blocks, not sequence holes from reordering.
        let target = (self.delay / PERIOD_US) as usize + 1;
        if self.queue.len() > target + 1 {
            let resume = self.queue[self.queue.len() - target].0;
            self.skip_to(resume);
        }
        self.due = Some(now.saturating_add(PERIOD_US - (now - due) % PERIOD_US));
        self.pop_next()
    }

    fn pop_next(&mut self) -> Tick {
        let id = self.next;
        self.next = self.next.saturating_add(1);
        if let Some((_, codec, data)) = self.queue.pop_front_if(|(i, _, _)| *i == id) {
            self.counts.delivered += 1;
            if codec == Codec::PcmS16Le && self.track.codec == Codec::Opus {
                Tick::Pcm(id, data)
            } else {
                Tick::Data(id, data)
            }
        } else {
            self.counts.missing += 1;
            if self.queue.is_empty() {
                // A sender clock that falls behind would otherwise stay
                // late forever. Preserve the sequence fence on restart.
                self.due = None;
                self.counts.rebuffered += 1;
            }
            Tick::Gap(id)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TRACK: Track = Track {
        generation: NonZeroU64::MIN,
        codec: Codec::Opus,
    };
    fn packet(id: u64) -> Vec<u8> {
        TRACK.packet(id, &[id as u8]).unwrap()
    }

    #[test]
    fn outage_burst_restarts_at_live_audio_instead_of_decoding_oldest_packets() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        assert!(q.push(0, &packet(10)));
        q.flush_after_gap_at(11, 0);
        for id in 11..=74 {
            assert!(q.push(350_000, &packet(id)));
            assert_eq!(q.pull_for_device_at(0, 350_000), Tick::Wait);
        }
        assert!(q.push(350_000, &packet(75)));
        assert_eq!(q.pull_for_device_at(0, 350_000), Tick::Data(72, vec![72]));
        assert!(!q.push(350_000, &packet(36)));
        assert_eq!(q.counts().missing, 0);
        assert!(q.counts().peak <= LIMIT);
    }

    #[test]
    fn fresh_audio_after_loss_bypasses_the_recovery_wait() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        assert!(q.push(5_000, &packet(100)));
        q.flush_after_gap_at(160, 5_000);
        assert!(q.push(355_000, &packet(170)));
        assert_eq!(q.pull_for_device_at(0, 355_000), Tick::Data(170, vec![170]));
        assert_eq!(q.counts().missing, 0);
    }

    #[test]
    fn paused_source_releases_on_deadline_and_mute_cancels_recovery() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        assert!(q.push(0, &packet(10)));
        q.flush_after_gap_at(13, 0);
        assert!(!q.push(350_000, &packet(12)));
        assert!(q.push(351_000, &packet(13)));
        assert_eq!(q.pull_for_device_at(0, 365_999), Tick::Wait);
        assert_eq!(q.pull_for_device_at(0, 366_000), Tick::Data(13, vec![13]));
        q.flush_after_gap_at(14, 351_000);
        assert!(q.push(701_000, &packet(14)));
        q.flush_preserving_fence();
        assert!(!q.push(702_000, &packet(14)));
        assert!(q.push(702_000, &packet(15)));
        assert_eq!(q.pull_for_device_at(0, 702_000), Tick::Data(15, vec![15]));
    }

    #[test]
    fn device_clock_preserves_late_bursts_without_synthesising_silence() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        for id in 0..4 {
            q.push(0, &packet(id));
        }
        for id in 0..4 {
            assert_eq!(
                q.pull_for_device(id as usize * FRAMES),
                Tick::Data(id, vec![id as u8])
            );
        }
        assert_eq!(q.pull_for_device(0), Tick::Wait);
        q.push(40_000, &packet(5));
        assert_eq!(q.pull_for_device(2 * FRAMES), Tick::Wait);
        assert!(q.push(41_000, &packet(4)));
        assert_eq!(q.pull_for_device(FRAMES), Tick::Data(4, vec![4]));
        assert_eq!(q.pull_for_device(FRAMES), Tick::Data(5, vec![5]));
        assert_eq!(q.counts().missing, 0);
        assert_eq!(q.counts().skipped, 0);
        q.push(51_000, &packet(7));
        assert_eq!(q.pull_for_device(FRAMES), Tick::Gap(6));
        assert_eq!(q.pull_for_device(FRAMES), Tick::Data(7, vec![7]));
        q.push(95_000, &packet(16));
        assert_eq!(q.pull_for_device(0), Tick::Data(16, vec![16]));
        q.close();
        assert_eq!(q.pull_for_device(0), Tick::Wait);
    }

    #[test]
    fn device_reserve_bounds_backlog_across_both_queues() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        for id in 0..7 {
            q.push(0, &packet(id));
        }
        assert_eq!(q.pull_for_device(FRAMES), Tick::Data(0, vec![0]));
        assert_eq!(q.pull_for_device(3 * FRAMES), Tick::Data(6, vec![6]));
        assert!(!q.has_pending());
        assert_eq!(q.counts().skipped, 5);
    }

    #[test]
    fn protected_reserve_target_avoids_skipping_until_twice_active_target() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        // With Reserve protecting 6 blocks (30 ms) already in the device and
        // 3 packets queued (total = 9), the old hardcoded 2 * 4 = 8 cap would
        // skip packets and destroy the protected reserve.
        for id in 0..3 {
            assert!(q.push(0, &packet(id)));
        }
        assert_eq!(
            q.pull_for_device_with_target(6 * FRAMES, 6),
            Tick::Data(0, vec![0])
        );
        assert_eq!(q.counts().skipped, 0);
        assert_eq!(
            q.pull_for_device_with_target(6 * FRAMES, 6),
            Tick::Data(1, vec![1])
        );
        assert_eq!(
            q.pull_for_device_with_target(6 * FRAMES, 6),
            Tick::Data(2, vec![2])
        );
        assert_eq!(q.counts().skipped, 0);

        // Backlog above 2 * 6 = 12 still sheds stale queued packets cleanly
        // (6 in device + 7 queued = 13 > 12 -> retain 1 newest packet).
        for id in 3..10 {
            assert!(q.push(5_000, &packet(id)));
        }
        assert_eq!(
            q.pull_for_device_at_with_target(6 * FRAMES, 5_000, 6),
            Tick::Data(9, vec![9])
        );
        assert!(!q.has_pending());
        assert_eq!(q.counts().skipped, 6);

        // Steady-state target (3 <= default 4) keeps the original 2 * 4 = 8 cap.
        let mut steady = Playout::new(TRACK, 3).unwrap();
        for id in 0..3 {
            assert!(steady.push(0, &packet(id)));
        }
        assert_eq!(
            steady.pull_for_device_with_target(6 * FRAMES, 3),
            Tick::Data(2, vec![2])
        );
        assert_eq!(steady.counts().skipped, 2);
    }

    #[test]
    fn reorder_loss_late_and_stop() {
        let mut q = Playout::new(TRACK, 2).unwrap();
        for id in [0, 2, 1, 4] {
            assert!(q.push(50, &packet(id)));
        }
        assert!(!q.push(50, &packet(2)));
        assert_eq!(q.tick(10049), Tick::Wait);
        for id in 0..3 {
            assert_eq!(
                q.tick(10050 + id * PERIOD_US),
                Tick::Data(id, vec![id as u8])
            );
        }
        assert_eq!(q.tick(25050), Tick::Gap(3));
        assert!(!q.push(25051, &packet(3)));
        q.close();
        assert_eq!(q.tick(30050), Tick::Wait);
        assert!(!q.push(30051, &packet(5)));
        assert_eq!(
            (q.counts.duplicate, q.counts.missing, q.counts.late),
            (1, 1, 1)
        );
    }

    #[test]
    fn blocked_worker_stays_bounded_and_resumes_once() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        for id in 0..=40 {
            assert!(q.push(id * PERIOD_US, &packet(id)));
        }
        assert_eq!(q.tick(200000), Tick::Data(37, vec![37]));
        assert_eq!(q.tick(200000), Tick::Wait);
        assert_eq!(q.counts.skipped, 37);
        assert!(q.counts.peak <= LIMIT);
        assert_eq!(q.tick(210001), Tick::Data(39, vec![39]));
        assert_eq!(q.deadline_us(), Some(215000));
    }

    #[test]
    fn source_pause_rebases_time_without_replaying_old_audio() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        assert!(q.push(0, &packet(9)));
        assert_eq!(q.tick(15_000), Tick::Data(9, vec![9]));
        assert_eq!(q.tick(180_000), Tick::Gap(10));
        assert_eq!(q.tick(185_000), Tick::Wait);
        assert!(!q.push(190_000, &packet(10)));
        assert!(q.push(195_000, &packet(11)));
        assert_eq!(q.tick(209_999), Tick::Wait);
        assert_eq!(q.tick(210_000), Tick::Data(11, vec![11]));
        assert_eq!(q.counts.rebuffered, 1);
    }

    #[test]
    fn rebuffered_burst_does_not_leave_audio_permanently_behind() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        q.push(0, &packet(0));
        assert_eq!(q.tick(15_000), Tick::Data(0, vec![0]));
        assert_eq!(q.tick(20_000), Tick::Gap(1));
        for id in 2..=10 {
            q.push(55_000, &packet(id));
        }
        for id in 11..=13 {
            q.push(55_000 + (id - 10) * PERIOD_US, &packet(id));
        }
        assert_eq!(q.tick(70_000), Tick::Data(10, vec![10]));
        assert_eq!(q.counts().skipped, 8);
        for id in 14..=80 {
            let now = 70_000 + (id - 13) * PERIOD_US;
            q.push(now, &packet(id));
            assert_eq!(q.tick(now), Tick::Data(id - 3, vec![(id - 3) as u8]));
        }
        assert_eq!(q.counts().skipped, 8);
    }

    #[test]
    fn isolated_future_packet_does_not_advance_the_playout_clock() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        for id in [0, 1, 2, 3, 12] {
            q.push(0, &packet(id));
        }
        assert_eq!(q.tick(15_000), Tick::Data(0, vec![0]));
        assert_eq!(q.counts().skipped, 0);
    }

    #[test]
    fn reject_malformed_or_wrong_track_before_start() {
        let mut q = Playout::new(TRACK, 2).unwrap();
        let data = packet(0);
        for n in 0..data.len() {
            assert!(!q.push(0, &data[..n]));
        }
        for offset in [0, 4, 5] {
            let mut bad = data.clone();
            bad[offset] ^= 1;
            assert!(!q.push(0, &bad));
        }
        assert!(!q.push(0, &[0; MAX_DATAGRAM + 1]));
        assert_eq!(q.deadline_us(), None);
        assert!(Playout::new(TRACK, 16).is_none());
        let pcm = Track {
            codec: Codec::PcmS16Le,
            ..TRACK
        };
        assert!(pcm.packet(0, &[0; 959]).is_none());
        assert_eq!(pcm.packet(0, &[0; 960]).unwrap().len(), MAX_DATAGRAM);
        assert!(TRACK.packet(u64::MAX, &[1]).is_none());
    }

    #[test]
    fn pia2_roundtrip_malformed_rejection_and_oversize_fallback() {
        let p0 = vec![0xA0u8; 40];
        let p1 = vec![0xB1u8; 50];
        let p2 = vec![0xC2u8; 60];

        // 1-block N-1 redundancy round-trip.
        let wire1 = TRACK.packet_with_redundancy(2, &p2, &[(1, &p1)]).unwrap();
        assert!(Track::is_audio(&wire1));
        assert!(wire1.starts_with(MAGIC_RED));
        assert!(wire1.len() <= MAX_DATAGRAM);
        assert_eq!(TRACK.parse(&wire1), Some((2, p2.as_slice())));
        assert_eq!(
            TRACK.parse_with_redundancy(&wire1),
            Some((2, p2.as_slice(), vec![(1, p1.as_slice())]))
        );

        // 2-block N-1 / N-2 redundancy round-trip.
        let wire2 = TRACK
            .packet_with_redundancy(2, &p2, &[(1, &p1), (0, &p0)])
            .unwrap();
        assert!(wire2.starts_with(MAGIC_RED));
        assert!(wire2.len() <= MAX_DATAGRAM);
        assert_eq!(
            TRACK.parse_with_redundancy(&wire2),
            Some((
                2,
                p2.as_slice(),
                vec![(1, p1.as_slice()), (0, p0.as_slice())]
            ))
        );

        // Reject truncated, trailing garbage, wrong codec, wrong generation,
        // bad red_count, and index underflow.
        for n in 0..wire1.len() {
            assert_eq!(TRACK.parse_with_redundancy(&wire1[..n]), None);
            assert_eq!(TRACK.parse(&wire1[..n]), None);
        }
        let mut garbage = wire1.clone();
        garbage.push(0);
        assert_eq!(TRACK.parse_with_redundancy(&garbage), None);
        assert_eq!(TRACK.parse(&garbage), None);

        let mut bad_codec = wire1.clone();
        bad_codec[4] = 0;
        assert_eq!(TRACK.parse_with_redundancy(&bad_codec), None);
        assert_eq!(TRACK.parse(&bad_codec), None);

        let mut bad_gen = wire1.clone();
        bad_gen[5] ^= 1;
        assert_eq!(TRACK.parse_with_redundancy(&bad_gen), None);

        let mut bad_count = wire1.clone();
        bad_count[21] = 0;
        assert_eq!(TRACK.parse_with_redundancy(&bad_count), None);
        bad_count[21] = 3;
        assert_eq!(TRACK.parse_with_redundancy(&bad_count), None);

        let mut underflow = wire1;
        underflow[13..21].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(TRACK.parse_with_redundancy(&underflow), None);
        assert_eq!(TRACK.parse(&underflow), None);

        // Non-Opus falls back to PIA1.
        let pcm = Track {
            codec: Codec::PcmS16Le,
            ..TRACK
        };
        let pcm_buf = [0x55u8; SAMPLES * 2];
        let pcm_wire = pcm
            .packet_with_redundancy(1, &pcm_buf, &[(0, &pcm_buf)])
            .unwrap();
        assert!(pcm_wire.starts_with(MAGIC));
        assert_eq!(pcm_wire.len(), MAX_DATAGRAM);

        // Oversize 2nd redundant block drops trailing block, keeping 1st.
        let big = vec![0x11u8; 400];
        let r1 = vec![0x22u8; 400];
        let r2 = vec![0x33u8; 400];
        let trimmed = TRACK
            .packet_with_redundancy(2, &big, &[(1, &r1), (0, &r2)])
            .unwrap();
        assert!(trimmed.starts_with(MAGIC_RED));
        assert!(trimmed.len() <= MAX_DATAGRAM);
        assert_eq!(
            TRACK.parse_with_redundancy(&trimmed),
            Some((2, big.as_slice(), vec![(1, r1.as_slice())]))
        );

        // Oversize primary + 1st redundant block falls back cleanly to PIA1.
        let huge = vec![0x77u8; 600];
        let fallback = TRACK.packet_with_redundancy(2, &huge, &[(1, &r1)]).unwrap();
        assert!(fallback.starts_with(MAGIC));
        assert_eq!(fallback.len(), HEADER + huge.len());
        assert_eq!(TRACK.parse(&fallback), Some((2, huge.as_slice())));
    }

    #[test]
    fn pia2_recovers_100_percent_under_50_percent_alternating_drop() {
        let mut q = Playout::new(TRACK, 3).unwrap();
        let total = 200u64;
        let payload = |id: u64| vec![id as u8, (id >> 8) as u8];
        let mut delivered = Vec::new();

        // Only even packets arrive (0, 2, 4, ...); every odd packet is dropped.
        for id in (0..total).step_by(2) {
            let now = id * PERIOD_US;
            let primary = payload(id);
            let wire = if id == 0 {
                TRACK.packet(id, &primary).unwrap()
            } else {
                let prev = payload(id - 1);
                TRACK
                    .packet_with_redundancy(id, &primary, &[(id - 1, &prev)])
                    .unwrap()
            };
            assert!(q.push(now, &wire));
            while let Tick::Data(got, data) = q.pull_for_device(2 * FRAMES) {
                assert_eq!(data, payload(got));
                delivered.push(got);
            }
        }
        // Drain remaining queued blocks once sender stops.
        while q.has_pending() {
            match q.pull_for_device(0) {
                Tick::Data(got, data) => {
                    assert_eq!(data, payload(got));
                    delivered.push(got);
                }
                Tick::Pcm(id, _) => panic!("unexpected PCM block {id}"),
                Tick::Gap(id) => panic!("unexpected missing block {id}"),
                Tick::Wait => break,
            }
        }

        let expected: Vec<u64> = (0..total - 1).collect();
        assert_eq!(delivered, expected);
        assert_eq!(q.counts().missing, 0);
        assert_eq!(q.counts().late, 0);
        assert_eq!(q.counts().duplicate, 0);
        assert_eq!(q.counts().invalid, 0);

        // No-loss stream carrying PIA2 must not count redundant copies as late/duplicate.
        let mut clean = Playout::new(TRACK, 3).unwrap();
        for id in 0..40u64 {
            let primary = payload(id);
            let wire = if id == 0 {
                TRACK.packet(id, &primary).unwrap()
            } else {
                let prev = payload(id - 1);
                TRACK
                    .packet_with_redundancy(id, &primary, &[(id - 1, &prev)])
                    .unwrap()
            };
            assert!(clean.push(id * PERIOD_US, &wire));
            while let Tick::Data(_, _) = clean.pull_for_device(0) {}
        }
        assert_eq!(clean.counts().missing, 0);
        assert_eq!(clean.counts().late, 0);
        assert_eq!(clean.counts().duplicate, 0);
    }

    const MIC_TRACK: MicTrack = MicTrack {
        generation: NonZeroU64::MIN,
        codec: Codec::Opus,
    };

    #[test]
    fn mic1_mic2_roundtrip_non_collision_and_malformed_rejection() {
        let p0 = vec![0x10u8; 20];
        let p1 = vec![0x20u8; 25];
        let p2 = vec![0x30u8; 30];

        // MIC1 round-trip and strict isolation from downlink Track::is_audio.
        let m1 = MIC_TRACK.packet(7, &p2).unwrap();
        assert_eq!(m1.len(), HEADER + p2.len());
        assert!(MicTrack::is_mic(&m1));
        assert!(!Track::is_audio(&m1));
        assert_eq!(MIC_TRACK.parse(&m1), Some((7, p2.as_slice())));
        assert_eq!(
            MIC_TRACK.parse_with_redundancy(&m1),
            Some((7, p2.as_slice(), Vec::new()))
        );
        // Downlink PIA1/PIA2 must never satisfy MicTrack::is_mic.
        let pia1 = TRACK.packet(7, &p2).unwrap();
        assert!(!MicTrack::is_mic(&pia1));
        assert_eq!(MIC_TRACK.parse(&pia1), None);

        // MIC1 with variable-length Opus parses full slice; fixed-length PCM rejects trailing bytes.
        let pcm_track_chk = MicTrack {
            codec: Codec::PcmS16Le,
            ..MIC_TRACK
        };
        let mut pcm_garbage = pcm_track_chk.packet(7, &[0x44u8; MIC_PCM_BYTES]).unwrap();
        pcm_garbage.push(0);
        assert_eq!(pcm_track_chk.parse(&pcm_garbage), None);
        assert_eq!(pcm_track_chk.parse_with_redundancy(&pcm_garbage), None);

        // MIC2 1-block and 2-block round-trip.
        let m2_one = MIC_TRACK
            .packet_with_redundancy(2, &p2, &[(1, &p1)])
            .unwrap();
        assert!(MicTrack::is_mic(&m2_one));
        assert!(!Track::is_audio(&m2_one));
        assert!(m2_one.starts_with(&MAGIC_MIC2));
        assert!(m2_one.len() <= MAX_MIC_DATAGRAM);
        assert_eq!(
            MIC_TRACK.parse_with_redundancy(&m2_one),
            Some((2, p2.as_slice(), vec![(1, p1.as_slice())]))
        );

        let m2_two = MIC_TRACK
            .packet_with_redundancy(2, &p2, &[(1, &p1), (0, &p0)])
            .unwrap();
        assert!(m2_two.starts_with(&MAGIC_MIC2));
        assert!(m2_two.len() <= MAX_MIC_DATAGRAM);
        assert_eq!(
            MIC_TRACK.parse_with_redundancy(&m2_two),
            Some((
                2,
                p2.as_slice(),
                vec![(1, p1.as_slice()), (0, p0.as_slice())]
            ))
        );

        // Truncated, trailing garbage, wrong codec, wrong generation, bad red_count, underflow.
        for n in 0..m2_one.len() {
            assert_eq!(MIC_TRACK.parse_with_redundancy(&m2_one[..n]), None);
            assert_eq!(MIC_TRACK.parse(&m2_one[..n]), None);
        }
        let mut garbage = m2_one.clone();
        garbage.push(0xFF);
        assert_eq!(MIC_TRACK.parse_with_redundancy(&garbage), None);
        assert_eq!(MIC_TRACK.parse(&garbage), None);

        let mut bad_codec = m2_one.clone();
        bad_codec[4] = 0;
        assert_eq!(MIC_TRACK.parse_with_redundancy(&bad_codec), None);

        let mut bad_gen = m2_one.clone();
        bad_gen[5] ^= 1;
        assert_eq!(MIC_TRACK.parse_with_redundancy(&bad_gen), None);

        let mut bad_count = m2_one.clone();
        bad_count[21] = 0;
        assert_eq!(MIC_TRACK.parse_with_redundancy(&bad_count), None);
        bad_count[21] = 3;
        assert_eq!(MIC_TRACK.parse_with_redundancy(&bad_count), None);

        let mut underflow = m2_one;
        underflow[13..21].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(MIC_TRACK.parse_with_redundancy(&underflow), None);

        // PCM mono strict exact length (480 bytes) and falls back from redundancy to MIC1.
        let pcm_track = MicTrack {
            codec: Codec::PcmS16Le,
            ..MIC_TRACK
        };
        assert!(pcm_track.packet(0, &[0; MIC_PCM_BYTES - 1]).is_none());
        let pcm_buf = [0x44u8; MIC_PCM_BYTES];
        let pcm_wire = pcm_track
            .packet_with_redundancy(1, &pcm_buf, &[(0, &pcm_buf)])
            .unwrap();
        assert!(pcm_wire.starts_with(&MAGIC_MIC1));
        assert_eq!(pcm_wire.len(), MAX_MIC_DATAGRAM);

        // Oversize MIC2 drops 2nd block or falls back to MIC1 cleanly.
        let big = vec![0x11u8; 200];
        let r1 = vec![0x22u8; 200];
        let r2 = vec![0x33u8; 200];
        let trimmed = MIC_TRACK
            .packet_with_redundancy(2, &big, &[(1, &r1), (0, &r2)])
            .unwrap();
        assert!(trimmed.starts_with(&MAGIC_MIC2));
        assert_eq!(
            MIC_TRACK.parse_with_redundancy(&trimmed),
            Some((2, big.as_slice(), vec![(1, r1.as_slice())]))
        );
        let huge = vec![0x77u8; 300];
        let fallback = MIC_TRACK
            .packet_with_redundancy(2, &huge, &[(1, &r1)])
            .unwrap();
        assert!(fallback.starts_with(&MAGIC_MIC1));
        assert_eq!(MIC_TRACK.parse(&fallback), Some((2, huge.as_slice())));
    }

    #[test]
    fn mic2_recovers_100_percent_under_50_percent_drop() {
        let mut q = MicPlayout::new(MIC_TRACK, 3).unwrap();
        let total = 100u64;
        let payload = |id: u64| vec![id as u8, (id >> 8) as u8];
        let mut delivered = Vec::new();
        for id in (0..total).step_by(2) {
            let primary = payload(id);
            let wire = if id == 0 {
                MIC_TRACK.packet(id, &primary).unwrap()
            } else {
                let prev = payload(id - 1);
                MIC_TRACK
                    .packet_with_redundancy(id, &primary, &[(id - 1, &prev)])
                    .unwrap()
            };
            assert!(q.push(&wire));
            while let Tick::Data(got, data) = q.pull_for_device(2 * MIC_SAMPLES) {
                assert_eq!(data, payload(got));
                delivered.push(got);
            }
        }
        while q.has_pending() {
            match q.pull_for_device(0) {
                Tick::Data(got, data) => {
                    assert_eq!(data, payload(got));
                    delivered.push(got);
                }
                Tick::Pcm(id, _) => panic!("unexpected PCM mic block {id}"),
                Tick::Gap(id) => panic!("unexpected missing mic block {id}"),
                Tick::Wait => break,
            }
        }
        let expected: Vec<u64> = (0..total - 1).collect();
        assert_eq!(delivered, expected);
        assert_eq!(q.counts().missing, 0);
        assert_eq!(q.counts().late, 0);
        assert_eq!(q.counts().duplicate, 0);
    }

    #[test]
    fn playout_adaptive_pcm_switches_per_packet_on_same_generation_and_blocks_when_disabled() {
        let opus_track = Track {
            generation: NonZeroU64::new(77).unwrap(),
            codec: Codec::Opus,
        };
        let pcm_track = Track {
            generation: opus_track.generation,
            codec: Codec::PcmS16Le,
        };
        let pcm_payload = vec![0x34u8; SAMPLES * 2];
        let opus_payload = vec![0xAA, 0xBB, 0xCC];
        let pcm_pkt = pcm_track.packet(0, &pcm_payload).unwrap();
        let opus_pkt = opus_track.packet(1, &opus_payload).unwrap();
        let pcm_pkt2 = pcm_track.packet(2, &pcm_payload).unwrap();

        // Legacy Playout (allow_adaptive_pcm == false) rejects PCM packets on an Opus track.
        let mut legacy = Playout::new(opus_track, 2).unwrap();
        assert!(!legacy.push(0, &pcm_pkt));
        assert_eq!(legacy.counts().invalid, 1);

        // Adaptive Playout accepts mid-stream PCM <-> Opus switching on the same generation.
        let mut adaptive = Playout::new(opus_track, 2).unwrap();
        adaptive.set_allow_adaptive_pcm(true);
        assert!(adaptive.push(0, &pcm_pkt));
        assert!(adaptive.push(5_000, &opus_pkt));
        assert!(adaptive.push(10_000, &pcm_pkt2));
        assert_eq!(
            adaptive.pull_for_device(0),
            Tick::Pcm(0, pcm_payload.clone())
        );
        assert_eq!(adaptive.pull_for_device(0), Tick::Data(1, opus_payload));
        assert_eq!(adaptive.pull_for_device(0), Tick::Pcm(2, pcm_payload));
        assert_eq!(adaptive.counts().missing, 0);
        assert_eq!(adaptive.counts().invalid, 0);
    }
}
