//! Zero-allocation fixed-layout little-endian wire primitives.
//!
//! All readers and writers are bounds-checked and return `Option` instead of
//! panicking, keeping the hot path safe and allocation-free.

/// Four-byte wire magic tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Magic4([u8; 4]);

impl Magic4 {
    /// Creates a magic tag from its four bytes.
    #[inline]
    #[must_use]
    pub(crate) const fn new(bytes: [u8; 4]) -> Self {
        Self(bytes)
    }

    /// Returns the four magic bytes.
    #[inline]
    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &[u8; 4] {
        &self.0
    }
}

/// Bounds-checked cursor over a borrowed wire buffer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    /// Creates a reader positioned at the start of `buf`.
    #[inline]
    #[must_use]
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Returns `Some(())` iff exactly `n` bytes remain unread.
    #[inline]
    pub(crate) fn expect_len(&self, n: usize) -> Option<()> {
        if self.remaining() == n {
            Some(())
        } else {
            None
        }
    }

    /// Consumes and verifies a four-byte magic prefix.
    #[inline]
    pub(crate) fn expect_magic(&mut self, magic: [u8; 4]) -> Option<()> {
        let expected = Magic4::new(magic);
        if self.read_bytes(4)? != expected.as_bytes() {
            return None;
        }
        Some(())
    }

    /// Reads one byte.
    #[inline]
    pub(crate) fn read_u8(&mut self) -> Option<u8> {
        self.read_bytes(1)?.first().copied()
    }

    /// Reads a little-endian `u16`.
    #[inline]
    pub(crate) fn read_u16_le(&mut self) -> Option<u16> {
        let bytes: [u8; 2] = self.read_bytes(2)?.try_into().ok()?;
        Some(u16::from_le_bytes(bytes))
    }

    /// Reads a little-endian `u32`.
    #[inline]
    pub(crate) fn read_u32_le(&mut self) -> Option<u32> {
        let bytes: [u8; 4] = self.read_bytes(4)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    /// Reads a little-endian `u64`.
    #[inline]
    pub(crate) fn read_u64_le(&mut self) -> Option<u64> {
        let bytes: [u8; 8] = self.read_bytes(8)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    /// Reads exactly `n` bytes or returns `None` if fewer remain.
    #[inline]
    pub(crate) fn read_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let bytes = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(bytes)
    }

    /// Returns `true` when no unread bytes remain.
    #[inline]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }
}

/// Stack-allocated fixed-capacity little-endian wire writer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ByteWriter<const N: usize> {
    buf: [u8; N],
    pos: usize,
}

impl<const N: usize> ByteWriter<N> {
    /// Creates an empty zeroed writer.
    #[inline]
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0u8; N],
            pos: 0,
        }
    }

    /// Writes a four-byte magic prefix.
    #[inline]
    pub(crate) fn write_magic(&mut self, magic: [u8; 4]) -> Option<()> {
        self.write_bytes(&magic)
    }

    /// Writes one byte.
    #[inline]
    pub(crate) fn write_u8(&mut self, value: u8) -> Option<()> {
        self.write_bytes(&[value])
    }

    /// Writes a little-endian `u16`.
    #[inline]
    pub(crate) fn write_u16_le(&mut self, value: u16) -> Option<()> {
        self.write_bytes(&value.to_le_bytes())
    }

    /// Writes a little-endian `u32`.
    #[inline]
    pub(crate) fn write_u32_le(&mut self, value: u32) -> Option<()> {
        self.write_bytes(&value.to_le_bytes())
    }

    /// Writes a little-endian `u64`.
    #[inline]
    pub(crate) fn write_u64_le(&mut self, value: u64) -> Option<()> {
        self.write_bytes(&value.to_le_bytes())
    }

    /// Writes exactly `bytes` or returns `None` if they do not fit.
    #[inline]
    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.pos.checked_add(bytes.len())?;
        let dest = self.buf.get_mut(self.pos..end)?;
        dest.copy_from_slice(bytes);
        self.pos = end;
        Some(())
    }

    /// Consumes the writer and returns the fixed-size backing array.
    #[inline]
    #[must_use]
    pub(crate) const fn into_array(self) -> [u8; N] {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_round_trips_all_primitive_types() {
        let mut w = ByteWriter::<23>::new();
        assert!(w.write_magic(*b"TEST").is_some());
        assert!(w.write_u8(0xAB).is_some());
        assert!(w.write_u16_le(0x1234).is_some());
        assert!(w.write_u32_le(0x89AB_CDEF).is_some());
        assert!(w.write_u64_le(0x0123_4567_89AB_CDEF).is_some());
        assert!(w.write_bytes(&[1, 2, 3, 4]).is_some());
        let wire = w.into_array();

        assert_eq!(&wire[0..4], b"TEST");
        assert_eq!(
            &wire[4..],
            &[
                0xAB, 0x34, 0x12, 0xEF, 0xCD, 0xAB, 0x89, 0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23,
                0x01, 1, 2, 3, 4
            ]
        );

        let mut r = ByteReader::new(&wire);
        assert!(r.expect_len(23).is_some());
        assert!(r.expect_magic(*b"TEST").is_some());
        assert_eq!(r.read_u8(), Some(0xAB));
        assert_eq!(r.read_u16_le(), Some(0x1234));
        assert_eq!(r.read_u32_le(), Some(0x89AB_CDEF));
        assert_eq!(r.read_u64_le(), Some(0x0123_4567_89AB_CDEF));
        assert_eq!(r.read_bytes(4), Some(&[1, 2, 3, 4][..]));
        assert!(r.is_empty());
    }

    #[test]
    fn reader_rejects_truncation_bad_magic_and_wrong_length() {
        let short = [1u8, 2, 3];
        let mut r = ByteReader::new(&short);
        assert_eq!(r.read_u32_le(), None);
        assert_eq!(r.read_bytes(4), None);
        assert_eq!(r.read_u8(), Some(1));

        let mut r = ByteReader::new(b"TEST");
        assert!(r.expect_magic(*b"BADS").is_none());

        let r = ByteReader::new(&short);
        assert!(r.expect_len(4).is_none());
        assert!(r.expect_len(3).is_some());
    }

    #[test]
    fn writer_rejects_overflow_without_panicking() {
        let mut w = ByteWriter::<3>::new();
        assert!(w.write_bytes(&[1, 2]).is_some());
        assert!(w.write_bytes(&[3, 4]).is_none());
        assert!(w.write_u8(3).is_some());
        assert_eq!(w.into_array(), [1, 2, 3]);
    }
}
