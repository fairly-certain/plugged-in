//! Zero-allocation fixed-size latency ring for hot-path microsecond profiling.

/// Stack-allocated ring storing the most recent `N` microsecond samples with zero heap allocations.
#[derive(Clone, Debug)]
pub struct LatencyRing<const N: usize> {
    samples: [u32; N],
    write_idx: usize,
    len: usize,
}

impl<const N: usize> Default for LatencyRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LatencyRing<N> {
    pub const fn new() -> Self {
        Self {
            samples: [0; N],
            write_idx: 0,
            len: 0,
        }
    }

    #[inline]
    pub fn record(&mut self, value_us: u64) {
        if N == 0 {
            return;
        }
        self.samples[self.write_idx] = value_us.min(u32::MAX as u64) as u32;
        self.write_idx = (self.write_idx + 1) % N;
        if self.len < N {
            self.len += 1;
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Compute `(p50, p99)` in microseconds without heap allocation (sorts a stack copy).
    pub fn percentiles(&self) -> (u32, u32) {
        if self.len == 0 {
            return (0, 0);
        }
        let mut buf = [0u32; N];
        buf[..self.len].copy_from_slice(&self.samples[..self.len]);
        let slice = &mut buf[..self.len];
        slice.sort_unstable();
        let p50 = slice[(self.len - 1) * 50 / 100];
        let p99 = slice[(self.len - 1) * 99 / 100];
        (p50, p99)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_ring_computes_percentiles_and_wraps() {
        let mut ring = LatencyRing::<8>::new();
        assert_eq!(ring.percentiles(), (0, 0));
        for v in 1..=10 {
            ring.record(v * 10);
        }
        // Last 8 values: 30, 40, 50, 60, 70, 80, 90, 100
        let (p50, p99) = ring.percentiles();
        assert_eq!(p50, 60);
        assert_eq!(p99, 90);
    }
}
