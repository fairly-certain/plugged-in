//! Bounded LRU cache for imported macOS `IOSurface` textures and `BindGroup`s.
//!
//! Pure-Rust, platform-independent cache logic so eviction, hit/miss, zero-ID bypass, and
//! layout-change clearing are unit-tested on Linux as well as macOS.

use plugged_in_media::PixelFormat;

/// Maximum number of distinct `IOSurface` imports retained in the LRU cache.
pub const MAX_CACHED_IOSURFACES: usize = 16;

/// Cache key combining kernel `IOSurfaceID` with frame geometry and pixel format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IosurfaceCacheKey {
    pub iosurface_id: u32,
    pub width: u32,
    pub height: u32,
    pub pixel_format: PixelFormat,
}

impl IosurfaceCacheKey {
    /// Build a cache key, returning `None` for zero `IOSurfaceID` or empty dimensions.
    #[inline]
    pub fn new(
        iosurface_id: u32,
        width: u32,
        height: u32,
        pixel_format: PixelFormat,
    ) -> Option<Self> {
        if iosurface_id == 0 || width == 0 || height == 0 {
            return None;
        }
        Some(Self {
            iosurface_id,
            width,
            height,
            pixel_format,
        })
    }

    #[inline]
    pub fn matches_layout(&self, width: u32, height: u32, pixel_format: PixelFormat) -> bool {
        self.width == width && self.height == height && self.pixel_format == pixel_format
    }
}

/// Bounded LRU cache keyed by [`IosurfaceCacheKey`].
pub struct IosurfaceCache<V> {
    entries: Vec<(IosurfaceCacheKey, V)>,
    capacity: usize,
}

impl<V> Default for IosurfaceCache<V> {
    fn default() -> Self {
        Self::with_capacity(MAX_CACHED_IOSURFACES)
    }
}

impl<V> IosurfaceCache<V> {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            capacity,
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return `Some((&value, cache_hit))` for `key`, inserting with `create` on miss.
    ///
    /// Automatically clears stale entries when dimensions or pixel format change, skips caching
    /// invalid keys (`iosurface_id == 0` or zero dimensions), and evicts the least-recently-used
    /// entry once `capacity` is reached.
    pub fn get_or_insert_with<F>(&mut self, key: IosurfaceCacheKey, create: F) -> Option<(&V, bool)>
    where
        F: FnOnce() -> Option<V>,
    {
        if self.capacity == 0 || key.iosurface_id == 0 || key.width == 0 || key.height == 0 {
            return None;
        }
        if self.entries.first().is_some_and(|(existing, _)| {
            !existing.matches_layout(key.width, key.height, key.pixel_format)
        }) {
            self.entries.clear();
        }
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == key) {
            let entry = self.entries.remove(pos);
            self.entries.push(entry);
            return Some((&self.entries.last().expect("just pushed").1, true));
        }

        let value = create()?;
        if self.entries.len() >= self.capacity {
            self.entries.remove(0);
        }
        self.entries.push((key, value));
        Some((&self.entries.last().expect("just pushed").1, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_rejects_zero_id_and_zero_dims() {
        assert!(IosurfaceCacheKey::new(0, 1920, 1080, PixelFormat::Nv12).is_none());
        assert!(IosurfaceCacheKey::new(42, 0, 1080, PixelFormat::Nv12).is_none());
        assert!(IosurfaceCacheKey::new(42, 1920, 0, PixelFormat::Nv12).is_none());
        assert!(IosurfaceCacheKey::new(42, 1920, 1080, PixelFormat::Nv12).is_some());
    }

    #[test]
    fn cache_hits_misses_and_lru_eviction() {
        let mut cache = IosurfaceCache::with_capacity(3);
        let k = |id| IosurfaceCacheKey::new(id, 1920, 1080, PixelFormat::Nv12).unwrap();
        let mut imports = 0u32;

        // Misses populate the cache up to capacity.
        for id in [1, 2, 3] {
            let (val, hit) = cache
                .get_or_insert_with(k(id), || {
                    imports += 1;
                    Some(id * 10)
                })
                .unwrap();
            assert_eq!(*val, id * 10);
            assert!(!hit);
        }
        assert_eq!(cache.len(), 3);
        assert_eq!(imports, 3);

        // Touch id=1 so order becomes [2, 3, 1] (2 is now LRU).
        let (val, hit) = cache
            .get_or_insert_with(k(1), || panic!("should hit"))
            .unwrap();
        assert_eq!(*val, 10);
        assert!(hit);

        // Inserting id=4 must evict LRU id=2, keeping 1 and 3 warm.
        let (val, hit) = cache
            .get_or_insert_with(k(4), || {
                imports += 1;
                Some(40)
            })
            .unwrap();
        assert_eq!(*val, 40);
        assert!(!hit);
        assert_eq!(cache.len(), 3);
        assert_eq!(imports, 4);

        // 1 and 3 still hit.
        assert!(
            cache
                .get_or_insert_with(k(3), || panic!("should hit"))
                .unwrap()
                .1
        );
        assert!(
            cache
                .get_or_insert_with(k(1), || panic!("should hit"))
                .unwrap()
                .1
        );

        // 2 was evicted so it misses and re-imports.
        let (val, hit) = cache
            .get_or_insert_with(k(2), || {
                imports += 1;
                Some(200)
            })
            .unwrap();
        assert_eq!(*val, 200);
        assert!(!hit);
        assert_eq!(imports, 5);
    }

    #[test]
    fn cache_clears_on_dimension_or_format_change_and_explicit_clear() {
        let mut cache = IosurfaceCache::with_capacity(MAX_CACHED_IOSURFACES);
        let k_hd = IosurfaceCacheKey::new(7, 1280, 720, PixelFormat::Nv12).unwrap();
        let k_fhd = IosurfaceCacheKey::new(8, 1920, 1080, PixelFormat::Nv12).unwrap();
        let k_422 = IosurfaceCacheKey::new(8, 1920, 1080, PixelFormat::P422_10).unwrap();

        let (_, hit) = cache.get_or_insert_with(k_hd, || Some("hd")).unwrap();
        assert!(!hit);
        assert_eq!(cache.len(), 1);

        // Resolution change clears old entries.
        let (_, hit) = cache.get_or_insert_with(k_fhd, || Some("fhd")).unwrap();
        assert!(!hit);
        assert_eq!(cache.len(), 1);

        // Format change clears old entries even for the same dimensions/id.
        let (_, hit) = cache.get_or_insert_with(k_422, || Some("422")).unwrap();
        assert!(!hit);
        assert_eq!(cache.len(), 1);

        // Explicit clear empties cache.
        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn cache_rejects_manually_constructed_zero_id_and_handles_failed_create() {
        let mut cache = IosurfaceCache::with_capacity(4);
        let zero_key = IosurfaceCacheKey {
            iosurface_id: 0,
            width: 640,
            height: 360,
            pixel_format: PixelFormat::Nv12,
        };
        assert!(cache.get_or_insert_with(zero_key, || Some(1)).is_none());
        assert!(cache.is_empty());

        let valid = IosurfaceCacheKey::new(9, 640, 360, PixelFormat::Nv12).unwrap();
        assert!(cache.get_or_insert_with(valid, || None::<u32>).is_none());
        assert!(cache.is_empty());
    }
}
