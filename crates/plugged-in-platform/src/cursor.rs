//! Host hardware-cursor sampling for `PICR` cursor metadata, plus the pure Linux
//! `xdg-desktop-portal` `ScreenCast` `CursorMode` policy that enforces the single-cursor-owner
//! rule.
//!
//! Clean-room: derived only from the canonical cursor types in [`plugged_in_protocol::cursor`]
//! and the public `xdg-desktop-portal` `ScreenCast` documentation (`CursorMode` bitmask
//! `HIDDEN` / `EMBEDDED` / `METADATA`).

use std::sync::{Arc, Mutex, MutexGuard};

use plugged_in_protocol::{CursorOwner, HostCursorSample};

/// Samples the host's live cursor state for the `PICR` hardware-cursor overlay.
pub trait HostCursorSampler: Send + Sync + 'static {
    /// Returns `true` when this host platform/sampler can actively produce `PICR` cursor
    /// metadata (allowing host video capture to disable embedded cursor rendering).
    fn supports_picr(&self) -> bool {
        true
    }

    /// Sample the current cursor state mapped onto `target_display_id`
    /// (`None` selects the host's primary/default display).
    fn sample(&self, target_display_id: Option<u32>) -> Option<HostCursorSample>;
}

/// Sampler for platforms without a live cursor source. Reports `supports_picr() == false` so
/// callers fall back to [`CursorOwner::EmbeddedInVideo`] (exactly one cursor owner).
#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedCursorSampler;

impl HostCursorSampler for UnsupportedCursorSampler {
    fn supports_picr(&self) -> bool {
        false
    }

    fn sample(&self, _target_display_id: Option<u32>) -> Option<HostCursorSample> {
        None
    }
}

#[derive(Debug)]
struct MockCursorState {
    sample: Option<HostCursorSample>,
    supports_picr: bool,
    last_display_id: Option<Option<u32>>,
    sample_count: u64,
}

/// Deterministic in-memory [`HostCursorSampler`] for unit and end-to-end session tests.
#[derive(Debug)]
pub struct MockCursorSampler {
    state: Mutex<MockCursorState>,
}

impl MockCursorSampler {
    /// A supported sampler that returns `initial` until changed.
    #[must_use]
    pub fn new(initial: HostCursorSample) -> Self {
        Self::with_state(Some(initial), true)
    }

    /// An unsupported sampler (`supports_picr() == false`, `sample()` returns `None`).
    #[must_use]
    pub fn unsupported() -> Self {
        Self::with_state(None, false)
    }

    fn with_state(sample: Option<HostCursorSample>, supports_picr: bool) -> Self {
        Self {
            state: Mutex::new(MockCursorState {
                sample,
                supports_picr,
                last_display_id: None,
                sample_count: 0,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, MockCursorState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replace the sample returned by `sample()`.
    pub fn set_sample(&self, sample: HostCursorSample) {
        self.lock().sample = Some(sample);
    }

    /// Make `sample()` return `None` (leaves `supports_picr` unchanged).
    pub fn clear_sample(&self) {
        self.lock().sample = None;
    }

    /// Toggle the value reported by `supports_picr()`.
    pub fn set_supports_picr(&self, supports: bool) {
        self.lock().supports_picr = supports;
    }

    /// The `target_display_id` passed to the most recent `sample()` call (`None` if never called).
    #[must_use]
    pub fn last_display_id(&self) -> Option<Option<u32>> {
        self.lock().last_display_id
    }

    /// Number of `sample()` calls so far.
    #[must_use]
    pub fn sample_count(&self) -> u64 {
        self.lock().sample_count
    }
}

impl HostCursorSampler for MockCursorSampler {
    fn supports_picr(&self) -> bool {
        self.lock().supports_picr
    }

    fn sample(&self, target_display_id: Option<u32>) -> Option<HostCursorSample> {
        let mut st = self.lock();
        st.last_display_id = Some(target_display_id);
        st.sample_count = st.sample_count.saturating_add(1);
        st.sample
    }
}

/// Create the native host cursor sampler for the current platform.
///
/// macOS returns the live `CoreGraphics` / `NSCursor` sampler. Other platforms return
/// [`UnsupportedCursorSampler`], which resolves to [`CursorOwner::EmbeddedInVideo`] unless a
/// PipeWire/EIS cursor sampler is explicitly attached.
#[must_use]
pub fn native_cursor_sampler() -> Arc<dyn HostCursorSampler> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(crate::macos::MacCursorSampler::new())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(UnsupportedCursorSampler)
    }
}

/// `xdg-desktop-portal` `ScreenCast` `CursorMode` to request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxPortalCursorChoice {
    /// `CursorMode::METADATA`: cursor delivered as PipeWire stream metadata.
    Metadata,
    /// `CursorMode::HIDDEN`: cursor omitted from frames.
    Hidden,
    /// `CursorMode::EMBEDDED`: cursor composited into frames.
    Embedded,
}

/// Selects the `xdg-desktop-portal` `ScreenCast` `CursorMode` while enforcing the single-cursor-owner rule.
///
/// Returns `(portal_mode, resolved_owner, has_portal_cursor_metadata)`:
/// - When `requested == PicrOverlay` and portal advertises `METADATA` and `has_metadata_consumer`:
///   `(Metadata, PicrOverlay, true)`
/// - When `requested == PicrOverlay` and `has_external_sampler` and portal advertises `HIDDEN`:
///   `(Hidden, PicrOverlay, false)`
/// - Otherwise (portal lacks cursor metadata and no external sampler, or `EmbeddedInVideo` requested):
///   if portal advertises `EMBEDDED`, `(Embedded, EmbeddedInVideo, false)`; else `(Hidden, EmbeddedInVideo, false)`
///   (never returns `PicrOverlay` when `EMBEDDED` is chosen!).
#[must_use]
pub const fn select_linux_portal_cursor_mode(
    avail_metadata: bool,
    avail_hidden: bool,
    avail_embedded: bool,
    requested: CursorOwner,
    has_metadata_consumer: bool,
    has_external_sampler: bool,
) -> (LinuxPortalCursorChoice, CursorOwner, bool) {
    if matches!(requested, CursorOwner::PicrOverlay) {
        if avail_metadata && has_metadata_consumer {
            return (
                LinuxPortalCursorChoice::Metadata,
                CursorOwner::PicrOverlay,
                true,
            );
        }
        if has_external_sampler && avail_hidden {
            return (
                LinuxPortalCursorChoice::Hidden,
                CursorOwner::PicrOverlay,
                false,
            );
        }
    }
    if avail_embedded {
        (
            LinuxPortalCursorChoice::Embedded,
            CursorOwner::EmbeddedInVideo,
            false,
        )
    } else {
        (
            LinuxPortalCursorChoice::Hidden,
            CursorOwner::EmbeddedInVideo,
            false,
        )
    }
}

#[cfg(test)]
mod tests {
    use plugged_in_protocol::CursorShape;

    use super::*;

    fn sample(norm_x: f32) -> HostCursorSample {
        HostCursorSample {
            visible: true,
            norm_x,
            norm_y: 0.5,
            shape: CursorShape::Arrow,
            shape_id: CursorShape::Arrow.as_shape_id(),
            hotspot_x: 0.0,
            hotspot_y: 0.0,
            backing_scale: 2.0,
            owner: CursorOwner::PicrOverlay,
        }
    }

    #[test]
    fn mock_sampler_tracks_state_and_calls() {
        let mock = MockCursorSampler::new(sample(0.25));
        assert!(mock.supports_picr());
        assert_eq!(mock.last_display_id(), None);
        assert_eq!(mock.sample_count(), 0);

        assert_eq!(mock.sample(None), Some(sample(0.25)));
        assert_eq!(mock.last_display_id(), Some(None));
        assert_eq!(mock.sample_count(), 1);

        mock.set_sample(sample(0.75));
        assert_eq!(mock.sample(Some(7)), Some(sample(0.75)));
        assert_eq!(mock.last_display_id(), Some(Some(7)));
        assert_eq!(mock.sample_count(), 2);

        mock.clear_sample();
        assert_eq!(mock.sample(Some(3)), None);
        assert!(
            mock.supports_picr(),
            "clear_sample leaves supports_picr unchanged"
        );
        assert_eq!(mock.last_display_id(), Some(Some(3)));
        assert_eq!(mock.sample_count(), 3);

        mock.set_supports_picr(false);
        assert!(!mock.supports_picr());
        mock.set_supports_picr(true);
        assert!(mock.supports_picr());
    }

    #[test]
    fn mock_unsupported_reports_no_picr() {
        let mock = MockCursorSampler::unsupported();
        assert!(!mock.supports_picr());
        assert_eq!(mock.sample(None), None);
        assert_eq!(mock.sample_count(), 1);
    }

    #[test]
    fn mock_sampler_is_shareable_as_trait_object() {
        let mock = Arc::new(MockCursorSampler::new(sample(0.5)));
        let dyn_sampler: Arc<dyn HostCursorSampler> = mock.clone();
        let handle = std::thread::spawn(move || dyn_sampler.sample(Some(1)));
        assert_eq!(handle.join().expect("join"), Some(sample(0.5)));
        assert_eq!(mock.last_display_id(), Some(Some(1)));
    }

    #[test]
    fn unsupported_sampler_falls_back_to_embedded() {
        let s = UnsupportedCursorSampler;
        assert!(!s.supports_picr());
        assert_eq!(s.sample(None), None);
        assert_eq!(s.sample(Some(1)), None);
        let decision = plugged_in_protocol::resolve_cursor_ownership(
            CursorOwner::PicrOverlay,
            s.supports_picr(),
        );
        assert_eq!(decision.owner, CursorOwner::EmbeddedInVideo);
    }

    #[test]
    fn native_sampler_matches_platform_support() {
        let s = native_cursor_sampler();
        assert_eq!(s.supports_picr(), cfg!(target_os = "macos"));
    }

    #[test]
    fn linux_portal_cursor_mode_matrix_enforces_single_owner() {
        use LinuxPortalCursorChoice::{Embedded, Hidden, Metadata};
        let bools = [false, true];
        for &m in &bools {
            for &h in &bools {
                for &e in &bools {
                    for requested in [CursorOwner::PicrOverlay, CursorOwner::EmbeddedInVideo] {
                        for &consumer in &bools {
                            for &sampler in &bools {
                                let (mode, owner, meta) = select_linux_portal_cursor_mode(
                                    m, h, e, requested, consumer, sampler,
                                );
                                let ctx = format!(
                                    "m={m} h={h} e={e} req={requested:?} consumer={consumer} \
                                     sampler={sampler} -> {mode:?} {owner:?} {meta}"
                                );

                                // Single-owner invariants.
                                if mode == Embedded {
                                    assert_eq!(owner, CursorOwner::EmbeddedInVideo, "{ctx}");
                                }
                                if owner == CursorOwner::PicrOverlay {
                                    assert_ne!(mode, Embedded, "{ctx}");
                                    assert_eq!(requested, CursorOwner::PicrOverlay, "{ctx}");
                                }
                                // Metadata flag iff METADATA mode.
                                assert_eq!(meta, mode == Metadata, "{ctx}");
                                // Never request a mode the portal did not advertise, except the
                                // `HIDDEN` last-resort fallback when `EMBEDDED` is missing.
                                match mode {
                                    Metadata => assert!(m && consumer, "{ctx}"),
                                    Embedded => assert!(e, "{ctx}"),
                                    Hidden => assert!(h || !e, "{ctx}"),
                                }

                                // Exact expected decision.
                                let picr = requested == CursorOwner::PicrOverlay;
                                let expected = if picr && m && consumer {
                                    (Metadata, CursorOwner::PicrOverlay, true)
                                } else if picr && sampler && h {
                                    (Hidden, CursorOwner::PicrOverlay, false)
                                } else if e {
                                    (Embedded, CursorOwner::EmbeddedInVideo, false)
                                } else {
                                    (Hidden, CursorOwner::EmbeddedInVideo, false)
                                };
                                assert_eq!((mode, owner, meta), expected, "{ctx}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn linux_portal_cursor_mode_key_cases() {
        use LinuxPortalCursorChoice::{Embedded, Hidden, Metadata};
        // Legacy `hide_cursor = true` path with full portal support.
        assert_eq!(
            select_linux_portal_cursor_mode(true, true, true, CursorOwner::PicrOverlay, true, true),
            (Metadata, CursorOwner::PicrOverlay, true)
        );
        // Portal lacks METADATA but an external (EIS) sampler exists.
        assert_eq!(
            select_linux_portal_cursor_mode(
                false,
                true,
                true,
                CursorOwner::PicrOverlay,
                true,
                true
            ),
            (Hidden, CursorOwner::PicrOverlay, false)
        );
        // Portal lacks METADATA and nothing else can sample: embed the cursor.
        assert_eq!(
            select_linux_portal_cursor_mode(
                false,
                true,
                true,
                CursorOwner::PicrOverlay,
                true,
                false
            ),
            (Embedded, CursorOwner::EmbeddedInVideo, false)
        );
        // METADATA advertised but nobody consumes it, no sampler: embed.
        assert_eq!(
            select_linux_portal_cursor_mode(
                true,
                true,
                true,
                CursorOwner::PicrOverlay,
                false,
                false
            ),
            (Embedded, CursorOwner::EmbeddedInVideo, false)
        );
        // Legacy `hide_cursor = false` path.
        assert_eq!(
            select_linux_portal_cursor_mode(
                true,
                true,
                true,
                CursorOwner::EmbeddedInVideo,
                true,
                true
            ),
            (Embedded, CursorOwner::EmbeddedInVideo, false)
        );
        // Embedded requested but portal cannot embed.
        assert_eq!(
            select_linux_portal_cursor_mode(
                true,
                true,
                false,
                CursorOwner::EmbeddedInVideo,
                true,
                true
            ),
            (Hidden, CursorOwner::EmbeddedInVideo, false)
        );
    }
}
