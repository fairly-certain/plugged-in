//! Reboot-safe, conditional display-mode persistence and restore (`W3-02`).
//!
//! A session may switch a physical display to a streaming-friendly mode. Before touching the
//! display, [`DisplayModeManager::apply_session_mode`] durably records both the previous mode and
//! the mode it applied. On normal session end, after a crash, or after a reboot,
//! [`DisplayModeManager::restore_if_unchanged`] restores the previous mode **only if** the display
//! is still in the mode we applied; if the user changed resolution, refresh rate or rotation
//! mid-session, their choice wins and the record is discarded.
//!
//! Modes are identified by durable attributes only (display UUID, logical/pixel size, milli-Hz
//! refresh, orientation). Transient OS identifiers such as macOS `ioDisplayModeID` are never read
//! or persisted, because they are not stable across reboots or reconnects.
//!
//! The record lives in a user-private `0o700` directory as a `0o600` file and is read/written via
//! the hardened [`crate::identity_store`] primitives (no symlinks, no foreign owners, no group or
//! other permission bits, atomic exclusive-temp + `sync_all` + `rename`).

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};

use crate::identity_store::{
    read_private_secret_file, remove_private_secret_file, write_private_secret_file,
};
use crate::traits::PlatformError;

/// Current on-disk schema version of [`DisplayModeRestoreRecord`].
pub const DISPLAY_MODE_RECORD_SCHEMA_VERSION: u32 = 1;
/// File name of the persisted restore record.
pub const DISPLAY_MODE_RECORD_FILE: &str = "display_mode_restore.json";
/// Refresh-rate tolerance for durable matching (0.1 Hz) to absorb EDID / floating-point jitter.
pub const REFRESH_TOLERANCE_MILLI_HZ: u32 = 100;

fn invalid(msg: impl Into<String>) -> PlatformError {
    PlatformError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        msg.into(),
    ))
}

/// Normalize any rotation in degrees to the nearest of `0`, `90`, `180`, `270`.
#[must_use]
pub fn normalize_orientation_deg(deg: f64) -> u16 {
    if !deg.is_finite() {
        return 0;
    }
    let quarter_turns = (deg / 90.0).round().rem_euclid(4.0);
    // `rem_euclid(4.0)` of a rounded value is exactly one of 0.0, 1.0, 2.0, 3.0.
    (quarter_turns as u16) * 90
}

/// A display mode identified only by durable, reboot-stable attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayModeSnapshot {
    /// Durable display identity (macOS display UUID; stable string elsewhere).
    pub display_id: String,
    /// Logical width in points.
    pub width: u32,
    /// Logical height in points.
    pub height: u32,
    /// Backing-store width in pixels.
    pub pixel_width: u32,
    /// Backing-store height in pixels.
    pub pixel_height: u32,
    /// Refresh rate in integer milli-Hz (e.g. `60_000`, `119_880`).
    pub refresh_rate_milli_hz: u32,
    /// Orientation, normalized to `0`, `90`, `180` or `270`.
    pub orientation_deg: u16,
}

impl DisplayModeSnapshot {
    /// Convert a floating-point refresh rate in Hz to integer milli-Hz (`0` for invalid input).
    #[must_use]
    pub fn from_hz(hz: f64) -> u32 {
        if !hz.is_finite() || hz <= 0.0 {
            return 0;
        }
        let milli = (hz * 1000.0).round();
        if milli >= f64::from(u32::MAX) {
            u32::MAX
        } else {
            milli as u32
        }
    }

    /// Refresh rate in Hz.
    #[must_use]
    pub fn refresh_rate_hz(&self) -> f64 {
        f64::from(self.refresh_rate_milli_hz) / 1000.0
    }

    /// `true` for a 90° or 270° rotation, where logical and pixel axes may be reported swapped.
    #[must_use]
    pub const fn is_quarter_turn(&self) -> bool {
        self.orientation_deg == 90 || self.orientation_deg == 270
    }

    /// `(width, height, pixel_width, pixel_height)` as reported.
    #[must_use]
    pub const fn dimensions(&self) -> (u32, u32, u32, u32) {
        (self.width, self.height, self.pixel_width, self.pixel_height)
    }

    /// `(width, height, pixel_width, pixel_height)` with the axes swapped for 90°/270°
    /// orientations, i.e. the dimensions in the other reporting convention (rotated vs native
    /// panel frame). Identity for 0°/180°.
    #[must_use]
    pub const fn canonical_rotated_dimensions(&self) -> (u32, u32, u32, u32) {
        if self.is_quarter_turn() {
            (self.height, self.width, self.pixel_height, self.pixel_width)
        } else {
            self.dimensions()
        }
    }

    /// Geometry equality that tolerates a 90°/270° display being reported in either the rotated
    /// or the native panel frame. Orientation itself must match exactly.
    #[must_use]
    pub fn same_durable_geometry(&self, other: &Self) -> bool {
        if self.orientation_deg != other.orientation_deg {
            return false;
        }
        self.dimensions() == other.dimensions()
            || (self.is_quarter_turn() && self.dimensions() == other.canonical_rotated_dimensions())
    }

    /// `true` when `other` is the same durable mode: same display, geometry (rotation-aware),
    /// orientation, and refresh within [`REFRESH_TOLERANCE_MILLI_HZ`].
    #[must_use]
    pub fn matches_durable(&self, other: &Self) -> bool {
        self.display_id == other.display_id
            && self.same_durable_geometry(other)
            && self
                .refresh_rate_milli_hz
                .abs_diff(other.refresh_rate_milli_hz)
                <= REFRESH_TOLERANCE_MILLI_HZ
    }

    /// The candidate that durably matches `self` with the closest refresh rate.
    #[must_use]
    pub fn best_match<'a>(&self, candidates: &'a [Self]) -> Option<&'a Self> {
        candidates
            .iter()
            .filter(|c| self.matches_durable(c))
            .min_by_key(|c| c.refresh_rate_milli_hz.abs_diff(self.refresh_rate_milli_hz))
    }
}

/// Persisted intent: restore `previous_mode` if the display is still in `applied_mode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayModeRestoreRecord {
    pub schema_version: u32,
    pub display_id: String,
    pub previous_mode: DisplayModeSnapshot,
    pub applied_mode: DisplayModeSnapshot,
}

impl DisplayModeRestoreRecord {
    fn validate(&self) -> Result<(), PlatformError> {
        if self.schema_version != DISPLAY_MODE_RECORD_SCHEMA_VERSION {
            return Err(invalid(format!(
                "unsupported display-mode record schema {}",
                self.schema_version
            )));
        }
        if self.display_id.is_empty()
            || self.previous_mode.display_id != self.display_id
            || self.applied_mode.display_id != self.display_id
        {
            return Err(invalid("display-mode record has inconsistent display ids"));
        }
        Ok(())
    }
}

/// Result of [`DisplayModeManager::restore_if_unchanged`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayModeRestoreOutcome {
    /// Nothing to restore.
    NoRecord,
    /// The display was still in our applied mode and has been restored.
    Restored {
        display_id: String,
        mode: DisplayModeSnapshot,
    },
    /// The user changed the mode mid-session; their choice was kept and the record discarded.
    SkippedUserModified {
        display_id: String,
        expected_applied: DisplayModeSnapshot,
        current: DisplayModeSnapshot,
    },
    /// The display is no longer attached; the stale record was discarded.
    DisplayNotFound { display_id: String },
}

// --------------------------------------------------------------------------------------------- //
// Store
// --------------------------------------------------------------------------------------------- //

fn is_shared_system_dir(path: &Path) -> bool {
    ["/", "/tmp", "/private/tmp", "/var/tmp"]
        .iter()
        .any(|shared| path == Path::new(shared))
}

fn usable_base(path: Option<PathBuf>) -> Option<PathBuf> {
    path.filter(|p| p.is_absolute() && !is_shared_system_dir(p))
}

fn default_record_path_from(
    macos: bool,
    xdg_state_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    let dir = if macos {
        usable_base(home).map(|h| {
            h.join("Library")
                .join("Application Support")
                .join("plugged-in")
        })
    } else {
        usable_base(xdg_state_home)
            .map(|s| s.join("plugged-in"))
            .or_else(|| {
                usable_base(home).map(|h| h.join(".local").join("state").join("plugged-in"))
            })
    }?;
    Some(dir.join(DISPLAY_MODE_RECORD_FILE))
}

/// User-private persistence for the single pending [`DisplayModeRestoreRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayModeStore {
    path: PathBuf,
}

impl DisplayModeStore {
    /// A store at an explicit file path (its parent becomes a `0o700` directory on first save).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `$HOME/Library/Application Support/plugged-in/display_mode_restore.json` on macOS;
    /// `$XDG_STATE_HOME/plugged-in/...` else `$HOME/.local/state/plugged-in/...` on Linux.
    /// `None` when no absolute, non-shared user directory is configured (never `/tmp`).
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        default_record_path_from(
            cfg!(target_os = "macos"),
            std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
            std::env::var_os("HOME").map(PathBuf::from),
        )
    }

    /// The store at [`Self::default_path`].
    ///
    /// # Errors
    /// `Unavailable` when no trusted user directory is configured.
    pub fn open_default() -> Result<Self, PlatformError> {
        Self::default_path().map(Self::new).ok_or_else(|| {
            PlatformError::Unavailable(
                "no user-private state directory for display-mode restore".into(),
            )
        })
    }

    /// The record file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load the pending record, if any.
    ///
    /// # Errors
    /// Fails closed on symlinks, foreign owners, group/other permission bits, oversize files,
    /// malformed JSON, or an unknown schema version.
    pub fn load(&self) -> Result<Option<DisplayModeRestoreRecord>, PlatformError> {
        let Some(bytes) = read_private_secret_file(&self.path)? else {
            return Ok(None);
        };
        let record: DisplayModeRestoreRecord = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(format!("malformed display-mode record: {e}")))?;
        record.validate()?;
        Ok(Some(record))
    }

    /// Atomically persist `record` (`0o700` dir, exclusive `0o600` temp, `sync_all`, `rename`).
    ///
    /// # Errors
    /// Rejects invalid records and unsafe directories or targets.
    pub fn save(&self, record: &DisplayModeRestoreRecord) -> Result<(), PlatformError> {
        record.validate()?;
        let json = serde_json::to_vec_pretty(record)
            .map_err(|e| invalid(format!("serialize display-mode record: {e}")))?;
        write_private_secret_file(&self.path, &json)
    }

    /// Remove the record if present.
    ///
    /// # Errors
    /// Refuses to remove symlinks, non-regular or foreign-owned files.
    pub fn remove(&self) -> Result<(), PlatformError> {
        remove_private_secret_file(&self.path)
    }
}

// --------------------------------------------------------------------------------------------- //
// Backend + manager
// --------------------------------------------------------------------------------------------- //

/// OS display-mode primitives keyed by durable display id.
pub trait DisplayModeBackend: Send + Sync {
    /// The display's current mode, or `None` if the display is not attached.
    fn current_mode(&self, display_id: &str) -> Result<Option<DisplayModeSnapshot>, PlatformError>;
    /// Every mode the display can be switched to.
    fn available_modes(&self, display_id: &str) -> Result<Vec<DisplayModeSnapshot>, PlatformError>;
    /// Switch to the mode durably matching `target`; returns the exact mode now active.
    fn apply_mode(
        &self,
        display_id: &str,
        target: &DisplayModeSnapshot,
    ) -> Result<DisplayModeSnapshot, PlatformError>;
}

/// The native display-mode backend for the current OS.
#[cfg(target_os = "macos")]
pub type NativeDisplayModeBackend = crate::macos::display_mode::MacDisplayModeBackend;
/// The native display-mode backend for the current OS.
#[cfg(target_os = "linux")]
pub type NativeDisplayModeBackend = crate::linux::display_mode::LinuxDisplayModeBackend;

/// A [`DisplayModeManager`] over the native backend and the default user-private store.
///
/// # Errors
/// `Unavailable` when no user-private state directory is configured.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn native_display_mode_manager()
-> Result<DisplayModeManager<NativeDisplayModeBackend>, PlatformError> {
    Ok(DisplayModeManager::new(
        NativeDisplayModeBackend::default(),
        DisplayModeStore::open_default()?,
    ))
}

/// Applies session display modes and conditionally restores them.
#[derive(Debug)]
pub struct DisplayModeManager<B: DisplayModeBackend> {
    backend: B,
    store: DisplayModeStore,
}

impl<B: DisplayModeBackend> DisplayModeManager<B> {
    #[must_use]
    pub fn new(backend: B, store: DisplayModeStore) -> Self {
        Self { backend, store }
    }

    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    #[must_use]
    pub fn store(&self) -> &DisplayModeStore {
        &self.store
    }

    /// The pending restore record, if any.
    ///
    /// # Errors
    /// See [`DisplayModeStore::load`].
    pub fn pending_record(&self) -> Result<Option<DisplayModeRestoreRecord>, PlatformError> {
        self.store.load()
    }

    /// Switch `display_id` to `target` for this session, persisting the restore record first.
    ///
    /// If a record for the same display is already pending (e.g. after a crash), its original
    /// `previous_mode` is preserved. A pending record for a different display is resolved via
    /// [`Self::restore_if_unchanged`] first. If `apply_mode` fails, the prior on-disk state is
    /// put back and the error returned.
    ///
    /// # Errors
    /// Backend query/apply failures, a missing display, or store failures.
    pub fn apply_session_mode(
        &self,
        display_id: &str,
        target: &DisplayModeSnapshot,
    ) -> Result<DisplayModeRestoreRecord, PlatformError> {
        let mut prior = self.store.load()?;
        if prior.as_ref().is_some_and(|r| r.display_id != display_id) {
            self.restore_if_unchanged()?;
            prior = self.store.load()?;
        }

        let current = self.backend.current_mode(display_id)?.ok_or_else(|| {
            PlatformError::Unavailable(format!("display {display_id} is not attached"))
        })?;
        let previous_mode = match &prior {
            Some(r) if r.display_id == display_id => r.previous_mode.clone(),
            _ => current,
        };
        let mut applied_target = target.clone();
        applied_target.display_id = display_id.to_owned();

        let mut record = DisplayModeRestoreRecord {
            schema_version: DISPLAY_MODE_RECORD_SCHEMA_VERSION,
            display_id: display_id.to_owned(),
            previous_mode,
            applied_mode: applied_target.clone(),
        };
        // Persist BEFORE mutating the display so a crash mid-switch is still recoverable.
        self.store.save(&record)?;

        let applied = match self.backend.apply_mode(display_id, &applied_target) {
            Ok(applied) => applied,
            Err(e) => {
                self.rollback_record(prior.as_ref());
                return Err(e);
            }
        };
        record.applied_mode = applied;
        if let Err(e) = self.store.save(&record) {
            // Keep display and disk consistent: undo the switch rather than leave an unrecorded mode.
            let _ = self.backend.apply_mode(display_id, &record.previous_mode);
            self.rollback_record(prior.as_ref());
            return Err(e);
        }
        Ok(record)
    }

    fn rollback_record(&self, prior: Option<&DisplayModeRestoreRecord>) {
        let _ = match prior {
            Some(prior) => self.store.save(prior),
            None => self.store.remove(),
        };
    }

    /// Restore the recorded previous mode only if the display is still in the mode we applied.
    ///
    /// The record is removed after a restore, a user-modified skip, or a missing display. If the
    /// restore itself fails, the record is kept for a later retry and the error returned.
    ///
    /// # Errors
    /// Store failures, backend query failures, or a failed restore.
    pub fn restore_if_unchanged(&self) -> Result<DisplayModeRestoreOutcome, PlatformError> {
        let Some(record) = self.store.load()? else {
            return Ok(DisplayModeRestoreOutcome::NoRecord);
        };
        let display_id = record.display_id.clone();
        let Some(current) = self.backend.current_mode(&display_id)? else {
            self.store.remove()?;
            return Ok(DisplayModeRestoreOutcome::DisplayNotFound { display_id });
        };
        if !current.matches_durable(&record.applied_mode) {
            self.store.remove()?;
            return Ok(DisplayModeRestoreOutcome::SkippedUserModified {
                display_id,
                expected_applied: record.applied_mode,
                current,
            });
        }
        let mode = self
            .backend
            .apply_mode(&display_id, &record.previous_mode)?;
        self.store.remove()?;
        Ok(DisplayModeRestoreOutcome::Restored { display_id, mode })
    }
}

// --------------------------------------------------------------------------------------------- //
// Mock backend
// --------------------------------------------------------------------------------------------- //

#[derive(Debug, Clone)]
struct MockMode {
    /// Simulates a transient OS id (like `ioDisplayModeID`): never persisted, may change.
    transient_id: u32,
    snapshot: DisplayModeSnapshot,
}

#[derive(Debug, Clone)]
struct MockDisplay {
    modes: Vec<MockMode>,
    current: DisplayModeSnapshot,
}

#[derive(Debug, Default)]
struct MockDisplayState {
    displays: Vec<(String, MockDisplay)>,
    applied: Vec<DisplayModeSnapshot>,
    fail_apply: bool,
}

impl MockDisplayState {
    fn display(&self, id: &str) -> Option<&MockDisplay> {
        self.displays.iter().find(|(d, _)| d == id).map(|(_, d)| d)
    }

    fn display_mut(&mut self, id: &str) -> Option<&mut MockDisplay> {
        self.displays
            .iter_mut()
            .find(|(d, _)| d == id)
            .map(|(_, d)| d)
    }
}

/// Deterministic in-memory [`DisplayModeBackend`] for hermetic tests.
#[derive(Debug, Default)]
pub struct MockDisplayModeBackend {
    state: Mutex<MockDisplayState>,
}

impl MockDisplayModeBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, MockDisplayState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Attach a display with `modes`, currently in `modes[current]`. Each mode gets a transient
    /// id `transient_id_base + index` (simulating OS ids that change across reboots).
    pub fn add_display(
        &self,
        display_id: &str,
        modes: Vec<DisplayModeSnapshot>,
        current: usize,
        transient_id_base: u32,
    ) {
        let modes: Vec<MockMode> = modes
            .into_iter()
            .enumerate()
            .map(|(i, mut snapshot)| {
                display_id.clone_into(&mut snapshot.display_id);
                MockMode {
                    transient_id: transient_id_base.wrapping_add(i as u32),
                    snapshot,
                }
            })
            .collect();
        let current = modes
            .get(current)
            .or_else(|| modes.first())
            .map(|m| m.snapshot.clone())
            .unwrap_or_else(|| DisplayModeSnapshot {
                display_id: display_id.to_owned(),
                width: 0,
                height: 0,
                pixel_width: 0,
                pixel_height: 0,
                refresh_rate_milli_hz: 0,
                orientation_deg: 0,
            });
        let mut state = self.lock();
        state.displays.retain(|(d, _)| d != display_id);
        state
            .displays
            .push((display_id.to_owned(), MockDisplay { modes, current }));
    }

    /// Detach a display.
    pub fn remove_display(&self, display_id: &str) {
        self.lock().displays.retain(|(d, _)| d != display_id);
    }

    /// Simulate the user changing the mode out-of-band (System Settings). Bypasses `apply_mode`.
    pub fn set_current_mode_external(&self, display_id: &str, mut mode: DisplayModeSnapshot) {
        display_id.clone_into(&mut mode.display_id);
        if let Some(display) = self.lock().display_mut(display_id) {
            display.current = mode;
        }
    }

    /// Make `apply_mode` fail.
    pub fn set_fail_apply(&self, fail: bool) {
        self.lock().fail_apply = fail;
    }

    /// Every mode successfully applied via `apply_mode`, in order.
    #[must_use]
    pub fn applied(&self) -> Vec<DisplayModeSnapshot> {
        self.lock().applied.clone()
    }

    /// The transient id of the attached mode durably matching `mode` (test introspection only).
    #[must_use]
    pub fn transient_mode_id(&self, display_id: &str, mode: &DisplayModeSnapshot) -> Option<u32> {
        let state = self.lock();
        let display = state.display(display_id)?;
        display
            .modes
            .iter()
            .find(|m| m.snapshot.matches_durable(mode))
            .map(|m| m.transient_id)
    }
}

impl DisplayModeBackend for MockDisplayModeBackend {
    fn current_mode(&self, display_id: &str) -> Result<Option<DisplayModeSnapshot>, PlatformError> {
        Ok(self.lock().display(display_id).map(|d| d.current.clone()))
    }

    fn available_modes(&self, display_id: &str) -> Result<Vec<DisplayModeSnapshot>, PlatformError> {
        Ok(self
            .lock()
            .display(display_id)
            .map(|d| d.modes.iter().map(|m| m.snapshot.clone()).collect())
            .unwrap_or_default())
    }

    fn apply_mode(
        &self,
        display_id: &str,
        target: &DisplayModeSnapshot,
    ) -> Result<DisplayModeSnapshot, PlatformError> {
        let mut state = self.lock();
        if state.fail_apply {
            return Err(PlatformError::Unavailable("mock apply failure".into()));
        }
        let display = state.display_mut(display_id).ok_or_else(|| {
            PlatformError::Unavailable(format!("display {display_id} is not attached"))
        })?;
        let mut wanted = target.clone();
        display_id.clone_into(&mut wanted.display_id);
        let candidates: Vec<DisplayModeSnapshot> =
            display.modes.iter().map(|m| m.snapshot.clone()).collect();
        let chosen = wanted.best_match(&candidates).cloned().ok_or_else(|| {
            PlatformError::Unavailable(format!("no durable mode match on {display_id}"))
        })?;
        display.current = chosen.clone();
        state.applied.push(chosen.clone());
        Ok(chosen)
    }
}

// --------------------------------------------------------------------------------------------- //
// Tests
// --------------------------------------------------------------------------------------------- //

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const DISPLAY: &str = "37D8832A-2D66-02CA-B9F7-8F30A301B230";

    fn mode(w: u32, h: u32, pw: u32, ph: u32, milli_hz: u32, deg: u16) -> DisplayModeSnapshot {
        DisplayModeSnapshot {
            display_id: DISPLAY.into(),
            width: w,
            height: h,
            pixel_width: pw,
            pixel_height: ph,
            refresh_rate_milli_hz: milli_hz,
            orientation_deg: deg,
        }
    }

    fn native() -> DisplayModeSnapshot {
        mode(1512, 982, 3024, 1964, 120_000, 0)
    }

    fn session() -> DisplayModeSnapshot {
        mode(1920, 1080, 1920, 1080, 60_000, 0)
    }

    fn landscape_modes() -> Vec<DisplayModeSnapshot> {
        vec![native(), session(), mode(1280, 720, 2560, 1440, 59_940, 0)]
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "plugged-in-display-mode-{tag}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }

        fn store(&self) -> DisplayModeStore {
            DisplayModeStore::new(self.0.join("state").join(DISPLAY_MODE_RECORD_FILE))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn manager(tmp: &TempDir, base: u32) -> DisplayModeManager<MockDisplayModeBackend> {
        let backend = MockDisplayModeBackend::new();
        backend.add_display(DISPLAY, landscape_modes(), 0, base);
        DisplayModeManager::new(backend, tmp.store())
    }

    #[test]
    fn refresh_and_orientation_helpers() {
        assert_eq!(DisplayModeSnapshot::from_hz(60.0), 60_000);
        assert_eq!(DisplayModeSnapshot::from_hz(119.88), 119_880);
        assert_eq!(DisplayModeSnapshot::from_hz(59.940_059_94), 59_940);
        assert_eq!(DisplayModeSnapshot::from_hz(f64::NAN), 0);
        assert_eq!(DisplayModeSnapshot::from_hz(-1.0), 0);
        assert!((mode(1, 1, 1, 1, 119_880, 0).refresh_rate_hz() - 119.88).abs() < 1e-9);

        assert_eq!(normalize_orientation_deg(0.0), 0);
        assert_eq!(normalize_orientation_deg(89.6), 90);
        assert_eq!(normalize_orientation_deg(180.0), 180);
        assert_eq!(normalize_orientation_deg(-90.0), 270);
        assert_eq!(normalize_orientation_deg(270.2), 270);
        assert_eq!(normalize_orientation_deg(360.0), 0);
        assert_eq!(normalize_orientation_deg(f64::INFINITY), 0);
    }

    #[test]
    fn durable_matching_tolerates_refresh_jitter_only() {
        let a = mode(1920, 1080, 1920, 1080, 60_000, 0);
        assert!(a.matches_durable(&mode(1920, 1080, 1920, 1080, 59_950, 0)));
        assert!(a.matches_durable(&mode(1920, 1080, 1920, 1080, 60_100, 0)));
        assert!(!a.matches_durable(&mode(1920, 1080, 1920, 1080, 60_101, 0)));
        assert!(!a.matches_durable(&mode(1920, 1080, 3840, 2160, 60_000, 0)));
        assert!(!a.matches_durable(&mode(1920, 1080, 1920, 1080, 60_000, 180)));
        let mut other_display = a.clone();
        other_display.display_id = "other".into();
        assert!(!a.matches_durable(&other_display));
        // Landscape never matches a swapped portrait mode at 0°.
        assert!(!a.matches_durable(&mode(1080, 1920, 1080, 1920, 60_000, 0)));
    }

    #[test]
    fn rotated_modes_match_in_either_axis_convention() {
        let rotated_frame = mode(1080, 1920, 2160, 3840, 60_000, 90);
        let native_frame = mode(1920, 1080, 3840, 2160, 60_000, 90);
        assert_eq!(
            rotated_frame.canonical_rotated_dimensions(),
            native_frame.dimensions()
        );
        assert!(rotated_frame.matches_durable(&native_frame));
        assert!(native_frame.matches_durable(&rotated_frame));
        let r270 = mode(1080, 1920, 2160, 3840, 60_000, 270);
        assert!(r270.matches_durable(&mode(1920, 1080, 3840, 2160, 59_990, 270)));
        assert!(!r270.matches_durable(&rotated_frame), "90 vs 270 differ");
    }

    #[test]
    fn store_enforces_private_permissions_and_rejects_symlinks() {
        let tmp = TempDir::new("perms");
        let store = tmp.store();
        assert_eq!(store.load().unwrap(), None);
        let record = DisplayModeRestoreRecord {
            schema_version: 1,
            display_id: DISPLAY.into(),
            previous_mode: native(),
            applied_mode: session(),
        };
        store.save(&record).unwrap();

        let dir_mode = fs::metadata(store.path().parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700);
        let file_mode = fs::metadata(store.path()).unwrap().permissions().mode();
        assert_eq!(file_mode & 0o777, 0o600);
        assert_eq!(store.load().unwrap(), Some(record.clone()));

        // Atomic write leaves no temp files behind.
        let leftovers: Vec<_> = fs::read_dir(store.path().parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());

        // 0o644 is rejected on read.
        fs::set_permissions(store.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(store.load().is_err());
        fs::set_permissions(store.path(), fs::Permissions::from_mode(0o600)).unwrap();

        // Group/other-accessible directory is rejected on read.
        let parent = store.path().parent().unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(store.load().is_err());
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();

        // Symlinked record is rejected on read, write and remove.
        let real = tmp.0.join("real.json");
        fs::rename(store.path(), &real).unwrap();
        std::os::unix::fs::symlink(&real, store.path()).unwrap();
        assert!(store.load().is_err());
        assert!(store.save(&record).is_err());
        assert!(store.remove().is_err());
        fs::remove_file(store.path()).unwrap();

        // Shared system dirs are never used.
        assert!(
            DisplayModeStore::new("/tmp/display_mode_restore.json")
                .save(&record)
                .is_err()
        );
    }

    #[test]
    fn store_rejects_bad_schema_and_inconsistent_ids() {
        let tmp = TempDir::new("schema");
        let store = tmp.store();
        let mut record = DisplayModeRestoreRecord {
            schema_version: 2,
            display_id: DISPLAY.into(),
            previous_mode: native(),
            applied_mode: session(),
        };
        assert!(store.save(&record).is_err());
        record.schema_version = 1;
        record.applied_mode.display_id = "other".into();
        assert!(store.save(&record).is_err());
        write_private_secret_file(store.path(), b"{not json").unwrap();
        assert!(store.load().is_err());
    }

    #[test]
    fn default_paths_are_user_private_never_tmp() {
        let home = Some(PathBuf::from("/Users/alice"));
        assert_eq!(
            default_record_path_from(true, None, home.clone()).unwrap(),
            PathBuf::from(
                "/Users/alice/Library/Application Support/plugged-in/display_mode_restore.json"
            )
        );
        assert_eq!(
            default_record_path_from(false, Some("/xdg/state".into()), home.clone()).unwrap(),
            PathBuf::from("/xdg/state/plugged-in/display_mode_restore.json")
        );
        assert_eq!(
            default_record_path_from(false, Some("relative".into()), home).unwrap(),
            PathBuf::from("/Users/alice/.local/state/plugged-in/display_mode_restore.json")
        );
        assert_eq!(
            default_record_path_from(true, None, Some("/tmp".into())),
            None
        );
        assert_eq!(
            default_record_path_from(false, Some("/tmp".into()), None),
            None
        );
    }

    #[test]
    fn session_mode_restores_on_normal_end() {
        let tmp = TempDir::new("normal");
        let mgr = manager(&tmp, 100);
        let record = mgr.apply_session_mode(DISPLAY, &session()).unwrap();
        assert_eq!(record.previous_mode, native());
        assert_eq!(record.applied_mode, session());
        assert_eq!(mgr.pending_record().unwrap(), Some(record));
        assert_eq!(
            mgr.backend().current_mode(DISPLAY).unwrap(),
            Some(session())
        );

        let outcome = mgr.restore_if_unchanged().unwrap();
        assert_eq!(
            outcome,
            DisplayModeRestoreOutcome::Restored {
                display_id: DISPLAY.into(),
                mode: native(),
            }
        );
        assert_eq!(mgr.backend().current_mode(DISPLAY).unwrap(), Some(native()));
        assert_eq!(mgr.pending_record().unwrap(), None);
        assert!(!mgr.store().path().exists());
        assert_eq!(
            mgr.restore_if_unchanged().unwrap(),
            DisplayModeRestoreOutcome::NoRecord
        );
    }

    #[test]
    fn record_is_persisted_before_mutation_and_rolled_back_on_failure() {
        let tmp = TempDir::new("rollback");
        let mgr = manager(&tmp, 1);
        mgr.backend().set_fail_apply(true);
        assert!(mgr.apply_session_mode(DISPLAY, &session()).is_err());
        assert_eq!(mgr.pending_record().unwrap(), None);
        assert_eq!(mgr.backend().current_mode(DISPLAY).unwrap(), Some(native()));

        mgr.backend().set_fail_apply(false);
        let unknown = mode(800, 600, 800, 600, 75_000, 0);
        assert!(mgr.apply_session_mode(DISPLAY, &unknown).is_err());
        assert_eq!(mgr.pending_record().unwrap(), None);
    }

    #[test]
    fn crash_and_reboot_recovery_restores_by_durable_attributes() {
        let tmp = TempDir::new("reboot");
        {
            let mgr = manager(&tmp, 1000);
            mgr.apply_session_mode(DISPLAY, &session()).unwrap();
            assert_eq!(
                mgr.backend().transient_mode_id(DISPLAY, &session()),
                Some(1001)
            );
            // Process crashes here: no restore runs.
        }

        // "Reboot": a fresh backend whose transient mode ids are all different, reporting the
        // refresh rate with slight floating-point jitter, but still in our applied mode.
        let backend = MockDisplayModeBackend::new();
        let mut jittered = landscape_modes();
        jittered[1].refresh_rate_milli_hz = 59_999;
        backend.add_display(DISPLAY, jittered, 1, 77_000);
        assert_eq!(backend.transient_mode_id(DISPLAY, &session()), Some(77_001));
        let mgr = DisplayModeManager::new(backend, tmp.store());

        let outcome = mgr.restore_if_unchanged().unwrap();
        assert_eq!(
            outcome,
            DisplayModeRestoreOutcome::Restored {
                display_id: DISPLAY.into(),
                mode: native(),
            }
        );
        assert_eq!(mgr.backend().applied(), vec![native()]);
        assert_eq!(mgr.pending_record().unwrap(), None);
    }

    #[test]
    fn crash_then_new_session_preserves_original_previous_mode() {
        let tmp = TempDir::new("reapply");
        let mgr = manager(&tmp, 1);
        mgr.apply_session_mode(DISPLAY, &session()).unwrap();
        let third = mode(1280, 720, 2560, 1440, 59_940, 0);
        let record = mgr.apply_session_mode(DISPLAY, &third).unwrap();
        assert_eq!(record.previous_mode, native(), "original mode must survive");
        assert_eq!(record.applied_mode, third);
        assert!(matches!(
            mgr.restore_if_unchanged().unwrap(),
            DisplayModeRestoreOutcome::Restored { .. }
        ));
        assert_eq!(mgr.backend().current_mode(DISPLAY).unwrap(), Some(native()));
    }

    #[test]
    fn rotated_display_restores_across_axis_conventions() {
        for deg in [90_u16, 270] {
            let tmp = TempDir::new(&format!("rot{deg}"));
            // Portrait monitor reported in the rotated frame during the session.
            let portrait_native = mode(1440, 2560, 1440, 2560, 59_951, deg);
            let portrait_session = mode(1080, 1920, 1080, 1920, 60_000, deg);
            {
                let backend = MockDisplayModeBackend::new();
                backend.add_display(
                    DISPLAY,
                    vec![portrait_native.clone(), portrait_session.clone()],
                    0,
                    10,
                );
                let mgr = DisplayModeManager::new(backend, tmp.store());
                mgr.apply_session_mode(DISPLAY, &portrait_session).unwrap();
            }
            // After reboot the OS reports the same modes in the native panel frame (axes swapped).
            let backend = MockDisplayModeBackend::new();
            backend.add_display(
                DISPLAY,
                vec![
                    mode(2560, 1440, 2560, 1440, 59_951, deg),
                    mode(1920, 1080, 1920, 1080, 60_000, deg),
                ],
                1,
                900,
            );
            let mgr = DisplayModeManager::new(backend, tmp.store());
            let outcome = mgr.restore_if_unchanged().unwrap();
            let DisplayModeRestoreOutcome::Restored { mode: restored, .. } = outcome else {
                panic!("rotated {deg}° display did not restore: {outcome:?}");
            };
            assert!(restored.matches_durable(&portrait_native));
            assert_eq!(restored.orientation_deg, deg);
            assert_eq!(mgr.pending_record().unwrap(), None);
        }
    }

    #[test]
    fn user_resolution_change_skips_restore_and_cleans_up() {
        let tmp = TempDir::new("user-res");
        let mgr = manager(&tmp, 1);
        mgr.apply_session_mode(DISPLAY, &session()).unwrap();
        let user_choice = mode(1280, 720, 2560, 1440, 59_940, 0);
        mgr.backend()
            .set_current_mode_external(DISPLAY, user_choice.clone());

        let outcome = mgr.restore_if_unchanged().unwrap();
        assert_eq!(
            outcome,
            DisplayModeRestoreOutcome::SkippedUserModified {
                display_id: DISPLAY.into(),
                expected_applied: session(),
                current: user_choice.clone(),
            }
        );
        assert_eq!(
            mgr.backend().current_mode(DISPLAY).unwrap(),
            Some(user_choice)
        );
        assert_eq!(mgr.backend().applied(), vec![session()]);
        assert_eq!(mgr.pending_record().unwrap(), None);
        assert!(!mgr.store().path().exists());
    }

    #[test]
    fn user_rotation_or_refresh_change_skips_restore() {
        for changed in [
            mode(1920, 1080, 1920, 1080, 60_000, 90),
            mode(1920, 1080, 1920, 1080, 50_000, 0),
        ] {
            let tmp = TempDir::new("user-rot");
            let mgr = manager(&tmp, 1);
            mgr.apply_session_mode(DISPLAY, &session()).unwrap();
            mgr.backend().set_current_mode_external(DISPLAY, changed);
            assert!(matches!(
                mgr.restore_if_unchanged().unwrap(),
                DisplayModeRestoreOutcome::SkippedUserModified { .. }
            ));
            assert_eq!(mgr.pending_record().unwrap(), None);
        }
    }

    #[test]
    fn missing_display_discards_stale_record() {
        let tmp = TempDir::new("missing");
        let mgr = manager(&tmp, 1);
        mgr.apply_session_mode(DISPLAY, &session()).unwrap();
        mgr.backend().remove_display(DISPLAY);
        assert_eq!(
            mgr.restore_if_unchanged().unwrap(),
            DisplayModeRestoreOutcome::DisplayNotFound {
                display_id: DISPLAY.into()
            }
        );
        assert_eq!(mgr.pending_record().unwrap(), None);
    }

    #[test]
    fn serialized_record_never_contains_transient_mode_ids() {
        let tmp = TempDir::new("json");
        let mgr = manager(&tmp, 4242);
        mgr.apply_session_mode(DISPLAY, &session()).unwrap();
        let json = fs::read_to_string(mgr.store().path()).unwrap();
        assert!(!json.contains("ioDisplayModeID"));
        assert!(!json.to_ascii_lowercase().contains("io_display_mode_id"));
        assert!(!json.contains("4242") && !json.contains("4243"));
        assert!(json.contains("refresh_rate_milli_hz"));
        assert!(json.contains("orientation_deg"));
        assert!(json.contains("\"schema_version\": 1"));
    }
}
