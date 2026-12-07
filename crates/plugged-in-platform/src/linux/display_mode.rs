//! Linux [`DisplayModeBackend`] placeholder.
//!
//! Compositor-specific mode switching (Mutter `DisplayConfig.ApplyMonitorsConfig`, KDE
//! `kscreen`, wlroots output management) is not configured yet, so every mutating call reports
//! `Unavailable`. [`DisplayModeManager::apply_session_mode`](crate::display_mode::DisplayModeManager::apply_session_mode)
//! therefore fails before persisting anything, and no restore record is ever written on Linux.

use crate::display_mode::{DisplayModeBackend, DisplayModeSnapshot};
use crate::traits::PlatformError;

fn unavailable() -> PlatformError {
    PlatformError::Unavailable("display mode switching is not configured on Linux".into())
}

/// Linux display-mode backend (mode switching not yet configured).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxDisplayModeBackend;

impl LinuxDisplayModeBackend {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl DisplayModeBackend for LinuxDisplayModeBackend {
    fn current_mode(
        &self,
        _display_id: &str,
    ) -> Result<Option<DisplayModeSnapshot>, PlatformError> {
        Err(unavailable())
    }

    fn available_modes(
        &self,
        _display_id: &str,
    ) -> Result<Vec<DisplayModeSnapshot>, PlatformError> {
        Ok(Vec::new())
    }

    fn apply_mode(
        &self,
        _display_id: &str,
        _target: &DisplayModeSnapshot,
    ) -> Result<DisplayModeSnapshot, PlatformError> {
        Err(unavailable())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_backend_reports_unavailable_without_mutating() {
        let backend = LinuxDisplayModeBackend::new();
        assert!(backend.current_mode("x").is_err());
        assert!(backend.available_modes("x").unwrap().is_empty());
    }
}
