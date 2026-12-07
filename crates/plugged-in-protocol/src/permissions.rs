//! Extensible, UI-agnostic OS permission descriptors and status report types shared across
//! `plugged-in-platform`, `Plugged-In.app`, `Somewhere.app`, and CLI `doctor` tools.

use serde::{Deserialize, Serialize};

/// Typed OS-level privacy / capability permission required by Plugged-In & Somewhere features.
///
/// Add new variants here as future capabilities land (e.g. `InputMonitoring`, `LocalNetwork`)
/// so every UI shell and CLI `doctor` inherits them automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionKind {
    /// macOS Accessibility (`CGEventTap`/`CGEventPost`) or Linux `/dev/uinput` / RemoteDesktop EIS.
    Accessibility,
    /// macOS Screen & System Audio Recording (`ScreenCaptureKit`) or Linux Wayland `ScreenCast`.
    ScreenRecording,
    /// macOS Full Disk Access (VM disk images, backups, protected host paths).
    FullDiskAccess,
}

impl PermissionKind {
    /// Canonical display order for permission checklists.
    pub const ALL: &[Self] = &[
        Self::Accessibility,
        Self::ScreenRecording,
        Self::FullDiskAccess,
    ];

    /// Short human-readable permission title.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Accessibility => "Accessibility",
            Self::ScreenRecording => "Screen & System Audio Recording",
            Self::FullDiskAccess => "Full Disk Access",
        }
    }

    /// Plain-English explanation of what breaks without this permission.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Accessibility => {
                "Required for KVM mouse & keyboard sharing and remote input injection."
            }
            Self::ScreenRecording => {
                "Required to capture and stream your display or virtual monitor."
            }
            Self::FullDiskAccess => {
                "Prepared for VM disk images, host backups, and protected file paths."
            }
        }
    }

    /// Stable machine key for UI element IDs and automation.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Accessibility => "accessibility",
            Self::ScreenRecording => "screen-recording",
            Self::FullDiskAccess => "full-disk-access",
        }
    }

    /// Whether macOS requires quitting and relaunching the app after toggling this permission ON.
    #[must_use]
    pub const fn requires_relaunch_on_macos(self) -> bool {
        match self {
            Self::Accessibility => false,
            Self::ScreenRecording | Self::FullDiskAccess => true,
        }
    }

    /// Whether macOS provides a native API that automatically registers the app in System Settings.
    #[must_use]
    pub const fn auto_registers_on_macos(self) -> bool {
        match self {
            Self::Accessibility | Self::ScreenRecording => true,
            Self::FullDiskAccess => false,
        }
    }

    /// Deep-link URL opening the exact macOS System Settings privacy pane.
    #[must_use]
    pub const fn macos_settings_url(self) -> &'static str {
        match self {
            Self::Accessibility => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
            }
            Self::ScreenRecording => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
            }
            Self::FullDiskAccess => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
            }
        }
    }
}

/// Live probe result for a single [`PermissionKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionStatus {
    Granted,
    Missing,
    NotApplicable,
}

impl PermissionStatus {
    #[must_use]
    pub const fn is_granted(self) -> bool {
        matches!(self, Self::Granted)
    }

    #[must_use]
    pub const fn is_missing(self) -> bool {
        matches!(self, Self::Missing)
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Granted => "Granted",
            Self::Missing => "Missing",
            Self::NotApplicable => "N/A",
        }
    }
}

/// One row in a [`PermissionReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionEntry {
    pub kind: PermissionKind,
    /// OS-version-aware display label (e.g. `Device Control and Data Access (Accessibility)` on macOS 27+).
    pub display_title: String,
    pub status: PermissionStatus,
    pub requires_relaunch: bool,
    pub auto_registers_in_settings: bool,
    pub detail: String,
}

impl PermissionEntry {
    #[must_use]
    pub fn new(kind: PermissionKind, status: PermissionStatus, detail: impl Into<String>) -> Self {
        Self {
            kind,
            display_title: kind.title().to_owned(),
            status,
            requires_relaunch: kind.requires_relaunch_on_macos(),
            auto_registers_in_settings: kind.auto_registers_on_macos(),
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.display_title = title.into();
        self
    }

    #[must_use]
    pub fn title(&self) -> &str {
        if self.display_title.is_empty() {
            self.kind.title()
        } else {
            &self.display_title
        }
    }
}

/// Full cross-platform OS permission snapshot consumed by desktop apps and CLI `doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionReport {
    pub os_label: String,
    /// Detected `.app` bundle path on macOS when running from a bundled app (used for Reveal in Finder & Relaunch).
    pub app_bundle_path: Option<String>,
    /// Responsible host app shown in macOS System Settings (e.g. `Somewhere.app` or parent terminal `Ghostty`).
    pub responsible_app: String,
    pub entries: Vec<PermissionEntry>,
}

impl Default for PermissionReport {
    fn default() -> Self {
        Self {
            os_label: "Unknown OS".into(),
            app_bundle_path: None,
            responsible_app: "Plugged-In".into(),
            entries: PermissionKind::ALL
                .iter()
                .map(|&k| PermissionEntry::new(k, PermissionStatus::NotApplicable, k.reason()))
                .collect(),
        }
    }
}

impl PermissionReport {
    #[must_use]
    pub fn status(&self, kind: PermissionKind) -> PermissionStatus {
        self.entries
            .iter()
            .find(|e| e.kind == kind)
            .map_or(PermissionStatus::NotApplicable, |e| e.status)
    }

    #[must_use]
    pub fn is_granted(&self, kind: PermissionKind) -> bool {
        self.status(kind).is_granted()
    }

    #[must_use]
    pub fn is_missing(&self, kind: PermissionKind) -> bool {
        self.status(kind).is_missing()
    }

    #[must_use]
    pub fn entry(&self, kind: PermissionKind) -> Option<&PermissionEntry> {
        self.entries.iter().find(|e| e.kind == kind)
    }

    #[must_use]
    pub fn display_title(&self, kind: PermissionKind) -> &str {
        self.entry(kind)
            .map_or_else(|| kind.title(), PermissionEntry::title)
    }
}
