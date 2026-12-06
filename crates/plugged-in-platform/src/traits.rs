//! Platform-agnostic traits for OS input injection, capture, clipboard, and display geometry.

use plugged_in_protocol::{InputEvent, ReceiverKeyState};
use thiserror::Error;

/// Magic `kCGEventSourceUserData` tag attached to every event injected by `plugged-in`
/// so local capture taps ignore self-injected events and never create feedback loops.
pub const PLUGGED_IN_SELF_TAG: i64 = 0x504C_4749_4E5F_0001; // "PLGIN\x00\x01"

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("OS permission denied: {0}")]
    PermissionDenied(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("platform backend unavailable: {0}")]
    Unavailable(String),
}

/// Logical display bounds in OS desktop points.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DisplayBounds {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Synchronous OS input injector (runs on the dedicated RT inject thread).
pub trait InputInjector: Send {
    /// Inject a single canonical [`InputEvent`] into the local OS.
    fn inject(&mut self, event: &InputEvent) -> Result<(), PlatformError>;

    /// Warp the local cursor to a normalized `[0.0, 1.0]` position along an entry edge.
    fn warp_normalized(&mut self, norm_x: f64, norm_y: f64) -> Result<(), PlatformError>;

    /// Zero-Stuck-Keys safety invariant: release every currently held key and mouse button
    /// in `key_state` with zero heap allocations.
    fn release_all(&mut self, key_state: &mut ReceiverKeyState) -> Result<(), PlatformError> {
        use plugged_in_protocol::{InputKind, KeyTransition};
        let mut first_err: Option<PlatformError> = None;
        key_state.release_all(|tr| {
            let ev = match tr {
                KeyTransition::KeyUp(hid) => InputEvent::new(0, 0, InputKind::KeyUp, hid as u16, 0, 0),
                KeyTransition::ButtonUp(btn) => {
                    InputEvent::new(0, 0, InputKind::MouseButton, btn as u16, 0, 0)
                }
                KeyTransition::KeyDown(_) | KeyTransition::ButtonDown(_) => return,
            };
            if let Err(e) = self.inject(&ev)
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        });
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }
}

/// Lazy metadata-first clipboard metadata offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardMeta {
    pub change_id: u64,
    pub mime_type: String,
    pub size_bytes: u64,
}

/// Lazy clipboard provider: polls cheap change metadata and only reads/writes bytes on paste.
pub trait ClipboardProvider: Send {
    /// Check whether the local clipboard changed since the last call; returns `Some(meta)` on change.
    fn poll_change(&mut self) -> Option<ClipboardMeta>;
    /// Read the current clipboard payload for `mime_type` (called lazily when remote pastes).
    fn read_bytes(&mut self, mime_type: &str) -> Result<Vec<u8>, PlatformError>;
    /// Write bytes received from a remote peer into the local clipboard.
    fn write_bytes(&mut self, mime_type: &str, data: &[u8]) -> Result<(), PlatformError>;
}
