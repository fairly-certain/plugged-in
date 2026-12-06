//! OS-native platform integrations for `plugged-in` (all `unsafe` OS FFI isolated here).

pub mod keymap;
pub mod net_qos;
pub mod traits;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "linux")]
pub mod linux;

pub use keymap::{ModifierPolicy, evdev_to_hid, hid_to_evdev, hid_to_macos, macos_to_hid};
pub use net_qos::{BufferProfile, GrantedBuffers, TrafficClass, apply_udp_qos, tune_udp_buffers};
pub use traits::{
    ClipboardMeta, ClipboardProvider, DisplayBounds, InputInjector, PLUGGED_IN_SELF_TAG,
    PlatformError,
};

/// Create the native OS [`InputInjector`] for the current platform.
pub fn native_injector(policy: ModifierPolicy) -> Result<Box<dyn InputInjector>, PlatformError> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacInputInjector::new(policy)?))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxUinputInjector::new(policy)?))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = policy;
        Err(PlatformError::Unavailable(
            "unsupported OS for native input injection".into(),
        ))
    }
}

/// Create the native OS [`ClipboardProvider`] for the current platform.
pub fn native_clipboard() -> Box<dyn ClipboardProvider> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacClipboard::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxClipboard::new())
    }
}
