//! Mobile FFI / UniFFI surface for `plugged-in` (`#![forbid(unsafe_code)]`).
//!
//! Intentionally runtime-free and transport-free by default (zero `iroh`, zero `tokio`,
//! zero `quinn`) so Swift (`NWPathMonitor`) and Kotlin (`ConnectivityManager.NetworkCallback`)
//! can drive debounced mobile network transitions into optional WAN backends such as
//! `plugged-in-transport-iroh` without relying on `netwatch` on Android.
#![forbid(unsafe_code)]

use std::sync::Mutex;
use std::time::Instant;

pub use plugged_in_protocol::{
    DEFAULT_MOBILE_REBIND_DEBOUNCE_MS, MobileNetworkAction, MobileNetworkKind,
    MobileNetworkStateMachine, MobileNetworkTransition,
};

/// Thread-safe mobile network lifecycle bridge for Swift `NWPathMonitor` (iOS)
/// and Kotlin `ConnectivityManager.NetworkCallback` (Android).
#[derive(Debug)]
pub struct MobileNetworkBridge {
    origin: Instant,
    state: Mutex<MobileNetworkStateMachine>,
}

impl MobileNetworkBridge {
    /// Create a new mobile network bridge with [`DEFAULT_MOBILE_REBIND_DEBOUNCE_MS`] (`75 ms`).
    #[must_use]
    pub fn new(initial: MobileNetworkKind) -> Self {
        Self::with_debounce_ms(initial, DEFAULT_MOBILE_REBIND_DEBOUNCE_MS)
    }

    /// Create a new mobile network bridge with an explicit debounce interval in milliseconds.
    #[must_use]
    pub fn with_debounce_ms(initial: MobileNetworkKind, debounce_ms: u64) -> Self {
        Self {
            origin: Instant::now(),
            state: Mutex::new(MobileNetworkStateMachine::new(initial, debounce_ms)),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Record a Kotlin `ConnectivityManager.NetworkCallback.onAvailable` / `onCapabilitiesChanged`
    /// update with an optional Android network handle string (e.g. `network.networkHandle`).
    pub fn on_android_network_available(
        &self,
        kind: MobileNetworkKind,
        network_handle: Option<String>,
    ) -> MobileNetworkTransition {
        self.on_network_change_at(kind, network_handle, self.now_ms())
    }

    /// Record a Kotlin `ConnectivityManager.NetworkCallback.onLost` callback when no
    /// validated default network remains.
    pub fn on_android_network_lost(&self) -> MobileNetworkTransition {
        self.on_network_change_at(MobileNetworkKind::Offline, None, self.now_ms())
    }

    /// Record a Swift `NWPathMonitor.pathUpdateHandler` callback (`NWPath.status` + interface).
    pub fn on_ios_path_update(
        &self,
        kind: MobileNetworkKind,
        interface_name: Option<String>,
    ) -> MobileNetworkTransition {
        self.on_network_change_at(kind, interface_name, self.now_ms())
    }

    /// Deterministic timestamped entry point (used by tests and custom clocks).
    pub fn on_network_change_at(
        &self,
        kind: MobileNetworkKind,
        network_id: Option<String>,
        now_ms: u64,
    ) -> MobileNetworkTransition {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on_platform_callback(kind, network_id, now_ms)
    }

    /// Mark a pending transport rebind as dispatched.
    pub fn mark_rebind_dispatched(&self) {
        self.mark_rebind_dispatched_at(self.now_ms());
    }

    /// Deterministic timestamped variant of [`Self::mark_rebind_dispatched`].
    pub fn mark_rebind_dispatched_at(&self, now_ms: u64) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mark_rebind_dispatched(now_ms);
    }

    /// Current reported mobile uplink kind.
    #[must_use]
    pub fn current_kind(&self) -> MobileNetworkKind {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .current_kind()
    }

    /// Monotonically increasing transition generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation()
    }

    /// Returns `true` when the device is currently online.
    #[must_use]
    pub fn is_online(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_online()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_and_ios_callbacks_drive_debounced_transitions() {
        let bridge = MobileNetworkBridge::with_debounce_ms(MobileNetworkKind::Wifi, 75);
        assert!(bridge.is_online());
        assert_eq!(bridge.current_kind(), MobileNetworkKind::Wifi);

        let t1 = bridge.on_network_change_at(
            MobileNetworkKind::Cellular,
            Some("net-42".into()),
            100,
        );
        assert_eq!(t1.action, MobileNetworkAction::RefreshAndRebind);
        assert_eq!(t1.generation, 1);
        bridge.mark_rebind_dispatched_at(100);

        let t2 = bridge.on_network_change_at(MobileNetworkKind::Offline, None, 130);
        assert_eq!(t2.action, MobileNetworkAction::SuspendMedia);
        assert!(!bridge.is_online());

        let t3 = bridge.on_ios_path_update(MobileNetworkKind::Wifi, Some("en0".into()));
        assert_eq!(t3.action, MobileNetworkAction::RefreshAndRebind);
        assert!(bridge.is_online());
        assert_eq!(bridge.generation(), 3);
    }
}
