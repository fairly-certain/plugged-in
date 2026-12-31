//! Runtime-agnostic mobile network lifecycle state machine (`W4-05`).
//!
//! Mobile OSes restrict native interface watching (Android API 30+ SELinux blocks
//! `NETLINK_ROUTE`, and iOS requires `NWPathMonitor` callbacks). Kotlin
//! `ConnectivityManager.NetworkCallback` and Swift `NWPathMonitor` drive this pure
//! state machine (re-exported by `plugged-in-protocol` for Swift/Kotlin FFI bridges)
//! so optional WAN transports such as `plugged-in-transport-iroh` can perform
//! debounced path refresh / socket rebind without depending on `netwatch` on Android.

use std::sync::Mutex;
use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Default debounce window for coalescing mobile network callback bursts (`75 ms`,
/// matching desktop `plugged-in-transport::lifecycle::DEFAULT_REBIND_DEBOUNCE`).
pub const DEFAULT_MOBILE_REBIND_DEBOUNCE_MS: u64 = 75;

/// Active mobile uplink transport class reported by Android `ConnectivityManager`
/// or iOS `NWPathMonitor`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MobileNetworkKind {
    Wifi,
    Cellular,
    Ethernet,
    #[default]
    Offline,
}

impl MobileNetworkKind {
    /// Returns `true` when the device currently reports an active uplink interface.
    #[must_use]
    pub const fn is_online(self) -> bool {
        !matches!(self, Self::Offline)
    }
}

/// Action the transport layer should execute in response to a mobile network callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MobileNetworkAction {
    /// Callback repeated the active network state; no socket refresh needed.
    NoOp,
    /// Connectivity dropped to [`MobileNetworkKind::Offline`]; pause media emission
    /// immediately without tearing down control/input state prematurely.
    SuspendMedia,
    /// Uplink kind or interface handle changed (or connectivity returned from offline);
    /// schedule a debounced socket rebind / path refresh.
    RefreshAndRebind,
}

/// Deterministic transition produced by [`MobileNetworkStateMachine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileNetworkTransition {
    /// Previous network kind before this callback.
    pub previous: MobileNetworkKind,
    /// New active network kind after this callback.
    pub current: MobileNetworkKind,
    /// Monotonically increasing transition generation (incremented on non-`NoOp` changes).
    pub generation: u64,
    /// Action requested from the transport layer.
    pub action: MobileNetworkAction,
    /// Remaining debounce delay in milliseconds before dispatching a socket rebind
    /// (`0` if immediate dispatch is permitted or no rebind is needed).
    pub debounce_remaining_ms: u64,
}

impl MobileNetworkTransition {
    /// Returns `true` when this transition requires refreshing sockets/paths.
    #[must_use]
    pub const fn requires_rebind(&self) -> bool {
        matches!(self.action, MobileNetworkAction::RefreshAndRebind)
    }

    /// Returns `true` when this transition moved the device offline.
    #[must_use]
    pub const fn is_offline(&self) -> bool {
        matches!(self.current, MobileNetworkKind::Offline)
    }
}

/// Pure, runtime-free state machine coalescing Android `ConnectivityManager.NetworkCallback`
/// and iOS `NWPathMonitor` updates into debounced transport rebind actions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileNetworkStateMachine {
    current: MobileNetworkKind,
    network_id: Option<String>,
    generation: u64,
    debounce_ms: u64,
    last_rebind_at_ms: Option<u64>,
    pending_rebind_since_ms: Option<u64>,
}

impl MobileNetworkStateMachine {
    /// Create a new state machine initialized with `initial` connectivity and `debounce_ms`.
    #[must_use]
    pub const fn new(initial: MobileNetworkKind, debounce_ms: u64) -> Self {
        Self {
            current: initial,
            network_id: None,
            generation: 0,
            debounce_ms,
            last_rebind_at_ms: None,
            pending_rebind_since_ms: None,
        }
    }

    /// Create a state machine with [`DEFAULT_MOBILE_REBIND_DEBOUNCE_MS`] (`75 ms`).
    #[must_use]
    pub const fn with_default_debounce(initial: MobileNetworkKind) -> Self {
        Self::new(initial, DEFAULT_MOBILE_REBIND_DEBOUNCE_MS)
    }

    /// Current reported mobile network kind.
    #[must_use]
    pub const fn current_kind(&self) -> MobileNetworkKind {
        self.current
    }

    /// Current active OS network handle/interface identifier, if reported.
    #[must_use]
    pub fn network_id(&self) -> Option<&str> {
        self.network_id.as_deref()
    }

    /// Monotonically increasing transition generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Configured debounce interval in milliseconds.
    #[must_use]
    pub const fn debounce_ms(&self) -> u64 {
        self.debounce_ms
    }

    /// Returns `true` when the current network kind is online.
    #[must_use]
    pub const fn is_online(&self) -> bool {
        self.current.is_online()
    }

    /// Returns `true` when a debounced rebind has been scheduled and not yet dispatched.
    #[must_use]
    pub const fn has_pending_rebind(&self) -> bool {
        self.pending_rebind_since_ms.is_some()
    }

    /// Process a platform callback (`ConnectivityManager` or `NWPathMonitor`) at monotonic
    /// timestamp `now_ms`.
    pub fn on_platform_callback(
        &mut self,
        kind: MobileNetworkKind,
        network_id: Option<String>,
        now_ms: u64,
    ) -> MobileNetworkTransition {
        let previous = self.current;
        let normalized_id = if kind.is_online() { network_id } else { None };
        let id_changed = normalized_id.is_some() && normalized_id != self.network_id;
        let kind_changed = kind != previous;

        if !kind_changed && !id_changed {
            return MobileNetworkTransition {
                previous,
                current: self.current,
                generation: self.generation,
                action: MobileNetworkAction::NoOp,
                debounce_remaining_ms: self.debounce_remaining_ms(now_ms),
            };
        }

        self.current = kind;
        self.network_id = normalized_id;
        self.generation = self.generation.saturating_add(1);

        if !kind.is_online() {
            self.pending_rebind_since_ms = None;
            return MobileNetworkTransition {
                previous,
                current: kind,
                generation: self.generation,
                action: MobileNetworkAction::SuspendMedia,
                debounce_remaining_ms: 0,
            };
        }

        let debounce_remaining_ms = match self.last_rebind_at_ms {
            Some(last) => self.debounce_ms.saturating_sub(now_ms.saturating_sub(last)),
            None => 0,
        };
        self.pending_rebind_since_ms = Some(now_ms);

        MobileNetworkTransition {
            previous,
            current: kind,
            generation: self.generation,
            action: MobileNetworkAction::RefreshAndRebind,
            debounce_remaining_ms,
        }
    }

    /// Remaining milliseconds before a pending rebind may dispatch at `now_ms`.
    #[must_use]
    pub fn debounce_remaining_ms(&self, now_ms: u64) -> u64 {
        if self.pending_rebind_since_ms.is_none() {
            return 0;
        }
        match self.last_rebind_at_ms {
            Some(last) => self.debounce_ms.saturating_sub(now_ms.saturating_sub(last)),
            None => 0,
        }
    }

    /// Returns `true` when a pending rebind is due to execute at `now_ms`.
    #[must_use]
    pub fn should_dispatch_rebind(&self, now_ms: u64) -> bool {
        self.current.is_online()
            && self.pending_rebind_since_ms.is_some()
            && self.debounce_remaining_ms(now_ms) == 0
    }

    /// Record that the transport layer executed the pending rebind at `now_ms`.
    pub fn mark_rebind_dispatched(&mut self, now_ms: u64) {
        self.last_rebind_at_ms = Some(now_ms);
        self.pending_rebind_since_ms = None;
    }
}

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
    fn wifi_to_cellular_triggers_rebind_and_debounces_bursts() {
        let mut sm = MobileNetworkStateMachine::with_default_debounce(MobileNetworkKind::Wifi);
        assert_eq!(sm.generation(), 0);
        assert!(sm.is_online());

        let t1 = sm.on_platform_callback(
            MobileNetworkKind::Cellular,
            Some("rmnet_data0".into()),
            1_000,
        );
        assert_eq!(t1.previous, MobileNetworkKind::Wifi);
        assert_eq!(t1.current, MobileNetworkKind::Cellular);
        assert_eq!(t1.generation, 1);
        assert_eq!(t1.action, MobileNetworkAction::RefreshAndRebind);
        assert_eq!(t1.debounce_remaining_ms, 0);
        assert!(sm.should_dispatch_rebind(1_000));
        sm.mark_rebind_dispatched(1_000);
        assert!(!sm.has_pending_rebind());

        // Duplicate callback with same kind + id is a NoOp.
        let dup = sm.on_platform_callback(
            MobileNetworkKind::Cellular,
            Some("rmnet_data0".into()),
            1_010,
        );
        assert_eq!(dup.action, MobileNetworkAction::NoOp);
        assert_eq!(dup.generation, 1);

        // Rapid handoff back to Wi-Fi within 75 ms reports remaining debounce.
        let t2 = sm.on_platform_callback(MobileNetworkKind::Wifi, Some("wlan0".into()), 1_025);
        assert_eq!(t2.action, MobileNetworkAction::RefreshAndRebind);
        assert_eq!(t2.generation, 2);
        assert_eq!(t2.debounce_remaining_ms, 50);
        assert!(!sm.should_dispatch_rebind(1_050));
        assert!(sm.should_dispatch_rebind(1_075));
    }

    #[test]
    fn offline_suspends_media_and_resume_rebinds() {
        let mut sm = MobileNetworkStateMachine::with_default_debounce(MobileNetworkKind::Wifi);

        let off = sm.on_platform_callback(MobileNetworkKind::Offline, None, 2_000);
        assert_eq!(off.action, MobileNetworkAction::SuspendMedia);
        assert!(off.is_offline());
        assert!(!sm.is_online());
        assert!(!sm.has_pending_rebind());

        let back = sm.on_platform_callback(MobileNetworkKind::Ethernet, Some("en0".into()), 2_500);
        assert_eq!(back.previous, MobileNetworkKind::Offline);
        assert_eq!(back.current, MobileNetworkKind::Ethernet);
        assert_eq!(back.action, MobileNetworkAction::RefreshAndRebind);
        assert!(back.requires_rebind());
        assert!(sm.is_online());
    }

    #[test]
    fn android_and_ios_callbacks_drive_debounced_transitions() {
        let bridge = MobileNetworkBridge::with_debounce_ms(MobileNetworkKind::Wifi, 75);
        assert!(bridge.is_online());
        assert_eq!(bridge.current_kind(), MobileNetworkKind::Wifi);

        let t1 =
            bridge.on_network_change_at(MobileNetworkKind::Cellular, Some("net-42".into()), 100);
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
