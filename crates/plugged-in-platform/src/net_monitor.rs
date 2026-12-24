//! OS-native multi-NIC interface enumeration and route/interface-change observation (`W3-03`).
//!
//! [`NetworkCoordinator`] owns every OS network-topology interaction for the process:
//! - **Interface snapshot**: [`NetworkCoordinator::snapshot_interfaces`] enumerates every
//!   `AF_INET`/`AF_INET6` address via `getifaddrs(3)`, with BSD/macOS KAME embedded-scope bytes
//!   stripped from link-local IPv6 addresses (see [`normalize_kame_ipv6`]).
//! - **LAN IPv6 scopes**: [`NetworkCoordinator::active_lan_ipv6_scope_ids`] lists the interface
//!   indices worth binding link-local IPv6 discovery/transport sockets on (up, running, physical).
//! - **Change events**: a single background `plugged-in-netmon` thread reads the macOS `PF_ROUTE`
//!   socket or the Linux `NETLINK_ROUTE` socket and fans [`NetworkChangeEvent`]s out to every
//!   [`NetworkSubscription`] and listener. Events carry a coordinator-wide monotonic `seq`, so a
//!   consumer can tell when a bounded queue dropped older events.
//!
//! The module has no async-runtime dependency. Async crates bridge via
//! [`NetworkCoordinator::register_listener`] (immediate callback) into their own channels.
//!
//! Provenance: `permissive-with-attribution`. Message-type constants and header layouts follow
//! the BSD `route(4)` / XNU `<net/route.h>` and Linux `netlink(7)` / `rtnetlink(7)` interfaces as
//! exposed by the `libc` crate (MIT OR Apache-2.0). The embedded link-local scope convention
//! follows the KAME IPv6 stack (BSD-3-Clause) as shipped in XNU and FreeBSD.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::traits::PlatformError;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Maximum unread events a [`NetworkSubscription`] buffers. When full, the oldest event is
/// dropped; the gap is visible through [`NetworkChangeEvent::seq`].
pub const NETWORK_SUBSCRIPTION_CAPACITY: usize = 256;

// --------------------------------------------------------------------------------------------- //
// Interface model + pure helpers
// --------------------------------------------------------------------------------------------- //

/// Physical transport medium of a network interface, ordered from lowest latency / highest
/// stability to highest wireless contention.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InterfaceMediaKind {
    /// Direct Thunderbolt / USB4 desk cable (`bridge0` Thunderbolt Bridge on macOS,
    /// `thunderbolt*` on Linux).
    Thunderbolt = 0,
    /// Wired Ethernet (`enp*`, `eno*`, `ens*`, `eth*`, macOS wired `en*`, `bond*`).
    Wired = 1,
    /// Wireless LAN (`wl*` / Linux `DEVTYPE=wlan` / macOS `IEEE80211`).
    Wifi = 2,
    /// Other / unclassified physical interface.
    Other = 3,
}

impl InterfaceMediaKind {
    /// Priority rank (lower is preferred for direct LAN / cable promotion).
    #[must_use]
    pub const fn priority_rank(self) -> u8 {
        self as u8
    }
}

/// Pure name-based heuristic for classifying an active LAN interface's medium.
///
/// Active (non-virtual) `bridge*` interfaces correspond to macOS Thunderbolt Bridge; wired
/// Ethernet names rank ahead of `wl*` Wi-Fi interfaces.
#[must_use]
pub fn classify_interface_media_by_name(if_name: &str, is_active_lan: bool) -> InterfaceMediaKind {
    if if_name.starts_with("thunderbolt") || (is_active_lan && if_name.starts_with("bridge")) {
        return InterfaceMediaKind::Thunderbolt;
    }
    if if_name.starts_with("wl") {
        return InterfaceMediaKind::Wifi;
    }
    if if_name.starts_with("en")
        || if_name.starts_with("eth")
        || if_name.starts_with("bond")
        || if_name.starts_with("team")
    {
        return InterfaceMediaKind::Wired;
    }
    InterfaceMediaKind::Other
}

/// Pure predicate deciding whether a macOS `bridge*` interface's `SCNetworkInterface` localized
/// display name identifies a physical Thunderbolt Bridge rather than a VM or Internet Sharing
/// bridge (`bridge100`, etc.).
#[must_use]
pub fn is_thunderbolt_bridge_display_name(if_name: &str, display_name: &str) -> bool {
    if_name.starts_with("bridge") && display_name.to_ascii_lowercase().contains("thunderbolt")
}

/// One IP address assigned to one OS network interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceAddr {
    pub if_name: String,
    /// OS interface index (`if_nametoindex`); doubles as the IPv6 `sin6_scope_id`. `0` if unknown.
    pub if_index: u32,
    /// The address, with any KAME embedded scope bytes already stripped.
    pub ip: IpAddr,
    pub is_up: bool,
    pub is_running: bool,
    pub is_loopback: bool,
    pub is_point_to_point: bool,
    /// Loopback, point-to-point, or a known virtual/tunnel/container interface name.
    pub is_tunnel_or_virtual: bool,
}

impl InterfaceAddr {
    /// `true` for an up, running, physical (non-loopback, non-tunnel, non-virtual) interface.
    #[must_use]
    pub const fn is_active_lan(&self) -> bool {
        self.is_up
            && self.is_running
            && !self.is_loopback
            && !self.is_point_to_point
            && !self.is_tunnel_or_virtual
    }

    /// Best-effort transport medium classification (`Thunderbolt > Wired > Wifi > Other`).
    ///
    /// Checks live OS metadata where available (Linux `/sys/class/net/<name>` or macOS
    /// `SystemConfiguration`) and falls back to deterministic name heuristics for synthetic/mock
    /// snapshots.
    #[must_use]
    pub fn media_kind(&self) -> InterfaceMediaKind {
        #[cfg(target_os = "linux")]
        if let Some(kind) = ifaddrs::linux_sysfs_media_kind(&self.if_name) {
            return kind;
        }
        #[cfg(target_os = "macos")]
        if let Some(kind) = ifaddrs::macos_sc_media_kind(&self.if_name) {
            return kind;
        }
        classify_interface_media_by_name(&self.if_name, self.is_active_lan())
    }
}

/// Interface-name prefixes of loopback, tunnel, VPN, bridge, container and hypervisor interfaces
/// on macOS and Linux.
const VIRTUAL_OR_TUNNEL_PREFIXES: &[&str] = &[
    "lo",
    "utun",
    "awdl",
    "llw",
    "anpi",
    "ap",
    "bridge",
    "gif",
    "stf",
    "ipsec",
    "ppp",
    "feth",
    "vmenet",
    "pktap",
    "tailscale",
    "wg",
    "tun",
    "tap",
    "docker",
    "br-",
    "swbr",
    "veth",
    "virbr",
    "cni",
    "flannel",
    "kube",
    "cali",
    "cilium",
    "podman",
    "zt",
    "sit",
    "ip6tnl",
    "gre",
    "dummy",
    "vmnet",
];

/// `true` when `name` starts with a known loopback/tunnel/VPN/bridge/container interface prefix
/// (e.g. `lo0`, `utun3`, `awdl0`, `docker0`, `veth1a2b`, `tailscale0`, `wg0`).
#[must_use]
pub fn is_virtual_or_tunnel_ifname(name: &str) -> bool {
    VIRTUAL_OR_TUNNEL_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// `true` for the address ranges where the KAME stack embeds the zone in bytes `2..4`:
/// unicast link-local `fe80::/10` and interface-/link-local multicast (`ff01::/16`, `ff02::/16`
/// and their flagged `ffX1`/`ffX2` variants).
const fn is_kame_scoped(octets: &[u8; 16]) -> bool {
    let link_local_unicast = octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80;
    let scoped_multicast = octets[0] == 0xff && matches!(octets[1] & 0x0f, 0x01 | 0x02);
    link_local_unicast || scoped_multicast
}

/// The interface index KAME embedded in bytes `2..4` of a scoped IPv6 address, if any.
///
/// Returns `None` for unscoped addresses or when the embedded index is zero.
#[must_use]
pub fn kame_embedded_scope_id(octets: [u8; 16]) -> Option<u32> {
    if !is_kame_scoped(&octets) {
        return None;
    }
    let scope = u32::from(u16::from_be_bytes([octets[2], octets[3]]));
    (scope != 0).then_some(scope)
}

/// Strip the KAME embedded zone from a scoped IPv6 address so it reads as canonical `fe80::…`.
///
/// BSD-derived kernels (macOS, iOS, FreeBSD) return `fe80:4::1` from `getifaddrs` for `fe80::1`
/// on interface 4. Addresses outside the scoped ranges are returned unchanged, so this is safe
/// to apply on every platform.
#[must_use]
pub fn normalize_kame_ipv6(mut octets: [u8; 16]) -> Ipv6Addr {
    if is_kame_scoped(&octets) {
        octets[2] = 0;
        octets[3] = 0;
    }
    Ipv6Addr::from(octets)
}

/// Interfaces that only ever connect this computer to itself: containers, virtual machines and
/// Apple's peer-to-peer radio. No session to another computer runs over one.
const HOST_ONLY_PREFIXES: &[&str] = &[
    "docker", "br-", "swbr", "veth", "virbr", "cni", "flannel", "kube", "cali", "cilium", "podman",
    "vmenet", "vmnet", "feth", "dummy", "awdl", "llw", "anpi",
];

/// What a session to another computer depends on: the addresses it can be reached at, and the one
/// the OS sends from by default.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reachability {
    addresses: BTreeSet<(String, IpAddr)>,
    egress: [Option<IpAddr>; 2],
}

impl Reachability {
    fn new(interfaces: &[InterfaceAddr], egress: [Option<IpAddr>; 2]) -> Self {
        let addresses = interfaces
            .iter()
            .filter(|i| i.is_up && i.is_running && !i.is_loopback)
            .filter(|i| !HOST_ONLY_PREFIXES.iter().any(|p| i.if_name.starts_with(p)))
            .map(|i| (i.if_name.clone(), i.ip))
            .collect();
        Self { addresses, egress }
    }

    /// The current state, or `None` when the OS does not say.
    fn read() -> Option<Self> {
        let interfaces = ifaddrs::enumerate_interfaces().ok()?;
        // Connecting a datagram socket sends nothing: it asks the routing table for a source.
        // Both destinations are reserved for documentation, so they take the default route.
        let source = |bind: &str, to: &str| {
            let socket = std::net::UdpSocket::bind(bind).ok()?;
            socket.connect(to).ok()?;
            Some(socket.local_addr().ok()?.ip())
        };
        let egress = [
            source("0.0.0.0:0", "192.0.2.1:9"),
            source("[::]:0", "[2001:db8::1]:9"),
        ];
        Some(Self::new(&interfaces, egress))
    }
}

/// Lets a change through only when it alters [`Reachability`]. A container starting, or a VPN
/// adding a route, otherwise made every live session replace its sockets.
struct ReachabilityFilter {
    last: Option<Reachability>,
}

impl ReachabilityFilter {
    /// Whether `now` differs from the last state seen. An unknown state counts as different.
    fn changed(&mut self, now: Option<Reachability>) -> bool {
        let changed = now.is_none() || now != self.last;
        self.last = now;
        changed
    }
}

// --------------------------------------------------------------------------------------------- //
// Events, sinks, backends
// --------------------------------------------------------------------------------------------- //

/// What changed in the OS network topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetworkChangeKind {
    /// A link went up/down/appeared/disappeared, or an address was added/removed.
    InterfaceOrAddressChanged,
    /// The routing table (or, on macOS, a multicast membership) changed.
    RouteChanged,
}

/// A network change delivered to every subscriber and listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NetworkChangeEvent {
    pub kind: NetworkChangeKind,
    /// Coordinator-wide monotonic sequence number, starting at `1`.
    pub seq: u64,
}

/// Handle a [`NetworkMonitorBackend`] uses to deliver OS change notifications to its coordinator.
///
/// Holds only a weak reference, so a backend storing the sink never keeps its coordinator alive.
#[derive(Clone)]
pub struct NetworkEventSink {
    coordinator: Weak<NetworkCoordinator>,
}

impl NetworkEventSink {
    /// A sink with no coordinator: every emitted change is discarded.
    #[must_use]
    pub fn detached() -> Self {
        Self {
            coordinator: Weak::new(),
        }
    }

    /// `true` while the owning coordinator is still alive.
    #[must_use]
    pub fn is_attached(&self) -> bool {
        self.coordinator.strong_count() > 0
    }

    /// Deliver a change. Returns the number of subscribers and listeners that received it.
    pub fn emit_change(&self, kind: NetworkChangeKind) -> usize {
        self.coordinator
            .upgrade()
            .map_or(0, |coordinator| coordinator.dispatch(kind))
    }
}

impl fmt::Debug for NetworkEventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkEventSink")
            .field("attached", &self.is_attached())
            .finish()
    }
}

/// OS network primitives driven by [`NetworkCoordinator`].
pub trait NetworkMonitorBackend: Send + Sync + 'static {
    /// Enumerate every IPv4/IPv6 address on every interface.
    fn snapshot_interfaces(&self) -> Result<Vec<InterfaceAddr>, PlatformError>;
    /// Start delivering OS change notifications to `sink`. Called at most once per successful
    /// start.
    fn start_monitor(&self, sink: NetworkEventSink) -> Result<(), PlatformError>;
    /// Stop delivering notifications (called when the owning coordinator is dropped).
    fn stop_monitor(&self) {}
}

/// The native OS network backend for the current platform.
#[must_use]
pub fn native_network_backend() -> Arc<dyn NetworkMonitorBackend> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        Arc::new(native::NativeNetworkBackend::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Arc::new(NoopNetworkBackend)
    }
}

/// Fallback backend: interface snapshots via `getifaddrs` where available, no change monitor.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
struct NoopNetworkBackend;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl NetworkMonitorBackend for NoopNetworkBackend {
    fn snapshot_interfaces(&self) -> Result<Vec<InterfaceAddr>, PlatformError> {
        #[cfg(unix)]
        {
            ifaddrs::enumerate_interfaces()
        }
        #[cfg(not(unix))]
        {
            Err(PlatformError::Unavailable(
                "interface enumeration not supported on this OS".into(),
            ))
        }
    }

    fn start_monitor(&self, _sink: NetworkEventSink) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "network change notifications not supported on this OS".into(),
        ))
    }
}

// --------------------------------------------------------------------------------------------- //
// Subscriptions
// --------------------------------------------------------------------------------------------- //

#[derive(Default)]
struct QueueState {
    events: VecDeque<NetworkChangeEvent>,
    closed: bool,
}

#[derive(Default)]
struct SubscriptionQueue {
    state: Mutex<QueueState>,
    ready: Condvar,
}

impl SubscriptionQueue {
    /// Returns `false` when closed. Drops the oldest event when at capacity.
    fn push(&self, event: NetworkChangeEvent) -> bool {
        let mut state = lock(&self.state);
        if state.closed {
            return false;
        }
        if state.events.len() >= NETWORK_SUBSCRIPTION_CAPACITY {
            state.events.pop_front();
        }
        state.events.push_back(event);
        drop(state);
        self.ready.notify_all();
        true
    }

    fn close(&self) {
        {
            let mut state = lock(&self.state);
            state.closed = true;
            state.events.clear();
        }
        self.ready.notify_all();
    }
}

type Listener = Arc<dyn Fn(NetworkChangeEvent) + Send + Sync + 'static>;

#[derive(Default, Clone)]
struct Registry {
    next_id: u64,
    queues: BTreeMap<u64, Arc<SubscriptionQueue>>,
    listeners: BTreeMap<u64, Listener>,
}

/// A blocking, runtime-agnostic [`NetworkChangeEvent`] receiver.
///
/// Buffers at most [`NETWORK_SUBSCRIPTION_CAPACITY`] unread events (oldest dropped first).
/// Dropping it unregisters from the coordinator.
#[must_use = "dropping a NetworkSubscription immediately unsubscribes it"]
pub struct NetworkSubscription {
    id: u64,
    queue: Arc<SubscriptionQueue>,
    coordinator: Weak<NetworkCoordinator>,
}

impl NetworkSubscription {
    /// Block until the next event. Returns `None` once the coordinator has shut down.
    pub fn recv(&self) -> Option<NetworkChangeEvent> {
        let mut state = lock(&self.queue.state);
        loop {
            if let Some(event) = state.events.pop_front() {
                return Some(event);
            }
            if state.closed {
                return None;
            }
            state = self
                .queue
                .ready
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Pop the next event without blocking.
    pub fn try_recv(&self) -> Option<NetworkChangeEvent> {
        lock(&self.queue.state).events.pop_front()
    }

    /// Block for at most `timeout` waiting for the next event.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<NetworkChangeEvent> {
        let deadline = Instant::now().checked_add(timeout);
        let mut state = lock(&self.queue.state);
        loop {
            if let Some(event) = state.events.pop_front() {
                return Some(event);
            }
            if state.closed {
                return None;
            }
            let remaining = match deadline {
                Some(deadline) => deadline.saturating_duration_since(Instant::now()),
                None => timeout,
            };
            if remaining.is_zero() {
                return None;
            }
            let (next, _) = self
                .queue
                .ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            state = next;
        }
    }

    /// Number of queued, unread events.
    #[must_use]
    pub fn pending(&self) -> usize {
        lock(&self.queue.state).events.len()
    }
}

impl Drop for NetworkSubscription {
    fn drop(&mut self) {
        if let Some(coordinator) = self.coordinator.upgrade() {
            lock(&coordinator.registry).queues.remove(&self.id);
        }
        self.queue.close();
    }
}

impl fmt::Debug for NetworkSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkSubscription")
            .field("id", &self.id)
            .field("pending", &self.pending())
            .finish()
    }
}

/// RAII registration for a [`NetworkCoordinator::register_listener`] callback.
#[must_use = "dropping a NetworkListenerGuard immediately unregisters the listener"]
pub struct NetworkListenerGuard {
    id: u64,
    coordinator: Weak<NetworkCoordinator>,
}

impl Drop for NetworkListenerGuard {
    fn drop(&mut self) {
        if let Some(coordinator) = self.coordinator.upgrade() {
            let removed = lock(&coordinator.registry).listeners.remove(&self.id);
            drop(removed);
        }
    }
}

impl fmt::Debug for NetworkListenerGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkListenerGuard")
            .field("id", &self.id)
            .finish()
    }
}

// --------------------------------------------------------------------------------------------- //
// Coordinator
// --------------------------------------------------------------------------------------------- //

/// Process-wide network topology coordinator. See the [module docs](self).
pub struct NetworkCoordinator {
    backend: Arc<dyn NetworkMonitorBackend>,
    self_weak: Weak<NetworkCoordinator>,
    registry: Mutex<Registry>,
    monitor_started: Mutex<bool>,
    seq: AtomicU64,
}

impl NetworkCoordinator {
    /// The process-global coordinator backed by the native OS backend.
    ///
    /// The OS change monitor starts lazily on the first [`subscribe`](Self::subscribe) /
    /// [`register_listener`](Self::register_listener) or an explicit
    /// [`ensure_monitor_started`](Self::ensure_monitor_started).
    #[must_use]
    pub fn system() -> Arc<Self> {
        static SYSTEM: OnceLock<Arc<NetworkCoordinator>> = OnceLock::new();
        Arc::clone(SYSTEM.get_or_init(|| Self::with_backend(native_network_backend())))
    }

    /// A coordinator over an explicit backend (e.g. [`MockNetworkBackend`] for hermetic tests).
    #[must_use]
    pub fn with_backend(backend: Arc<dyn NetworkMonitorBackend>) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            backend,
            self_weak: weak.clone(),
            registry: Mutex::new(Registry::default()),
            monitor_started: Mutex::new(false),
            seq: AtomicU64::new(0),
        })
    }

    /// Start the backend's OS change monitor once. Retries on later calls if it failed.
    ///
    /// # Errors
    /// Propagates the backend's start error (e.g. no `NETLINK_ROUTE` in a restricted sandbox).
    pub fn ensure_monitor_started(&self) -> Result<(), PlatformError> {
        let mut started = lock(&self.monitor_started);
        if *started {
            return Ok(());
        }
        self.backend.start_monitor(NetworkEventSink {
            coordinator: self.self_weak.clone(),
        })?;
        *started = true;
        Ok(())
    }

    /// `true` once the OS change monitor is running.
    #[must_use]
    pub fn is_monitor_started(&self) -> bool {
        *lock(&self.monitor_started)
    }

    /// Enumerate every IPv4/IPv6 address on every interface.
    ///
    /// # Errors
    /// Propagates the backend's enumeration error (e.g. `getifaddrs` failure).
    pub fn snapshot_interfaces(&self) -> Result<Vec<InterfaceAddr>, PlatformError> {
        self.backend.snapshot_interfaces()
    }

    /// Sorted, deduplicated, non-zero interface indices of up, running, physical (non-loopback,
    /// non-point-to-point, non-tunnel/virtual) interfaces that carry an IPv6 address.
    ///
    /// Returns an empty list when the snapshot fails.
    #[must_use]
    pub fn active_lan_ipv6_scope_ids(&self) -> Vec<u32> {
        let Ok(addrs) = self.snapshot_interfaces() else {
            return Vec::new();
        };
        addrs
            .iter()
            .filter(|addr| addr.is_active_lan() && addr.ip.is_ipv6() && addr.if_index != 0)
            .map(|addr| addr.if_index)
            .collect::<BTreeSet<u32>>()
            .into_iter()
            .collect()
    }

    /// Subscribe to network changes via a blocking queue. Starts the OS monitor if needed (a
    /// start failure is tolerated: the subscription simply receives no OS events).
    pub fn subscribe(&self) -> NetworkSubscription {
        let queue = Arc::new(SubscriptionQueue::default());
        let id = {
            let mut registry = lock(&self.registry);
            let id = registry.next_id;
            registry.next_id += 1;
            registry.queues.insert(id, Arc::clone(&queue));
            id
        };
        let _ = self.ensure_monitor_started();
        NetworkSubscription {
            id,
            queue,
            coordinator: self.self_weak.clone(),
        }
    }

    /// Register an immediate callback (runs on the `plugged-in-netmon` thread; keep it short,
    /// e.g. forward into a `tokio::sync::mpsc` channel). Starts the OS monitor if needed.
    pub fn register_listener<F>(&self, listener: F) -> NetworkListenerGuard
    where
        F: Fn(NetworkChangeEvent) + Send + Sync + 'static,
    {
        let id = {
            let mut registry = lock(&self.registry);
            let id = registry.next_id;
            registry.next_id += 1;
            registry.listeners.insert(id, Arc::new(listener));
            id
        };
        let _ = self.ensure_monitor_started();
        NetworkListenerGuard {
            id,
            coordinator: self.self_weak.clone(),
        }
    }

    /// Number of live subscriptions plus listeners.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        let registry = lock(&self.registry);
        registry.queues.len() + registry.listeners.len()
    }

    /// Deliver a change to every subscriber and listener; returns how many received it.
    fn dispatch(&self, kind: NetworkChangeKind) -> usize {
        let event = NetworkChangeEvent {
            kind,
            seq: self.seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1),
        };
        let snapshot = lock(&self.registry).clone();
        let mut delivered = 0;
        for queue in snapshot.queues.values() {
            if queue.push(event) {
                delivered += 1;
            }
        }
        for listener in snapshot.listeners.values() {
            // Never propagate a listener panic into the OS monitor thread.
            let _ = catch_unwind(AssertUnwindSafe(|| listener(event)));
            delivered += 1;
        }
        delivered
    }
}

impl Drop for NetworkCoordinator {
    fn drop(&mut self) {
        if *lock(&self.monitor_started) {
            self.backend.stop_monitor();
        }
        let registry = std::mem::take(&mut *lock(&self.registry));
        for queue in registry.queues.values() {
            queue.close();
        }
    }
}

impl fmt::Debug for NetworkCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkCoordinator")
            .field("subscribers", &self.subscriber_count())
            .field("monitor_started", &self.is_monitor_started())
            .field("seq", &self.seq.load(Ordering::Acquire))
            .finish()
    }
}

// --------------------------------------------------------------------------------------------- //
// Mock backend (always available for downstream hermetic tests)
// --------------------------------------------------------------------------------------------- //

#[derive(Default)]
struct MockInner {
    interfaces: Mutex<Vec<InterfaceAddr>>,
    sink: Mutex<Option<NetworkEventSink>>,
    started: AtomicBool,
    stopped: AtomicBool,
    fail_monitor_start: AtomicBool,
}

/// Deterministic in-memory [`NetworkMonitorBackend`] for hermetic tests.
#[derive(Default)]
pub struct MockNetworkBackend {
    inner: MockInner,
}

impl MockNetworkBackend {
    /// A fresh mock, ready to pass to [`NetworkCoordinator::with_backend`].
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Replace the interface list returned by `snapshot_interfaces`.
    pub fn set_interfaces(&self, addrs: Vec<InterfaceAddr>) {
        *lock(&self.inner.interfaces) = addrs;
    }

    /// Simulate an OS change notification. Returns how many subscribers were notified (`0` when
    /// no monitor is attached).
    pub fn emit_change(&self, kind: NetworkChangeKind) -> usize {
        let sink = lock(&self.inner.sink).clone();
        sink.map_or(0, |sink| sink.emit_change(kind))
    }

    /// Make monitor starts fail (simulates a sandbox without route sockets).
    pub fn set_fail_monitor_start(&self, fail: bool) {
        self.inner.fail_monitor_start.store(fail, Ordering::Release);
    }

    /// `true` once a coordinator successfully started the monitor.
    #[must_use]
    pub fn monitor_started(&self) -> bool {
        self.inner.started.load(Ordering::Acquire)
    }

    /// `true` once a coordinator stopped the monitor.
    #[must_use]
    pub fn monitor_stopped(&self) -> bool {
        self.inner.stopped.load(Ordering::Acquire)
    }
}

impl NetworkMonitorBackend for MockNetworkBackend {
    fn snapshot_interfaces(&self) -> Result<Vec<InterfaceAddr>, PlatformError> {
        Ok(lock(&self.inner.interfaces).clone())
    }

    fn start_monitor(&self, sink: NetworkEventSink) -> Result<(), PlatformError> {
        if self.inner.fail_monitor_start.load(Ordering::Acquire) {
            return Err(PlatformError::Unavailable("mock monitor failure".into()));
        }
        *lock(&self.inner.sink) = Some(sink);
        self.inner.started.store(true, Ordering::Release);
        Ok(())
    }

    fn stop_monitor(&self) {
        if lock(&self.inner.sink).take().is_some() {
            self.inner.stopped.store(true, Ordering::Release);
        }
    }
}

impl fmt::Debug for MockNetworkBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockNetworkBackend")
            .field("interfaces", &lock(&self.inner.interfaces).len())
            .field("monitor_started", &self.monitor_started())
            .field("monitor_stopped", &self.monitor_stopped())
            .finish()
    }
}

// --------------------------------------------------------------------------------------------- //
// Pure OS message parsers (byte-level, testable on every platform)
// --------------------------------------------------------------------------------------------- //

/// Which change kinds a batch of OS messages contained (coalesced per socket read burst).
#[cfg(any(target_os = "macos", target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ChangeBatch {
    interface: bool,
    route: bool,
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
impl ChangeBatch {
    const ALL: Self = Self {
        interface: true,
        route: true,
    };

    fn add(&mut self, kind: Option<NetworkChangeKind>) {
        match kind {
            Some(NetworkChangeKind::InterfaceOrAddressChanged) => self.interface = true,
            Some(NetworkChangeKind::RouteChanged) => self.route = true,
            None => {}
        }
    }

    fn merge(&mut self, other: Self) {
        self.interface |= other.interface;
        self.route |= other.route;
    }

    const fn is_empty(self) -> bool {
        !self.interface && !self.route
    }

    fn kinds(self) -> impl Iterator<Item = NetworkChangeKind> {
        [
            self.interface
                .then_some(NetworkChangeKind::InterfaceOrAddressChanged),
            self.route.then_some(NetworkChangeKind::RouteChanged),
        ]
        .into_iter()
        .flatten()
    }
}

/// XNU `<net/route.h>` routing-socket message types and flags.
#[cfg(any(target_os = "macos", test))]
mod route_msg {
    pub(super) const RTM_ADD: u8 = 0x1;
    pub(super) const RTM_DELETE: u8 = 0x2;
    pub(super) const RTM_CHANGE: u8 = 0x3;
    pub(super) const RTM_NEWADDR: u8 = 0xc;
    pub(super) const RTM_DELADDR: u8 = 0xd;
    pub(super) const RTM_IFINFO: u8 = 0xe;
    pub(super) const RTM_NEWMADDR: u8 = 0xf;
    pub(super) const RTM_DELMADDR: u8 = 0x10;
    /// FreeBSD value; XNU leaves `0x11` unassigned, so this never misfires on macOS.
    pub(super) const RTM_IFANNOUNCE: u8 = 0x11;
    pub(super) const RTM_IFINFO2: u8 = 0x12;
    pub(super) const RTM_NEWMADDR2: u8 = 0x13;
    /// Link-layer (ARP/NDP neighbour cache) route; churns constantly, carries no topology change.
    pub(super) const RTF_LLINFO: i32 = 0x400;
    /// `rtm_msglen: u16, rtm_version: u8, rtm_type: u8, rtm_index: u16, (pad), rtm_flags: i32`.
    pub(super) const TYPE_OFFSET: usize = 3;
    pub(super) const FLAGS_OFFSET: usize = 8;
    pub(super) const MIN_HEADER: usize = 4;
}

/// Classify one macOS routing-socket message by `rtm_type`/`rtm_flags`.
#[cfg(any(target_os = "macos", test))]
fn classify_route_msg(rtm_type: u8, rtm_flags: Option<i32>) -> Option<NetworkChangeKind> {
    use route_msg::*;
    match rtm_type {
        RTM_NEWADDR | RTM_DELADDR | RTM_IFINFO | RTM_IFINFO2 | RTM_IFANNOUNCE => {
            Some(NetworkChangeKind::InterfaceOrAddressChanged)
        }
        RTM_ADD | RTM_DELETE | RTM_CHANGE
            if rtm_flags.is_some_and(|flags| flags & RTF_LLINFO != 0) =>
        {
            None
        }
        RTM_ADD | RTM_DELETE | RTM_CHANGE | RTM_NEWMADDR | RTM_DELMADDR | RTM_NEWMADDR2 => {
            Some(NetworkChangeKind::RouteChanged)
        }
        _ => None,
    }
}

/// Parse every `rt_msghdr`-framed message in one routing-socket read.
#[cfg(any(target_os = "macos", test))]
fn parse_route_messages(buf: &[u8]) -> ChangeBatch {
    use route_msg::{FLAGS_OFFSET, MIN_HEADER, TYPE_OFFSET};
    let mut batch = ChangeBatch::default();
    let mut offset = 0usize;
    while let Some(header) = buf.get(offset..offset + MIN_HEADER) {
        let msg_len = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let Some(msg) = buf.get(offset..offset + msg_len) else {
            break; // truncated read: the header still names the message type
        };
        if msg_len < MIN_HEADER {
            break;
        }
        let flags = msg
            .get(FLAGS_OFFSET..FLAGS_OFFSET + 4)
            .map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]));
        batch.add(classify_route_msg(msg[TYPE_OFFSET], flags));
        offset += msg_len;
    }
    if offset == 0
        && let Some(&rtm_type) = buf.get(route_msg::TYPE_OFFSET)
    {
        // A single message larger than the read buffer: classify from its header alone.
        batch.add(classify_route_msg(rtm_type, None));
    }
    batch
}

/// Linux `<linux/netlink.h>` / `<linux/rtnetlink.h>` message types.
#[cfg(any(target_os = "linux", test))]
mod nl_msg {
    pub(super) const NLMSG_OVERRUN: u16 = 4;
    pub(super) const RTM_NEWLINK: u16 = 16;
    pub(super) const RTM_DELLINK: u16 = 17;
    pub(super) const RTM_NEWADDR: u16 = 20;
    pub(super) const RTM_DELADDR: u16 = 21;
    pub(super) const RTM_NEWROUTE: u16 = 24;
    pub(super) const RTM_DELROUTE: u16 = 25;
    /// `nlmsg_len: u32, nlmsg_type: u16, nlmsg_flags: u16, nlmsg_seq: u32, nlmsg_pid: u32`.
    pub(super) const HEADER_LEN: usize = 16;
    pub(super) const ALIGN: usize = 4;
}

/// Classify one Linux rtnetlink message by `nlmsg_type`.
#[cfg(any(target_os = "linux", test))]
fn classify_netlink_msg(nlmsg_type: u16) -> Option<NetworkChangeKind> {
    use nl_msg::*;
    match nlmsg_type {
        RTM_NEWLINK | RTM_DELLINK | RTM_NEWADDR | RTM_DELADDR => {
            Some(NetworkChangeKind::InterfaceOrAddressChanged)
        }
        RTM_NEWROUTE | RTM_DELROUTE => Some(NetworkChangeKind::RouteChanged),
        _ => None,
    }
}

/// Parse every `nlmsghdr`-framed message in one netlink datagram.
#[cfg(any(target_os = "linux", test))]
fn parse_netlink_messages(buf: &[u8]) -> ChangeBatch {
    use nl_msg::{ALIGN, HEADER_LEN, NLMSG_OVERRUN};
    let mut batch = ChangeBatch::default();
    let mut offset = 0usize;
    while let Some(header) = buf.get(offset..offset + HEADER_LEN) {
        let msg_len = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let msg_type = u16::from_ne_bytes([header[4], header[5]]);
        if msg_len < HEADER_LEN {
            break;
        }
        if msg_type == NLMSG_OVERRUN {
            batch.merge(ChangeBatch::ALL);
        } else {
            batch.add(classify_netlink_msg(msg_type));
        }
        let Some(next) = msg_len
            .checked_add(ALIGN - 1)
            .map(|len| len & !(ALIGN - 1))
            .and_then(|len| offset.checked_add(len))
        else {
            break;
        };
        offset = next;
    }
    batch
}

// --------------------------------------------------------------------------------------------- //
// POSIX `getifaddrs` enumeration
// --------------------------------------------------------------------------------------------- //

#[cfg(unix)]
mod ifaddrs {
    use std::collections::BTreeMap;
    use std::ffi::CStr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;

    use super::{InterfaceAddr, is_virtual_or_tunnel_ifname};
    use crate::traits::PlatformError;

    /// Owns a `getifaddrs` list; `freeifaddrs` always runs on drop.
    struct IfAddrsList(*mut libc::ifaddrs);

    impl Drop for IfAddrsList {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is the non-null head returned by a successful `getifaddrs` and
                // is freed exactly once here; no borrow of the list outlives this guard.
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }

    /// Strip KAME embedded zones on BSD-derived kernels; Linux never embeds them.
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    fn platform_ipv6(octets: [u8; 16]) -> (Ipv6Addr, Option<u32>) {
        (
            super::normalize_kame_ipv6(octets),
            super::kame_embedded_scope_id(octets),
        )
    }

    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
    fn platform_ipv6(octets: [u8; 16]) -> (Ipv6Addr, Option<u32>) {
        (Ipv6Addr::from(octets), None)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn linux_sysfs_is_virtual_netdev(if_name: &str) -> bool {
        // Keep physical link aggregates (`bond*`, `team*`) eligible even though sysfs places them
        // under `/devices/virtual/net/`.
        if if_name.starts_with("bond") || if_name.starts_with("team") {
            return false;
        }
        let path = format!("/sys/class/net/{if_name}");
        std::fs::read_link(path)
            .is_ok_and(|target| target.to_string_lossy().contains("/devices/virtual/net/"))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn linux_sysfs_media_kind(if_name: &str) -> Option<super::InterfaceMediaKind> {
        let sys_dir = format!("/sys/class/net/{if_name}");
        if !std::path::Path::new(&sys_dir).exists() {
            return None;
        }
        if let Ok(target) = std::fs::read_link(&sys_dir) {
            let s = target.to_string_lossy();
            if s.contains("thunderbolt") {
                return Some(super::InterfaceMediaKind::Thunderbolt);
            }
        }
        if let Ok(uevent) = std::fs::read_to_string(format!("{sys_dir}/uevent"))
            && uevent.lines().any(|line| line == "DEVTYPE=wlan")
        {
            return Some(super::InterfaceMediaKind::Wifi);
        }
        if std::path::Path::new(&format!("{sys_dir}/wireless")).exists() {
            return Some(super::InterfaceMediaKind::Wifi);
        }
        Some(super::InterfaceMediaKind::Wired)
    }

    #[cfg(target_os = "macos")]
    fn macos_sc_interface_info(if_name: &str) -> Option<(String, String)> {
        use std::ffi::c_void;

        type CFArrayRef = *const c_void;
        type CFStringRef = *const c_void;
        type SCNetworkInterfaceRef = *const c_void;
        const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

        #[link(name = "SystemConfiguration", kind = "framework")]
        unsafe extern "C" {
            fn SCNetworkInterfaceCopyAll() -> CFArrayRef;
            fn SCNetworkInterfaceGetBSDName(interface: SCNetworkInterfaceRef) -> CFStringRef;
            fn SCNetworkInterfaceGetInterfaceType(interface: SCNetworkInterfaceRef) -> CFStringRef;
            fn SCNetworkInterfaceGetLocalizedDisplayName(
                interface: SCNetworkInterfaceRef,
            ) -> CFStringRef;
        }
        #[link(name = "CoreFoundation", kind = "framework")]
        unsafe extern "C" {
            fn CFArrayGetCount(array: CFArrayRef) -> isize;
            fn CFArrayGetValueAtIndex(array: CFArrayRef, idx: isize) -> *const c_void;
            fn CFStringGetCString(
                string: CFStringRef,
                buffer: *mut libc::c_char,
                buffer_size: isize,
                encoding: u32,
            ) -> u8;
            fn CFRelease(cf: *const c_void);
        }

        fn cf_to_string(cf: CFStringRef) -> Option<String> {
            if cf.is_null() {
                return None;
            }
            let mut buf = [0u8; 256];
            // SAFETY: `cf` is a non-null `CFStringRef` and `buf` holds 256 bytes.
            let ok = unsafe {
                CFStringGetCString(
                    cf,
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len() as isize,
                    K_CF_STRING_ENCODING_UTF8,
                )
            };
            if ok == 0 {
                return None;
            }
            // SAFETY: `CFStringGetCString` NUL-terminates `buf` on success.
            let cstr = unsafe { CStr::from_ptr(buf.as_ptr().cast::<libc::c_char>()) };
            Some(cstr.to_string_lossy().into_owned())
        }

        // SAFETY: `SCNetworkInterfaceCopyAll` returns a retained `CFArrayRef` released before return.
        let list = unsafe { SCNetworkInterfaceCopyAll() };
        if list.is_null() {
            return None;
        }
        let mut found = None;
        // SAFETY: `list` is non-null and owned for the duration of the loop.
        unsafe {
            let count = CFArrayGetCount(list);
            for i in 0..count {
                let iface = CFArrayGetValueAtIndex(list, i);
                if iface.is_null() {
                    continue;
                }
                let Some(bsd) = cf_to_string(SCNetworkInterfaceGetBSDName(iface)) else {
                    continue;
                };
                if bsd == if_name {
                    let iface_type =
                        cf_to_string(SCNetworkInterfaceGetInterfaceType(iface)).unwrap_or_default();
                    let display = cf_to_string(SCNetworkInterfaceGetLocalizedDisplayName(iface))
                        .unwrap_or_default();
                    found = Some((iface_type, display));
                    break;
                }
            }
            CFRelease(list);
        }
        found
    }

    #[cfg(target_os = "macos")]
    pub(super) fn macos_is_thunderbolt_bridge(if_name: &str) -> bool {
        if !if_name.starts_with("bridge") {
            return false;
        }
        macos_sc_interface_info(if_name).is_some_and(|(_, display)| {
            super::is_thunderbolt_bridge_display_name(if_name, &display)
        })
    }

    #[cfg(target_os = "macos")]
    pub(super) fn macos_sc_media_kind(if_name: &str) -> Option<super::InterfaceMediaKind> {
        let (iface_type, display) = macos_sc_interface_info(if_name)?;
        if super::is_thunderbolt_bridge_display_name(if_name, &display)
            || display.to_ascii_lowercase().contains("thunderbolt")
        {
            return Some(super::InterfaceMediaKind::Thunderbolt);
        }
        if iface_type == "IEEE80211" {
            return Some(super::InterfaceMediaKind::Wifi);
        }
        if iface_type == "Ethernet" {
            return Some(super::InterfaceMediaKind::Wired);
        }
        None
    }

    fn flag(flags: libc::c_uint, bit: libc::c_int) -> bool {
        flags & (bit as libc::c_uint) != 0
    }

    pub(super) fn enumerate_interfaces() -> Result<Vec<InterfaceAddr>, PlatformError> {
        let mut head: *mut libc::ifaddrs = ptr::null_mut();
        // SAFETY: `head` is a valid out-pointer; on success the kernel/libc stores a list head
        // that we hand to `IfAddrsList`, which frees it exactly once.
        if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        let list = IfAddrsList(head);

        let mut index_cache: BTreeMap<String, u32> = BTreeMap::new();
        let mut out = Vec::new();
        let mut cursor = list.0;
        while !cursor.is_null() {
            // SAFETY: `cursor` is non-null and points at a node of the list owned by `list`,
            // which stays alive (not freed) for the whole loop.
            let ifa = unsafe { &*cursor };
            cursor = ifa.ifa_next;
            if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
                continue;
            }
            // SAFETY: `ifa_addr` is non-null and points at a `sockaddr` whose family field is
            // always initialised; reading it unaligned avoids any alignment assumption.
            let family = libc::c_int::from(unsafe {
                ptr::read_unaligned(&raw const (*ifa.ifa_addr).sa_family)
            });
            let (ip, embedded_scope) = match family {
                libc::AF_INET => {
                    // SAFETY: `sa_family == AF_INET` guarantees the kernel stored a full
                    // `sockaddr_in` at `ifa_addr`; read unaligned into an owned copy.
                    let sin =
                        unsafe { ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                    let v4 = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    (IpAddr::V4(v4), None)
                }
                libc::AF_INET6 => {
                    // SAFETY: `sa_family == AF_INET6` guarantees the kernel stored a full
                    // `sockaddr_in6` at `ifa_addr`; read unaligned into an owned copy.
                    let sin6 =
                        unsafe { ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                    let (v6, scope) = platform_ipv6(sin6.sin6_addr.s6_addr);
                    let scope =
                        scope.or_else(|| (sin6.sin6_scope_id != 0).then_some(sin6.sin6_scope_id));
                    (IpAddr::V6(v6), scope)
                }
                _ => continue,
            };

            // SAFETY: `ifa_name` is non-null and NUL-terminated, valid while `list` is alive.
            let name_c = unsafe { CStr::from_ptr(ifa.ifa_name) };
            let if_name = name_c.to_string_lossy().into_owned();
            let if_index = match index_cache.get(&if_name) {
                Some(&index) => index,
                None => {
                    // SAFETY: `name_c` is a valid NUL-terminated C string for the call.
                    let index = unsafe { libc::if_nametoindex(name_c.as_ptr()) };
                    index_cache.insert(if_name.clone(), index);
                    index
                }
            };
            let if_index = if if_index == 0 {
                embedded_scope.unwrap_or(0)
            } else {
                if_index
            };

            let flags = ifa.ifa_flags;
            let is_loopback = flag(flags, libc::IFF_LOOPBACK);
            let is_point_to_point = flag(flags, libc::IFF_POINTOPOINT);
            #[cfg(target_os = "macos")]
            let is_tb_bridge = macos_is_thunderbolt_bridge(&if_name);
            #[cfg(not(target_os = "macos"))]
            let is_tb_bridge = false;
            #[cfg(target_os = "linux")]
            let is_sysfs_virtual = linux_sysfs_is_virtual_netdev(&if_name);
            #[cfg(not(target_os = "linux"))]
            let is_sysfs_virtual = false;
            out.push(InterfaceAddr {
                is_tunnel_or_virtual: is_loopback
                    || is_point_to_point
                    || (!is_tb_bridge
                        && (is_virtual_or_tunnel_ifname(&if_name) || is_sysfs_virtual)),
                if_name,
                if_index,
                ip,
                is_up: flag(flags, libc::IFF_UP),
                is_running: flag(flags, libc::IFF_RUNNING),
                is_loopback,
                is_point_to_point,
            });
        }
        drop(list);
        Ok(out)
    }
}

// --------------------------------------------------------------------------------------------- //
// Native route/interface monitor (macOS PF_ROUTE, Linux NETLINK_ROUTE)
// --------------------------------------------------------------------------------------------- //

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod native {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::Mutex;
    use std::thread::JoinHandle;

    use super::{
        ChangeBatch, InterfaceAddr, NetworkEventSink, NetworkMonitorBackend, Reachability,
        ReachabilityFilter, lock,
    };
    use crate::traits::PlatformError;

    const READ_BUFFER_BYTES: usize = 32 * 1024;

    struct MonitorWorker {
        wake_write: OwnedFd,
        handle: JoinHandle<()>,
    }

    /// `getifaddrs` snapshots plus a `PF_ROUTE` (macOS) / `NETLINK_ROUTE` (Linux) change monitor
    /// on a dedicated `plugged-in-netmon` thread, stopped via a self-pipe.
    pub(super) struct NativeNetworkBackend {
        worker: Mutex<Option<MonitorWorker>>,
    }

    impl NativeNetworkBackend {
        pub(super) const fn new() -> Self {
            Self {
                worker: Mutex::new(None),
            }
        }

        #[cfg(test)]
        pub(super) fn is_running(&self) -> bool {
            lock(&self.worker).is_some()
        }
    }

    fn last_error() -> PlatformError {
        PlatformError::Io(io::Error::last_os_error())
    }

    /// Wrap a freshly created descriptor, mapping `-1` to the current `errno`.
    fn owned_fd(fd: RawFd) -> Result<OwnedFd, PlatformError> {
        if fd < 0 {
            return Err(last_error());
        }
        // SAFETY: `fd` is a newly created, open descriptor that nothing else owns or closes.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Set `FD_CLOEXEC` and `O_NONBLOCK` on an owned descriptor.
    fn set_cloexec_nonblock(fd: &OwnedFd) -> Result<(), PlatformError> {
        let raw = fd.as_raw_fd();
        // SAFETY: `raw` is a valid open descriptor borrowed from `fd` for the duration of these
        // `fcntl` calls, which only read and update its descriptor/status flags.
        let ok = unsafe {
            let fd_flags = libc::fcntl(raw, libc::F_GETFD);
            let fl_flags = libc::fcntl(raw, libc::F_GETFL);
            fd_flags >= 0
                && fl_flags >= 0
                && libc::fcntl(raw, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) >= 0
                && libc::fcntl(raw, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) >= 0
        };
        if ok { Ok(()) } else { Err(last_error()) }
    }

    /// A close-on-exec, non-blocking self-pipe: `(read, write)`.
    fn wake_pipe() -> Result<(OwnedFd, OwnedFd), PlatformError> {
        let mut fds: [libc::c_int; 2] = [-1, -1];
        // SAFETY: `fds` is a valid two-element out-array for `pipe`.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(last_error());
        }
        let read = owned_fd(fds[0])?;
        let write = owned_fd(fds[1])?;
        set_cloexec_nonblock(&read)?;
        set_cloexec_nonblock(&write)?;
        Ok((read, write))
    }

    #[cfg(target_os = "macos")]
    fn open_change_socket() -> Result<OwnedFd, PlatformError> {
        // SAFETY: plain `socket(2)` call with constant arguments; the result is checked.
        let fd = owned_fd(unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) })?;
        set_cloexec_nonblock(&fd)?;
        Ok(fd)
    }

    #[cfg(target_os = "linux")]
    fn open_change_socket() -> Result<OwnedFd, PlatformError> {
        // SAFETY: plain `socket(2)` call with constant arguments; the result is checked.
        let fd = owned_fd(unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        })?;
        let groups = libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_ROUTE;
        // SAFETY: `sockaddr_nl` is plain-old-data for which all-zero bytes are a valid value.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0;
        addr.nl_groups = groups as u32;
        // SAFETY: `addr` is a fully initialised `sockaddr_nl` that outlives the call, and the
        // length passed matches its size exactly.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(last_error());
        }
        Ok(fd)
    }

    #[cfg(target_os = "macos")]
    fn parse_messages(buf: &[u8]) -> ChangeBatch {
        super::parse_route_messages(buf)
    }

    #[cfg(target_os = "linux")]
    fn parse_messages(buf: &[u8]) -> ChangeBatch {
        super::parse_netlink_messages(buf)
    }

    /// Drain every queued message without blocking. Returns `(batch, fatal)`.
    fn drain(fd: &OwnedFd, buf: &mut [u8]) -> (ChangeBatch, bool) {
        let mut batch = ChangeBatch::default();
        loop {
            // SAFETY: `buf` is a valid writable region of `buf.len()` bytes and `fd` is open for
            // the duration of the call.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if let Ok(len) = usize::try_from(n) {
                if len == 0 {
                    return (batch, false);
                }
                batch.merge(parse_messages(&buf[..len.min(buf.len())]));
                continue;
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock => return (batch, false),
                io::ErrorKind::Interrupted => {}
                // The kernel dropped messages: the topology is unknown, report everything.
                _ if err.raw_os_error() == Some(libc::ENOBUFS) => batch.merge(ChangeBatch::ALL),
                _ => return (batch, true),
            }
        }
    }

    /// Emit `batch` only when it contains at least one classified change and `Reachability`
    /// actually changed. Skipping `read_reachability` on empty batches prevents macOS `PF_ROUTE`
    /// self-amplification loops where an IPv6 egress probe on an IPv4-only host emits `RTM_MISS`.
    pub(super) fn dispatch_batch(
        batch: ChangeBatch,
        filter: &mut ReachabilityFilter,
        read_reachability: impl FnOnce() -> Option<Reachability>,
        sink: &NetworkEventSink,
    ) {
        if batch.is_empty() {
            return;
        }
        if filter.changed(read_reachability()) {
            for kind in batch.kinds() {
                sink.emit_change(kind);
            }
        }
    }

    fn monitor_loop(
        change_fd: OwnedFd,
        wake_read: OwnedFd,
        sink: NetworkEventSink,
        mut filter: ReachabilityFilter,
    ) {
        let mut buf = vec![0u8; READ_BUFFER_BYTES];
        loop {
            let mut fds = [
                libc::pollfd {
                    fd: change_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wake_read.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `fds` is a valid array of two initialised `pollfd`s whose descriptors stay
            // open (owned by this thread) for the duration of the call.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return;
            }
            if fds[1].revents != 0 {
                return; // stop requested (or the write end closed)
            }
            if fds[0].revents & libc::POLLNVAL != 0 {
                return;
            }
            if fds[0].revents == 0 {
                continue;
            }
            let (batch, fatal) = drain(&change_fd, &mut buf);
            dispatch_batch(batch, &mut filter, Reachability::read, &sink);
            if fatal || !sink.is_attached() {
                return;
            }
        }
    }

    impl NetworkMonitorBackend for NativeNetworkBackend {
        fn snapshot_interfaces(&self) -> Result<Vec<InterfaceAddr>, PlatformError> {
            super::ifaddrs::enumerate_interfaces()
        }

        fn start_monitor(&self, sink: NetworkEventSink) -> Result<(), PlatformError> {
            let mut worker = lock(&self.worker);
            if worker.is_some() {
                return Ok(());
            }
            let change_fd = open_change_socket()?;
            let (wake_read, wake_write) = wake_pipe()?;
            // Read once the socket listens, so no change falls between the two.
            let filter = ReachabilityFilter {
                last: Reachability::read(),
            };
            let handle = std::thread::Builder::new()
                .name("plugged-in-netmon".into())
                .spawn(move || monitor_loop(change_fd, wake_read, sink, filter))
                .map_err(PlatformError::Io)?;
            *worker = Some(MonitorWorker { wake_write, handle });
            Ok(())
        }

        fn stop_monitor(&self) {
            let Some(worker) = lock(&self.worker).take() else {
                return;
            };
            let byte = 1u8;
            // SAFETY: `wake_write` is an open pipe write end and `byte` is a valid 1-byte buffer.
            // A full pipe (EAGAIN) still leaves the reader readable, so the result is ignored.
            let _ = unsafe {
                libc::write(
                    worker.wake_write.as_raw_fd(),
                    (&raw const byte).cast::<libc::c_void>(),
                    1,
                )
            };
            if worker.handle.thread().id() == std::thread::current().id() {
                // The last coordinator reference dropped inside a listener on the monitor thread
                // itself: joining would deadlock. The wake byte ends the loop after this returns.
                drop(worker.handle);
            } else {
                let _ = worker.handle.join();
            }
            drop(worker.wake_write);
        }
    }

    impl Drop for NativeNetworkBackend {
        fn drop(&mut self) {
            self.stop_monitor();
        }
    }
}

// --------------------------------------------------------------------------------------------- //
// Tests
// --------------------------------------------------------------------------------------------- //

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    fn mock_coordinator() -> (Arc<MockNetworkBackend>, Arc<NetworkCoordinator>) {
        let mock = MockNetworkBackend::new();
        let coordinator = NetworkCoordinator::with_backend(mock.clone());
        (mock, coordinator)
    }

    fn addr(name: &str, index: u32, ip: IpAddr) -> InterfaceAddr {
        InterfaceAddr {
            if_name: name.into(),
            if_index: index,
            ip,
            is_up: true,
            is_running: true,
            is_loopback: false,
            is_point_to_point: false,
            is_tunnel_or_virtual: is_virtual_or_tunnel_ifname(name),
        }
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse().unwrap())
    }

    #[test]
    fn only_a_change_a_session_depends_on_gets_through() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let wifi = addr("wlp2s0", 3, ip("192.168.0.20"));
        let overlay = addr("tailscale0", 4, ip("100.77.124.101"));
        let at = |more: &[InterfaceAddr], egress: &str| {
            let mut all = vec![wifi.clone(), overlay.clone()];
            all.extend_from_slice(more);
            Some(Reachability::new(&all, [Some(ip(egress)), None]))
        };
        let mut filter = ReachabilityFilter {
            last: at(&[], "192.168.0.20"),
        };
        let container = [
            addr("vetha6ac0dd", 190, v6("fe80::1")),
            addr("docker0", 9, ip("172.17.0.1")),
        ];
        assert!(!filter.changed(at(&container, "192.168.0.20")), "container");
        assert!(!filter.changed(at(&[], "192.168.0.20")), "a VPN route");
        let cable = [addr("enp1s0", 2, ip("192.168.0.30"))];
        assert!(filter.changed(at(&cable, "192.168.0.20")), "a cable");
        assert!(filter.changed(at(&cable, "192.168.0.30")), "default route");
        assert!(!filter.changed(at(&cable, "192.168.0.30")));
        assert!(filter.changed(None), "unknown");
        let mut down = wifi.clone();
        down.is_running = false;
        let gone = Reachability::new(&[down], [None, None]);
        assert!(gone.addresses.is_empty() && filter.changed(Some(gone)));
    }

    // ---- Pure helpers ----------------------------------------------------------------------

    #[test]
    fn normalize_kame_strips_embedded_scope_only_for_scoped_ranges() {
        let embedded: Ipv6Addr = "fe80:4::1c2d:3e4f:5a6b:7c8d".parse().unwrap();
        assert_eq!(
            normalize_kame_ipv6(embedded.octets()),
            "fe80::1c2d:3e4f:5a6b:7c8d".parse::<Ipv6Addr>().unwrap()
        );
        // Upper end of fe80::/10.
        let febf: Ipv6Addr = "febf:12::1".parse().unwrap();
        assert_eq!(
            normalize_kame_ipv6(febf.octets()),
            "febf::1".parse::<Ipv6Addr>().unwrap()
        );
        for (input, expected) in [
            ("ff02:7::fb", "ff02::fb"),
            ("ff01:7::1", "ff01::1"),
            ("ff12:7::1", "ff12::1"),
        ] {
            let ip: Ipv6Addr = input.parse().unwrap();
            assert_eq!(
                normalize_kame_ipv6(ip.octets()),
                expected.parse::<Ipv6Addr>().unwrap()
            );
        }
        // Unscoped ranges keep bytes 2..4.
        for keep in [
            "2001:db8:4::1",
            "fec0:4::1",
            "fd00:4::1",
            "ff05:4::1",
            "ff0e:4::1",
            "::1",
        ] {
            let ip: Ipv6Addr = keep.parse().unwrap();
            assert_eq!(
                normalize_kame_ipv6(ip.octets()),
                ip,
                "{keep} must be unchanged"
            );
        }
        // Already-clean link-local is a no-op.
        let clean: Ipv6Addr = "fe80::1".parse().unwrap();
        assert_eq!(normalize_kame_ipv6(clean.octets()), clean);
    }

    #[test]
    fn kame_embedded_scope_id_extraction() {
        let ip: Ipv6Addr = "fe80:4::1".parse().unwrap();
        assert_eq!(kame_embedded_scope_id(ip.octets()), Some(4));
        let ip: Ipv6Addr = "fe80:1ff::1".parse().unwrap();
        assert_eq!(kame_embedded_scope_id(ip.octets()), Some(0x1ff));
        let ip: Ipv6Addr = "ff02:9::fb".parse().unwrap();
        assert_eq!(kame_embedded_scope_id(ip.octets()), Some(9));
        let ip: Ipv6Addr = "fe80::1".parse().unwrap();
        assert_eq!(kame_embedded_scope_id(ip.octets()), None);
        let ip: Ipv6Addr = "2001:db8:4::1".parse().unwrap();
        assert_eq!(kame_embedded_scope_id(ip.octets()), None);
    }

    #[test]
    fn virtual_and_tunnel_ifnames_are_classified() {
        for name in [
            "lo",
            "lo0",
            "utun0",
            "utun7",
            "awdl0",
            "llw0",
            "anpi0",
            "ap1",
            "bridge0",
            "bridge100",
            "gif0",
            "stf0",
            "ipsec0",
            "ppp0",
            "feth0",
            "vmenet0",
            "pktap0",
            "tailscale0",
            "wg0",
            "tun0",
            "tap0",
            "docker0",
            "br-1a2b3c",
            "veth12ab",
            "virbr0",
            "cni0",
            "flannel.1",
            "kube-ipvs0",
            "cali123",
            "cilium_host",
            "podman0",
            "zt5u4abc",
            "sit0",
            "ip6tnl0",
            "gre0",
            "gretap0",
            "dummy0",
            "vmnet8",
        ] {
            assert!(
                is_virtual_or_tunnel_ifname(name),
                "{name} should be virtual"
            );
        }
        for name in [
            "en0",
            "en1",
            "en10",
            "eth0",
            "eth1",
            "wlan0",
            "wlp3s0",
            "enp0s31f6",
            "eno1",
            "ens33",
            "bond0",
            "",
        ] {
            assert!(
                !is_virtual_or_tunnel_ifname(name),
                "{name} should be physical"
            );
        }
    }

    #[test]
    fn interface_addr_active_lan_predicate() {
        let mut a = addr("en0", 4, v6("fe80::1"));
        assert!(a.is_active_lan());
        a.is_running = false;
        assert!(!a.is_active_lan());
        let mut b = addr("en0", 4, v6("fe80::1"));
        b.is_point_to_point = true;
        assert!(!b.is_active_lan());
        assert!(!addr("utun3", 9, v6("fe80::1")).is_active_lan());
        assert!(is_virtual_or_tunnel_ifname("swbr0"));
        assert!(!addr("swbr0", 47, IpAddr::V4(Ipv4Addr::new(172, 30, 240, 1))).is_active_lan());
    }

    #[test]
    fn thunderbolt_bridge_display_name_and_media_priority() {
        assert!(is_thunderbolt_bridge_display_name(
            "bridge0",
            "Thunderbolt Bridge"
        ));
        assert!(!is_thunderbolt_bridge_display_name(
            "bridge100",
            "Internet Sharing"
        ));
        assert!(!is_thunderbolt_bridge_display_name("en1", "Thunderbolt 1"));
        assert_eq!(
            classify_interface_media_by_name("bridge0", true),
            InterfaceMediaKind::Thunderbolt
        );
        assert_eq!(
            classify_interface_media_by_name("thunderbolt0", true),
            InterfaceMediaKind::Thunderbolt
        );
        assert_eq!(
            classify_interface_media_by_name("enp1s0", true),
            InterfaceMediaKind::Wired
        );
        assert_eq!(
            classify_interface_media_by_name("wlp2s0", true),
            InterfaceMediaKind::Wifi
        );
        assert!(
            InterfaceMediaKind::Thunderbolt.priority_rank()
                < InterfaceMediaKind::Wired.priority_rank()
        );
        assert!(
            InterfaceMediaKind::Wired.priority_rank() < InterfaceMediaKind::Wifi.priority_rank()
        );
    }

    // ---- Route socket parser (macOS framing) -----------------------------------------------

    fn route_msg(rtm_type: u8, flags: i32, len: u16) -> Vec<u8> {
        let mut msg = vec![0u8; usize::from(len)];
        msg[0..2].copy_from_slice(&len.to_ne_bytes());
        msg[2] = 5; // RTM_VERSION
        msg[3] = rtm_type;
        if msg.len() >= 12 {
            msg[8..12].copy_from_slice(&flags.to_ne_bytes());
        }
        msg
    }

    #[test]
    fn route_messages_classify_per_spec() {
        use route_msg::*;
        let iface = Some(NetworkChangeKind::InterfaceOrAddressChanged);
        let route = Some(NetworkChangeKind::RouteChanged);
        for t in [
            RTM_NEWADDR,
            RTM_DELADDR,
            RTM_IFINFO,
            RTM_IFANNOUNCE,
            RTM_IFINFO2,
        ] {
            assert_eq!(classify_route_msg(t, Some(0)), iface, "type {t:#x}");
        }
        for t in [
            RTM_ADD,
            RTM_DELETE,
            RTM_CHANGE,
            RTM_NEWMADDR,
            RTM_DELMADDR,
            RTM_NEWMADDR2,
        ] {
            assert_eq!(classify_route_msg(t, Some(0)), route, "type {t:#x}");
        }
        // ARP/NDP neighbour-cache churn is ignored (parity with Linux, which never joins
        // RTMGRP_NEIGH).
        assert_eq!(classify_route_msg(RTM_ADD, Some(RTF_LLINFO)), None);
        assert_eq!(classify_route_msg(RTM_DELETE, Some(RTF_LLINFO | 0x1)), None);
        // Unknown / irrelevant types (RTM_GET=4, RTM_MISS=7, RTM_RESOLVE=0xb).
        for t in [0x4, 0x7, 0xb, 0x0, 0xff] {
            assert_eq!(classify_route_msg(t, Some(0)), None, "type {t:#x}");
        }
    }

    #[test]
    fn route_message_buffer_parsing_coalesces_and_survives_truncation() {
        use route_msg::*;
        assert_eq!(parse_route_messages(&[]), ChangeBatch::default());
        assert_eq!(parse_route_messages(&[1, 0]), ChangeBatch::default());

        let mut buf = route_msg(RTM_NEWADDR, 0, 92);
        buf.extend(route_msg(RTM_NEWADDR, 0, 92));
        assert_eq!(
            parse_route_messages(&buf),
            ChangeBatch {
                interface: true,
                route: false
            }
        );

        buf.extend(route_msg(RTM_ADD, 0, 140));
        assert_eq!(parse_route_messages(&buf), ChangeBatch::ALL);

        let llinfo_only = route_msg(RTM_ADD, RTF_LLINFO, 140);
        assert_eq!(parse_route_messages(&llinfo_only), ChangeBatch::default());
        assert!(parse_route_messages(&llinfo_only).is_empty());

        // RTM_MISS (0x7) is emitted on macOS when an IPv6 egress probe has no default route;
        // it must classify to an empty batch so monitor_loop never re-probes in a tight loop.
        let rtm_miss = route_msg(0x7, 0, 92);
        assert!(parse_route_messages(&rtm_miss).is_empty());

        // A zero-length header must not loop forever.
        let mut zero = vec![0u8; 4];
        zero[3] = RTM_IFINFO;
        assert_eq!(
            parse_route_messages(&zero),
            ChangeBatch {
                interface: true,
                route: false
            }
        );

        // Message longer than the read: classified from the header alone.
        let mut truncated = route_msg(RTM_DELETE, 0, 400);
        truncated.truncate(64);
        assert_eq!(
            parse_route_messages(&truncated),
            ChangeBatch {
                interface: false,
                route: true
            }
        );
    }

    // ---- Netlink parser (Linux framing) ----------------------------------------------------

    fn nl_msg(nlmsg_type: u16, len: u32) -> Vec<u8> {
        let padded = (len as usize + 3) & !3;
        let mut msg = vec![0u8; padded.max(16)];
        msg[0..4].copy_from_slice(&len.to_ne_bytes());
        msg[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
        msg
    }

    #[test]
    fn netlink_messages_classify_per_spec() {
        use nl_msg::*;
        let iface = Some(NetworkChangeKind::InterfaceOrAddressChanged);
        let route = Some(NetworkChangeKind::RouteChanged);
        for t in [RTM_NEWLINK, RTM_DELLINK, RTM_NEWADDR, RTM_DELADDR] {
            assert_eq!(classify_netlink_msg(t), iface, "type {t}");
        }
        for t in [RTM_NEWROUTE, RTM_DELROUTE] {
            assert_eq!(classify_netlink_msg(t), route, "type {t}");
        }
        // NLMSG_NOOP/ERROR/DONE, RTM_GETLINK, RTM_NEWNEIGH.
        for t in [1u16, 2, 3, 18, 28] {
            assert_eq!(classify_netlink_msg(t), None, "type {t}");
        }
    }

    #[test]
    fn netlink_buffer_parsing_handles_alignment_overrun_and_garbage() {
        use nl_msg::*;
        assert_eq!(parse_netlink_messages(&[]), ChangeBatch::default());
        assert_eq!(parse_netlink_messages(&[0u8; 8]), ChangeBatch::default());

        // Unaligned length (37) is padded to 40 before the next header.
        let mut buf = nl_msg(RTM_NEWADDR, 37);
        buf.extend(nl_msg(RTM_DELROUTE, 60));
        assert_eq!(parse_netlink_messages(&buf), ChangeBatch::ALL);

        assert_eq!(
            parse_netlink_messages(&nl_msg(RTM_NEWLINK, 1024)),
            ChangeBatch {
                interface: true,
                route: false
            }
        );
        assert_eq!(
            parse_netlink_messages(&nl_msg(NLMSG_OVERRUN, 16)),
            ChangeBatch::ALL
        );
        // nlmsg_len smaller than the header stops parsing instead of looping.
        assert_eq!(
            parse_netlink_messages(&nl_msg(RTM_NEWROUTE, 4)),
            ChangeBatch::default()
        );
        // u32::MAX length must not overflow.
        assert_eq!(
            parse_netlink_messages(&nl_msg(RTM_NEWROUTE, u32::MAX)),
            ChangeBatch {
                interface: false,
                route: true
            }
        );
    }

    #[test]
    fn change_batch_emits_each_kind_once_in_order() {
        assert!(ChangeBatch::default().is_empty());
        assert!(!ChangeBatch::ALL.is_empty());
        assert_eq!(ChangeBatch::default().kinds().count(), 0);
        assert_eq!(
            ChangeBatch::ALL.kinds().collect::<Vec<_>>(),
            vec![
                NetworkChangeKind::InterfaceOrAddressChanged,
                NetworkChangeKind::RouteChanged
            ]
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn empty_change_batch_skips_reachability_probe_and_preserves_filter_state() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let wifi = addr("en0", 4, ip("192.168.0.12"));
        let before = Reachability::new(
            std::slice::from_ref(&wifi),
            [Some(ip("192.168.0.12")), None],
        );
        let after = Reachability::new(
            &[wifi, addr("en7", 7, ip("169.254.192.125"))],
            [Some(ip("192.168.0.12")), None],
        );
        let mut filter = ReachabilityFilter {
            last: Some(before.clone()),
        };
        let sink = NetworkEventSink::detached();
        let mut probe_calls = 0usize;

        native::dispatch_batch(
            ChangeBatch::default(),
            &mut filter,
            || {
                probe_calls += 1;
                Some(after.clone())
            },
            &sink,
        );
        assert_eq!(
            probe_calls, 0,
            "ignored messages (e.g. macOS RTM_MISS) must not invoke Reachability::read"
        );
        assert_eq!(
            filter.last,
            Some(before),
            "ignored messages must not advance ReachabilityFilter state"
        );

        native::dispatch_batch(
            ChangeBatch {
                interface: true,
                route: false,
            },
            &mut filter,
            || {
                probe_calls += 1;
                Some(after.clone())
            },
            &sink,
        );
        assert_eq!(probe_calls, 1);
        assert_eq!(filter.last, Some(after));
    }

    // ---- Coordinator -----------------------------------------------------------------------

    #[test]
    fn active_lan_ipv6_scope_ids_filters_sorts_and_dedups() {
        let (mock, coord) = mock_coordinator();
        let mut down = addr("en5", 12, v6("fe80::5"));
        down.is_up = false;
        let mut not_running = addr("en6", 13, v6("fe80::6"));
        not_running.is_running = false;
        let mut loopback = addr("lo0", 1, v6("::1"));
        loopback.is_loopback = true;
        loopback.is_tunnel_or_virtual = true;
        let mut p2p = addr("en9", 20, v6("fe80::9"));
        p2p.is_point_to_point = true;
        mock.set_interfaces(vec![
            addr("en1", 7, v6("fe80::7")),
            addr("en0", 4, v6("fe80::1")),
            addr("en0", 4, v6("2001:db8::1")),
            addr("en0", 4, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2))),
            addr("en2", 8, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))), // IPv4-only
            addr("en3", 0, v6("fe80::3")),                          // unknown index
            addr("utun3", 15, v6("fe80::15")),
            addr("awdl0", 11, v6("fe80::11")),
            down,
            not_running,
            loopback,
            p2p,
        ]);
        assert_eq!(coord.active_lan_ipv6_scope_ids(), vec![4, 7]);
        assert_eq!(coord.snapshot_interfaces().unwrap().len(), 12);

        mock.set_interfaces(Vec::new());
        assert!(coord.active_lan_ipv6_scope_ids().is_empty());
    }

    #[test]
    fn subscribers_and_listeners_receive_sequenced_events() {
        let (mock, coord) = mock_coordinator();
        assert!(!mock.monitor_started());
        let s1 = coord.subscribe();
        assert!(mock.monitor_started());
        assert!(coord.is_monitor_started());
        let s2 = coord.subscribe();
        let (tx, rx) = mpsc::channel::<NetworkChangeEvent>();
        let tx = Mutex::new(tx);
        let _listener = coord.register_listener(move |ev| {
            let _ = lock(&tx).send(ev);
        });
        assert_eq!(coord.subscriber_count(), 3);

        assert_eq!(
            mock.emit_change(NetworkChangeKind::InterfaceOrAddressChanged),
            3
        );
        assert_eq!(mock.emit_change(NetworkChangeKind::RouteChanged), 3);

        let first = NetworkChangeEvent {
            kind: NetworkChangeKind::InterfaceOrAddressChanged,
            seq: 1,
        };
        let second = NetworkChangeEvent {
            kind: NetworkChangeKind::RouteChanged,
            seq: 2,
        };
        assert_eq!(s1.pending(), 2);
        assert_eq!(s1.try_recv(), Some(first));
        assert_eq!(s1.recv(), Some(second));
        assert_eq!(s2.recv_timeout(Duration::from_secs(1)), Some(first));
        assert_eq!(s2.try_recv(), Some(second));
        assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), first);
        assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), second);
        assert_eq!(s1.try_recv(), None);
    }

    #[test]
    fn dropped_subscription_and_listener_unregister() {
        let (mock, coord) = mock_coordinator();
        let sub = coord.subscribe();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let guard = coord.register_listener(move |_| {
            counter.fetch_add(1, Ordering::AcqRel);
        });
        assert_eq!(mock.emit_change(NetworkChangeKind::RouteChanged), 2);
        drop(sub);
        assert_eq!(coord.subscriber_count(), 1);
        drop(guard);
        assert_eq!(coord.subscriber_count(), 0);
        assert_eq!(mock.emit_change(NetworkChangeKind::RouteChanged), 0);
        assert_eq!(calls.load(Ordering::Acquire), 1);
    }

    #[test]
    fn panicking_listener_does_not_block_other_recipients() {
        let (mock, coord) = mock_coordinator();
        let _bad = coord.register_listener(|_| panic!("listener bug"));
        let sub = coord.subscribe();
        assert_eq!(mock.emit_change(NetworkChangeKind::RouteChanged), 2);
        assert_eq!(
            sub.try_recv().map(|ev| ev.kind),
            Some(NetworkChangeKind::RouteChanged)
        );
    }

    #[test]
    fn subscription_queue_is_bounded_and_seq_reveals_gaps() {
        let (mock, coord) = mock_coordinator();
        let sub = coord.subscribe();
        let total = NETWORK_SUBSCRIPTION_CAPACITY + 10;
        for _ in 0..total {
            mock.emit_change(NetworkChangeKind::RouteChanged);
        }
        assert_eq!(sub.pending(), NETWORK_SUBSCRIPTION_CAPACITY);
        assert_eq!(sub.try_recv().map(|ev| ev.seq), Some(11));
        let mut last = 11;
        while let Some(ev) = sub.try_recv() {
            assert_eq!(ev.seq, last + 1);
            last = ev.seq;
        }
        assert_eq!(last, total as u64);
    }

    #[test]
    fn subscription_recv_timeout_and_shutdown() {
        let (mock, coord) = mock_coordinator();
        let sub = coord.subscribe();
        assert!(sub.recv_timeout(Duration::from_millis(10)).is_none());
        let waiter = std::thread::spawn(move || sub.recv().map(|e| e.kind));
        std::thread::sleep(Duration::from_millis(20));
        mock.emit_change(NetworkChangeKind::InterfaceOrAddressChanged);
        assert_eq!(
            waiter.join().unwrap(),
            Some(NetworkChangeKind::InterfaceOrAddressChanged)
        );

        let sub2 = coord.subscribe();
        assert!(!mock.monitor_stopped());
        drop(coord);
        assert!(
            sub2.recv().is_none(),
            "coordinator drop closes subscriptions"
        );
        assert!(mock.monitor_stopped());
        assert_eq!(mock.emit_change(NetworkChangeKind::RouteChanged), 0);
    }

    #[test]
    fn monitor_start_failure_is_tolerated_and_retried() {
        let (mock, coord) = mock_coordinator();
        mock.set_fail_monitor_start(true);
        let _sub = coord.subscribe();
        assert!(!coord.is_monitor_started());
        assert!(!mock.monitor_started());
        assert!(coord.ensure_monitor_started().is_err());
        mock.set_fail_monitor_start(false);
        coord.ensure_monitor_started().unwrap();
        assert!(coord.is_monitor_started());
        coord.ensure_monitor_started().unwrap();
        assert!(mock.monitor_started());
    }

    #[test]
    fn coordinator_without_started_monitor_does_not_stop_backend() {
        let (mock, coord) = mock_coordinator();
        drop(coord);
        assert!(!mock.monitor_started());
        assert!(!mock.monitor_stopped());
    }

    #[test]
    fn detached_sink_delivers_nothing() {
        let sink = NetworkEventSink::detached();
        assert!(!sink.is_attached());
        assert_eq!(sink.emit_change(NetworkChangeKind::RouteChanged), 0);
    }

    #[test]
    fn system_coordinator_is_a_singleton() {
        assert!(Arc::ptr_eq(
            &NetworkCoordinator::system(),
            &NetworkCoordinator::system()
        ));
    }

    // ---- Native OS (real kernel) -----------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn native_getifaddrs_reports_loopback() {
        let addrs = ifaddrs::enumerate_interfaces().expect("getifaddrs");
        let lo = addrs
            .iter()
            .find(|a| a.ip == IpAddr::V4(Ipv4Addr::LOCALHOST))
            .expect("127.0.0.1 present");
        assert!(lo.is_loopback);
        assert!(lo.is_tunnel_or_virtual);
        assert!(lo.is_up);
        assert_ne!(lo.if_index, 0);
        for a in &addrs {
            assert!(!a.if_name.is_empty());
            if let IpAddr::V6(ip) = a.ip
                && (ip.segments()[0] & 0xffc0) == 0xfe80
            {
                assert_eq!(ip.segments()[1], 0, "{} kept KAME zone bytes", a.if_name);
            }
            if a.is_loopback || a.is_point_to_point {
                assert!(a.is_tunnel_or_virtual);
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn native_monitor_starts_and_stops_cleanly() {
        let backend = Arc::new(native::NativeNetworkBackend::new());
        backend
            .start_monitor(NetworkEventSink::detached())
            .expect("route socket");
        assert!(backend.is_running());
        // A second start is a no-op while running.
        backend.start_monitor(NetworkEventSink::detached()).unwrap();
        backend.stop_monitor();
        assert!(!backend.is_running());
        backend.stop_monitor();
        // Restartable after a clean stop.
        backend.start_monitor(NetworkEventSink::detached()).unwrap();
        assert!(backend.is_running());
        backend.stop_monitor();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn native_coordinator_drop_joins_monitor_thread() {
        let coord = NetworkCoordinator::with_backend(native_network_backend());
        let sub = coord.subscribe();
        assert!(coord.is_monitor_started());
        let _ = coord.active_lan_ipv6_scope_ids();
        let started = Instant::now();
        drop(coord);
        assert!(sub.recv().is_none());
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
