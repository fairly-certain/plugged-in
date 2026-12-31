//! Optional standalone sovereign WAN & mobile `iroh 1.6` transport backend (`W4-05`).
//!
//! ## Architectural Invariants
//! 1. **Isolated sibling crate:** Never linked by `plugged-in-transport`, `plugged-in-core`,
//!    `plugged-in-wgpu`; `MobileNetworkBridge` lives in `plugged-in-protocol`. `plugged-in-session` links it only behind its
//!    default-on `iroh-wan` feature (Tier 3 `LegPair::Iroh`); `default-features = false`
//!    callers stay iroh-free.
//! 2. **Dual `VO`/`VI` QUIC Split (Invariant #1):** `SessionRole::Input` (`VO`,
//!    `plugged-in-vo/2`, `1 MiB` datagram send buffer) and `SessionRole::Media` (`VI`,
//!    `plugged-in-vi/2`, `48 KiB` datagram send buffer) run on strictly separate
//!    `iroh::Endpoint` instances (paired via [`IrohDualRig`]).
//! 3. **Sovereignty (`Builder::empty()`):** Zero traffic to public `*.relay.iroh.network`
//!    or `*.iroh.link` infrastructure; operator-configured relay URLs are validated fail-closed.
//! 4. **Post-Quantum Key Exchange (`X25519MLKEM768`) + TLS 1.3-Only + Replay Safety:**
//!    `aws-lc-rs` places `X25519MLKEM768` first in `kx_groups`, restricts cipher suites
//!    strictly to TLS 1.3, disables 0-RTT ticket caching (`max_tls_tickets(0)`), rejects
//!    `is_0rtt()` streams, and requires a post-handshake RFC 5705 EKM-bound [`SessionGrant`]
//!    before any input, control, media, or clipboard payload is processed (`PI-PQC-003`).
//! 5. **Hard No-Relay Enforcement for Media & Restricted Clipboard:**
//!    - Media datagrams watch `conn.paths()` / `conn.paths_stream()` and immediately pause
//!      (`MediaDatagramOutcome::PausedNoDirectPath`) when no direct UDP path is active
//!      (unless explicitly opted into clamped `1–2 Mbps`, `<= 30 fps` fallback).
//!    - Restricted bulk clipboard (`ClipboardRelayPolicy::HardNoRelay`) refuses whenever any
//!      relay transport is attached or no direct IP path is verified; `SoftDirectSticky`
//!      pins `-10` streams with `StreamAffinity::Sticky` / `Block`.
//! 6. **App Store Safety:** `fast-apple-datapath` is never enabled and compile-time
//!    forbidden on iOS and Mac App Store (`--cfg plugged_in_app_store`) builds.
#![forbid(unsafe_code)]

#[cfg(all(
    feature = "fast-apple-datapath",
    any(target_os = "ios", plugged_in_app_store)
))]
compile_error!(
    "`fast-apple-datapath` (`sendmsg_x`/`recvmsg_x`) uses private Darwin symbols and is forbidden on iOS and App Store builds."
);

pub mod config;
pub mod crypto;
pub mod dual;
pub mod endpoint;
pub mod grant;
pub mod session;

pub use config::{
    ALPN_VI, ALPN_VI_DIRECT, ALPN_VO, ClipboardRelayPolicy, FORBIDDEN_PUBLIC_N0_DOMAINS,
    IROH_TICKET_VERSION, IrohEndpointConfig, IrohEndpointId, IrohPeerTicket, IrohRelayAuthToken,
    IrohRelayConfig, IrohSecretKey, LOW_RATE_RELAY_MAX_BITRATE_BPS, LOW_RATE_RELAY_MAX_FPS,
    LOW_RATE_RELAY_MIN_BITRATE_BPS, MediaRelayPolicy, alpn_for_role, is_forbidden_public_n0_host,
    validate_sovereign_relay_url_str,
};
pub use crypto::{build_pq_crypto_provider, configured_kx_groups};
pub use dual::{IrohDualRig, IrohDualRigConfig, IrohDualSession};
pub use endpoint::{IrohEndpoint, IrohIncoming, IrohIncomingFuture};
pub use grant::{GrantRole, SessionGrant};
pub use plugged_in_protocol::{
    DEFAULT_MOBILE_REBIND_DEBOUNCE_MS, MobileNetworkAction, MobileNetworkKind,
    MobileNetworkStateMachine, MobileNetworkTransition,
};
pub use session::{IrohCommitResponder, IrohSession, MediaDatagramOutcome, SessionGateStats};
