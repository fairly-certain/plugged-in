//! Tailscale peer discovery and live route truth through the host `tailscaled` LocalAPI,
//! with automatic fallback to the signed `tailscale status --json` CLI.
//!
//! Where the LocalAPI lives depends on how Tailscale runs:
//!
//! - **A TCP loopback port with a same-user proof** (macOS Standalone and Mac App Store
//!   builds): `ipnport` (a symbolic link, or a plain file) names the port, and
//!   `sameuserproof-<port>` holds the token sent as the password of HTTP Basic
//!   authentication with an empty user. Standalone builds publish both under
//!   `/Library/Tailscale`; Mac App Store builds keep them in the
//!   `~/Library/Group Containers/<team>.io.tailscale.ipn.macos` container. Without the proof
//!   the LocalAPI answers `403 Forbidden`.
//! - **A Unix domain socket** (`tailscaled` on Linux and Homebrew macOS), open without a token.
//!
//! Each request is one HTTP/1.1 connection (`Connection: close`) driven by a small built-in
//! client (no `hyper`, no `base64`): connect and response head are held to a timeout, and
//! bodies (`Content-Length`, `Transfer-Encoding: chunked`, or read to EOF) to a byte limit.
//! [`LocalApiClient::watch_ipn_bus`] keeps one answer open and reads `tailscaled`'s NDJSON
//! notifications as they arrive; [`TailscalePathWatcher`] builds on it to follow every peer's
//! canonical 6-state [`NetworkPath`] without polling.
//!
//! Provenance (`W3-03`, permissive-with-attribution): the endpoint discovery, same-user proof
//! handling and `watch-ipn-bus?mask=18` line reader follow the design of the `somewhere`
//! project's `daemon/federation/src/localapi.rs` and `ipn_bus.rs` (Apache-2.0), reimplemented
//! here without their `hyper`/`base64` dependencies.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use plugged_in_protocol::NetworkPath;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::TransportError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TailscalePath {
    /// Direct WireGuard tunnel (LAN or hole-punched WAN), e.g. `192.168.0.50:41641`.
    Direct(String),
    /// Actively relayed through a DERP server (3-letter code, e.g. `"lhr"`, `"fra"`) or PeerRelay.
    Relayed(String),
    /// Peer is offline or online-but-idle with no active tunnel traffic.
    Inactive,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscalePeer {
    pub host_name: String,
    pub dns_name: String,
    pub os: String,
    pub tailscale_ips: Vec<IpAddr>,
    pub online: bool,
    pub active: bool,
    /// Legacy 3-state path classification kept for backwards source compatibility.
    pub path: TailscalePath,
    /// Canonical 6-state route truth (`DirectLan` | `TailscaleDirect` | `TailscalePeerRelay` |
    /// `TailscaleDerp { region }` | `Idle` | `Unavailable`, `W0-04` / `W1-01`).
    pub network_path: NetworkPath,
    /// WireGuard session protocol reported by Tailscale v1.106+ (e.g. `"wg-v1-ts-pqh-v1"`).
    pub protocol: Option<String>,
    /// True when Tailscale reports a hybrid post-quantum WireGuard handshake (`wg-v1-ts-pqh-v1`).
    pub hybrid_pq: bool,
}

/// Returns `true` if a Tailscale status `Protocol` string denotes a hybrid post-quantum handshake.
pub fn is_hybrid_pq_protocol(proto: &str) -> bool {
    let lower = proto.trim().to_ascii_lowercase();
    lower == "wg-v1-ts-pqh-v1" || lower.contains("-pqh-")
}

/// Best-effort LAN proximity scheduling hint derived from Tailscale `CurAddr` / route state.
///
/// Used strictly to order Happy-Eyeballs waves (collapsing Tailscale stagger to `0 ms` on RFC 1918
/// collisions across different NATs or promoting a proven LAN `CurAddr` to slot 0). Cryptographic
/// identity (`ML-DSA-65` RPK + `MAGIC_BIND`) always remains the sole security authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailscaleLanProximityHint {
    /// Tailscale already holds a direct WireGuard session to a local-LAN IP on this peer.
    SameLan { direct_ip: IpAddr },
    /// Tailscale reports a public WAN `CurAddr` or active relay, so any advertised RFC 1918
    /// candidate likely belongs to a different LAN/NAT.
    DifferentNat,
    /// Insufficient live Tailscale evidence; keep normal Happy-Eyeballs stagger.
    Unknown,
}

impl TailscalePeer {
    pub fn ipv4(&self) -> Option<Ipv4Addr> {
        self.tailscale_ips.iter().find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
    }

    /// The peer's first Tailscale IPv6 address (`fd7a:115c:a1e0::/48`), if it has one.
    pub fn ipv6(&self) -> Option<Ipv6Addr> {
        self.tailscale_ips.iter().find_map(|ip| match ip {
            IpAddr::V4(_) => None,
            IpAddr::V6(v6) => Some(*v6),
        })
    }

    /// Parse the remote IP inside `TailscalePath::Direct(cur_addr)`, if present.
    #[must_use]
    pub fn direct_cur_addr_ip(&self) -> Option<IpAddr> {
        let TailscalePath::Direct(ref raw) = self.path else {
            return None;
        };
        if let Ok(sock) = raw.parse::<std::net::SocketAddr>() {
            return Some(sock.ip());
        }
        raw.parse::<IpAddr>().ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleStatus {
    pub self_peer: TailscalePeer,
    pub peers: Vec<TailscalePeer>,
}

impl TailscaleStatus {
    /// The peer (never this node) owning the Tailscale address `ip`.
    pub fn peer_by_ip(&self, ip: IpAddr) -> Option<&TailscalePeer> {
        self.peers.iter().find(|p| p.tailscale_ips.contains(&ip))
    }

    /// Derive a non-authoritative Happy-Eyeballs LAN proximity hint for the peer owning
    /// `peer_tailscale_ip` given this host's active interfaces.
    #[must_use]
    pub fn lan_proximity_hint_for_peer(
        &self,
        peer_tailscale_ip: IpAddr,
        local_interfaces: &[plugged_in_platform::InterfaceAddr],
    ) -> TailscaleLanProximityHint {
        let Some(peer) = self.peer_by_ip(peer_tailscale_ip) else {
            return TailscaleLanProximityHint::Unknown;
        };
        if let Some(direct_ip) = peer.direct_cur_addr_ip() {
            match direct_ip {
                IpAddr::V4(v4) if crate::candidates::is_allowed_direct_lan_ipv4(v4) => {
                    let shares_local_subnet = local_interfaces.iter().any(|iface| {
                        iface.is_active_lan()
                            && matches!(iface.ip, IpAddr::V4(local) if local.octets()[..3] == v4.octets()[..3])
                    });
                    if shares_local_subnet || v4.is_link_local() {
                        return TailscaleLanProximityHint::SameLan { direct_ip };
                    }
                    return TailscaleLanProximityHint::Unknown;
                }
                IpAddr::V6(v6) if crate::candidates::is_link_local_ipv6(v6) => {
                    return TailscaleLanProximityHint::SameLan { direct_ip };
                }
                IpAddr::V4(v4)
                    if !v4.is_loopback() && !crate::candidates::is_tailscale_ipv4(v4) =>
                {
                    return TailscaleLanProximityHint::DifferentNat;
                }
                IpAddr::V6(v6)
                    if !v6.is_loopback() && !crate::candidates::is_tailscale_ipv6(v6) =>
                {
                    return TailscaleLanProximityHint::DifferentNat;
                }
                _ => return TailscaleLanProximityHint::Unknown,
            }
        }
        if matches!(
            peer.network_path,
            NetworkPath::TailscaleDerp { .. } | NetworkPath::TailscalePeerRelay
        ) {
            return TailscaleLanProximityHint::DifferentNat;
        }
        TailscaleLanProximityHint::Unknown
    }
}

#[derive(Deserialize)]
struct RawStatus {
    #[serde(rename = "Self")]
    self_node: RawPeer,
    #[serde(rename = "Peer", default)]
    peers: BTreeMap<String, RawPeer>,
}

#[derive(Deserialize)]
struct RawPeer {
    #[serde(rename = "HostName", default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "OS", default)]
    os: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(rename = "Online", default)]
    online: bool,
    #[serde(rename = "Active", default)]
    active: bool,
    #[serde(rename = "CurAddr", default)]
    cur_addr: Option<String>,
    #[serde(rename = "PeerRelay", default)]
    peer_relay: Option<String>,
    #[serde(rename = "Relay", default)]
    relay: Option<String>,
    #[serde(rename = "Protocol", default)]
    protocol: Option<String>,
}

impl RawPeer {
    fn into_peer(self) -> TailscalePeer {
        let ips = self
            .tailscale_ips
            .into_iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect();
        let cur_addr = self.cur_addr.unwrap_or_default();
        let cur_addr = cur_addr.trim().to_string();
        let peer_relay = self.peer_relay.unwrap_or_default();
        let peer_relay = peer_relay.trim().to_string();
        let relay = self.relay.unwrap_or_default();
        let relay = relay.trim().to_string();

        // Canonical 6-state NetworkPath classification (W0-04 / W1-01):
        // - `!online` -> `Unavailable`
        // - `!cur_addr.is_empty()` -> `TailscaleDirect`
        // - `!peer_relay.is_empty()` -> `TailscalePeerRelay`
        // - `active && cur_addr.is_empty() && !relay.is_empty()` -> `TailscaleDerp { region }`
        // - `online && !active && cur_addr.is_empty()` (or active without any relay) -> `Idle`
        let (path, network_path) = if !self.online {
            (TailscalePath::Inactive, NetworkPath::Unavailable)
        } else if !cur_addr.is_empty() {
            (
                TailscalePath::Direct(cur_addr),
                NetworkPath::TailscaleDirect,
            )
        } else if !peer_relay.is_empty() {
            (
                TailscalePath::Relayed(peer_relay),
                NetworkPath::TailscalePeerRelay,
            )
        } else if self.active && !relay.is_empty() {
            (
                TailscalePath::Relayed(relay.clone()),
                NetworkPath::TailscaleDerp { region: relay },
            )
        } else {
            (TailscalePath::Inactive, NetworkPath::Idle)
        };

        let protocol = self
            .protocol
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        let hybrid_pq = protocol.as_deref().is_some_and(is_hybrid_pq_protocol);
        TailscalePeer {
            host_name: self.host_name,
            dns_name: self.dns_name.trim_end_matches('.').to_string(),
            os: self.os,
            tailscale_ips: ips,
            online: self.online,
            active: self.active,
            path,
            network_path,
            protocol,
            hybrid_pq,
        }
    }
}

/// Query Tailscale status: tries the LocalAPI first ([`LocalApiEndpoint::discover`]: the macOS
/// Standalone / Mac App Store TCP loopback port, then the Linux / Homebrew Unix sockets), then
/// falls back to the signed `tailscale status --json` CLI.
pub async fn discover_tailscale() -> Result<TailscaleStatus, TransportError> {
    let localapi = match LocalApiClient::discover() {
        Ok(client) => match client.status().await {
            Ok(status) => return Ok(status),
            Err(e) => e.to_string(),
        },
        Err(e) => e.to_string(),
    };

    // Fallback: invoke the signed `tailscale` CLI (checks standard macOS app bundle path too).
    for bin in [
        "tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        "/opt/homebrew/bin/tailscale",
    ] {
        #[expect(
            clippy::disallowed_methods,
            reason = "home(process): bounded tailscale CLI probe with kill_on_drop(true)"
        )]
        let run = tokio::process::Command::new(bin)
            .args(["status", "--json"])
            .kill_on_drop(true)
            .output();
        if let Ok(Ok(output)) = tokio::time::timeout(DEFAULT_LOCALAPI_TIMEOUT, run).await
            && output.status.success()
            && let Ok(text) = String::from_utf8(output.stdout)
        {
            return parse_status_json(&text);
        }
    }

    Err(TransportError::Config(format!(
        "Tailscale LocalAPI and CLI were both unavailable (LocalAPI: {localapi})"
    )))
}

pub fn parse_status_json(json: &str) -> Result<TailscaleStatus, TransportError> {
    let raw: RawStatus =
        serde_json::from_str(json).map_err(|e| TransportError::Config(e.to_string()))?;
    let mut peers: Vec<TailscalePeer> = raw.peers.into_values().map(RawPeer::into_peer).collect();
    peers.sort_by(|a, b| a.host_name.cmp(&b.host_name));
    Ok(TailscaleStatus {
        self_peer: raw.self_node.into_peer(),
        peers,
    })
}

// --------------------------------------------------------------------------------------------
// LocalAPI endpoint discovery
// --------------------------------------------------------------------------------------------

/// The LocalAPI's Unix sockets (Linux `tailscaled`, Homebrew macOS), in the order they are tried.
pub const LOCALAPI_UNIX_SOCKETS: [&str; 4] = [
    "/var/run/tailscale/tailscaled.sock",
    "/run/tailscale/tailscaled.sock",
    "/var/run/tailscaled.sock",
    "/var/run/tailscaled.socket",
];

/// Where macOS Standalone Tailscale publishes `ipnport` and `sameuserproof-<port>`.
pub const MACOS_SHARED_DIR: &str = "/Library/Tailscale";

/// Name suffix of the Mac App Store build's Group Container (`<team>.io.tailscale.ipn.macos`).
pub const MACOS_GROUP_CONTAINER_SUFFIX: &str = ".io.tailscale.ipn.macos";

/// The `Host` header every LocalAPI request carries.
pub const LOCALAPI_HOST: &str = "local-tailscaled.sock";

/// Default connect + response-head timeout of a LocalAPI request.
pub const DEFAULT_LOCALAPI_TIMEOUT: Duration = Duration::from_secs(10);

/// Default limit on a LocalAPI body, and on one `watch-ipn-bus` notification line (4 MiB).
pub const DEFAULT_LOCALAPI_BODY_LIMIT: usize = 4 << 20;

/// `NotifyInitialState`: the first bus notification carries the current state at once.
pub const NOTIFY_INITIAL_STATE: u32 = 1 << 1;
/// `NotifyNoPrivateKeys`: private keys in bus notifications are zeroed.
pub const NOTIFY_NO_PRIVATE_KEYS: u32 = 1 << 4;
/// The `watch-ipn-bus` mask this client sends (`18`).
pub const IPN_BUS_MASK: u32 = NOTIFY_INITIAL_STATE | NOTIFY_NO_PRIVATE_KEYS;

const STATUS_PATH: &str = "/localapi/v0/status";
const IPN_BUS_PATH: &str = "/localapi/v0/watch-ipn-bus";

/// Where the host's Tailscale LocalAPI listens.
///
/// `Debug` and `Display` never print the same-user proof token.
#[derive(Clone, PartialEq, Eq)]
pub enum LocalApiEndpoint {
    /// `tailscaled`'s Unix domain socket (no token).
    UnixSocket(PathBuf),
    /// The macOS app's `127.0.0.1:<port>` LocalAPI and its same-user proof token.
    TcpLoopback { port: u16, token: String },
}

impl fmt::Debug for LocalApiEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnixSocket(path) => f.debug_tuple("UnixSocket").field(path).finish(),
            Self::TcpLoopback { port, .. } => f
                .debug_struct("TcpLoopback")
                .field("port", port)
                .field("token", &"<redacted>")
                .finish(),
        }
    }
}

impl fmt::Display for LocalApiEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnixSocket(path) => write!(f, "unix:{}", path.display()),
            Self::TcpLoopback { port, .. } => {
                write!(f, "127.0.0.1:{port} (same-user proof redacted)")
            }
        }
    }
}

/// The filesystem locations [`LocalApiEndpoint::discover_from`] searches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalApiSearchPaths {
    /// macOS Standalone shared directory (`/Library/Tailscale`).
    pub macos_shared_dir: Option<PathBuf>,
    /// `$HOME/Library/Group Containers`, scanned for `*.io.tailscale.ipn.macos` containers.
    pub macos_group_containers: Option<PathBuf>,
    /// Unix sockets tried in order once no macOS TCP endpoint is found.
    pub unix_sockets: Vec<PathBuf>,
}

impl LocalApiSearchPaths {
    /// This host's standard locations.
    pub fn system() -> Self {
        Self {
            macos_shared_dir: Some(PathBuf::from(MACOS_SHARED_DIR)),
            macos_group_containers: std::env::var_os("HOME")
                .filter(|home| !home.is_empty())
                .map(|home| PathBuf::from(home).join("Library").join("Group Containers")),
            unix_sockets: LOCALAPI_UNIX_SOCKETS.iter().map(PathBuf::from).collect(),
        }
    }
}

impl LocalApiEndpoint {
    /// This host's LocalAPI: the macOS TCP loopback port with its same-user proof where the
    /// app publishes them, otherwise the first Unix socket that exists.
    pub fn discover() -> Result<Self, TransportError> {
        Self::discover_from(&LocalApiSearchPaths::system())
    }

    /// [`Self::discover`] over explicit search paths (hermetic tests, sandboxes).
    ///
    /// Order:
    /// 1. `<macos_shared_dir>/ipnport`, with `sameuserproof-<port>` from the shared dir or any
    ///    `*.io.tailscale.ipn.macos` Group Container.
    /// 2. `ipnport` + `sameuserproof-<port>` inside a `*.io.tailscale.ipn.macos` Group Container
    ///    (Mac App Store builds).
    /// 3. The first existing path in `unix_sockets`.
    pub fn discover_from(paths: &LocalApiSearchPaths) -> Result<Self, TransportError> {
        let mut notes: Vec<String> = Vec::new();
        let containers = group_container_dirs(paths.macos_group_containers.as_deref());

        if let Some(shared) = &paths.macos_shared_dir {
            match read_ipnport(shared) {
                Ok(Some(port)) => {
                    let mut proof_dirs = Vec::with_capacity(containers.len() + 1);
                    proof_dirs.push(shared.clone());
                    proof_dirs.extend(containers.iter().cloned());
                    match read_same_user_proof(&proof_dirs, port) {
                        Ok(token) => return Ok(Self::TcpLoopback { port, token }),
                        Err(note) => notes.push(note),
                    }
                }
                Ok(None) => {}
                Err(note) => notes.push(note),
            }
        }

        for container in &containers {
            match read_ipnport(container) {
                Ok(Some(port)) => {
                    match read_same_user_proof(std::slice::from_ref(container), port) {
                        Ok(token) => return Ok(Self::TcpLoopback { port, token }),
                        Err(note) => notes.push(note),
                    }
                }
                Ok(None) => {}
                Err(note) => notes.push(note),
            }
        }

        if let Some(socket) = paths.unix_sockets.iter().find(|p| p.exists()) {
            return Ok(Self::UnixSocket(socket.clone()));
        }

        let sockets: Vec<String> = paths
            .unix_sockets
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let mut message = format!(
            "no Tailscale LocalAPI found (no usable ipnport + sameuserproof-<port>, and none of [{}] exists; is Tailscale running?)",
            sockets.join(", ")
        );
        if !notes.is_empty() {
            message.push_str(": ");
            message.push_str(&notes.join("; "));
        }
        Err(TransportError::Config(message))
    }
}

/// The port named by `<dir>/ipnport`: a symbolic link to the port (`read_link`), or a plain
/// file holding it. `Ok(None)` when there is no `ipnport`.
fn read_ipnport(dir: &Path) -> Result<Option<u16>, String> {
    let path = dir.join("ipnport");
    let text = match std::fs::read_link(&path) {
        Ok(target) => target.to_string_lossy().into_owned(),
        Err(_) => match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{} cannot be read: {e}", path.display())),
        },
    };
    let trimmed = text.trim();
    match trimmed.parse::<u16>() {
        Ok(port) if port != 0 => Ok(Some(port)),
        _ => Err(format!(
            "{} names {trimmed:?}, not a TCP port",
            path.display()
        )),
    }
}

/// The first readable `sameuserproof-<port>` among `dirs`, trimmed. The token goes into an
/// HTTP header, so anything but visible ASCII is refused (and never echoed).
fn read_same_user_proof(dirs: &[PathBuf], port: u16) -> Result<String, String> {
    let name = format!("sameuserproof-{port}");
    let mut notes = Vec::new();
    for dir in dirs {
        let path = dir.join(&name);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let token = text.trim();
                if token.is_empty() {
                    notes.push(format!("{} is empty", path.display()));
                } else if !token.bytes().all(|b| b.is_ascii_graphic()) {
                    notes.push(format!(
                        "{} holds a token that is not visible ASCII",
                        path.display()
                    ));
                } else {
                    return Ok(token.to_owned());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => notes.push(format!(
                "{} cannot be read ({e}); the user must be in the admin group",
                path.display()
            )),
        }
    }
    if notes.is_empty() {
        notes.push(format!(
            "ipnport names {port} but no {name} exists in {}",
            dirs.iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Err(notes.join("; "))
}

/// `*.io.tailscale.ipn.macos` directories under `root`, sorted for determinism.
fn group_container_dirs(root: Option<&Path>) -> Vec<PathBuf> {
    let Some(entries) = root.and_then(|r| std::fs::read_dir(r).ok()) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(MACOS_GROUP_CONTAINER_SUFFIX))
        })
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs
}

// --------------------------------------------------------------------------------------------
// Minimal HTTP/1.1 client
// --------------------------------------------------------------------------------------------

/// Largest response head accepted.
const MAX_HEAD_BYTES: usize = 64 << 10;
/// Longest chunk-size or trailer line accepted.
const MAX_FRAMING_LINE: usize = 4 << 10;
/// How much spare capacity each socket read offers.
const READ_RESERVE: usize = 16 << 10;
/// How much of a refusal's body is read for its error message.
const ERROR_SNIPPET_BYTES: usize = 4 << 10;

/// RFC 4648 §4 Base64 with `=` padding.
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let sextet = |shift: u32| char::from(ALPHABET[((n >> shift) & 63) as usize]);
        out.push(sextet(18));
        out.push(sextet(12));
        out.push(if chunk.len() > 1 { sextet(6) } else { '=' });
        out.push(if chunk.len() > 2 { sextet(0) } else { '=' });
    }
    out
}

trait LocalApiIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> LocalApiIo for T {}

fn protocol_error(message: impl fmt::Display) -> TransportError {
    TransportError::Config(format!("malformed Tailscale LocalAPI response: {message}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkState {
    Size,
    Data(u64),
    DataEnd,
    Trailers,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Length(u64),
    Chunked(ChunkState),
    Eof,
}

/// A response body: the connection, the bytes read past what has been returned, and where
/// the framing stands. Every method is cancel-safe: bytes are consumed only once complete.
struct HttpBody {
    io: Box<dyn LocalApiIo>,
    buf: BytesMut,
    framing: Framing,
}

struct HttpResponse {
    status: u16,
    reason: String,
    body: HttpBody,
}

impl HttpBody {
    async fn fill(&mut self) -> Result<usize, TransportError> {
        self.buf.reserve(READ_RESERVE);
        Ok(self.io.read_buf(&mut self.buf).await?)
    }

    /// One framing line without its `\r\n`; `None` at EOF.
    async fn read_line(&mut self) -> Result<Option<String>, TransportError> {
        loop {
            if let Some(at) = self.buf.iter().position(|b| *b == b'\n') {
                let line = self.buf.split_to(at + 1);
                let line = &line[..at];
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                return Ok(Some(String::from_utf8_lossy(line).into_owned()));
            }
            if self.buf.len() > MAX_FRAMING_LINE {
                return Err(protocol_error("chunk framing line too long"));
            }
            if self.fill().await? == 0 {
                return Ok(None);
            }
        }
    }

    fn take(&mut self, max: u64) -> Bytes {
        let take = usize::try_from(max).map_or(self.buf.len(), |m| m.min(self.buf.len()));
        self.buf.split_to(take).freeze()
    }

    /// The next piece of body data; `None` once the body ends.
    async fn next_data(&mut self) -> Result<Option<Bytes>, TransportError> {
        loop {
            match self.framing {
                Framing::Length(0) | Framing::Chunked(ChunkState::Done) => return Ok(None),
                Framing::Length(remaining) => {
                    if self.buf.is_empty() && self.fill().await? == 0 {
                        return Err(protocol_error(format!(
                            "connection closed with {remaining} body bytes outstanding"
                        )));
                    }
                    let data = self.take(remaining);
                    self.framing = Framing::Length(remaining - data.len() as u64);
                    return Ok(Some(data));
                }
                Framing::Eof => {
                    if self.buf.is_empty() && self.fill().await? == 0 {
                        self.framing = Framing::Length(0);
                        return Ok(None);
                    }
                    return Ok(Some(self.buf.split().freeze()));
                }
                Framing::Chunked(ChunkState::Size) => {
                    let line = self
                        .read_line()
                        .await?
                        .ok_or_else(|| protocol_error("connection closed before a chunk size"))?;
                    let size_text = line.split(';').next().unwrap_or("").trim();
                    let size = u64::from_str_radix(size_text, 16).map_err(|_| {
                        protocol_error(format!("chunk size {size_text:?} is not hexadecimal"))
                    })?;
                    self.framing = Framing::Chunked(if size == 0 {
                        ChunkState::Trailers
                    } else {
                        ChunkState::Data(size)
                    });
                }
                Framing::Chunked(ChunkState::Data(remaining)) => {
                    if self.buf.is_empty() && self.fill().await? == 0 {
                        return Err(protocol_error("connection closed inside a chunk"));
                    }
                    let data = self.take(remaining);
                    let rest = remaining - data.len() as u64;
                    self.framing = Framing::Chunked(if rest == 0 {
                        ChunkState::DataEnd
                    } else {
                        ChunkState::Data(rest)
                    });
                    return Ok(Some(data));
                }
                Framing::Chunked(ChunkState::DataEnd) => {
                    match self.read_line().await? {
                        Some(line) if line.is_empty() => {}
                        Some(_) => return Err(protocol_error("chunk data not followed by CRLF")),
                        None => return Err(protocol_error("connection closed after chunk data")),
                    }
                    self.framing = Framing::Chunked(ChunkState::Size);
                }
                Framing::Chunked(ChunkState::Trailers) => match self.read_line().await? {
                    None => self.framing = Framing::Chunked(ChunkState::Done),
                    Some(line) if line.is_empty() => {
                        self.framing = Framing::Chunked(ChunkState::Done);
                    }
                    Some(_) => {}
                },
            }
        }
    }

    /// The whole body, refused past `limit` bytes.
    async fn read_to_end(&mut self, limit: usize) -> Result<Vec<u8>, TransportError> {
        let mut out = Vec::new();
        while let Some(data) = self.next_data().await? {
            if out.len() + data.len() > limit {
                return Err(TransportError::Config(format!(
                    "Tailscale LocalAPI body exceeds the {limit}-byte limit"
                )));
            }
            out.extend_from_slice(&data);
        }
        Ok(out)
    }

    /// Up to `max` bytes of the body, for an error message; read errors end it quietly.
    async fn read_snippet(&mut self, max: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < max {
            match self.next_data().await {
                Ok(Some(data)) => {
                    let room = max - out.len();
                    out.extend_from_slice(&data[..data.len().min(room)]);
                }
                Ok(None) | Err(_) => break,
            }
        }
        out
    }
}

/// Reads response heads from `io` (skipping interim `1xx` answers) and frames the body.
async fn read_response(mut io: Box<dyn LocalApiIo>) -> Result<HttpResponse, TransportError> {
    let mut buf = BytesMut::with_capacity(READ_RESERVE);
    loop {
        let head = loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break buf.split_to(end + 4);
            }
            if buf.len() > MAX_HEAD_BYTES {
                return Err(protocol_error(format!(
                    "response head exceeds {MAX_HEAD_BYTES} bytes"
                )));
            }
            buf.reserve(READ_RESERVE);
            if io.read_buf(&mut buf).await? == 0 {
                return Err(protocol_error("connection closed before the response head"));
            }
        };
        let (status, reason, framing) = parse_head(&head)?;
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        return Ok(HttpResponse {
            status,
            reason,
            body: HttpBody { io, buf, framing },
        });
    }
}

fn parse_head(head: &[u8]) -> Result<(u16, String, Framing), TransportError> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(protocol_error(format!(
            "status line {status_line:?} is not HTTP/1.x"
        )));
    }
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .filter(|code| (100..1000).contains(code))
        .ok_or_else(|| protocol_error(format!("status line {status_line:?} has no status")))?;
    let reason = parts.next().unwrap_or("").trim().to_owned();

    let mut transfer_encoding: Option<bool> = None;
    let mut content_length: Option<u64> = None;
    for line in lines.filter(|l| !l.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| protocol_error(format!("header line {line:?} has no ':'")))?;
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            let last = value.rsplit(',').next().unwrap_or("").trim();
            transfer_encoding = Some(last.eq_ignore_ascii_case("chunked"));
        } else if name.eq_ignore_ascii_case("content-length") {
            let length: u64 = value
                .parse()
                .map_err(|_| protocol_error(format!("Content-Length {value:?} is not a number")))?;
            if content_length.is_some_and(|seen| seen != length) {
                return Err(protocol_error("conflicting Content-Length headers"));
            }
            content_length = Some(length);
        }
    }

    let framing = if (100..200).contains(&status) || status == 204 || status == 304 {
        Framing::Length(0)
    } else if let Some(chunked) = transfer_encoding {
        // RFC 9112 §6.3: Transfer-Encoding overrides Content-Length; a final coding other
        // than `chunked` delimits the body by the connection's close.
        if chunked {
            Framing::Chunked(ChunkState::Size)
        } else {
            Framing::Eof
        }
    } else if let Some(length) = content_length {
        Framing::Length(length)
    } else {
        Framing::Eof
    };
    Ok((status, reason, framing))
}

/// A LocalAPI client. It holds no connection between requests: each request opens one.
#[derive(Clone, Debug)]
pub struct LocalApiClient {
    endpoint: LocalApiEndpoint,
    timeout: Duration,
    body_limit: usize,
}

impl LocalApiClient {
    /// A client for `endpoint` with the default 10 s timeout and 4 MiB body limit.
    pub fn new(endpoint: LocalApiEndpoint) -> Self {
        Self {
            endpoint,
            timeout: DEFAULT_LOCALAPI_TIMEOUT,
            body_limit: DEFAULT_LOCALAPI_BODY_LIMIT,
        }
    }

    /// A client for this host's LocalAPI ([`LocalApiEndpoint::discover`]).
    pub fn discover() -> Result<Self, TransportError> {
        LocalApiEndpoint::discover().map(Self::new)
    }

    /// Sets the connect + response-head timeout (and the whole-exchange timeout of
    /// non-streaming requests). Zero is raised to 1 ms.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Sets the body limit, which also bounds one `watch-ipn-bus` line. Zero is raised to 1.
    #[must_use]
    pub fn with_body_limit(mut self, limit: usize) -> Self {
        self.body_limit = limit.max(1);
        self
    }

    pub fn endpoint(&self) -> &LocalApiEndpoint {
        &self.endpoint
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn body_limit(&self) -> usize {
        self.body_limit
    }

    /// `GET /localapi/v0/status`, parsed into the canonical peer view.
    pub async fn status(&self) -> Result<TailscaleStatus, TransportError> {
        let body = self.get(STATUS_PATH).await?;
        let text = String::from_utf8(body)
            .map_err(|_| TransportError::Config("LocalAPI status is not UTF-8".into()))?;
        parse_status_json(&text)
    }

    /// `GET <path>` (which must start with `/`): the body of a `2xx` answer. Any other status
    /// is a [`TransportError::Config`] naming it (e.g. `403` for a missing or wrong proof).
    pub async fn get(&self, path: &str) -> Result<Vec<u8>, TransportError> {
        self.within(async {
            let mut response = self.open(path).await?;
            if !(200..300).contains(&response.status) {
                return Err(self.status_error(path, &mut response).await);
            }
            response.body.read_to_end(self.body_limit).await
        })
        .await
    }

    /// Opens `GET /localapi/v0/watch-ipn-bus?mask=18`: the connect and response head are
    /// held to the timeout, then notifications stream for as long as `tailscaled` keeps the
    /// answer open. Dropping the stream closes the connection.
    pub async fn watch_ipn_bus(&self) -> Result<IpnBusStream, TransportError> {
        let path = format!("{IPN_BUS_PATH}?mask={IPN_BUS_MASK}");
        let response = self
            .within(async {
                let mut response = self.open(&path).await?;
                if response.status != 200 {
                    return Err(self.status_error(&path, &mut response).await);
                }
                Ok(response)
            })
            .await?;
        Ok(IpnBusStream {
            body: response.body,
            pending: BytesMut::new(),
            searched: 0,
            ended: false,
            failed: false,
            limit: self.body_limit,
        })
    }

    async fn within<T>(
        &self,
        work: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        match tokio::time::timeout(self.timeout, work).await {
            Ok(result) => result,
            Err(_) => Err(TransportError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "Tailscale LocalAPI at {} did not answer within {:?}",
                    self.endpoint, self.timeout
                ),
            ))),
        }
    }

    async fn status_error(&self, path: &str, response: &mut HttpResponse) -> TransportError {
        let snippet = response.body.read_snippet(ERROR_SNIPPET_BYTES).await;
        let snippet: String = String::from_utf8_lossy(&snippet)
            .trim()
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(200)
            .collect();
        TransportError::Config(format!(
            "Tailscale LocalAPI at {} answered {} {} to {}: {snippet}",
            self.endpoint,
            response.status,
            response.reason,
            path.split('?').next().unwrap_or(path)
        ))
    }

    fn request_bytes(&self, path: &str) -> Zeroizing<Vec<u8>> {
        let token_len = match &self.endpoint {
            LocalApiEndpoint::TcpLoopback { token, .. } => token.len() * 2 + 64,
            LocalApiEndpoint::UnixSocket(_) => 0,
        };
        let mut request = Zeroizing::new(Vec::with_capacity(256 + path.len() + token_len));
        request.extend_from_slice(b"GET ");
        request.extend_from_slice(path.as_bytes());
        request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        request.extend_from_slice(LOCALAPI_HOST.as_bytes());
        request.extend_from_slice(b"\r\nUser-Agent: plugged-in-transport\r\nAccept: */*\r\n");
        if let LocalApiEndpoint::TcpLoopback { token, .. } = &self.endpoint {
            let mut credentials = Zeroizing::new(String::with_capacity(token.len() + 1));
            credentials.push(':');
            credentials.push_str(token);
            let encoded = Zeroizing::new(base64_encode(credentials.as_bytes()));
            request.extend_from_slice(b"Authorization: Basic ");
            request.extend_from_slice(encoded.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"Connection: close\r\n\r\n");
        request
    }

    async fn connect(&self) -> Result<Box<dyn LocalApiIo>, TransportError> {
        let unreachable = |e: io::Error| {
            TransportError::Io(io::Error::new(
                e.kind(),
                format!(
                    "Tailscale LocalAPI at {} is unreachable: {e}",
                    self.endpoint
                ),
            ))
        };
        match &self.endpoint {
            #[cfg(unix)]
            LocalApiEndpoint::UnixSocket(path) => {
                let stream = tokio::net::UnixStream::connect(path)
                    .await
                    .map_err(unreachable)?;
                Ok(Box::new(stream))
            }
            #[cfg(not(unix))]
            LocalApiEndpoint::UnixSocket(_) => Err(TransportError::Config(
                "Tailscale LocalAPI Unix sockets are unsupported on this platform".into(),
            )),
            LocalApiEndpoint::TcpLoopback { port, .. } => {
                let stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, *port))
                    .await
                    .map_err(unreachable)?;
                stream.set_nodelay(true).map_err(unreachable)?;
                Ok(Box::new(stream))
            }
        }
    }

    async fn open(&self, path: &str) -> Result<HttpResponse, TransportError> {
        if !path.starts_with('/')
            || path
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(TransportError::Config(format!(
                "invalid LocalAPI request path {path:?}"
            )));
        }
        let mut io = self.connect().await?;
        let request = self.request_bytes(path);
        io.write_all(&request).await?;
        io.flush().await?;
        read_response(io).await
    }
}

// --------------------------------------------------------------------------------------------
// watch-ipn-bus
// --------------------------------------------------------------------------------------------

/// One `watch-ipn-bus` notification, read leniently: a member that is missing or `null` is
/// `None`, and members this build does not know are ignored. Structured members keep their
/// compact JSON text (crate-owned types only; no `serde_json` in the public API).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpnBusNotification {
    /// The backend state changed (`ipn.State` number as JSON, e.g. `"6"` for Running).
    pub state: Option<String>,
    /// The network map changed (JSON text).
    pub net_map: Option<String>,
    /// The preferences changed (JSON text).
    pub prefs: Option<String>,
    /// The health state changed (JSON text).
    pub health: Option<String>,
    /// Engine status (traffic counters / live DERP set) changed (JSON text).
    pub engine: Option<String>,
    /// `tailscaled` reports an error.
    pub err_message: Option<String>,
    /// `tailscaled`'s version, sent with the first notification.
    pub version: Option<String>,
}

impl IpnBusNotification {
    /// Whether the notification may change the status, so it is worth reading again.
    pub fn is_relevant(&self) -> bool {
        self.state.is_some()
            || self.net_map.is_some()
            || self.prefs.is_some()
            || self.health.is_some()
            || self.engine.is_some()
            || self.err_message.is_some()
    }

    /// The numeric `ipn.State`, when `state` holds one.
    pub fn state_code(&self) -> Option<i64> {
        self.state.as_deref().and_then(|s| s.trim().parse().ok())
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
struct RawIpnBusNotification {
    state: Option<serde_json::Value>,
    net_map: Option<serde_json::Value>,
    prefs: Option<serde_json::Value>,
    health: Option<serde_json::Value>,
    engine: Option<serde_json::Value>,
    err_message: Option<serde_json::Value>,
    version: Option<serde_json::Value>,
}

fn json_text(value: Option<serde_json::Value>) -> Option<String> {
    match value {
        None | Some(serde_json::Value::Null) => None,
        Some(other) => Some(other.to_string()),
    }
}

fn json_string(value: Option<serde_json::Value>) -> Option<String> {
    match value {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s),
        Some(other) => Some(other.to_string()),
    }
}

impl From<RawIpnBusNotification> for IpnBusNotification {
    fn from(raw: RawIpnBusNotification) -> Self {
        Self {
            state: json_text(raw.state),
            net_map: json_text(raw.net_map),
            prefs: json_text(raw.prefs),
            health: json_text(raw.health),
            engine: json_text(raw.engine),
            err_message: json_string(raw.err_message),
            version: json_string(raw.version),
        }
    }
}

fn line_too_long(limit: usize) -> TransportError {
    TransportError::Config(format!(
        "a watch-ipn-bus notification runs past the {limit}-byte limit"
    ))
}

/// One NDJSON line as a notification; `None` for a blank line.
fn parse_notification_line(
    line: &[u8],
    limit: usize,
) -> Result<Option<IpnBusNotification>, TransportError> {
    if line.len() > limit {
        return Err(line_too_long(limit));
    }
    let line = line.trim_ascii();
    if line.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice::<RawIpnBusNotification>(line)
        .map(|raw| Some(raw.into()))
        .map_err(|e| TransportError::Config(format!("watch-ipn-bus notification: {e}")))
}

/// An open `watch-ipn-bus` answer. Dropping it closes the connection.
pub struct IpnBusStream {
    body: HttpBody,
    /// Bytes after the last whole line, and how far they have been searched for `\n`.
    pending: BytesMut,
    searched: usize,
    ended: bool,
    failed: bool,
    limit: usize,
}

impl fmt::Debug for IpnBusStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpnBusStream")
            .field("pending", &self.pending.len())
            .field("ended", &self.ended)
            .field("failed", &self.failed)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl IpnBusStream {
    /// The next notification; `Ok(None)` once `tailscaled` ends the answer. Blank lines are
    /// skipped, a final line without `\n` is still read, and a line longer than the body
    /// limit is refused rather than held. After an error the stream yields `Ok(None)`.
    /// Cancel-safe: bytes already read are kept for the next call.
    pub async fn next_notification(
        &mut self,
    ) -> Result<Option<IpnBusNotification>, TransportError> {
        if self.failed {
            return Ok(None);
        }
        let result = self.next_inner().await;
        if result.is_err() {
            self.failed = true;
            self.pending.clear();
        }
        result
    }

    async fn next_inner(&mut self) -> Result<Option<IpnBusNotification>, TransportError> {
        loop {
            if let Some(at) = self.pending[self.searched..]
                .iter()
                .position(|b| *b == b'\n')
            {
                let end = self.searched + at;
                let line = self.pending.split_to(end + 1);
                self.searched = 0;
                if let Some(notification) = parse_notification_line(&line[..end], self.limit)? {
                    return Ok(Some(notification));
                }
                continue;
            }
            self.searched = self.pending.len();
            if self.pending.len() > self.limit {
                return Err(line_too_long(self.limit));
            }
            if self.ended {
                let rest = self.pending.split();
                self.searched = 0;
                return parse_notification_line(&rest, self.limit);
            }
            match self.body.next_data().await? {
                Some(data) => self.pending.extend_from_slice(&data),
                None => self.ended = true,
            }
        }
    }
}

// --------------------------------------------------------------------------------------------
// Live path watcher
// --------------------------------------------------------------------------------------------

/// One peer's route change between two status snapshots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscalePathTransition {
    pub host_name: String,
    pub tailscale_ips: Vec<IpAddr>,
    /// `None` when the peer was not in the previous snapshot (or there was none).
    pub previous: Option<NetworkPath>,
    /// `Unavailable` when the peer left the network map.
    pub current: NetworkPath,
}

/// A status snapshot and the route changes since the last update the consumer took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleStatusUpdate {
    pub status: TailscaleStatus,
    pub transitions: Vec<TailscalePathTransition>,
    /// True for the reconciliation that follows a lost `watch-ipn-bus` connection: its
    /// transitions include any that happened while disconnected.
    pub reconnected: bool,
}

/// [`TailscalePathWatcher`] tuning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TailscaleWatcherConfig {
    /// First reconnect delay; doubles per consecutive failure. Default 100 ms.
    pub initial_backoff: Duration,
    /// Reconnect delay ceiling. Default 5 s.
    pub max_backoff: Duration,
    /// LocalAPI connect / response-head timeout (and whole `status` exchange). Default 10 s.
    pub request_timeout: Duration,
}

impl Default for TailscaleWatcherConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(5),
            request_timeout: DEFAULT_LOCALAPI_TIMEOUT,
        }
    }
}

/// Route transitions from `previous` to `current`. Peers are matched by any shared Tailscale
/// address (by host and DNS name when either side has none); a peer that left the network
/// map becomes `Unavailable`. This node itself is never included.
pub fn diff_network_paths(
    previous: Option<&TailscaleStatus>,
    current: &TailscaleStatus,
) -> Vec<TailscalePathTransition> {
    let old_peers: &[TailscalePeer] = previous.map_or(&[], |s| s.peers.as_slice());
    let mut by_ip: HashMap<IpAddr, usize> = HashMap::new();
    for (index, peer) in old_peers.iter().enumerate() {
        for ip in &peer.tailscale_ips {
            by_ip.entry(*ip).or_insert(index);
        }
    }
    let mut matched = vec![false; old_peers.len()];
    let mut transitions = Vec::new();
    for peer in &current.peers {
        let old_index = peer
            .tailscale_ips
            .iter()
            .find_map(|ip| by_ip.get(ip).copied())
            .or_else(|| {
                old_peers.iter().position(|old| {
                    (old.tailscale_ips.is_empty() || peer.tailscale_ips.is_empty())
                        && old.host_name == peer.host_name
                        && old.dns_name == peer.dns_name
                })
            });
        let old_path = old_index.map(|i| {
            matched[i] = true;
            old_peers[i].network_path.clone()
        });
        if old_path.as_ref() != Some(&peer.network_path) {
            transitions.push(TailscalePathTransition {
                host_name: peer.host_name.clone(),
                tailscale_ips: peer.tailscale_ips.clone(),
                previous: old_path,
                current: peer.network_path.clone(),
            });
        }
    }
    for (old, _) in old_peers
        .iter()
        .zip(&matched)
        .filter(|(old, seen)| !**seen && old.network_path != NetworkPath::Unavailable)
    {
        transitions.push(TailscalePathTransition {
            host_name: old.host_name.clone(),
            tailscale_ips: old.tailscale_ips.clone(),
            previous: Some(old.network_path.clone()),
            current: NetworkPath::Unavailable,
        });
    }
    transitions
}

struct PendingUpdate {
    status: TailscaleStatus,
    reconnected: bool,
}

#[derive(Default)]
struct WatcherState {
    /// The newest snapshot read.
    latest: Option<TailscaleStatus>,
    /// The snapshot of the last update the consumer took (transitions are computed from it).
    delivered: Option<TailscaleStatus>,
    /// The update waiting for the consumer; newer snapshots coalesce into it.
    pending: Option<PendingUpdate>,
    finished: bool,
}

struct WatcherShared {
    state: Mutex<WatcherState>,
    notify: tokio::sync::Notify,
}

impl WatcherShared {
    fn lock(&self) -> MutexGuard<'_, WatcherState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records `status`; queues an update when it changed, or when `force`d (first
    /// snapshot, reconciliation after a reconnect).
    fn publish(&self, status: TailscaleStatus, reconnected: bool, force: bool) {
        {
            let mut state = self.lock();
            if !force && state.latest.as_ref() == Some(&status) {
                return;
            }
            state.latest = Some(status.clone());
            match &mut state.pending {
                Some(pending) => {
                    pending.status = status;
                    pending.reconnected |= reconnected;
                }
                None => {
                    state.pending = Some(PendingUpdate {
                        status,
                        reconnected,
                    })
                }
            }
        }
        self.notify.notify_one();
    }
}

/// Marks the watcher finished however its task ends (return, panic, abort).
struct FinishGuard(Arc<WatcherShared>);

impl Drop for FinishGuard {
    fn drop(&mut self) {
        self.0.lock().finished = true;
        self.0.notify.notify_one();
    }
}

/// Follows every peer's canonical [`NetworkPath`] through the LocalAPI: an initial
/// `/localapi/v0/status` snapshot, then a fresh snapshot on every relevant `watch-ipn-bus`
/// notification. A lost bus is reopened with bounded exponential backoff and the status
/// reconciled at once (`reconnected: true`). Updates a slow consumer has not taken coalesce
/// into one, whose transitions span everything since the last update taken, so the
/// background task never blocks. Dropping the watcher stops its task.
pub struct TailscalePathWatcher {
    shared: Arc<WatcherShared>,
    task: tokio::task::JoinHandle<()>,
}

impl fmt::Debug for TailscalePathWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.shared.lock();
        f.debug_struct("TailscalePathWatcher")
            .field("has_status", &state.latest.is_some())
            .field("pending_update", &state.pending.is_some())
            .field("finished", &state.finished)
            .finish_non_exhaustive()
    }
}

impl TailscalePathWatcher {
    /// Starts watching on the current Tokio runtime.
    ///
    /// # Panics
    /// When called outside a Tokio runtime.
    pub fn spawn(client: LocalApiClient, config: TailscaleWatcherConfig) -> Self {
        let shared = Arc::new(WatcherShared {
            state: Mutex::new(WatcherState::default()),
            notify: tokio::sync::Notify::new(),
        });
        let client = client.with_timeout(config.request_timeout);
        let task = tokio::spawn(run_watcher(client, config, Arc::clone(&shared)));
        Self { shared, task }
    }

    /// The next update; `None` only once the background task has ended. Cancel-safe.
    pub async fn next_update(&mut self) -> Option<TailscaleStatusUpdate> {
        loop {
            let notified = self.shared.notify.notified();
            {
                let mut state = self.shared.lock();
                if let Some(pending) = state.pending.take() {
                    let transitions = diff_network_paths(state.delivered.as_ref(), &pending.status);
                    state.delivered = Some(pending.status.clone());
                    return Some(TailscaleStatusUpdate {
                        status: pending.status,
                        transitions,
                        reconnected: pending.reconnected,
                    });
                }
                if state.finished {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// The newest snapshot read (it stays at the last good one while the LocalAPI is
    /// unreachable).
    pub fn latest_status(&self) -> Option<TailscaleStatus> {
        self.shared.lock().latest.clone()
    }

    /// The newest known route to the peer owning Tailscale address `ip`.
    pub fn peer_network_path(&self, ip: IpAddr) -> Option<NetworkPath> {
        self.shared
            .lock()
            .latest
            .as_ref()
            .and_then(|status| status.peer_by_ip(ip))
            .map(|peer| peer.network_path.clone())
    }
}

impl Drop for TailscalePathWatcher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn run_watcher(
    client: LocalApiClient,
    config: TailscaleWatcherConfig,
    shared: Arc<WatcherShared>,
) {
    let _finish = FinishGuard(Arc::clone(&shared));
    let initial = config.initial_backoff.max(Duration::from_millis(1));
    let max = config.max_backoff.max(initial);
    let mut backoff = initial;
    let mut reconnected = false;
    loop {
        let started = Instant::now();
        watch_session(&client, &shared, &mut reconnected).await;
        // A session that stayed up for a full ceiling starts the backoff over.
        if started.elapsed() >= max {
            backoff = initial;
        }
        tokio::time::sleep(backoff).await;
        backoff = backoff.saturating_mul(2).min(max);
        reconnected = shared.lock().latest.is_some();
    }
}

/// One connected period: reconcile the status, open the bus, refresh on each relevant
/// notification. Returns when the status or the bus fails.
async fn watch_session(client: &LocalApiClient, shared: &WatcherShared, reconnected: &mut bool) {
    let Ok(status) = client.status().await else {
        return;
    };
    let force = *reconnected || shared.lock().latest.is_none();
    shared.publish(status, *reconnected, force);
    *reconnected = false;

    // `mask=18` asks for the initial state at once, so the first notification also refreshes
    // anything that changed between the status read above and the bus opening.
    let Ok(mut bus) = client.watch_ipn_bus().await else {
        return;
    };
    loop {
        match bus.next_notification().await {
            Ok(Some(notification)) if notification.is_relevant() => {
                let Ok(status) = client.status().await else {
                    return;
                };
                shared.publish(status, false, false);
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_six_state_network_paths() {
        let sample = r#"{
            "Self": {
                "HostName": "mac",
                "DNSName": "mac.tailnet.ts.net.",
                "OS": "macOS",
                "TailscaleIPs": ["100.64.0.1"],
                "Online": true
            },
            "Peer": {
                "k1": {
                    "HostName": "a-active-derp",
                    "DNSName": "derp.tailnet.ts.net.",
                    "OS": "linux",
                    "TailscaleIPs": ["100.64.0.10"],
                    "Online": true,
                    "Active": true,
                    "CurAddr": "",
                    "PeerRelay": "",
                    "Relay": "fra",
                    "Protocol": "wg-v1"
                },
                "k2": {
                    "HostName": "b-direct",
                    "DNSName": "maybe.tailnet.ts.net.",
                    "OS": "linux",
                    "TailscaleIPs": ["100.64.0.2", "fd7a:115c:a1e0::2"],
                    "Online": true,
                    "Active": true,
                    "CurAddr": "192.168.0.50:41641",
                    "Relay": "lhr",
                    "Protocol": "wg-v1-ts-pqh-v1"
                },
                "k3": {
                    "HostName": "c-idle-with-home-relay",
                    "DNSName": "iphone.tailnet.ts.net.",
                    "OS": "iOS",
                    "TailscaleIPs": ["100.64.0.3"],
                    "Online": true,
                    "Active": false,
                    "CurAddr": "",
                    "Relay": "fra",
                    "Protocol": "wg-v1"
                },
                "k4": {
                    "HostName": "d-offline",
                    "DNSName": "sleep.tailnet.ts.net.",
                    "OS": "linux",
                    "TailscaleIPs": ["100.64.0.4"],
                    "Online": false,
                    "Active": false,
                    "CurAddr": "192.168.0.99:41641",
                    "Relay": "fra",
                    "Protocol": null
                },
                "k5": {
                    "HostName": "e-peer-relay",
                    "DNSName": "relaypeer.tailnet.ts.net.",
                    "OS": "linux",
                    "TailscaleIPs": ["100.64.0.5"],
                    "Online": true,
                    "Active": true,
                    "CurAddr": "",
                    "PeerRelay": "198.51.100.20:40000:vni:42",
                    "Relay": "fra",
                    "Protocol": "wg-v1-ts-pqh-v1"
                }
            }
        }"#;
        let status = parse_status_json(sample).unwrap();
        assert_eq!(status.self_peer.host_name, "mac");
        assert_eq!(status.self_peer.network_path, NetworkPath::Idle);
        assert!(!status.self_peer.hybrid_pq);
        assert_eq!(status.self_peer.ipv6(), None);
        assert_eq!(status.peers.len(), 5);

        // 0: a-active-derp -> TailscaleDerp { region: "fra" }
        assert_eq!(status.peers[0].host_name, "a-active-derp");
        assert_eq!(
            status.peers[0].network_path,
            NetworkPath::TailscaleDerp {
                region: "fra".into()
            }
        );
        assert_eq!(status.peers[0].path, TailscalePath::Relayed("fra".into()));
        assert_eq!(status.peers[0].protocol.as_deref(), Some("wg-v1"));
        assert!(!status.peers[0].hybrid_pq);

        // 1: b-direct -> TailscaleDirect
        assert_eq!(status.peers[1].host_name, "b-direct");
        assert_eq!(status.peers[1].network_path, NetworkPath::TailscaleDirect);
        assert_eq!(
            status.peers[1].path,
            TailscalePath::Direct("192.168.0.50:41641".into())
        );
        assert_eq!(status.peers[1].protocol.as_deref(), Some("wg-v1-ts-pqh-v1"));
        assert!(status.peers[1].hybrid_pq);
        assert_eq!(status.peers[1].ipv4(), Some(Ipv4Addr::new(100, 64, 0, 2)));
        assert_eq!(
            status.peers[1].ipv6(),
            Some("fd7a:115c:a1e0::2".parse::<Ipv6Addr>().unwrap())
        );

        // 2: c-idle-with-home-relay -> Idle (never mislabeled as DERP!)
        assert_eq!(status.peers[2].host_name, "c-idle-with-home-relay");
        assert_eq!(status.peers[2].network_path, NetworkPath::Idle);
        assert_eq!(status.peers[2].path, TailscalePath::Inactive);

        // 3: d-offline -> Unavailable (even with stale CurAddr/Relay)
        assert_eq!(status.peers[3].host_name, "d-offline");
        assert_eq!(status.peers[3].network_path, NetworkPath::Unavailable);
        assert_eq!(status.peers[3].path, TailscalePath::Inactive);
        assert_eq!(status.peers[3].protocol, None);

        // 4: e-peer-relay -> TailscalePeerRelay
        assert_eq!(status.peers[4].host_name, "e-peer-relay");
        assert_eq!(
            status.peers[4].network_path,
            NetworkPath::TailscalePeerRelay
        );
        assert_eq!(
            status.peers[4].path,
            TailscalePath::Relayed("198.51.100.20:40000:vni:42".into())
        );
        assert!(status.peers[4].hybrid_pq);

        assert!(!is_hybrid_pq_protocol("no-hybrid-pq"));
    }

    #[test]
    fn base64_matches_rfc4648_test_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
            (":proof-for-a-test", "OnByb29mLWZvci1hLXRlc3Q="),
        ] {
            assert_eq!(base64_encode(input.as_bytes()), expected, "{input:?}");
        }
        assert_eq!(base64_encode(&[0xfb, 0xff, 0xbf]), "+/+/");
    }

    #[test]
    fn endpoint_debug_and_display_redact_the_token() {
        let endpoint = LocalApiEndpoint::TcpLoopback {
            port: 60122,
            token: "deadbeefcafef00d".into(),
        };
        let shown = format!("{endpoint:?} | {endpoint} | {endpoint:#?}");
        assert!(!shown.contains("deadbeef"), "{shown}");
        assert!(
            shown.contains("60122") && shown.contains("redacted"),
            "{shown}"
        );
        let client = LocalApiClient::new(endpoint);
        assert!(!format!("{client:?}").contains("deadbeef"));
        let socket = LocalApiEndpoint::UnixSocket("/run/tailscale/tailscaled.sock".into());
        assert_eq!(socket.to_string(), "unix:/run/tailscale/tailscaled.sock");
    }

    #[test]
    fn ipn_bus_notifications_parse_leniently_and_classify_relevance() {
        let parse = |line: &str| parse_notification_line(line.as_bytes(), 1024).unwrap();
        assert_eq!(parse("   \r"), None);
        let version = parse(r#"{"Version":"1.90.0","Unknown":[1,2]}"#).unwrap();
        assert_eq!(version.version.as_deref(), Some("1.90.0"));
        assert!(!version.is_relevant());
        let state = parse(r#"{"State":6}"#).unwrap();
        assert_eq!(state.state_code(), Some(6));
        assert!(state.is_relevant());
        let nulls = parse(r#"{"Prefs":null,"State":null,"NetMap":null}"#).unwrap();
        assert_eq!(nulls, IpnBusNotification::default());
        assert!(!nulls.is_relevant());
        for line in [
            r#"{"NetMap":{"Peers":[]}}"#,
            r#"{"Prefs":{"WantRunning":true}}"#,
            r#"{"Health":{"Warnings":{}}}"#,
            r#"{"Engine":{"RBytes":1,"WBytes":2}}"#,
            r#"{"ErrMessage":"boom"}"#,
        ] {
            assert!(parse(line).unwrap().is_relevant(), "{line}");
        }
        assert_eq!(
            parse(r#"{"NetMap":{"Peers":[]}}"#)
                .unwrap()
                .net_map
                .as_deref(),
            Some(r#"{"Peers":[]}"#)
        );
        assert!(parse_notification_line(b"{not json", 1024).is_err());
        assert!(parse_notification_line(&[b' '; 2048], 1024).is_err());
    }

    fn peer(host: &str, ip: &str, online: bool, extra: &str) -> String {
        format!(
            r#""{host}":{{"HostName":"{host}","DNSName":"{host}.ts.net.","TailscaleIPs":["{ip}"],"Online":{online}{extra}}}"#
        )
    }

    fn status_of(peers: &[String]) -> TailscaleStatus {
        parse_status_json(&format!(
            r#"{{"Self":{{"HostName":"me","TailscaleIPs":["100.64.0.1"],"Online":true}},"Peer":{{{}}}}}"#,
            peers.join(",")
        ))
        .unwrap()
    }

    #[test]
    fn diff_network_paths_reports_changes_arrivals_and_departures() {
        let before = status_of(&[
            peer("a", "100.64.0.2", true, ""),
            peer("b", "100.64.0.3", true, r#","CurAddr":"192.0.2.3:41641""#),
            peer("c", "100.64.0.4", true, ""),
        ]);
        let initial = diff_network_paths(None, &before);
        assert_eq!(initial.len(), 3);
        assert!(initial.iter().all(|t| t.previous.is_none()));

        let after = status_of(&[
            // a: renamed but same address -> matched, Idle -> DERP.
            peer("a2", "100.64.0.2", true, r#","Active":true,"Relay":"fra""#),
            // b: unchanged -> no transition.
            peer("b", "100.64.0.3", true, r#","CurAddr":"192.0.2.3:41641""#),
            // d: new.
            peer("d", "100.64.0.5", false, ""),
        ]);
        let transitions = diff_network_paths(Some(&before), &after);
        assert_eq!(
            transitions,
            vec![
                TailscalePathTransition {
                    host_name: "a2".into(),
                    tailscale_ips: vec!["100.64.0.2".parse().unwrap()],
                    previous: Some(NetworkPath::Idle),
                    current: NetworkPath::TailscaleDerp {
                        region: "fra".into()
                    },
                },
                TailscalePathTransition {
                    host_name: "d".into(),
                    tailscale_ips: vec!["100.64.0.5".parse().unwrap()],
                    previous: None,
                    current: NetworkPath::Unavailable,
                },
                TailscalePathTransition {
                    host_name: "c".into(),
                    tailscale_ips: vec!["100.64.0.4".parse().unwrap()],
                    previous: Some(NetworkPath::Idle),
                    current: NetworkPath::Unavailable,
                },
            ]
        );
        assert!(diff_network_paths(Some(&after), &after).is_empty());
    }

    /// A connection that hands out its scripted response one byte per read, so every framing
    /// boundary (chunk sizes, CRLFs, JSON objects, lines) is split across reads.
    struct Trickle {
        data: Vec<u8>,
        at: usize,
    }

    impl Trickle {
        fn boxed(data: &[u8]) -> Box<dyn LocalApiIo> {
            Box::new(Self {
                data: data.to_vec(),
                at: 0,
            })
        }
    }

    impl AsyncRead for Trickle {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.at < this.data.len() && buf.remaining() > 0 {
                buf.put_slice(&this.data[this.at..=this.at]);
                this.at += 1;
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Trickle {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn chunked(pieces: &[&[u8]]) -> Vec<u8> {
        let mut out = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for piece in pieces {
            out.extend_from_slice(format!("{:x};ext=1\r\n", piece.len()).as_bytes());
            out.extend_from_slice(piece);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"0\r\nX-Trailer: yes\r\n\r\n");
        out
    }

    async fn bus_over(io: Box<dyn LocalApiIo>, limit: usize) -> IpnBusStream {
        let response = read_response(io).await.unwrap();
        assert_eq!(response.status, 200);
        IpnBusStream {
            body: response.body,
            pending: BytesMut::new(),
            searched: 0,
            ended: false,
            failed: false,
            limit,
        }
    }

    const BUS_SCRIPT: [&[u8]; 4] = [
        b"{\"Version\":\"1.90.0\"}\n{\"Sta",
        b"te\":6,\"Unknown\":[1]}\n\n\r\n{\"NetMap\":{\"Peers\":[]}}\n",
        b"{\"Prefs\":null,\"State\":null}\r\n{\"Engine\":{}}\n",
        b"{\"ErrMessage\":\"boom\"}",
    ];

    async fn assert_bus_script(bus: &mut IpnBusStream) {
        let first = bus.next_notification().await.unwrap().unwrap();
        assert_eq!(first.version.as_deref(), Some("1.90.0"));
        assert!(!first.is_relevant());
        let state = bus.next_notification().await.unwrap().unwrap();
        assert_eq!(state.state_code(), Some(6));
        let net_map = bus.next_notification().await.unwrap().unwrap();
        assert!(net_map.net_map.is_some() && net_map.is_relevant());
        let nulls = bus.next_notification().await.unwrap().unwrap();
        assert!(!nulls.is_relevant());
        let engine = bus.next_notification().await.unwrap().unwrap();
        assert!(engine.engine.is_some() && engine.is_relevant());
        // The final line has no `\n`: it is still read once the body ends.
        let error = bus.next_notification().await.unwrap().unwrap();
        assert_eq!(error.err_message.as_deref(), Some("boom"));
        assert_eq!(bus.next_notification().await.unwrap(), None);
        assert_eq!(bus.next_notification().await.unwrap(), None);
    }

    #[tokio::test]
    async fn ipn_bus_reads_chunked_ndjson_split_across_every_read() {
        let mut bus = bus_over(Trickle::boxed(&chunked(&BUS_SCRIPT)), 1024).await;
        assert_bus_script(&mut bus).await;
    }

    #[tokio::test]
    async fn ipn_bus_reads_non_chunked_bodies_by_length_and_eof() {
        let body = BUS_SCRIPT.concat();
        let mut eof = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        eof.extend_from_slice(&body);
        assert_bus_script(&mut bus_over(Trickle::boxed(&eof), 1024).await).await;

        let mut length =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        length.extend_from_slice(&body);
        length.extend_from_slice(b"{\"State\":1}\n"); // past Content-Length: never read
        assert_bus_script(&mut bus_over(Trickle::boxed(&length), 1024).await).await;
    }

    #[tokio::test]
    async fn ipn_bus_refuses_an_oversized_line_then_ends() {
        let long = vec![b'a'; 3000];
        let mut bus = bus_over(Trickle::boxed(&chunked(&[&long, b"\n"])), 1024).await;
        let error = bus.next_notification().await.unwrap_err();
        assert!(error.to_string().contains("1024-byte limit"), "{error}");
        assert_eq!(bus.next_notification().await.unwrap(), None);
    }

    #[tokio::test]
    async fn http_framing_reads_bodies_and_rejects_malformed_responses() {
        // Interim 100 Continue, then a chunked body.
        let mut continued = b"HTTP/1.1 100 Continue\r\n\r\n".to_vec();
        continued.extend_from_slice(&chunked(&[b"hel", b"lo"]));
        let mut response = read_response(Trickle::boxed(&continued)).await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body.read_to_end(64).await.unwrap(), b"hello");

        // Body limit.
        let mut response = read_response(Trickle::boxed(&chunked(&[b"0123456789"])))
            .await
            .unwrap();
        assert!(response.body.read_to_end(5).await.is_err());

        // Truncated Content-Length body.
        let mut response = read_response(Trickle::boxed(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
        ))
        .await
        .unwrap();
        assert!(response.body.read_to_end(64).await.is_err());

        // Bad chunk size, missing CRLF after chunk data, non-HTTP status line, truncated head.
        for bad in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXY0\r\n\r\n",
        ] {
            let mut response = read_response(Trickle::boxed(bad)).await.unwrap();
            assert!(response.body.read_to_end(64).await.is_err());
        }
        assert!(
            read_response(Trickle::boxed(b"SSH-2.0-OpenSSH\r\n\r\n"))
                .await
                .is_err()
        );
        assert!(
            read_response(Trickle::boxed(b"HTTP/1.1 200 OK\r\n"))
                .await
                .is_err()
        );
        assert!(
            read_response(Trickle::boxed(
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"
            ))
            .await
            .is_err()
        );
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::net::{TcpListener, UnixListener, UnixStream};
        use tokio::sync::mpsc;

        static SEQ: AtomicU64 = AtomicU64::new(0);

        /// Unique scratch directory removed on drop (short: Unix socket paths cap at 104 bytes).
        struct Scratch(PathBuf);

        impl Scratch {
            fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "pits-{}-{}",
                    std::process::id(),
                    SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                let _ = std::fs::remove_dir_all(&path);
                std::fs::create_dir_all(&path).unwrap();
                Self(path)
            }

            fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn search(scratch: &Scratch) -> LocalApiSearchPaths {
            LocalApiSearchPaths {
                macos_shared_dir: Some(scratch.path().join("Library/Tailscale")),
                macos_group_containers: Some(scratch.path().join("Group Containers")),
                unix_sockets: vec![
                    scratch.path().join("missing.sock"),
                    scratch.path().join("tailscaled.sock"),
                ],
            }
        }

        #[test]
        fn discovers_macos_standalone_ipnport_symlink_and_plain_file() {
            let scratch = Scratch::new();
            let paths = search(&scratch);
            let shared = paths.macos_shared_dir.clone().unwrap();
            std::fs::create_dir_all(&shared).unwrap();

            // Symlink form: `ipnport -> 60122`.
            std::os::unix::fs::symlink("60122", shared.join("ipnport")).unwrap();
            std::fs::write(shared.join("sameuserproof-60122"), "0a1b2c3d4e5f\n").unwrap();
            assert_eq!(
                LocalApiEndpoint::discover_from(&paths).unwrap(),
                LocalApiEndpoint::TcpLoopback {
                    port: 60122,
                    token: "0a1b2c3d4e5f".into()
                }
            );

            // Plain-file form: `ipnport` holds `60123\n`.
            std::fs::remove_file(shared.join("ipnport")).unwrap();
            std::fs::write(shared.join("ipnport"), "60123\n").unwrap();
            std::fs::write(shared.join("sameuserproof-60123"), "  feedface  \n").unwrap();
            assert_eq!(
                LocalApiEndpoint::discover_from(&paths).unwrap(),
                LocalApiEndpoint::TcpLoopback {
                    port: 60123,
                    token: "feedface".into()
                }
            );
        }

        #[test]
        fn discovers_mac_app_store_group_container_proofs() {
            let scratch = Scratch::new();
            let paths = search(&scratch);
            let shared = paths.macos_shared_dir.clone().unwrap();
            let groups = paths.macos_group_containers.clone().unwrap();
            let container = groups.join("W5364U7YZB.io.tailscale.ipn.macos");
            std::fs::create_dir_all(&container).unwrap();
            std::fs::create_dir_all(groups.join("group.com.example.other")).unwrap();
            std::fs::write(
                groups.join("group.com.example.other/sameuserproof-60124"),
                "wrong",
            )
            .unwrap();

            // `ipnport` in the shared dir, proof in the Group Container.
            std::fs::create_dir_all(&shared).unwrap();
            std::os::unix::fs::symlink("60124", shared.join("ipnport")).unwrap();
            std::fs::write(container.join("sameuserproof-60124"), "abcdef0123\n").unwrap();
            assert_eq!(
                LocalApiEndpoint::discover_from(&paths).unwrap(),
                LocalApiEndpoint::TcpLoopback {
                    port: 60124,
                    token: "abcdef0123".into()
                }
            );

            // No shared dir at all: `ipnport` + proof live inside the Group Container.
            std::fs::remove_dir_all(&shared).unwrap();
            std::os::unix::fs::symlink("60125", container.join("ipnport")).unwrap();
            std::fs::write(container.join("sameuserproof-60125"), "9876543210\n").unwrap();
            assert_eq!(
                LocalApiEndpoint::discover_from(&paths).unwrap(),
                LocalApiEndpoint::TcpLoopback {
                    port: 60125,
                    token: "9876543210".into()
                }
            );
        }

        #[test]
        fn discovery_falls_back_to_unix_sockets_and_explains_failures() {
            let scratch = Scratch::new();
            let paths = search(&scratch);
            let shared = paths.macos_shared_dir.clone().unwrap();
            std::fs::create_dir_all(&shared).unwrap();

            // Nothing at all.
            let error = LocalApiEndpoint::discover_from(&paths).unwrap_err();
            assert!(error.to_string().contains("tailscaled.sock"), "{error}");

            // A port without any proof, an unusable proof, then a Unix socket.
            std::os::unix::fs::symlink("60126", shared.join("ipnport")).unwrap();
            let error = LocalApiEndpoint::discover_from(&paths).unwrap_err();
            assert!(error.to_string().contains("sameuserproof-60126"), "{error}");
            std::fs::write(shared.join("sameuserproof-60126"), "sec ret\n").unwrap();
            let error = LocalApiEndpoint::discover_from(&paths).unwrap_err();
            assert!(error.to_string().contains("not visible ASCII"), "{error}");
            assert!(!error.to_string().contains("sec ret"), "{error}");

            std::fs::write(scratch.path().join("tailscaled.sock"), "").unwrap();
            assert_eq!(
                LocalApiEndpoint::discover_from(&paths).unwrap(),
                LocalApiEndpoint::UnixSocket(scratch.path().join("tailscaled.sock"))
            );

            // A port that is not a port.
            std::fs::remove_file(shared.join("ipnport")).unwrap();
            std::fs::write(shared.join("ipnport"), "not-a-port").unwrap();
            std::fs::remove_file(scratch.path().join("tailscaled.sock")).unwrap();
            let error = LocalApiEndpoint::discover_from(&paths).unwrap_err();
            assert!(error.to_string().contains("not a TCP port"), "{error}");
        }

        /// Reads one request head.
        async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> String {
            let mut seen = Vec::new();
            let mut buffer = [0u8; 4096];
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buffer).await.unwrap();
                assert!(n > 0, "the client closed before its request's end");
                seen.extend_from_slice(&buffer[..n]);
            }
            String::from_utf8(seen).unwrap()
        }

        async fn respond<S: AsyncWrite + Unpin>(stream: &mut S, status: &str, body: &[u8]) {
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            stream.flush().await.unwrap();
        }

        async fn chunk<S: AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) {
            let mut out = format!("{:x}\r\n", data.len()).into_bytes();
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
            stream.write_all(&out).await.unwrap();
            stream.flush().await.unwrap();
        }

        const STREAMING: &[u8] =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";

        fn small_status() -> String {
            r#"{"Self":{"HostName":"me","TailscaleIPs":["100.64.0.1"],"Online":true},"Peer":{"k":{"HostName":"desk","TailscaleIPs":["100.64.0.7"],"Online":true,"CurAddr":"192.0.2.7:41641"}}}"#.into()
        }

        #[tokio::test]
        async fn unix_socket_localapi_serves_status_and_streams_the_ipn_bus() {
            let scratch = Scratch::new();
            let socket = scratch.path().join("ts.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let (read_first_tx, read_first_rx) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(async move {
                let (mut status, _) = listener.accept().await.unwrap();
                let head = read_head(&mut status).await;
                assert!(
                    head.starts_with("GET /localapi/v0/status HTTP/1.1\r\n"),
                    "{head}"
                );
                let lower = head.to_ascii_lowercase();
                assert!(
                    lower.contains("\r\nhost: local-tailscaled.sock\r\n"),
                    "{head}"
                );
                assert!(!lower.contains("authorization"), "{head}");
                respond(&mut status, "200 OK", small_status().as_bytes()).await;

                let (mut bus, _) = listener.accept().await.unwrap();
                let head = read_head(&mut bus).await;
                assert!(
                    head.starts_with("GET /localapi/v0/watch-ipn-bus?mask=18 HTTP/1.1\r\n"),
                    "{head}"
                );
                bus.write_all(STREAMING).await.unwrap();
                chunk(&mut bus, BUS_SCRIPT[0]).await;
                // The object split across chunks is assembled from two separate reads.
                read_first_rx.await.unwrap();
                for piece in &BUS_SCRIPT[1..] {
                    chunk(&mut bus, piece).await;
                }
                bus.write_all(b"0\r\n\r\n").await.unwrap();
            });

            let client = LocalApiClient::new(LocalApiEndpoint::UnixSocket(socket));
            let status = client.status().await.unwrap();
            assert_eq!(status.peers[0].network_path, NetworkPath::TailscaleDirect);

            let mut bus = client.watch_ipn_bus().await.unwrap();
            let first = bus.next_notification().await.unwrap().unwrap();
            assert_eq!(first.version.as_deref(), Some("1.90.0"));
            read_first_tx.send(()).unwrap();
            let state = bus.next_notification().await.unwrap().unwrap();
            assert_eq!(state.state_code(), Some(6));
            while bus.next_notification().await.unwrap().is_some() {}
            server.await.unwrap();

            let gone = LocalApiClient::new(LocalApiEndpoint::UnixSocket(
                scratch.path().join("none.sock"),
            ));
            assert!(matches!(gone.status().await, Err(TransportError::Io(_))));
        }

        #[tokio::test]
        async fn tcp_loopback_localapi_sends_basic_auth_and_maps_403() {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                for _ in 0..4 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let head = read_head(&mut stream).await;
                    let lower = head.to_ascii_lowercase();
                    assert!(
                        lower.contains("\r\nhost: local-tailscaled.sock\r\n"),
                        "{head}"
                    );
                    // Independently computed: base64(":proof-for-a-test").
                    if !head.contains("\r\nAuthorization: Basic OnByb29mLWZvci1hLXRlc3Q=\r\n") {
                        respond(
                            &mut stream,
                            "403 Forbidden",
                            b"invalid localapi credentials\n",
                        )
                        .await;
                        continue;
                    }
                    if head.starts_with("GET /localapi/v0/status ") {
                        let body = small_status();
                        let (a, b) = body.split_at(body.len() / 2);
                        stream.write_all(STREAMING).await.unwrap();
                        chunk(&mut stream, a.as_bytes()).await;
                        chunk(&mut stream, b.as_bytes()).await;
                        stream.write_all(b"0\r\n\r\n").await.unwrap();
                    } else {
                        assert!(head.starts_with("GET /localapi/v0/watch-ipn-bus?mask=18 "));
                        // No framing headers: the body runs to the connection's close.
                        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                        stream
                            .write_all(b"{\"State\":6}\n\n{\"NetMap\":{}}")
                            .await
                            .unwrap();
                    }
                }
            });

            let good = LocalApiClient::new(LocalApiEndpoint::TcpLoopback {
                port,
                token: "proof-for-a-test".into(),
            });
            assert_eq!(good.status().await.unwrap().peers[0].host_name, "desk");
            let mut bus = good.watch_ipn_bus().await.unwrap();
            assert_eq!(
                bus.next_notification().await.unwrap().unwrap().state_code(),
                Some(6)
            );
            assert!(
                bus.next_notification()
                    .await
                    .unwrap()
                    .unwrap()
                    .net_map
                    .is_some()
            );
            assert_eq!(bus.next_notification().await.unwrap(), None);

            for token in ["wrong", ""] {
                let bad = LocalApiClient::new(LocalApiEndpoint::TcpLoopback {
                    port,
                    token: token.into(),
                });
                match bad.status().await.unwrap_err() {
                    TransportError::Config(message) => {
                        assert!(message.contains("403 Forbidden"), "{message}");
                        assert!(message.contains("/localapi/v0/status"), "{message}");
                        assert!(
                            message.contains("invalid localapi credentials"),
                            "{message}"
                        );
                        assert!(!message.contains("proof-for-a-test"), "{message}");
                    }
                    other => panic!("expected Config, got {other}"),
                }
            }
            server.await.unwrap();
        }

        #[tokio::test]
        async fn a_silent_localapi_hits_the_head_timeout() {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let (stream2, _) = listener.accept().await.unwrap();
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop((stream, stream2));
            });
            let client = LocalApiClient::new(LocalApiEndpoint::TcpLoopback {
                port,
                token: "t".into(),
            })
            .with_timeout(Duration::from_millis(100));
            let started = Instant::now();
            match client.status().await.unwrap_err() {
                TransportError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::TimedOut),
                other => panic!("expected a timeout, got {other}"),
            }
            match client.watch_ipn_bus().await.unwrap_err() {
                TransportError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::TimedOut),
                other => panic!("expected a timeout, got {other}"),
            }
            assert!(started.elapsed() < Duration::from_secs(3));
            server.abort();
        }

        // ---- TailscalePathWatcher end-to-end --------------------------------------------

        fn desk(state: &str) -> &'static str {
            match state {
                "idle" => r#""Online":true,"Active":false,"CurAddr":"","Relay":"fra""#,
                "derp" => r#""Online":true,"Active":true,"CurAddr":"","Relay":"fra""#,
                "peer-relay" => {
                    r#""Online":true,"Active":true,"CurAddr":"","PeerRelay":"198.51.100.20:40000:vni:7","Relay":"fra""#
                }
                "direct" => {
                    r#""Online":true,"Active":true,"CurAddr":"192.0.2.7:41641","Relay":"fra""#
                }
                "offline" => r#""Online":false,"Active":false,"CurAddr":"","Relay":"fra""#,
                other => panic!("unknown state {other}"),
            }
        }

        fn status_json(desk_state: &str) -> String {
            format!(
                r#"{{"Self":{{"HostName":"me","TailscaleIPs":["100.64.0.1"],"Online":true}},"Peer":{{
                    "k1":{{"HostName":"desk","DNSName":"desk.ts.net.","TailscaleIPs":["100.64.0.7","fd7a:115c:a1e0::7"],{}}},
                    "k2":{{"HostName":"zz-stable","TailscaleIPs":["100.64.0.9"],"Online":true,"CurAddr":"192.0.2.9:41641"}}
                }}}}"#,
                desk(desk_state)
            )
        }

        /// A LocalAPI over a Unix socket: status from shared state (the first `fail_first`
        /// requests answer 503), bus connections handed to the test after their head.
        struct MockLocalApi {
            status: Arc<Mutex<String>>,
            hits: Arc<Mutex<Vec<Instant>>>,
            buses: mpsc::UnboundedReceiver<UnixStream>,
            server: tokio::task::JoinHandle<()>,
        }

        impl MockLocalApi {
            fn spawn(listener: UnixListener, status: String, fail_first: usize) -> Self {
                let status = Arc::new(Mutex::new(status));
                let hits = Arc::new(Mutex::new(Vec::new()));
                let (bus_tx, buses) = mpsc::unbounded_channel();
                let (s, h) = (Arc::clone(&status), Arc::clone(&hits));
                let server = tokio::spawn(async move {
                    loop {
                        let (mut stream, _) = listener.accept().await.unwrap();
                        let (status, hits, bus_tx) =
                            (Arc::clone(&s), Arc::clone(&h), bus_tx.clone());
                        tokio::spawn(async move {
                            let head = read_head(&mut stream).await;
                            if head.starts_with("GET /localapi/v0/status ") {
                                let (index, body) = {
                                    let mut hits = hits.lock().unwrap();
                                    hits.push(Instant::now());
                                    (hits.len() - 1, status.lock().unwrap().clone())
                                };
                                if index < fail_first {
                                    respond(&mut stream, "503 Service Unavailable", b"starting")
                                        .await;
                                } else {
                                    respond(&mut stream, "200 OK", body.as_bytes()).await;
                                }
                            } else {
                                assert!(
                                    head.starts_with("GET /localapi/v0/watch-ipn-bus?mask=18 "),
                                    "{head}"
                                );
                                stream.write_all(STREAMING).await.unwrap();
                                let _ = bus_tx.send(stream);
                            }
                        });
                    }
                });
                Self {
                    status,
                    hits,
                    buses,
                    server,
                }
            }

            fn set_status(&self, json: String) {
                *self.status.lock().unwrap() = json;
            }

            /// Waits until exactly `count` status requests have been answered, so a status
            /// change made afterwards cannot be read by a refresh still in flight.
            async fn settle(&self, count: usize) {
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    let seen = self.hits.lock().unwrap().len();
                    assert!(seen <= count, "{seen} status requests, expected {count}");
                    if seen == count {
                        return;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "{seen} of {count} status requests"
                    );
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }

            async fn next_bus(&mut self) -> UnixStream {
                tokio::time::timeout(Duration::from_secs(5), self.buses.recv())
                    .await
                    .expect("the watcher opens watch-ipn-bus")
                    .unwrap()
            }
        }

        impl Drop for MockLocalApi {
            fn drop(&mut self) {
                self.server.abort();
            }
        }

        async fn next(watcher: &mut TailscalePathWatcher) -> TailscaleStatusUpdate {
            tokio::time::timeout(Duration::from_secs(5), watcher.next_update())
                .await
                .expect("an update within 5 s")
                .expect("the watcher is running")
        }

        fn desk_ips() -> Vec<IpAddr> {
            vec![
                "100.64.0.7".parse().unwrap(),
                "fd7a:115c:a1e0::7".parse().unwrap(),
            ]
        }

        fn desk_transition(
            previous: Option<NetworkPath>,
            current: NetworkPath,
        ) -> TailscalePathTransition {
            TailscalePathTransition {
                host_name: "desk".into(),
                tailscale_ips: desk_ips(),
                previous,
                current,
            }
        }

        #[tokio::test]
        async fn path_watcher_follows_the_bus_and_reconciles_after_reconnect() {
            let scratch = Scratch::new();
            let socket = scratch.path().join("ts.sock");
            let mut mock =
                MockLocalApi::spawn(UnixListener::bind(&socket).unwrap(), status_json("idle"), 0);
            let config = TailscaleWatcherConfig {
                initial_backoff: Duration::from_millis(40),
                max_backoff: Duration::from_secs(30),
                request_timeout: Duration::from_secs(2),
            };
            let mut watcher = TailscalePathWatcher::spawn(
                LocalApiClient::new(LocalApiEndpoint::UnixSocket(socket)),
                config,
            );

            // 1. Initial snapshot: every peer arrives with `previous: None`.
            let initial = next(&mut watcher).await;
            assert!(!initial.reconnected);
            assert_eq!(initial.transitions.len(), 2);
            assert_eq!(
                initial.transitions[0],
                desk_transition(None, NetworkPath::Idle)
            );
            assert_eq!(initial.transitions[1].current, NetworkPath::TailscaleDirect);
            let v4: IpAddr = "100.64.0.7".parse().unwrap();
            let v6: IpAddr = "fd7a:115c:a1e0::7".parse().unwrap();
            assert_eq!(watcher.peer_network_path(v4), Some(NetworkPath::Idle));
            assert_eq!(watcher.peer_network_path(v6), Some(NetworkPath::Idle));
            assert_eq!(
                watcher.peer_network_path("100.64.0.99".parse().unwrap()),
                None
            );

            // 2. Live bus: the initial-state notification (nothing changed), a non-relevant
            //    version line and blank lines emit nothing.
            let mut bus = mock.next_bus().await;
            chunk(
                &mut bus,
                b"{\"Version\":\"1.90.0\",\"State\":6}\n\n{\"Version\":\"1.90.0\"}\n",
            )
            .await;

            // 3. Each relevant notification (split across chunks) drives exactly one transition.
            let mut previous = NetworkPath::Idle;
            for (state, expected) in [
                (
                    "derp",
                    NetworkPath::TailscaleDerp {
                        region: "fra".into(),
                    },
                ),
                ("peer-relay", NetworkPath::TailscalePeerRelay),
                ("direct", NetworkPath::TailscaleDirect),
                ("offline", NetworkPath::Unavailable),
            ] {
                mock.set_status(status_json(state));
                chunk(&mut bus, b"{\"NetMap\":{\"Pe").await;
                chunk(&mut bus, b"ers\":[]}}\n").await;
                let update = next(&mut watcher).await;
                assert!(!update.reconnected, "{state}");
                assert_eq!(
                    update.transitions,
                    vec![desk_transition(Some(previous.clone()), expected.clone())],
                    "{state}"
                );
                assert_eq!(watcher.peer_network_path(v4), Some(expected.clone()));
                assert_eq!(watcher.latest_status(), Some(update.status));
                previous = expected;
            }

            // 4. The peer comes back while the bus is down: the server ends the stream, the
            //    watcher backs off, reconnects and reconciles the missed transition.
            // Initial snapshot + the bus's initial-state notification + one per step.
            mock.settle(6).await;
            mock.set_status(status_json("direct"));
            let dropped = Instant::now();
            bus.write_all(b"0\r\n\r\n").await.unwrap();
            drop(bus);
            let update = next(&mut watcher).await;
            let waited = dropped.elapsed();
            assert!(update.reconnected);
            assert_eq!(
                update.transitions,
                vec![desk_transition(
                    Some(NetworkPath::Unavailable),
                    NetworkPath::TailscaleDirect
                )]
            );
            assert!(
                waited >= Duration::from_millis(40),
                "backoff honoured: {waited:?}"
            );
            assert!(
                waited < Duration::from_secs(3),
                "backoff bounded: {waited:?}"
            );

            // 5. The bus is reopened and live updates resume.
            let mut bus = mock.next_bus().await;
            mock.set_status(status_json("derp"));
            chunk(&mut bus, b"{\"Engine\":{\"RBytes\":1}}\n").await;
            let update = next(&mut watcher).await;
            assert!(!update.reconnected);
            assert_eq!(
                update.transitions,
                vec![desk_transition(
                    Some(NetworkPath::TailscaleDirect),
                    NetworkPath::TailscaleDerp {
                        region: "fra".into()
                    }
                )]
            );

            // 6. Dropping the watcher closes its bus connection.
            drop(watcher);
            let mut buffer = [0u8; 16];
            let read = tokio::time::timeout(Duration::from_secs(5), bus.read(&mut buffer))
                .await
                .expect("the watcher's connection closes on drop")
                .unwrap();
            assert_eq!(read, 0);
        }

        #[tokio::test]
        async fn path_watcher_backs_off_exponentially_up_to_the_ceiling() {
            let scratch = Scratch::new();
            let socket = scratch.path().join("ts.sock");
            let mock =
                MockLocalApi::spawn(UnixListener::bind(&socket).unwrap(), status_json("idle"), 4);
            let config = TailscaleWatcherConfig {
                initial_backoff: Duration::from_millis(20),
                max_backoff: Duration::from_millis(50),
                request_timeout: Duration::from_secs(2),
            };
            let mut watcher = TailscalePathWatcher::spawn(
                LocalApiClient::new(LocalApiEndpoint::UnixSocket(socket)),
                config,
            );
            let update = next(&mut watcher).await;
            // The first good snapshot is not a reconnection: no snapshot preceded it.
            assert!(!update.reconnected);
            assert_eq!(
                update.transitions[0],
                desk_transition(None, NetworkPath::Idle)
            );

            let hits = mock.hits.lock().unwrap().clone();
            assert!(hits.len() >= 5, "{} status requests", hits.len());
            let gaps: Vec<Duration> = hits.windows(2).map(|w| w[1] - w[0]).collect();
            for (gap, floor) in gaps.iter().zip([20u64, 40, 50, 50]) {
                assert!(*gap >= Duration::from_millis(floor), "{gaps:?}");
                assert!(
                    *gap < Duration::from_millis(floor) + Duration::from_secs(1),
                    "{gaps:?}"
                );
            }
        }

        #[tokio::test]
        async fn slow_consumers_get_coalesced_updates() {
            let scratch = Scratch::new();
            let socket = scratch.path().join("ts.sock");
            let mut mock =
                MockLocalApi::spawn(UnixListener::bind(&socket).unwrap(), status_json("idle"), 0);
            let mut watcher = TailscalePathWatcher::spawn(
                LocalApiClient::new(LocalApiEndpoint::UnixSocket(socket)),
                TailscaleWatcherConfig::default(),
            );
            assert_eq!(next(&mut watcher).await.transitions.len(), 2);
            let mut bus = mock.next_bus().await;
            for state in ["derp", "direct"] {
                mock.set_status(status_json(state));
                chunk(&mut bus, b"{\"NetMap\":{}}\n").await;
                let path = match state {
                    "derp" => NetworkPath::TailscaleDerp {
                        region: "fra".into(),
                    },
                    _ => NetworkPath::TailscaleDirect,
                };
                let deadline = Instant::now() + Duration::from_secs(5);
                while watcher.peer_network_path("100.64.0.7".parse().unwrap()) != Some(path.clone())
                {
                    assert!(Instant::now() < deadline, "watcher never saw {state}");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            let update = next(&mut watcher).await;
            assert_eq!(
                update.transitions,
                vec![desk_transition(
                    Some(NetworkPath::Idle),
                    NetworkPath::TailscaleDirect
                )]
            );
        }
    }

    #[test]
    fn lan_proximity_hint_detects_same_lan_vs_different_nat_and_derp() {
        use plugged_in_platform::InterfaceAddr;

        let local = vec![InterfaceAddr {
            if_name: "wlp2s0".into(),
            if_index: 3,
            ip: "192.168.0.65".parse().unwrap(),
            is_up: true,
            is_running: true,
            is_loopback: false,
            is_point_to_point: false,
            is_tunnel_or_virtual: false,
        }];
        let json = r#"{
            "Self": {"HostName": "linux", "TailscaleIPs": ["100.64.0.1"], "Online": true},
            "Peer": {
                "p1": {"HostName": "mac", "TailscaleIPs": ["100.64.0.2"], "Online": true, "Active": true, "CurAddr": "192.168.0.12:41641"},
                "p2": {"HostName": "paris", "TailscaleIPs": ["100.64.0.3"], "Online": true, "Active": true, "CurAddr": "51.159.211.160:41641"},
                "p3": {"HostName": "derp-box", "TailscaleIPs": ["100.64.0.4"], "Online": true, "Active": true, "CurAddr": "", "Relay": "fra"},
                "p4": {"HostName": "idle-box", "TailscaleIPs": ["100.64.0.5"], "Online": true, "Active": false, "CurAddr": ""}
            }
        }"#;
        let status = parse_status_json(json).unwrap();
        assert_eq!(
            status.lan_proximity_hint_for_peer("100.64.0.2".parse().unwrap(), &local),
            TailscaleLanProximityHint::SameLan {
                direct_ip: "192.168.0.12".parse().unwrap()
            }
        );
        assert_eq!(
            status.lan_proximity_hint_for_peer("100.64.0.3".parse().unwrap(), &local),
            TailscaleLanProximityHint::DifferentNat
        );
        assert_eq!(
            status.lan_proximity_hint_for_peer("100.64.0.4".parse().unwrap(), &local),
            TailscaleLanProximityHint::DifferentNat
        );
        assert_eq!(
            status.lan_proximity_hint_for_peer("100.64.0.5".parse().unwrap(), &local),
            TailscaleLanProximityHint::Unknown
        );
    }
}
