//! Tailscale peer discovery via LocalAPI (Unix socket) with automatic fallback
//! to the signed `tailscale status --json` CLI (covering macOS App Store,
//! macOS Standalone, macOS Homebrew, and Linux `tailscaled`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use plugged_in_protocol::NetworkPath;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::Command;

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

impl TailscalePeer {
    pub fn ipv4(&self) -> Option<std::net::Ipv4Addr> {
        self.tailscale_ips.iter().find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct TailscaleStatus {
    pub self_peer: TailscalePeer,
    pub peers: Vec<TailscalePeer>,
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
            (TailscalePath::Direct(cur_addr), NetworkPath::TailscaleDirect)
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
        let hybrid_pq = protocol
            .as_deref()
            .is_some_and(is_hybrid_pq_protocol);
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

/// Query Tailscale status: tries LocalAPI Unix socket first (Linux / Homebrew),
/// then falls back to `tailscale status --json` (macOS App Store / Standalone).
pub async fn discover_tailscale() -> Result<TailscaleStatus, TransportError> {
    for sock in ["/var/run/tailscaled.sock", "/var/run/tailscaled.socket"] {
        if Path::new(sock).exists()
            && let Ok(json) = query_unix_localapi(sock).await
            && let Ok(parsed) = parse_status_json(&json)
        {
            return Ok(parsed);
        }
    }

    // Fallback: invoke the signed `tailscale` CLI (checks standard macOS app bundle path too).
    for bin in [
        "tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        "/opt/homebrew/bin/tailscale",
    ] {
        if let Ok(output) = Command::new(bin).args(["status", "--json"]).output().await
            && output.status.success()
            && let Ok(text) = String::from_utf8(output.stdout)
        {
            return parse_status_json(&text);
        }
    }

    Err(TransportError::Config(
        "Tailscale LocalAPI socket and CLI were both unavailable".into(),
    ))
}

async fn query_unix_localapi(socket_path: &str) -> Result<String, TransportError> {
    let mut stream = UnixStream::connect(socket_path).await?;
    stream
        .write_all(b"GET /localapi/v0/status HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n")
        .await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw);
    let (_, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| TransportError::Config("malformed HTTP response from LocalAPI".into()))?;
    Ok(body.to_string())
}

pub fn parse_status_json(json: &str) -> Result<TailscaleStatus, TransportError> {
    let raw: RawStatus =
        serde_json::from_str(json).map_err(|e| TransportError::Config(e.to_string()))?;
    let mut peers: Vec<TailscalePeer> = raw
        .peers
        .into_values()
        .map(RawPeer::into_peer)
        .collect();
    peers.sort_by(|a, b| a.host_name.cmp(&b.host_name));
    Ok(TailscaleStatus {
        self_peer: raw.self_node.into_peer(),
        peers,
    })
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
                    "TailscaleIPs": ["100.64.0.2"],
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
        assert_eq!(
            status.peers[1].protocol.as_deref(),
            Some("wg-v1-ts-pqh-v1")
        );
        assert!(status.peers[1].hybrid_pq);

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
}
