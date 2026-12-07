//! Peer directory discovery and transport-kind probing.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use plugged_in_transport::{PathKind, discover_tailscale};

use crate::config::{ScreenShareHost, SessionTransportKind};

/// Transport metadata for a single discovered peer in a [`PeerDirectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDirectoryEntry {
    pub host_name: String,
    pub ips: Vec<IpAddr>,
    pub transport_kind: SessionTransportKind,
    pub relay: Option<String>,
    pub hybrid_pq: bool,
}

/// Platform-agnostic peer directory used to classify the transport path for the **actual**
/// connected or target peer IP (replacing desktop-only `discover_tailscale()` / `peers.first()`).
pub trait PeerDirectory: Send + Sync + 'static {
    fn discover(&self) -> Pin<Box<dyn Future<Output = Vec<PeerDirectoryEntry>> + Send + '_>>;
}

/// Desktop default [`PeerDirectory`] backed by Tailscale LocalAPI / CLI discovery.
#[derive(Debug, Default, Clone, Copy)]
pub struct TailscalePeerDirectory;

impl PeerDirectory for TailscalePeerDirectory {
    fn discover(&self) -> Pin<Box<dyn Future<Output = Vec<PeerDirectoryEntry>> + Send + '_>> {
        Box::pin(async move {
            let Ok(ts) = discover_tailscale().await else {
                return Vec::new();
            };
            ts.peers
                .into_iter()
                .map(|p| {
                    let (transport_kind, relay) = match p.path {
                        plugged_in_transport::TailscalePath::Relayed(code) => {
                            (SessionTransportKind::DerpRelay, Some(code))
                        }
                        plugged_in_transport::TailscalePath::Direct(_)
                        | plugged_in_transport::TailscalePath::Inactive => {
                            (SessionTransportKind::TailscaleDirect, None)
                        }
                    };
                    PeerDirectoryEntry {
                        host_name: p.host_name,
                        ips: p.tailscale_ips,
                        transport_kind,
                        relay,
                        hybrid_pq: p.hybrid_pq,
                    }
                })
                .collect()
        })
    }
}

/// Static/CLI [`PeerDirectory`] for mobile sandboxes (Android/iOS), headless benchmarks, and tests.
#[derive(Debug, Default, Clone)]
pub struct StaticPeerDirectory {
    entries: Vec<PeerDirectoryEntry>,
}

impl StaticPeerDirectory {
    #[must_use]
    pub fn new(entries: Vec<PeerDirectoryEntry>) -> Self {
        Self { entries }
    }
}

impl PeerDirectory for StaticPeerDirectory {
    fn discover(&self) -> Pin<Box<dyn Future<Output = Vec<PeerDirectoryEntry>> + Send + '_>> {
        let entries = self.entries.clone();
        Box::pin(std::future::ready(entries))
    }
}

pub(crate) async fn resolve_peer_transport(
    dir: &dyn PeerDirectory,
    peer_ip: Option<IpAddr>,
) -> (SessionTransportKind, String) {
    let Some(ip) = peer_ip else {
        return (
            SessionTransportKind::DirectLan,
            "QUIC Direct LAN (WMM VI/VO)".to_owned(),
        );
    };

    let entries = dir.discover().await;
    if let Some(entry) = entries.into_iter().find(|e| e.ips.contains(&ip)) {
        let label = match entry.transport_kind {
            SessionTransportKind::DerpRelay => match entry.relay {
                Some(code) if !code.is_empty() => {
                    format!("Tailscale DERP Relay ({}, {code})", entry.host_name)
                }
                _ => format!("Tailscale DERP Relay ({})", entry.host_name),
            },
            SessionTransportKind::TailscaleDirect => {
                format!("Tailscale Direct P2P ({})", entry.host_name)
            }
            SessionTransportKind::DirectLan => {
                format!("QUIC Direct LAN ({})", entry.host_name)
            }
        };
        return (entry.transport_kind, label);
    }

    match PathKind::classify_ip(ip) {
        PathKind::Tailscale => (
            SessionTransportKind::TailscaleDirect,
            format!("Tailscale ({ip})"),
        ),
        PathKind::DirectLan => (
            SessionTransportKind::DirectLan,
            format!("QUIC Direct LAN ({ip})"),
        ),
    }
}

pub(crate) fn spawn_transport_probe(
    peer_dir: Arc<dyn PeerDirectory>,
    host: Arc<dyn ScreenShareHost>,
    peer_ip: Option<IpAddr>,
) {
    tokio::spawn(async move {
        let (kind, label) = resolve_peer_transport(peer_dir.as_ref(), peer_ip).await;
        host.on_transport_discovered(kind, label);
    });
}
