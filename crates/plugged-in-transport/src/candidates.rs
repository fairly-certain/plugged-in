//! Multi-NIC, dual-stack local candidate gathering and dial-side `fe80::/10` scope expansion
//! (ADR-004 §5, Wave 3 `W3-03`).
//!
//! - **Classification:** pure predicates for advertisable direct-LAN IPv4/IPv6 and Tailscale
//!   addresses (cloud metadata, loopback, documentation, CGNAT-outside-Tailscale, 6to4, Teredo
//!   and IPv4-mapped addresses are never advertised as direct LAN).
//! - **Gathering:** [`build_candidates_from_snapshot`] is the deterministic core;
//!   [`gather_local_candidates`] / [`gather_candidates_for_peer`] feed it a live interface
//!   snapshot and the Tailscale LocalAPI self IPs (bounded to 1.5 s, no `tailscale ip` shell-out).
//!   Only addresses the bound socket can actually serve are emitted (no dead IPv6 candidates on
//!   an IPv4-only socket, and vice versa).
//! - **Wire hygiene:** IPv6 candidates always travel with `scope_id = 0`
//!   ([`normalize_wire_candidate_addr`]). A remote zone index is meaningless on this host.
//! - **Dialing:** [`expand_dial_candidates`] drops any remote `scope_id`, expands each
//!   `fe80::/10` candidate across this host's own active LAN interface indices, and ranks the
//!   result routable LAN, then link-local LAN, then Tailscale.

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use plugged_in_platform::{InterfaceAddr, NetworkCoordinator};
use plugged_in_protocol::{CandidateAddr, CandidateKind};

use crate::quic::{PathKind, QuicPeer, SocketAddressFamily};
use crate::tailscale::discover_tailscale;

/// Maximum candidates [`build_candidates_from_snapshot`] emits (Tailscale slots are reserved).
pub const MAX_GATHERED_CANDIDATES: usize = 8;

/// Upper bound on the Tailscale LocalAPI self-IP lookup during gathering.
pub const TAILSCALE_GATHER_TIMEOUT: Duration = Duration::from_millis(1500);

// --------------------------------------------------------------------------------------------- //
// Pure IP classification
// --------------------------------------------------------------------------------------------- //

/// AWS / GCP / Azure instance metadata (`169.254.169.254`).
const CLOUD_METADATA_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
/// AWS ECS task metadata endpoint (`169.254.170.2`).
const ECS_METADATA_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 170, 2);
/// AWS EC2 IPv6 instance metadata (`fd00:ec2::254`).
const EC2_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// `true` for Tailscale's CGNAT IPv4 range `100.64.0.0/10`.
#[must_use]
pub const fn is_tailscale_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64
}

/// `true` for Tailscale's ULA IPv6 range `fd7a:115c:a1e0::/48`.
#[must_use]
pub const fn is_tailscale_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
}

/// `true` for unicast link-local IPv6 `fe80::/10`.
#[must_use]
pub const fn is_link_local_ipv6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// `true` when `addr` is an IPv6 `fe80::/10` socket address (needs a local zone to dial).
#[must_use]
pub const fn is_link_local_socket_addr(addr: SocketAddr) -> bool {
    match addr {
        SocketAddr::V6(v6) => is_link_local_ipv6(*v6.ip()),
        SocketAddr::V4(_) => false,
    }
}

/// `true` for an IPv4 address worth advertising as a direct-LAN candidate.
///
/// Allows RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) and link-local `169.254/16`. Denies cloud
/// and container metadata (`169.254.169.254`, `169.254.170.2`), loopback, unspecified,
/// broadcast, multicast, documentation and benchmark ranges, and CGNAT `100.64/10` (Tailscale).
#[must_use]
pub const fn is_allowed_direct_lan_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 169 && o[1] == 254 {
        // Link-local, minus the metadata endpoints that live inside it.
        let bits = ip.to_bits();
        return bits != CLOUD_METADATA_V4.to_bits() && bits != ECS_METADATA_V4.to_bits();
    }
    // RFC 1918 only; every denied range (loopback, 0/8, 100.64/10, 192.0.2/24, 198.18/15,
    // 198.51.100/24, 203.0.113/24, multicast, broadcast) falls outside these three blocks.
    o[0] == 10 || (o[0] == 172 && (o[1] & 0xf0) == 16) || (o[0] == 192 && o[1] == 168)
}

/// `true` for an IPv6 address worth advertising as a direct-LAN candidate.
///
/// Allows ULA `fc00::/7` (minus Tailscale `fd7a:115c:a1e0::/48` and EC2 metadata
/// `fd00:ec2::254`), GUA `2000::/3` (minus documentation `2001:db8::/32`, 6to4 `2002::/16` and
/// IETF protocol assignments `2001::/23`, which covers Teredo `2001::/32`), and link-local
/// `fe80::/10`. Denies `::1`, `::`, IPv4-mapped `::ffff:0:0/96` and multicast `ff00::/8`.
#[must_use]
pub const fn is_allowed_direct_lan_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if is_link_local_ipv6(ip) {
        return true;
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        return !is_tailscale_ipv6(ip) && ip.to_bits() != EC2_METADATA_V6.to_bits();
    }
    if (s[0] & 0xe000) == 0x2000 {
        let documentation = s[0] == 0x2001 && s[1] == 0x0db8;
        let six_to_four = s[0] == 0x2002;
        let ietf_protocol = s[0] == 0x2001 && s[1] < 0x0200;
        return !documentation && !six_to_four && !ietf_protocol;
    }
    // `::`, `::1`, `::ffff:0:0/96`, `ff00::/8` and everything else.
    false
}

/// Strip any IPv6 `scope_id` (and flow label) so a candidate is safe to put on the wire.
///
/// A zone index only means something on the host that produced it; incoming candidates with a
/// foreign `scope_id` are normalised to `0` too, and get a local zone in
/// [`expand_dial_candidates`].
#[must_use]
pub const fn normalize_wire_candidate_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, 0)),
        SocketAddr::V4(_) => addr,
    }
}

// --------------------------------------------------------------------------------------------- //
// Candidate gathering (deterministic core)
// --------------------------------------------------------------------------------------------- //

/// Build the ranked local candidate list a peer advertises for `port`.
///
/// Rules (ADR-004 §5, `W3-03`):
/// - `port == 0` yields nothing.
/// - `loopback_only` yields `127.0.0.1` and/or `::1` as the socket family allows.
/// - Otherwise, from active physical interfaces only: RFC 1918 IPv4, then IPv6 ULA/GUA, then
///   IPv4 link-local, then IPv6 link-local (with `scope_id = 0`), all [`CandidateKind::DirectLan`];
///   then Tailscale IPv4, then Tailscale IPv6 from `tailscale_self_ips`
///   ([`CandidateKind::Tailscale`]).
/// - Only addresses `socket_family` can serve are emitted.
/// - Results are deduplicated and capped at [`MAX_GATHERED_CANDIDATES`]; Tailscale candidates
///   keep their slots, so many LAN NICs can never evict the Tailscale fallback.
#[must_use]
pub fn build_candidates_from_snapshot(
    port: u16,
    socket_family: SocketAddressFamily,
    loopback_only: bool,
    interfaces: &[InterfaceAddr],
    tailscale_self_ips: &[IpAddr],
) -> Vec<CandidateAddr> {
    if port == 0 {
        return Vec::new();
    }
    if loopback_only {
        return [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]
        .into_iter()
        .filter(|ip| socket_family.supports_ip(*ip))
        .map(|ip| CandidateAddr {
            addr: SocketAddr::new(ip, port),
            kind: CandidateKind::DirectLan,
        })
        .collect();
    }

    // Tiers 1a, 1b, 1c, 2 (direct LAN), ordered by media priority within each tier
    // (`Thunderbolt > Wired > Wifi > Other`) using a stable sort so ties preserve snapshot order.
    let mut lan_tiers: [Vec<(u8, IpAddr)>; 4] = Default::default();
    for iface in interfaces.iter().filter(|iface| iface.is_active_lan()) {
        let tier = match iface.ip {
            IpAddr::V4(v4) if !is_allowed_direct_lan_ipv4(v4) => continue,
            IpAddr::V4(v4) if v4.is_link_local() => 2,
            IpAddr::V4(_) => 0,
            IpAddr::V6(v6) if !is_allowed_direct_lan_ipv6(v6) => continue,
            IpAddr::V6(v6) if is_link_local_ipv6(v6) => 3,
            IpAddr::V6(_) => 1,
        };
        lan_tiers[tier].push((iface.media_kind().priority_rank(), iface.ip));
    }
    for tier in &mut lan_tiers {
        tier.sort_by_key(|(rank, _)| *rank);
    }
    let lan_ips: Vec<IpAddr> = lan_tiers
        .into_iter()
        .flatten()
        .map(|(_, ip)| ip)
        .collect();
    let tailscale_v4 = tailscale_self_ips
        .iter()
        .filter(|ip| matches!(ip, IpAddr::V4(v4) if is_tailscale_ipv4(*v4)));
    let tailscale_v6 = tailscale_self_ips
        .iter()
        .filter(|ip| matches!(ip, IpAddr::V6(v6) if is_tailscale_ipv6(*v6)));

    let mut seen = HashSet::new();
    let mut dedup = |ips: &mut dyn Iterator<Item = &IpAddr>, kind| -> Vec<CandidateAddr> {
        ips.filter(|ip| socket_family.supports_ip(**ip))
            .map(|ip| normalize_wire_candidate_addr(SocketAddr::new(*ip, port)))
            .filter(|addr| seen.insert(*addr))
            .map(|addr| CandidateAddr { addr, kind })
            .collect()
    };
    let mut tailscale = dedup(
        &mut tailscale_v4.chain(tailscale_v6),
        CandidateKind::Tailscale,
    );
    let lan = dedup(&mut lan_ips.iter(), CandidateKind::DirectLan);

    tailscale.truncate(MAX_GATHERED_CANDIDATES);
    let lan_budget = MAX_GATHERED_CANDIDATES - tailscale.len();
    let mut out: Vec<CandidateAddr> = lan.into_iter().take(lan_budget).collect();
    out.append(&mut tailscale);
    out
}

/// Candidates for a socket bound to one specific (non-wildcard) IP: only that IP can answer.
fn candidates_for_specific_bind(addr: SocketAddr) -> Vec<CandidateAddr> {
    let ip = addr.ip();
    let kind = match ip {
        IpAddr::V4(v4) if is_tailscale_ipv4(v4) => CandidateKind::Tailscale,
        IpAddr::V6(v6) if is_tailscale_ipv6(v6) => CandidateKind::Tailscale,
        IpAddr::V4(v4) if v4.is_loopback() || is_allowed_direct_lan_ipv4(v4) => {
            CandidateKind::DirectLan
        }
        IpAddr::V6(v6) if v6.is_loopback() || is_allowed_direct_lan_ipv6(v6) => {
            CandidateKind::DirectLan
        }
        _ => return Vec::new(),
    };
    vec![CandidateAddr {
        addr: normalize_wire_candidate_addr(addr),
        kind,
    }]
}

// --------------------------------------------------------------------------------------------- //
// Candidate gathering (async system entrypoints)
// --------------------------------------------------------------------------------------------- //

/// This node's own Tailscale IPs from the LocalAPI, or nothing after [`TAILSCALE_GATHER_TIMEOUT`].
async fn tailscale_self_ips() -> Vec<IpAddr> {
    match tokio::time::timeout(TAILSCALE_GATHER_TIMEOUT, discover_tailscale()).await {
        Ok(Ok(status)) => status.self_peer.tailscale_ips,
        Ok(Err(_)) | Err(_) => Vec::new(),
    }
}

async fn gather_local_candidates_with<F>(
    port: u16,
    socket_family: SocketAddressFamily,
    loopback_only: bool,
    network: Option<&NetworkCoordinator>,
    tailscale: F,
) -> Vec<CandidateAddr>
where
    F: Future<Output = Vec<IpAddr>>,
{
    if port == 0 {
        return Vec::new();
    }
    if loopback_only {
        return build_candidates_from_snapshot(port, socket_family, true, &[], &[]);
    }
    let interfaces = match network {
        Some(network) => network.snapshot_interfaces(),
        None => NetworkCoordinator::system().snapshot_interfaces(),
    }
    .unwrap_or_default();
    let tailscale_ips = tailscale.await;
    build_candidates_from_snapshot(port, socket_family, false, &interfaces, &tailscale_ips)
}

/// Gather this host's advertisable candidates for a socket on `port` serving `socket_family`.
///
/// Reads interfaces from `network` (or [`NetworkCoordinator::system`]) and this node's Tailscale
/// self IPs via [`discover_tailscale`], bounded to [`TAILSCALE_GATHER_TIMEOUT`]. A failed
/// interface snapshot or Tailscale lookup simply contributes no candidates.
pub async fn gather_local_candidates(
    port: u16,
    socket_family: SocketAddressFamily,
    loopback_only: bool,
    network: Option<&NetworkCoordinator>,
) -> Vec<CandidateAddr> {
    gather_local_candidates_with(
        port,
        socket_family,
        loopback_only,
        network,
        tailscale_self_ips(),
    )
    .await
}

/// Gather the candidates `peer`'s bound socket can actually serve.
///
/// A wildcard-bound peer (`0.0.0.0` / `[::]`) advertises every eligible interface address of its
/// [`SocketAddressFamily`]; a peer bound to one specific IP advertises only that address.
pub async fn gather_candidates_for_peer(
    peer: &QuicPeer,
    loopback_only: bool,
    network: Option<&NetworkCoordinator>,
) -> Vec<CandidateAddr> {
    let Ok(local) = peer.local_addr() else {
        return Vec::new();
    };
    if local.port() == 0 {
        return Vec::new();
    }
    if !local.ip().is_unspecified() {
        return candidates_for_specific_bind(local);
    }
    gather_local_candidates(local.port(), peer.socket_family(), loopback_only, network).await
}

// --------------------------------------------------------------------------------------------- //
// Dial-side expansion
// --------------------------------------------------------------------------------------------- //

/// Turn remote candidates into an ordered dial list for this host.
///
/// 1. Drops `port == 0` and, when `socket_family` is known, addresses it cannot reach.
/// 2. Drops every incoming IPv6 `scope_id` (remote zone indices are never trusted). Each
///    `fe80::/10` candidate is expanded once per non-zero index in `local_lan_v6_scope_ids`
///    (see `NetworkCoordinator::active_lan_ipv6_scope_ids`); with no local index it is dropped.
/// 3. Ranks routable [`PathKind::DirectLan`] first, then link-local `DirectLan`, then
///    [`PathKind::Tailscale`], keeping input order within each tier.
/// 4. Removes duplicates, keeping the best-ranked copy.
#[must_use]
pub fn expand_dial_candidates(
    candidates: &[(SocketAddr, PathKind)],
    socket_family: Option<SocketAddressFamily>,
    local_lan_v6_scope_ids: &[u32],
) -> Vec<(SocketAddr, PathKind)> {
    let mut routable = Vec::new();
    let mut link_local = Vec::new();
    let mut tailscale = Vec::new();
    for &(addr, kind) in candidates {
        if addr.port() == 0 || socket_family.is_some_and(|fam| !fam.supports_ip(addr.ip())) {
            continue;
        }
        let addr = normalize_wire_candidate_addr(addr);
        let tier = match kind {
            PathKind::Tailscale => &mut tailscale,
            PathKind::DirectLan if is_link_local_socket_addr(addr) => &mut link_local,
            PathKind::DirectLan => &mut routable,
        };
        match addr {
            SocketAddr::V6(v6) if is_link_local_ipv6(*v6.ip()) => {
                tier.extend(
                    local_lan_v6_scope_ids
                        .iter()
                        .filter(|&&scope| scope != 0)
                        .map(|&scope| {
                            let scoped = SocketAddrV6::new(*v6.ip(), v6.port(), 0, scope);
                            (SocketAddr::V6(scoped), kind)
                        }),
                );
            }
            _ => tier.push((addr, kind)),
        }
    }
    let mut seen = HashSet::new();
    routable
        .into_iter()
        .chain(link_local)
        .chain(tailscale)
        .filter(|(addr, _)| seen.insert(*addr))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_platform::MockNetworkBackend;

    fn v4(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn v6(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn iface(name: &str, index: u32, ip: &str) -> InterfaceAddr {
        InterfaceAddr {
            if_name: name.into(),
            if_index: index,
            ip: ip.parse().unwrap(),
            is_up: true,
            is_running: true,
            is_loopback: false,
            is_point_to_point: false,
            is_tunnel_or_virtual: false,
        }
    }

    fn addrs(candidates: &[CandidateAddr]) -> Vec<(SocketAddr, CandidateKind)> {
        candidates.iter().map(|c| (c.addr, c.kind)).collect()
    }

    const LAN: CandidateKind = CandidateKind::DirectLan;
    const TS: CandidateKind = CandidateKind::Tailscale;

    #[test]
    fn ipv4_direct_lan_allow_and_deny_lists() {
        for ok in [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.20",
            "169.254.10.20",
        ] {
            assert!(is_allowed_direct_lan_ipv4(v4(ok)), "{ok} must be allowed");
        }
        for denied in [
            "169.254.169.254",
            "169.254.170.2",
            "127.0.0.1",
            "127.8.8.8",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.251",
            "239.255.255.250",
            "192.0.2.10",
            "198.18.0.1",
            "198.19.255.1",
            "198.51.100.7",
            "203.0.113.9",
            "100.64.0.1",
            "100.100.100.100",
            "100.127.255.254",
            "172.15.255.255",
            "172.32.0.1",
            "8.8.8.8",
        ] {
            assert!(
                !is_allowed_direct_lan_ipv4(v4(denied)),
                "{denied} must be denied"
            );
        }
    }

    #[test]
    fn tailscale_range_predicates() {
        assert!(is_tailscale_ipv4(v4("100.64.0.0")));
        assert!(is_tailscale_ipv4(v4("100.127.255.255")));
        assert!(!is_tailscale_ipv4(v4("100.63.255.255")));
        assert!(!is_tailscale_ipv4(v4("100.128.0.0")));
        assert!(is_tailscale_ipv6(v6("fd7a:115c:a1e0::1")));
        assert!(is_tailscale_ipv6(v6("fd7a:115c:a1e0:ab12::7")));
        assert!(!is_tailscale_ipv6(v6("fd7a:115c:a1e1::1")));
        assert!(!is_tailscale_ipv6(v6("fd00::1")));
    }

    #[test]
    fn link_local_ipv6_predicates() {
        assert!(is_link_local_ipv6(v6("fe80::1")));
        assert!(is_link_local_ipv6(v6("febf:ffff::1")));
        assert!(!is_link_local_ipv6(v6("fec0::1")));
        assert!(!is_link_local_ipv6(v6("fd00::1")));
        assert!(is_link_local_socket_addr(sa("[fe80::1%4]:9000")));
        assert!(!is_link_local_socket_addr(sa("[fd00::1]:9000")));
        assert!(!is_link_local_socket_addr(sa("169.254.1.1:9000")));
    }

    #[test]
    fn ipv6_direct_lan_allow_and_deny_lists() {
        for ok in [
            "fd00::1",
            "fdab:cdef:1234::42",
            "fc00::1",
            "2a01:4f8::1",
            "2600:1700::5",
            "2001:200::1",
            "3fff:ffff::1",
            "fe80::1",
            "fe80::aede:48ff:fe00:1122",
        ] {
            assert!(is_allowed_direct_lan_ipv6(v6(ok)), "{ok} must be allowed");
        }
        for denied in [
            "fd7a:115c:a1e0::1",
            "fd00:ec2::254",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "2002:c000:0204::1",
            "2001::1",
            "2001:0:4136:e378::1",
            "2001:1ff::1",
            "::1",
            "::",
            "::ffff:192.168.1.1",
            "ff02::1",
            "ff05::fb",
            "fec0::1",
            "4000::1",
        ] {
            assert!(
                !is_allowed_direct_lan_ipv6(v6(denied)),
                "{denied} must be denied"
            );
        }
        // Other addresses near the EC2 metadata endpoint remain ordinary ULA.
        assert!(is_allowed_direct_lan_ipv6(v6("fd00:ec2::253")));
    }

    #[test]
    fn wire_normalization_strips_scope_and_flowinfo() {
        let scoped = SocketAddr::V6(SocketAddrV6::new(v6("fe80::1"), 9000, 7, 12));
        assert_eq!(
            normalize_wire_candidate_addr(scoped),
            SocketAddr::V6(SocketAddrV6::new(v6("fe80::1"), 9000, 0, 0))
        );
        assert_eq!(
            normalize_wire_candidate_addr(sa("10.0.0.1:9000")),
            sa("10.0.0.1:9000")
        );
        assert_eq!(
            normalize_wire_candidate_addr(sa("[fd00::1]:9000")),
            sa("[fd00::1]:9000")
        );
    }

    #[test]
    fn port_zero_yields_nothing() {
        let ifaces = [iface("en0", 4, "192.168.1.20")];
        assert!(
            build_candidates_from_snapshot(0, SocketAddressFamily::DualStack, false, &ifaces, &[])
                .is_empty()
        );
        assert!(
            build_candidates_from_snapshot(0, SocketAddressFamily::DualStack, true, &[], &[])
                .is_empty()
        );
    }

    #[test]
    fn loopback_only_matches_socket_family() {
        let build = |fam| addrs(&build_candidates_from_snapshot(7000, fam, true, &[], &[]));
        assert_eq!(
            build(SocketAddressFamily::Ipv4Only),
            vec![(sa("127.0.0.1:7000"), LAN)]
        );
        assert_eq!(
            build(SocketAddressFamily::Ipv6Only),
            vec![(sa("[::1]:7000"), LAN)]
        );
        assert_eq!(
            build(SocketAddressFamily::DualStack),
            vec![(sa("127.0.0.1:7000"), LAN), (sa("[::1]:7000"), LAN)]
        );
    }

    fn multi_nic_snapshot() -> Vec<InterfaceAddr> {
        let mut lo = iface("lo0", 1, "127.0.0.1");
        lo.is_loopback = true;
        lo.is_tunnel_or_virtual = true;
        let mut utun = iface("utun4", 20, "100.101.102.103");
        utun.is_point_to_point = true;
        utun.is_tunnel_or_virtual = true;
        let mut docker = iface("docker0", 30, "172.17.0.1");
        docker.is_tunnel_or_virtual = true;
        let mut down = iface("en7", 40, "10.9.9.9");
        down.is_up = false;
        let mut not_running = iface("en8", 41, "10.8.8.8");
        not_running.is_running = false;
        vec![
            lo,
            iface("en0", 4, "fe80::1c2b:3d4e:5f60:7182"),
            iface("en0", 4, "169.254.33.44"),
            iface("en0", 4, "2a01:4f8:1:2::10"),
            iface("en0", 4, "192.168.1.20"),
            iface("en0", 4, "fd12:3456:789a::20"),
            iface("en0", 4, "169.254.169.254"),
            iface("en0", 4, "2001:db8::99"),
            iface("en5", 9, "10.0.0.5"),
            iface("en5", 9, "fe80::aa:bbff:fecc:ddee"),
            utun,
            docker,
            down,
            not_running,
        ]
    }

    fn tailscale_ips() -> Vec<IpAddr> {
        vec![
            "fd7a:115c:a1e0::1234".parse().unwrap(),
            "100.101.102.103".parse().unwrap(),
            // Not Tailscale: must be ignored even if the LocalAPI reported it.
            "192.168.1.20".parse().unwrap(),
        ]
    }

    #[test]
    fn dual_stack_snapshot_ranks_tiers_and_filters_virtual_nics() {
        let got = build_candidates_from_snapshot(
            9000,
            SocketAddressFamily::DualStack,
            false,
            &multi_nic_snapshot(),
            &tailscale_ips(),
        );
        assert_eq!(
            addrs(&got),
            vec![
                (sa("192.168.1.20:9000"), LAN),
                (sa("10.0.0.5:9000"), LAN),
                (sa("[2a01:4f8:1:2::10]:9000"), LAN),
                (sa("[fd12:3456:789a::20]:9000"), LAN),
                (sa("169.254.33.44:9000"), LAN),
                (sa("[fe80::1c2b:3d4e:5f60:7182]:9000"), LAN),
                (sa("100.101.102.103:9000"), TS),
                (sa("[fd7a:115c:a1e0::1234]:9000"), TS),
            ],
            "capped at 8 with both Tailscale slots reserved (second fe80 NIC evicted)"
        );
        assert_eq!(got.len(), MAX_GATHERED_CANDIDATES);
        for c in &got {
            if let SocketAddr::V6(v6) = c.addr {
                assert_eq!(v6.scope_id(), 0, "wire candidates never carry a scope_id");
            }
        }
    }

    #[test]
    fn ipv4_only_socket_never_advertises_ipv6() {
        let got = build_candidates_from_snapshot(
            9000,
            SocketAddressFamily::Ipv4Only,
            false,
            &multi_nic_snapshot(),
            &tailscale_ips(),
        );
        assert_eq!(
            addrs(&got),
            vec![
                (sa("192.168.1.20:9000"), LAN),
                (sa("10.0.0.5:9000"), LAN),
                (sa("169.254.33.44:9000"), LAN),
                (sa("100.101.102.103:9000"), TS),
            ]
        );
    }

    #[test]
    fn ipv6_only_socket_never_advertises_ipv4() {
        let got = build_candidates_from_snapshot(
            9000,
            SocketAddressFamily::Ipv6Only,
            false,
            &multi_nic_snapshot(),
            &tailscale_ips(),
        );
        assert_eq!(
            addrs(&got),
            vec![
                (sa("[2a01:4f8:1:2::10]:9000"), LAN),
                (sa("[fd12:3456:789a::20]:9000"), LAN),
                (sa("[fe80::1c2b:3d4e:5f60:7182]:9000"), LAN),
                (sa("[fe80::aa:bbff:fecc:ddee]:9000"), LAN),
                (sa("[fd7a:115c:a1e0::1234]:9000"), TS),
            ]
        );
    }

    #[test]
    fn many_lan_nics_cannot_evict_tailscale() {
        let ifaces: Vec<InterfaceAddr> = (1..=20)
            .map(|i| iface(&format!("en{i}"), i, &format!("10.0.{i}.1")))
            .collect();
        let ts: Vec<IpAddr> = vec![
            "100.64.1.2".parse().unwrap(),
            "fd7a:115c:a1e0::2".parse().unwrap(),
        ];
        let got = build_candidates_from_snapshot(
            5000,
            SocketAddressFamily::DualStack,
            false,
            &ifaces,
            &ts,
        );
        assert_eq!(got.len(), MAX_GATHERED_CANDIDATES);
        let kinds: Vec<CandidateKind> = got.iter().map(|c| c.kind).collect();
        assert_eq!(&kinds[..6], &[LAN; 6]);
        assert_eq!(
            addrs(&got[6..]),
            vec![
                (sa("100.64.1.2:5000"), TS),
                (sa("[fd7a:115c:a1e0::2]:5000"), TS)
            ]
        );
        assert_eq!(
            got[0].addr,
            sa("10.0.1.1:5000"),
            "snapshot order kept within a tier"
        );
    }

    #[test]
    fn duplicate_addresses_are_emitted_once() {
        let ifaces = [
            iface("en0", 4, "192.168.1.20"),
            iface("en0", 4, "192.168.1.20"),
            iface("en0", 4, "fe80::1"),
            iface("en1", 5, "fe80::1"),
        ];
        let ts: Vec<IpAddr> = vec!["100.64.1.2".parse().unwrap(), "100.64.1.2".parse().unwrap()];
        let got = build_candidates_from_snapshot(
            5000,
            SocketAddressFamily::DualStack,
            false,
            &ifaces,
            &ts,
        );
        assert_eq!(
            addrs(&got),
            vec![
                (sa("192.168.1.20:5000"), LAN),
                (sa("[fe80::1]:5000"), LAN),
                (sa("100.64.1.2:5000"), TS),
            ]
        );
    }

    #[test]
    fn specific_bind_advertises_only_its_own_ip() {
        assert_eq!(
            addrs(&candidates_for_specific_bind(sa("192.168.1.20:4000"))),
            vec![(sa("192.168.1.20:4000"), LAN)]
        );
        assert_eq!(
            addrs(&candidates_for_specific_bind(sa("100.100.1.1:4000"))),
            vec![(sa("100.100.1.1:4000"), TS)]
        );
        assert_eq!(
            addrs(&candidates_for_specific_bind(sa("[fe80::1%9]:4000"))),
            vec![(sa("[fe80::1]:4000"), LAN)]
        );
        assert_eq!(
            addrs(&candidates_for_specific_bind(sa("127.0.0.1:4000"))),
            vec![(sa("127.0.0.1:4000"), LAN)]
        );
        assert!(candidates_for_specific_bind(sa("203.0.113.5:4000")).is_empty());
    }

    #[test]
    fn expand_dial_candidates_ranks_and_expands_link_local() {
        let remote_scope = SocketAddr::V6(SocketAddrV6::new(v6("fe80::abcd"), 9000, 0, 99));
        let input = [
            (sa("100.64.0.9:9000"), PathKind::Tailscale),
            (remote_scope, PathKind::DirectLan),
            (sa("192.168.1.30:9000"), PathKind::DirectLan),
            (sa("[fd7a:115c:a1e0::9]:9000"), PathKind::Tailscale),
            (sa("[fd00::30]:9000"), PathKind::DirectLan),
            (sa("10.0.0.30:0"), PathKind::DirectLan),
            (sa("192.168.1.30:9000"), PathKind::DirectLan),
        ];
        let got = expand_dial_candidates(&input, Some(SocketAddressFamily::DualStack), &[4, 0, 9]);
        let scoped = |scope| SocketAddr::V6(SocketAddrV6::new(v6("fe80::abcd"), 9000, 0, scope));
        assert_eq!(
            got,
            vec![
                (sa("192.168.1.30:9000"), PathKind::DirectLan),
                (sa("[fd00::30]:9000"), PathKind::DirectLan),
                (scoped(4), PathKind::DirectLan),
                (scoped(9), PathKind::DirectLan),
                (sa("100.64.0.9:9000"), PathKind::Tailscale),
                (sa("[fd7a:115c:a1e0::9]:9000"), PathKind::Tailscale),
            ]
        );
        assert!(
            got.iter()
                .all(|(addr, _)| !matches!(addr, SocketAddr::V6(v6) if v6.scope_id() == 99)),
            "the remote scope_id is never used verbatim"
        );
    }

    #[test]
    fn expand_dial_candidates_drops_link_local_without_local_scope() {
        let input = [
            (sa("[fe80::1]:9000"), PathKind::DirectLan),
            (sa("192.168.1.30:9000"), PathKind::DirectLan),
        ];
        assert_eq!(
            expand_dial_candidates(&input, None, &[]),
            vec![(sa("192.168.1.30:9000"), PathKind::DirectLan)]
        );
        assert_eq!(
            expand_dial_candidates(&input, None, &[0]),
            vec![(sa("192.168.1.30:9000"), PathKind::DirectLan)]
        );
    }

    #[test]
    fn expand_dial_candidates_filters_by_socket_family() {
        let input = [
            (sa("192.168.1.30:9000"), PathKind::DirectLan),
            (sa("[fd00::30]:9000"), PathKind::DirectLan),
            (sa("[fe80::30]:9000"), PathKind::DirectLan),
            (sa("100.64.0.9:9000"), PathKind::Tailscale),
            (sa("[fd7a:115c:a1e0::9]:9000"), PathKind::Tailscale),
        ];
        assert_eq!(
            expand_dial_candidates(&input, Some(SocketAddressFamily::Ipv4Only), &[4]),
            vec![
                (sa("192.168.1.30:9000"), PathKind::DirectLan),
                (sa("100.64.0.9:9000"), PathKind::Tailscale),
            ]
        );
        let scoped = SocketAddr::V6(SocketAddrV6::new(v6("fe80::30"), 9000, 0, 4));
        assert_eq!(
            expand_dial_candidates(&input, Some(SocketAddressFamily::Ipv6Only), &[4]),
            vec![
                (sa("[fd00::30]:9000"), PathKind::DirectLan),
                (scoped, PathKind::DirectLan),
                (sa("[fd7a:115c:a1e0::9]:9000"), PathKind::Tailscale),
            ]
        );
        // Unknown family: keep everything.
        assert_eq!(expand_dial_candidates(&input, None, &[4]).len(), 5);
    }

    #[test]
    fn expand_dial_candidates_strips_scope_on_routable_ipv6() {
        let scoped_ula = SocketAddr::V6(SocketAddrV6::new(v6("fd00::30"), 9000, 0, 77));
        let input = [
            (scoped_ula, PathKind::DirectLan),
            (sa("[fd00::30]:9000"), PathKind::DirectLan),
        ];
        assert_eq!(
            expand_dial_candidates(&input, None, &[]),
            vec![(sa("[fd00::30]:9000"), PathKind::DirectLan)]
        );
    }

    #[tokio::test]
    async fn gather_local_candidates_uses_injected_network_and_tailscale() {
        let backend = MockNetworkBackend::new();
        backend.set_interfaces(vec![
            iface("en0", 4, "192.168.50.2"),
            iface("en0", 4, "fe80::2"),
        ]);
        let network = NetworkCoordinator::with_backend(backend);
        let got = gather_local_candidates_with(
            7777,
            SocketAddressFamily::DualStack,
            false,
            Some(&network),
            async { vec!["100.70.0.1".parse().unwrap()] },
        )
        .await;
        assert_eq!(
            addrs(&got),
            vec![
                (sa("192.168.50.2:7777"), LAN),
                (sa("[fe80::2]:7777"), LAN),
                (sa("100.70.0.1:7777"), TS),
            ]
        );
    }

    #[tokio::test]
    async fn gather_local_candidates_loopback_and_port_zero_skip_discovery() {
        let got = gather_local_candidates(7777, SocketAddressFamily::Ipv4Only, true, None).await;
        assert_eq!(addrs(&got), vec![(sa("127.0.0.1:7777"), LAN)]);
        assert!(
            gather_local_candidates(0, SocketAddressFamily::DualStack, false, None)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn gather_local_candidates_is_bounded_and_keeps_lan_first() {
        let backend = MockNetworkBackend::new();
        backend.set_interfaces(vec![iface("en0", 4, "192.168.50.2")]);
        let network = NetworkCoordinator::with_backend(backend);
        let started = std::time::Instant::now();
        let got =
            gather_local_candidates(7777, SocketAddressFamily::Ipv4Only, false, Some(&network))
                .await;
        // The real Tailscale lookup is bounded; add slack for a slow CI host.
        assert!(started.elapsed() < TAILSCALE_GATHER_TIMEOUT + Duration::from_secs(2));
        assert_eq!(
            got.first().map(|c| (c.addr, c.kind)),
            Some((sa("192.168.50.2:7777"), LAN))
        );
        assert!(got[1..].iter().all(|c| c.kind == TS && c.addr.is_ipv4()));
    }

    #[tokio::test]
    async fn gather_candidates_for_peer_respects_bind_ip() {
        let peer = QuicPeer::bind(sa("127.0.0.1:0"), PathKind::DirectLan).unwrap();
        let port = peer.local_addr().unwrap().port();
        let got = gather_candidates_for_peer(&peer, false, None).await;
        assert_eq!(
            addrs(&got),
            vec![(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port), LAN)]
        );
        peer.close();

        let wildcard = QuicPeer::bind(sa("0.0.0.0:0"), PathKind::DirectLan).unwrap();
        let port = wildcard.local_addr().unwrap().port();
        let got = gather_candidates_for_peer(&wildcard, true, None).await;
        assert_eq!(
            addrs(&got),
            vec![(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port), LAN)]
        );
        wildcard.close();
    }

    #[test]
    fn direct_lan_prefers_thunderbolt_then_wired_then_wifi_within_each_tier() {
        let mut swbr = iface("swbr0", 47, "172.30.240.1");
        swbr.is_tunnel_or_virtual = plugged_in_platform::is_virtual_or_tunnel_ifname("swbr0");
        let snapshot = vec![
            swbr,
            iface("wlp2s0", 3, "192.168.0.65"),
            iface("enp1s0", 2, "192.168.0.64"),
            iface("bridge0", 15, "192.168.0.63"),
            iface("wlp2s0", 3, "fe80::2"),
            iface("bridge0", 15, "fe80::1"),
        ];
        let got = build_candidates_from_snapshot(
            9000,
            SocketAddressFamily::DualStack,
            false,
            &snapshot,
            &[],
        );
        assert_eq!(
            addrs(&got),
            vec![
                (sa("192.168.0.63:9000"), LAN),
                (sa("192.168.0.64:9000"), LAN),
                (sa("192.168.0.65:9000"), LAN),
                (sa("[fe80::1]:9000"), LAN),
                (sa("[fe80::2]:9000"), LAN),
            ],
            "swbr0 must be excluded and Thunderbolt > Wired > Wi-Fi must hold inside every tier"
        );
    }
}
