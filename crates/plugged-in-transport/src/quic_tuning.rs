//! Canonical QUIC transport tuning shared by the `quinn` and `iroh` (`noq`) backends.
//!
//! Everything here is pure Rust (`usize`/`u64`/`u16`/`f32`/`Duration`) with no QUIC crate
//! types in its public signatures, so both transports consume one source of truth and cannot
//! drift apart again.

use std::time::Duration;

use crate::quic::{PathKind, SessionRole};

/// Path-aware datagram send buffer on a direct physical LAN: 512 KiB absorbs 4K /
/// high-entropy VideoToolbox IDRs (255–380 KB) without overflowing localhost/LAN buffers.
pub const MEDIA_SEND_BUF_DIRECT_LAN: usize = 512 * 1024;
/// Path-aware datagram send buffer over Tailscale/WAN: 256 KiB covers 1 BDP at
/// 35 Mbps x 55 ms (~241 KiB) and absorbs ~205 KB startup IDRs without stalling.
pub const MEDIA_SEND_BUF_TAILSCALE: usize = 256 * 1024;
/// Datagram send buffer for input/control (`VO`) sessions.
pub const INPUT_SEND_BUF: usize = 1024 * 1024;
/// Datagram receive buffer for all sessions.
pub const RECV_BUF: usize = 2 * 1024 * 1024;

/// Initial RTT on a direct LAN.
pub const INITIAL_RTT_DIRECT_LAN: Duration = Duration::from_millis(5);
/// Initial RTT over Tailscale/WAN (avoids premature WAN PTOs).
pub const INITIAL_RTT_TAILSCALE: Duration = Duration::from_millis(25);

/// Input ACK eliciting threshold (immediate peer ACK).
pub const INPUT_ACK_ELICITING_THRESHOLD: u32 = 0;
/// Input maximum ACK delay (slash control/auth PTO tail by ~23 ms).
pub const INPUT_ACK_MAX_DELAY: Duration = Duration::from_millis(2);
/// Input ACK reordering threshold.
pub const INPUT_ACK_REORDERING_THRESHOLD: u32 = 1;

/// Media ACK eliciting threshold (cut reverse ACK airtime ~4x).
pub const MEDIA_ACK_ELICITING_THRESHOLD: u32 = 8;
/// Media maximum ACK delay.
pub const MEDIA_ACK_MAX_DELAY: Duration = Duration::from_millis(10);
/// Media ACK reordering threshold (unreliable datagrams are never retransmitted).
pub const MEDIA_ACK_REORDERING_THRESHOLD: u32 = 0;

/// Media packet reorder threshold (relaxed for wireless jitter).
pub const MEDIA_PACKET_THRESHOLD: u32 = 24;
/// Media time reorder threshold (relaxed for wireless jitter).
pub const MEDIA_TIME_THRESHOLD: f32 = 1.75;

/// Input keep-alive interval.
pub const INPUT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(1);
/// Input idle timeout (fast dead-peer detection <= 4 s even on hard crash/SIGKILL).
pub const INPUT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(4);
/// Media keep-alive interval.
pub const MEDIA_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);
/// Media idle timeout.
pub const MEDIA_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Initial QUIC MTU on every path.
pub const INITIAL_MTU: u16 = 1200;
/// Direct LAN DPLPMTUD upper bound.
pub const DIRECT_LAN_MAX_MTU: u16 = 1452;

/// A peer on a LAN acknowledges within 10 ms or so, also while BBR drains the connection.
pub const PEER_SILENT_AFTER: Duration = Duration::from_millis(100);

/// Path-aware media datagram send buffer size.
#[must_use]
pub const fn media_datagram_send_buffer_size(path: PathKind) -> usize {
    match path {
        PathKind::DirectLan => MEDIA_SEND_BUF_DIRECT_LAN,
        PathKind::Tailscale => MEDIA_SEND_BUF_TAILSCALE,
    }
}

/// Path-aware initial RTT.
#[must_use]
pub const fn initial_rtt(path: PathKind) -> Duration {
    match path {
        PathKind::DirectLan => INITIAL_RTT_DIRECT_LAN,
        PathKind::Tailscale => INITIAL_RTT_TAILSCALE,
    }
}

/// The least that live video on a LAN may have in flight, whatever BBR makes of the link.
///
/// BBR drains the connection for 200 ms whenever ten seconds pass without a new lowest round trip,
/// and reads a sender that mostly waits for its next frame as a slow link. Measured on Wi-Fi with
/// no delay over 55 ms, that cut the window to 5 KB every ten seconds or so and held it near 45 KB
/// for seventeen seconds. A P-frame is given up on after 75 ms, so each time cost several frames
/// and a full picture. `LiveVideoAbr` already keeps the bitrate within what the link carries.
///
/// 1 MiB is a full picture at 35 Mbps. Slower paths keep BBR's own window: there it is what stops
/// video from filling a queue it shares.
#[must_use]
pub const fn media_min_window(path: PathKind, role: SessionRole) -> u64 {
    match (path, role) {
        (PathKind::DirectLan, SessionRole::Media) => 1024 * 1024,
        (PathKind::DirectLan, SessionRole::Input) | (PathKind::Tailscale, _) => 0,
    }
}
