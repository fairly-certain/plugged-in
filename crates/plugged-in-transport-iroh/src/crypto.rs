//! Post-quantum TLS 1.3 `CryptoProvider` (`X25519MLKEM768` first), `noq` QUIC transport
//! tuning (`Bbr3Config`, `VO`/`VI` datagram queues), and constant-time comparisons.

use std::sync::Arc;

use iroh::endpoint::{AckFrequencyConfig, MtuDiscoveryConfig, QuicTransportConfig, VarInt};
use noq_proto::congestion::Bbr3Config;
use plugged_in_transport::quic_tuning::{
    DIRECT_LAN_MAX_MTU, INITIAL_MTU, INPUT_ACK_ELICITING_THRESHOLD, INPUT_ACK_MAX_DELAY,
    INPUT_ACK_REORDERING_THRESHOLD, INPUT_KEEP_ALIVE_INTERVAL, INPUT_MAX_IDLE_TIMEOUT,
    INPUT_SEND_BUF, MEDIA_ACK_ELICITING_THRESHOLD, MEDIA_ACK_MAX_DELAY,
    MEDIA_ACK_REORDERING_THRESHOLD, MEDIA_KEEP_ALIVE_INTERVAL, MEDIA_MAX_IDLE_TIMEOUT,
    MEDIA_PACKET_THRESHOLD, MEDIA_TIME_THRESHOLD, RECV_BUF, initial_rtt,
    media_datagram_send_buffer_size,
};
use plugged_in_transport::{PathKind, SessionRole};
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};

/// Build the `aws-lc-rs` [`rustls::crypto::CryptoProvider`] for `plugged-in-transport-iroh`:
///
/// - Places **`X25519MLKEM768` first** in `kx_groups` (matching `iroh/examples/prefer-pq-key-exchange.rs`)
///   so every `VO` and `VI` handshake negotiates hybrid post-quantum key exchange, while keeping
///   classical groups strictly as secondary fallbacks for external operator relay HTTPS handshakes.
/// - Restricts `cipher_suites` exclusively to **TLS 1.3** AEAD suites (preferring
///   `TLS13_AES_256_GCM_SHA384` for 128-bit PQ symmetric security, retaining
///   `TLS13_AES_128_GCM_SHA256` required by QUIC Initial packets and `TLS13_CHACHA20_POLY1305_SHA256`).
///   Zero TLS 1.2 cipher suites are offered or accepted.
/// - Paired with `max_tls_tickets(0)` and mandatory post-handshake `SessionGrant` verification
///   (equivalent to `max_early_data_size = 0` for replay safety on stateful input/control streams).
#[must_use]
pub fn build_pq_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    Arc::new(provider)
}

/// Return the ordered list of TLS 1.3 key-exchange groups configured by [`build_pq_crypto_provider`].
#[must_use]
pub fn configured_kx_groups() -> Vec<rustls::NamedGroup> {
    build_pq_crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect()
}

/// Inspect the actual TLS 1.3 key exchange group negotiated on a live `iroh` connection
/// via [`noq_proto::crypto::rustls::HandshakeData`].
pub(crate) fn negotiated_key_exchange_group(
    conn: &iroh::endpoint::Connection,
) -> Option<rustls::NamedGroup> {
    conn.handshake_data()?
        .downcast::<noq_proto::crypto::rustls::HandshakeData>()
        .ok()
        .and_then(|data| data.negotiated_key_exchange_group)
}

// Give the first keyframe room before ACKs arrive. Relay admission remains independent.
fn bbr3_config(path: PathKind) -> Bbr3Config {
    let mut config = Bbr3Config::default();
    config.initial_window(match path {
        PathKind::DirectLan => 128 * 1024,
        PathKind::Tailscale => 240 * 1024,
    });
    config
}

/// Build the role-specific `iroh` [`QuicTransportConfig`] preserving Invariant #1:
/// - `Bbr3Config` congestion control (never bare Cubic)
/// - `SessionRole::Input` (`VO`): `1 MiB` datagram send buffer, 2 ms immediate ACK, 1s/4s liveness
/// - `SessionRole::Media` (`VI`): `512 KiB` LAN / `256 KiB` Tailscale datagram send buffer,
///   relaxed reorder (`24` / `1.75`), batched ACK (`8` / `10 ms`), 5s/15s liveness
/// - `PathKind::DirectLan`: DPLPMTUD up to `1452` bytes; `PathKind::Tailscale`: `1200` capped
pub(crate) fn build_iroh_transport_config(
    path: PathKind,
    role: SessionRole,
) -> QuicTransportConfig {
    let mut builder = QuicTransportConfig::builder()
        .congestion_controller_factory(Arc::new(bbr3_config(path)))
        .initial_rtt(initial_rtt(path))
        .datagram_receive_buffer_size(Some(RECV_BUF));

    builder = match role {
        SessionRole::Input => {
            let mut ack = AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(VarInt::from_u32(INPUT_ACK_ELICITING_THRESHOLD));
            ack.max_ack_delay(Some(INPUT_ACK_MAX_DELAY));
            ack.reordering_threshold(VarInt::from_u32(INPUT_ACK_REORDERING_THRESHOLD));
            builder
                .datagram_send_buffer_size(INPUT_SEND_BUF)
                .ack_frequency_config(Some(ack))
                .keep_alive_interval(INPUT_KEEP_ALIVE_INTERVAL)
                .max_idle_timeout(Some(
                    INPUT_MAX_IDLE_TIMEOUT
                        .try_into()
                        .expect("valid input idle timeout"),
                ))
        }
        SessionRole::Media => {
            let mut ack = AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(VarInt::from_u32(MEDIA_ACK_ELICITING_THRESHOLD));
            ack.max_ack_delay(Some(MEDIA_ACK_MAX_DELAY));
            ack.reordering_threshold(VarInt::from_u32(MEDIA_ACK_REORDERING_THRESHOLD));
            builder
                .datagram_send_buffer_size(media_datagram_send_buffer_size(path))
                .packet_threshold(MEDIA_PACKET_THRESHOLD)
                .time_threshold(MEDIA_TIME_THRESHOLD)
                .ack_frequency_config(Some(ack))
                .keep_alive_interval(MEDIA_KEEP_ALIVE_INTERVAL)
                .max_idle_timeout(Some(
                    MEDIA_MAX_IDLE_TIMEOUT
                        .try_into()
                        .expect("valid media idle timeout"),
                ))
        }
    };

    builder = match path {
        PathKind::Tailscale => builder.initial_mtu(INITIAL_MTU).mtu_discovery_config(None),
        PathKind::DirectLan => {
            let mut mtu = MtuDiscoveryConfig::default();
            mtu.upper_bound(DIRECT_LAN_MAX_MTU);
            builder
                .initial_mtu(INITIAL_MTU)
                .mtu_discovery_config(Some(mtu))
        }
    };

    builder.build()
}

/// Constant-time 32-byte equality check (100% safe Rust).
#[must_use]
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Constant-time equal-length slice equality check (100% safe Rust).
#[must_use]
pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bbr3_starts_with_path_specific_keyframe_window() {
        use noq_proto::congestion::ControllerFactory;

        for (path, expected) in [
            (PathKind::DirectLan, 128 * 1024),
            (PathKind::Tailscale, 240 * 1024),
        ] {
            let _transport = build_iroh_transport_config(path, SessionRole::Media);
            let controller = Arc::new(bbr3_config(path)).build(std::time::Instant::now(), 1200);
            assert_eq!(controller.initial_window(), expected);
            assert_eq!(controller.window(), expected);
        }
    }

    #[test]
    fn pq_provider_places_x25519mlkem768_first_and_only_tls13_suites() {
        let provider = build_pq_crypto_provider();
        assert_eq!(
            provider.kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert!(!provider.cipher_suites.is_empty());
        for suite in &provider.cipher_suites {
            assert_eq!(
                suite.version(),
                &rustls::version::TLS13,
                "non-TLS1.3 cipher suite found: {:?}",
                suite.suite()
            );
        }
    }

    #[test]
    fn iroh_media_send_buffer_matches_canonical_transport_tuning() {
        use plugged_in_transport::quic_tuning::{
            MEDIA_SEND_BUF_DIRECT_LAN, MEDIA_SEND_BUF_TAILSCALE,
        };

        assert_eq!(MEDIA_SEND_BUF_DIRECT_LAN, 512 * 1024);
        assert_eq!(MEDIA_SEND_BUF_TAILSCALE, 256 * 1024);
        for (path, expected) in [
            (PathKind::DirectLan, 524_288usize),
            (PathKind::Tailscale, 262_144usize),
        ] {
            assert_eq!(
                media_datagram_send_buffer_size(path),
                match path {
                    PathKind::DirectLan => MEDIA_SEND_BUF_DIRECT_LAN,
                    PathKind::Tailscale => MEDIA_SEND_BUF_TAILSCALE,
                }
            );
            let media = build_iroh_transport_config(path, SessionRole::Media);
            let media_debug = format!("{media:?}");
            assert!(
                media_debug.contains(&format!("datagram_send_buffer_size: {expected}")),
                "built Media TransportConfig for {path:?} should carry a {expected}-byte send buffer, got {media_debug}"
            );
            let input = build_iroh_transport_config(path, SessionRole::Input);
            let input_debug = format!("{input:?}");
            assert!(
                input_debug.contains(&format!("datagram_send_buffer_size: {INPUT_SEND_BUF}")),
                "built Input TransportConfig for {path:?} should carry a {INPUT_SEND_BUF}-byte send buffer, got {input_debug}"
            );
        }
    }
}
