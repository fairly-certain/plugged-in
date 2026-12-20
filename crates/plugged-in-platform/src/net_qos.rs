//! OS-native socket QoS / WMM queue selection:
//! - macOS & iOS/iPadOS: `SO_NET_SERVICE_TYPE` (`NET_SERVICE_TYPE_VO` / `NET_SERVICE_TYPE_VI`),
//!   which instructs Apple's Wi-Fi firmware (`AppleBCMWLANCore`) to map into WMM hardware queues
//!   and disable aggressive power-save coalescing.
//! - Linux & Android: `IP_TOS` (DSCP EF / AF41) + best-effort `SO_PRIORITY` for WMM queue selection.

use std::net::UdpSocket;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TrafficClass {
    #[default]
    BestEffort,
    InteractiveVideo,
    InteractiveVoice,
}

/// Memory-hierarchy-aware socket buffer sizing profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferProfile {
    /// Interactive input/control: 256 KB send/recv (thousands of 128B bundles, zero bloat).
    Input,
    /// Real-time 120Hz media: up to 512 KB kernel send buffer (matching Quinn's IDR burst budget
    /// on macOS/Linux without `ENOBUFS`) stepped down cleanly on smaller OS ceilings, paired with
    /// a large receive buffer (up to 4 MB, dynamically probed against OS ceiling) so receiver
    /// scheduling hiccups never drop incoming video slices.
    Media,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantedBuffers {
    pub send_bytes: usize,
    pub recv_bytes: usize,
}

/// Dynamically negotiate kernel `SO_SNDBUF` / `SO_RCVBUF` against the host OS's real
/// ceiling (`kern.ipc.maxsockbuf` on macOS, `net.core.{r,w}mem_max` on Linux), stepping
/// down gracefully on `ENOBUFS` and reading back the actual granted sizes via `getsockopt`.
#[cfg(unix)]
pub fn tune_udp_buffers(socket: &UdpSocket, profile: BufferProfile) -> GrantedBuffers {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();

    let (send_ladder, recv_ladder): (&[usize], &[usize]) = match profile {
        BufferProfile::Input => (&[256 * 1024, 128 * 1024], &[256 * 1024, 128 * 1024]),
        BufferProfile::Media => (
            &[512 * 1024, 256 * 1024, 128 * 1024, 64 * 1024],
            &[
                4 * 1024 * 1024,
                2 * 1024 * 1024,
                1024 * 1024,
                512 * 1024,
                256 * 1024,
            ],
        ),
    };

    let set_best = |opt: libc::c_int, ladder: &[usize]| -> usize {
        for &target in ladder {
            let val = target as libc::c_int;
            // SAFETY: `fd` is a valid open UDP descriptor and `val` is a valid `c_int`.
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    (&raw const val).cast::<libc::c_void>(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                break;
            }
        }
        let mut granted: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is valid and `granted`/`len` point to valid stack storage.
        unsafe {
            let _ = libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&raw mut granted).cast::<libc::c_void>(),
                &raw mut len,
            );
        }
        granted.max(0) as usize
    };

    GrantedBuffers {
        send_bytes: set_best(libc::SO_SNDBUF, send_ladder),
        recv_bytes: set_best(libc::SO_RCVBUF, recv_ladder),
    }
}

#[cfg(not(unix))]
pub fn tune_udp_buffers(_socket: &UdpSocket, _profile: BufferProfile) -> GrantedBuffers {
    GrantedBuffers {
        send_bytes: 0,
        recv_bytes: 0,
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn apply_udp_qos(socket: &UdpSocket, class: TrafficClass) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    const SO_NET_SERVICE_TYPE: libc::c_int = 0x1116;
    const NET_SERVICE_TYPE_BE: libc::c_int = 0;
    const NET_SERVICE_TYPE_VI: libc::c_int = 3;
    const NET_SERVICE_TYPE_VO: libc::c_int = 4;

    let val: libc::c_int = match class {
        TrafficClass::BestEffort => NET_SERVICE_TYPE_BE,
        TrafficClass::InteractiveVideo => NET_SERVICE_TYPE_VI,
        TrafficClass::InteractiveVoice => NET_SERVICE_TYPE_VO,
    };

    // SAFETY: `socket.as_raw_fd()` is a valid open UDP file descriptor and `val` points to a
    // valid `c_int` matching `SO_NET_SERVICE_TYPE`'s expected `socklen_t` size on macOS.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NET_SERVICE_TYPE,
            (&raw const val).cast::<libc::c_void>(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn apply_udp_qos(socket: &UdpSocket, class: TrafficClass) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let (tos, prio): (libc::c_int, libc::c_int) = match class {
        TrafficClass::BestEffort => (0x00, 0),
        TrafficClass::InteractiveVideo => (0x88, 5), // DSCP AF41 -> WMM AC_VI
        TrafficClass::InteractiveVoice => (0xB8, 6), // DSCP EF   -> WMM AC_VO
    };
    let fd = socket.as_raw_fd();
    let is_ipv6 = socket.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    // SAFETY: `fd` is a valid open UDP file descriptor and `tos` / `prio` are valid `c_int` values.
    unsafe {
        if is_ipv6 {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_TCLASS,
                (&raw const tos).cast::<libc::c_void>(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            (&raw const tos).cast::<libc::c_void>(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PRIORITY,
            (&raw const prio).cast::<libc::c_void>(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    Ok(())
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android"
)))]
pub fn apply_udp_qos(_socket: &UdpSocket, _class: TrafficClass) -> std::io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn media_profile_grants_at_least_64k_send_buffer() {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp");
        let granted = tune_udp_buffers(&sock, BufferProfile::Media);
        assert!(
            granted.send_bytes >= 64 * 1024,
            "expected Media SO_SNDBUF >= 64 KiB, got {}",
            granted.send_bytes
        );
        assert!(
            granted.recv_bytes >= 64 * 1024,
            "expected Media SO_RCVBUF >= 64 KiB, got {}",
            granted.recv_bytes
        );
    }
}
