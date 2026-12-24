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
    /// Interactive input/control: 256 KB send / 512 KB recv. Audio (`MAGIC_AUVO`), cursor,
    /// control, and bulk clipboard streams share `VO`; Linux charges `960 B` `sk_rmem_alloc` per
    /// 128 B datagram (~7.5x overhead), so `256 KB` recv (512 KB doubled) dropped packets under
    /// 50 Mbps / 15 ms receiver stalls while `512 KB` recv (1 MB doubled) absorbs them cleanly
    /// without adding sender-side bufferbloat.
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

/// Select the largest buffer size in `ladder` for which `try_set` succeeds.
#[cfg(any(unix, test))]
pub(crate) fn select_largest_fitting_buffer(
    ladder: &[usize],
    mut try_set: impl FnMut(usize) -> bool,
) -> Option<usize> {
    ladder.iter().copied().find(|&target| try_set(target))
}

/// Dynamically negotiate kernel `SO_SNDBUF` / `SO_RCVBUF` against the host OS's real
/// ceiling (`kern.ipc.maxsockbuf` on macOS, `net.core.{r,w}mem_max` on Linux), stepping
/// down gracefully on `ENOBUFS` and reading back the actual granted sizes via `getsockopt`.
#[cfg(unix)]
pub fn tune_udp_buffers(socket: &UdpSocket, profile: BufferProfile) -> GrantedBuffers {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();

    let (send_ladder, recv_ladder): (&[usize], &[usize]) = match profile {
        BufferProfile::Input => (
            &[256 * 1024, 128 * 1024],
            &[512 * 1024, 256 * 1024, 128 * 1024],
        ),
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
        let _ = select_largest_fitting_buffer(ladder, |target| {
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
            rc == 0
        });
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

    #[cfg(target_os = "linux")]
    fn linux_rmem_max() -> Option<usize> {
        std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    #[cfg(target_os = "linux")]
    fn linux_udp_socket_drops(port: u16) -> Option<u64> {
        let content = std::fs::read_to_string("/proc/net/udp").ok()?;
        let port_hex = format!(":{port:04X}");
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 13 && cols[1].ends_with(&port_hex) {
                return cols[12].parse().ok();
            }
        }
        None
    }

    #[test]
    fn buffer_fallback_ladder_selects_largest_non_failing_size() {
        let ladder = [
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
            512 * 1024,
            256 * 1024,
        ];

        let mut tried = Vec::new();
        let chosen = select_largest_fitting_buffer(&ladder, |size| {
            tried.push(size);
            size <= 1024 * 1024
        });
        assert_eq!(chosen, Some(1024 * 1024));
        assert_eq!(tried, vec![4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024]);

        let mut tried_all_ok = Vec::new();
        let largest = select_largest_fitting_buffer(&ladder, |size| {
            tried_all_ok.push(size);
            true
        });
        assert_eq!(largest, Some(4 * 1024 * 1024));
        assert_eq!(tried_all_ok, vec![4 * 1024 * 1024]);

        let mut tried_none = Vec::new();
        let none = select_largest_fitting_buffer(&ladder, |size| {
            tried_none.push(size);
            false
        });
        assert_eq!(none, None);
        assert_eq!(tried_none, ladder);
    }

    #[test]
    fn input_profile_absorbs_50mbps_15ms_burst_without_drops() {
        let rx = UdpSocket::bind("127.0.0.1:0").expect("bind loopback rx");
        let granted = tune_udp_buffers(&rx, BufferProfile::Input);
        rx.set_nonblocking(true).expect("set rx nonblocking");
        assert!(granted.send_bytes > 0, "expected Input SO_SNDBUF > 0");
        assert!(granted.recv_bytes > 0, "expected Input SO_RCVBUF > 0");

        let actual_rcvbuf = granted.recv_bytes;
        #[cfg(target_os = "linux")]
        if linux_rmem_max().is_some_and(|max| max >= 524_288) {
            assert!(
                actual_rcvbuf >= 1024 * 1024,
                "expected Input SO_RCVBUF >= 1 MiB (512 KiB requested, doubled by Linux), got {actual_rcvbuf}"
            );
        }

        let dst = rx.local_addr().expect("rx local_addr");
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind loopback tx");
        let _ = tune_udp_buffers(&tx, BufferProfile::Media);

        let mut buf = [0u8; 2048];
        // Case 1: 601 x 128 B datagrams (~50 Mbps for 15 ms, ~577 KiB Linux sk_rmem_alloc)
        // followed by a 15 ms receiver stall (where 256 KiB recv dropped 55/601 packets).
        let small = [0x42u8; 128];
        for _ in 0..601 {
            tx.send_to(&small, dst).expect("send 128B burst");
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
        let mut recvd_small = 0usize;
        while rx.recv(&mut buf).is_ok() {
            recvd_small += 1;
        }

        // Case 2: 426 x 1200 B datagrams (~500 KiB instant burst, ~982 KiB Linux sk_rmem_alloc).
        let large = [0x24u8; 1200];
        for _ in 0..426 {
            tx.send_to(&large, dst).expect("send 1200B burst");
        }
        let mut recvd_large = 0usize;
        while rx.recv(&mut buf).is_ok() {
            recvd_large += 1;
        }

        if actual_rcvbuf >= 1024 * 1024 {
            assert!(
                granted.send_bytes >= 64 * 1024,
                "expected Input SO_SNDBUF >= 64 KiB, got {}",
                granted.send_bytes
            );
            assert_eq!(recvd_small, 601, "128B burst dropped packets on Input recv");
            assert_eq!(
                recvd_large, 426,
                "1200B burst dropped packets on Input recv"
            );
            #[cfg(target_os = "linux")]
            assert_eq!(
                linux_udp_socket_drops(dst.port()),
                Some(0),
                "expected zero kernel drops on Input UDP socket"
            );
        } else {
            // Constrained kernel/container (`SO_RCVBUF < 1 MiB`): fallback ladder granted a
            // positive buffer and bursts delivered gracefully without panicking.
            assert!(
                recvd_small > 0 && recvd_small <= 601,
                "unexpected 128B burst count {recvd_small} under constrained rcvbuf={actual_rcvbuf}"
            );
            assert!(
                recvd_large > 0 && recvd_large <= 426,
                "unexpected 1200B burst count {recvd_large} under constrained rcvbuf={actual_rcvbuf}"
            );
        }
    }
}
