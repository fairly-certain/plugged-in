//! OS-native socket QoS / WMM queue selection:
//! - macOS: `SO_NET_SERVICE_TYPE` (`NET_SERVICE_TYPE_VO` / `NET_SERVICE_TYPE_VI`), which
//!   instructs Apple's Wi-Fi firmware (`AppleBCMWLANCore`) to map into WMM hardware queues
//!   and disable aggressive power-save coalescing.
//! - Linux: `IP_TOS` (DSCP EF / AF41) + `SO_PRIORITY` for mac80211 WMM queue selection.

use std::net::UdpSocket;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TrafficClass {
    #[default]
    BestEffort,
    InteractiveVideo,
    InteractiveVoice,
}

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "linux")]
pub fn apply_udp_qos(socket: &UdpSocket, class: TrafficClass) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let (tos, prio): (libc::c_int, libc::c_int) = match class {
        TrafficClass::BestEffort => (0x00, 0),
        TrafficClass::InteractiveVideo => (0x88, 5), // DSCP AF41 -> WMM AC_VI
        TrafficClass::InteractiveVoice => (0xB8, 6), // DSCP EF   -> WMM AC_VO
    };
    let fd = socket.as_raw_fd();
    // SAFETY: `fd` is a valid open UDP file descriptor and `tos` / `prio` are valid `c_int` values.
    unsafe {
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

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn apply_udp_qos(_socket: &UdpSocket, _class: TrafficClass) -> std::io::Result<()> {
    Ok(())
}
