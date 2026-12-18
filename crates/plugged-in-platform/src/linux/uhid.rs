//! Clean-room Linux `/dev/uhid` virtual USB HID Precision Touchpad backend.
//!
//! Derived strictly from public Linux kernel UAPI headers (`linux/uhid.h`, `linux/hid.h`),
//! USB HID Usage Tables 1.4, and Microsoft Windows Precision Touchpad HID specifications.
//!
//! Registering a 5-contact Precision Touchpad descriptor through `/dev/uhid` automatically binds
//! Linux's signed in-tree `hid-multitouch` driver (unprivileged when the user has `/dev/uhid`
//! access via the `input` group, with Secure Boot enabled) so `libinput` / GNOME / Wayland
//! compositors handle native 2-, 3-, 4-, and 5-finger gestures, pinch-to-zoom, and inertial scroll
//! directly from kernel HID reports.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};

use crate::traits::PlatformError;

/// Maximum simultaneous finger contacts advertised by the virtual Precision Touchpad.
pub const PTP_MAX_CONTACTS: usize = 5;
/// Logical/physical touchpad width (`120.0 mm` at `10 units/mm`).
pub const PTP_WIDTH_UNITS: u16 = 1200;
/// Logical/physical touchpad height (`80.0 mm` at `10 units/mm`).
pub const PTP_HEIGHT_UNITS: u16 = 800;
/// Fixed length of Report ID `1` input frame: `1` ID + `5 * 5` contact bytes + `2` scan time +
/// `1` contact count + `1` button byte = `30` bytes.
pub const PTP_INPUT_REPORT_LEN: usize = 30;

// Linux UAPI `linux/uhid.h` event types and sizes.
const UHID_DESTROY: u32 = 1;
const UHID_GET_REPORT: u32 = 9;
const UHID_GET_REPORT_REPLY: u32 = 10;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;
const UHID_SET_REPORT: u32 = 13;
const UHID_SET_REPORT_REPLY: u32 = 14;

const UHID_DATA_MAX: usize = 4096;
/// Exact size of `struct uhid_event` on Linux (`4` type + `uhid_create2_req` = `4380` bytes).
const UHID_EVENT_SIZE: usize = 4 + 128 + 64 + 64 + 2 + 2 + 16 + UHID_DATA_MAX;

const BUS_USB: u16 = 0x03;
const VIRTUAL_VENDOR_ID: u32 = 0x1D6B; // Linux Foundation virtual range
const VIRTUAL_PRODUCT_ID: u32 = 0x5070; // "Pp" (Plugged-In Precision Touchpad)

const PTP_HEADER: &[u8] = &[
    0x05, 0x0D, // Usage Page (Digitizers)
    0x09, 0x05, // Usage (Touch Pad)
    0xA1, 0x01, // Collection (Application)
    0x85, 0x01, // Report ID (1)
];

// 5-byte finger logical collection (Confidence, Tip Switch, 4-bit Contact ID, 2-bit pad,
// 16-bit X 0..1200 -> 120mm, 16-bit Y 0..800 -> 80mm).
const PTP_FINGER_COLLECTION: &[u8] = &[
    0x05, 0x0D, // Usage Page (Digitizers)
    0x09, 0x22, // Usage (Finger)
    0xA1, 0x02, // Collection (Logical)
    0x09, 0x47, // Usage (Confidence)
    0x09, 0x42, // Usage (Tip Switch)
    0x15, 0x00, // Logical Min (0)
    0x25, 0x01, // Logical Max (1)
    0x75, 0x01, // Report Size (1)
    0x95, 0x02, // Report Count (2)
    0x81, 0x02, // Input (Data,Var,Abs)
    0x09, 0x51, // Usage (Contact Identifier)
    0x75, 0x04, // Report Size (4)
    0x95, 0x01, // Report Count (1)
    0x25, 0x0F, // Logical Max (15)
    0x81, 0x02, // Input (Data,Var,Abs)
    0x75, 0x02, // Report Size (2)
    0x95, 0x01, // Report Count (1)
    0x81, 0x03, // Input (Const,Var,Abs)
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x30, // Usage (X)
    0x15, 0x00, // Logical Min (0)
    0x26, 0xB0, 0x04, // Logical Max (1200)
    0x35, 0x00, // Physical Min (0)
    0x46, 0xB0, 0x04, // Physical Max (1200 -> 120.0 mm)
    0x55, 0x0E, // Unit Exponent (-2 -> 0.1 mm)
    0x65, 0x11, // Unit (SI Linear: cm)
    0x75, 0x10, // Report Size (16)
    0x95, 0x01, // Report Count (1)
    0x81, 0x02, // Input (Data,Var,Abs)
    0x09, 0x31, // Usage (Y)
    0x26, 0x20, 0x03, // Logical Max (800)
    0x46, 0x20, 0x03, // Physical Max (800 -> 80.0 mm)
    0x81, 0x02, // Input (Data,Var,Abs)
    0xC0, // End Collection
];

const PTP_TRAILER: &[u8] = &[
    0x05, 0x0D, // Usage Page (Digitizers)
    0x55, 0x0C, // Unit Exponent (-4 -> 100 us)
    0x66, 0x01, 0x10, // Unit (Seconds)
    0x35, 0x00, // Physical Min (0)
    0x47, 0xFF, 0xFF, 0x00, 0x00, // Physical Max (65535)
    0x15, 0x00, // Logical Min (0)
    0x27, 0xFF, 0xFF, 0x00, 0x00, // Logical Max (65535)
    0x75, 0x10, // Report Size (16)
    0x95, 0x01, // Report Count (1)
    0x09, 0x56, // Usage (Scan Time)
    0x81, 0x02, // Input (Data,Var,Abs)
    0x55, 0x00, // Unit Exponent (0)
    0x65, 0x00, // Unit (None)
    0x45, 0x00, // Physical Max (0)
    0x09, 0x54, // Usage (Contact Count)
    0x25, 0x05, // Logical Max (5)
    0x75, 0x08, // Report Size (8)
    0x95, 0x01, // Report Count (1)
    0x81, 0x02, // Input (Data,Var,Abs)
    0x05, 0x09, // Usage Page (Button)
    0x09, 0x01, // Usage (Button 1)
    0x25, 0x01, // Logical Max (1)
    0x75, 0x01, // Report Size (1)
    0x95, 0x01, // Report Count (1)
    0x81, 0x02, // Input (Data,Var,Abs)
    0x75, 0x07, // Report Size (7)
    0x95, 0x01, // Report Count (1)
    0x81, 0x03, // Input (Const,Var,Abs)
    // Feature Report 2: Contact Count Maximum + Button Type (0 = Clickpad)
    0x85, 0x02,
    0x05, 0x0D,
    0x09, 0x55, // Contact Count Maximum
    0x09, 0x59, // Pad Type
    0x15, 0x00,
    0x25, 0x0F,
    0x75, 0x04,
    0x95, 0x02,
    0xB1, 0x02, // Feature (Data,Var,Abs)
    // Feature Report 3: PTPHQA Certification Blob (256 bytes)
    0x85, 0x03,
    0x06, 0x00, 0xFF, // Vendor Defined 0xFF00
    0x09, 0xC5,       // PTPHQA
    0x15, 0x00,
    0x26, 0xFF, 0x00,
    0x75, 0x08,
    0x96, 0x00, 0x01, // Report Count (256)
    0xB1, 0x02,
    0xC0, // End Collection (Touch Pad)
    // Configuration Collection
    0x05, 0x0D, // Usage Page (Digitizers)
    0x09, 0x0E, // Usage (Configuration)
    0xA1, 0x01, // Collection (Application)
    0x85, 0x04, // Report ID (4): Input Mode
    0x09, 0x22, // Usage (Finger)
    0xA1, 0x02,
    0x09, 0x52, // Input Mode
    0x15, 0x00,
    0x25, 0x0F,
    0x75, 0x08,
    0x95, 0x01,
    0xB1, 0x02,
    0xC0,
    0x85, 0x05, // Report ID (5): Selective Reporting
    0x09, 0x22,
    0xA1, 0x02,
    0x09, 0x57, // Surface Switch
    0x09, 0x58, // Button Switch
    0x15, 0x00,
    0x25, 0x01,
    0x75, 0x01,
    0x95, 0x02,
    0xB1, 0x02,
    0x75, 0x06,
    0x95, 0x01,
    0xB1, 0x03,
    0xC0,
    0xC0,
];

const PTP_REPORT_DESCRIPTOR_LEN: usize =
    PTP_HEADER.len() + PTP_MAX_CONTACTS * PTP_FINGER_COLLECTION.len() + PTP_TRAILER.len();

const fn build_ptp_report_descriptor() -> [u8; PTP_REPORT_DESCRIPTOR_LEN] {
    let mut out = [0u8; PTP_REPORT_DESCRIPTOR_LEN];
    let mut pos = 0;
    let mut i = 0;
    while i < PTP_HEADER.len() {
        out[pos] = PTP_HEADER[i];
        pos += 1;
        i += 1;
    }
    let mut slot = 0;
    while slot < PTP_MAX_CONTACTS {
        let mut j = 0;
        while j < PTP_FINGER_COLLECTION.len() {
            out[pos] = PTP_FINGER_COLLECTION[j];
            pos += 1;
            j += 1;
        }
        slot += 1;
    }
    let mut k = 0;
    while k < PTP_TRAILER.len() {
        out[pos] = PTP_TRAILER[k];
        pos += 1;
        k += 1;
    }
    out
}

/// 5-contact Microsoft Precision Touchpad (`120 mm × 80 mm`, clickpad) USB HID report descriptor.
const PTP_REPORT_DESCRIPTOR: [u8; PTP_REPORT_DESCRIPTOR_LEN] = build_ptp_report_descriptor();

/// Return the static Precision Touchpad USB HID report descriptor.
#[must_use]
pub const fn ptp_report_descriptor() -> &'static [u8] {
    &PTP_REPORT_DESCRIPTOR
}

/// One finger contact in a Precision Touchpad HID frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtpContact {
    /// Contact slot identifier (`0..=15`).
    pub id: u8,
    /// `true` while the finger is touching the pad; `false` on lift-off.
    pub tip_down: bool,
    /// `true` for an intentional finger (not a palm).
    pub confidence: bool,
    /// X coordinate clamped to `0..=PTP_WIDTH_UNITS`.
    pub x: u16,
    /// Y coordinate clamped to `0..=PTP_HEIGHT_UNITS`.
    pub y: u16,
}

/// Encode up to [`PTP_MAX_CONTACTS`] contacts into a 30-byte Report ID `1` HID input frame.
#[must_use]
pub fn encode_ptp_input_report(
    contacts: &[PtpContact],
    scan_time_100us: u16,
    button_down: bool,
) -> [u8; PTP_INPUT_REPORT_LEN] {
    let mut report = [0u8; PTP_INPUT_REPORT_LEN];
    report[0] = 0x01; // Report ID 1
    let count = contacts.len().min(PTP_MAX_CONTACTS);
    for (idx, contact) in contacts.iter().take(count).enumerate() {
        let base = 1 + idx * 5;
        let flags = u8::from(contact.confidence)
            | (u8::from(contact.tip_down) << 1)
            | ((contact.id & 0x0F) << 2);
        let x = contact.x.min(PTP_WIDTH_UNITS);
        let y = contact.y.min(PTP_HEIGHT_UNITS);
        report[base] = flags;
        report[base + 1..base + 3].copy_from_slice(&x.to_le_bytes());
        report[base + 3..base + 5].copy_from_slice(&y.to_le_bytes());
    }
    report[26..28].copy_from_slice(&scan_time_100us.to_le_bytes());
    report[28] = count as u8;
    report[29] = u8::from(button_down);
    report
}

/// Build a `UHID_CREATE2` event payload (`4380` bytes) for `name` and `rd_data`.
fn build_create2_event(name: &str, phys: &str, rd_data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; UHID_EVENT_SIZE];
    buf[0..4].copy_from_slice(&UHID_CREATE2.to_le_bytes());
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len().min(127);
    buf[4..4 + name_len].copy_from_slice(&name_bytes[..name_len]);
    let phys_bytes = phys.as_bytes();
    let phys_len = phys_bytes.len().min(63);
    buf[132..132 + phys_len].copy_from_slice(&phys_bytes[..phys_len]);
    let rd_len = rd_data.len().min(UHID_DATA_MAX);
    // Offsets inside `uhid_create2_req` (starting at byte 4):
    // name[128] (4..132), phys[64] (132..196), uniq[64] (196..260),
    // rd_size u16 (260..262), bus u16 (262..264), vendor u32 (264..268),
    // product u32 (268..272), version u32 (272..276), country u32 (276..280),
    // rd_data[4096] (280..4376).
    buf[260..262].copy_from_slice(&(rd_len as u16).to_le_bytes());
    buf[262..264].copy_from_slice(&BUS_USB.to_le_bytes());
    buf[264..268].copy_from_slice(&VIRTUAL_VENDOR_ID.to_le_bytes());
    buf[268..272].copy_from_slice(&VIRTUAL_PRODUCT_ID.to_le_bytes());
    buf[272..276].copy_from_slice(&1u32.to_le_bytes());
    buf[280..280 + rd_len].copy_from_slice(&rd_data[..rd_len]);
    buf
}

/// Build a short `UHID_INPUT2` event (kernel zero-extends short writes per `linux/uhid.h`).
fn build_input2_event(report: &[u8]) -> Vec<u8> {
    let len = report.len().min(UHID_DATA_MAX);
    let mut buf = Vec::with_capacity(4 + 2 + len);
    buf.extend_from_slice(&UHID_INPUT2.to_le_bytes());
    buf.extend_from_slice(&(len as u16).to_le_bytes());
    buf.extend_from_slice(&report[..len]);
    buf
}

/// Build a `UHID_GET_REPORT_REPLY` response for kernel feature queries from `hid-multitouch`.
fn build_get_report_reply(req_id: u32, rnum: u8, input_mode: u8, selective_reporting: u8) -> Vec<u8> {
    let mut buf = vec![0u8; 4 + 4 + 2 + 2 + 257];
    buf[0..4].copy_from_slice(&UHID_GET_REPORT_REPLY.to_le_bytes());
    buf[4..8].copy_from_slice(&req_id.to_le_bytes());
    match rnum {
        2 => {
            // Contact Count Maximum (5) | Pad Type (0 = clickpad)
            buf[8..10].copy_from_slice(&0u16.to_le_bytes());
            buf[10..12].copy_from_slice(&2u16.to_le_bytes());
            buf[12] = 2;
            buf[13] = PTP_MAX_CONTACTS as u8;
            buf.truncate(14);
        }
        3 => {
            // 256-byte PTPHQA certification blob
            buf[8..10].copy_from_slice(&0u16.to_le_bytes());
            buf[10..12].copy_from_slice(&257u16.to_le_bytes());
            buf[12] = 3;
            buf[13..269].fill(0xFC);
            buf.truncate(269);
        }
        4 => {
            // Current Input Mode (3 = Precision Touchpad)
            buf[8..10].copy_from_slice(&0u16.to_le_bytes());
            buf[10..12].copy_from_slice(&2u16.to_le_bytes());
            buf[12] = 4;
            buf[13] = input_mode;
            buf.truncate(14);
        }
        5 => {
            // Selective reporting (Surface Switch | Button Switch)
            buf[8..10].copy_from_slice(&0u16.to_le_bytes());
            buf[10..12].copy_from_slice(&2u16.to_le_bytes());
            buf[12] = 5;
            buf[13] = selective_reporting;
            buf.truncate(14);
        }
        _ => {
            buf[8..10].copy_from_slice(&(libc::EIO as u16).to_le_bytes());
            buf[10..12].copy_from_slice(&0u16.to_le_bytes());
            buf.truncate(12);
        }
    }
    buf
}

fn build_set_report_reply(req_id: u32, err: u16) -> [u8; 10] {
    let mut buf = [0u8; 10];
    buf[0..4].copy_from_slice(&UHID_SET_REPORT_REPLY.to_le_bytes());
    buf[4..8].copy_from_slice(&req_id.to_le_bytes());
    buf[8..10].copy_from_slice(&err.to_le_bytes());
    buf
}

struct SharedResponderState {
    stop: AtomicBool,
    input_mode: AtomicU8,
    selective_reporting: AtomicU8,
    get_report_count: AtomicU64,
    set_report_count: AtomicU64,
}

/// Live Linux `/dev/uhid` Virtual Precision Touchpad device with a persistent kernel feature-report
/// responder thread and deterministic `UHID_DESTROY` teardown on `Drop`.
pub struct LinuxUhidTouchpad {
    file: File,
    state: Arc<SharedResponderState>,
    responder: Option<JoinHandle<()>>,
}

impl LinuxUhidTouchpad {
    /// Returns `true` when `/dev/uhid` can be opened read/write by the current user.
    #[must_use]
    pub fn is_available() -> bool {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/uhid")
            .is_ok()
    }

    /// Create and register a virtual 5-contact Precision Touchpad with the Linux kernel HID stack.
    pub fn new(device_name: &str) -> Result<Self, PlatformError> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/uhid")
            .map_err(|e| {
                PlatformError::PermissionDenied(format!(
                    "cannot open /dev/uhid ({e}); ensure user is in `input` group or udev rule allows /dev/uhid"
                ))
            })?;

        let state = Arc::new(SharedResponderState {
            stop: AtomicBool::new(false),
            input_mode: AtomicU8::new(0),
            selective_reporting: AtomicU8::new(0x03),
            get_report_count: AtomicU64::new(0),
            set_report_count: AtomicU64::new(0),
        });

        // Start the feature-report responder BEFORE `UHID_CREATE2` so `hid-multitouch`'s immediate
        // probe queries (`GET_REPORT` 2/3, `SET_REPORT` 4/5) are answered with zero timeout stall.
        let reader_file = file.try_clone()?;
        let responder_state = Arc::clone(&state);
        let responder = thread::Builder::new()
            .name("plugged-in-uhid".into())
            .spawn(move || run_uhid_responder(reader_file, responder_state))
            .map_err(PlatformError::Io)?;

        let create_ev = build_create2_event(
            device_name,
            "plugged-in/uhid-ptp0",
            &PTP_REPORT_DESCRIPTOR,
        );
        if let Err(err) = file.write_all(&create_ev) {
            state.stop.store(true, Ordering::Release);
            let _ = responder.join();
            return Err(PlatformError::Io(err));
        }

        Ok(Self {
            file,
            state,
            responder: Some(responder),
        })
    }

    /// Inject one 30-byte Precision Touchpad multi-contact HID frame into the kernel.
    pub fn send_frame(
        &mut self,
        contacts: &[PtpContact],
        scan_time_100us: u16,
        button_down: bool,
    ) -> Result<(), PlatformError> {
        let report = encode_ptp_input_report(contacts, scan_time_100us, button_down);
        let ev = build_input2_event(&report);
        self.file.write_all(&ev)?;
        Ok(())
    }

    /// Last `Input Mode` written by `hid-multitouch` (`3` = Precision Touchpad active).
    #[must_use]
    pub fn input_mode(&self) -> u8 {
        self.state.input_mode.load(Ordering::Acquire)
    }

    /// Number of kernel `UHID_GET_REPORT` queries answered.
    #[must_use]
    pub fn get_report_count(&self) -> u64 {
        self.state.get_report_count.load(Ordering::Relaxed)
    }

    /// Number of kernel `UHID_SET_REPORT` requests answered.
    #[must_use]
    pub fn set_report_count(&self) -> u64 {
        self.state.set_report_count.load(Ordering::Relaxed)
    }
}

impl Drop for LinuxUhidTouchpad {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        let destroy = UHID_DESTROY.to_le_bytes();
        let _ = self.file.write_all(&destroy);
        if let Some(handle) = self.responder.take() {
            let _ = handle.join();
        }
    }
}

fn run_uhid_responder(mut file: File, state: Arc<SharedResponderState>) {
    let mut ev_buf = vec![0u8; UHID_EVENT_SIZE];
    let fd = file.as_raw_fd();
    while !state.stop.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `pollfd` for the live `/dev/uhid` descriptor.
        let pr = unsafe { libc::poll(&raw mut pfd, 1, 20) };
        if pr <= 0 {
            continue;
        }
        ev_buf.fill(0);
        let n = match file.read(&mut ev_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(_) => break,
        };
        if n < 4 {
            continue;
        }
        let ev_type = u32::from_le_bytes([ev_buf[0], ev_buf[1], ev_buf[2], ev_buf[3]]);
        match ev_type {
            UHID_GET_REPORT if n >= 10 => {
                state.get_report_count.fetch_add(1, Ordering::Relaxed);
                let req_id = u32::from_le_bytes([ev_buf[4], ev_buf[5], ev_buf[6], ev_buf[7]]);
                let rnum = ev_buf[8];
                let reply = build_get_report_reply(
                    req_id,
                    rnum,
                    state.input_mode.load(Ordering::Acquire),
                    state.selective_reporting.load(Ordering::Acquire),
                );
                let _ = file.write_all(&reply);
            }
            UHID_SET_REPORT if n >= 12 => {
                state.set_report_count.fetch_add(1, Ordering::Relaxed);
                let req_id = u32::from_le_bytes([ev_buf[4], ev_buf[5], ev_buf[6], ev_buf[7]]);
                let rnum = ev_buf[8];
                let size = u16::from_le_bytes([ev_buf[10], ev_buf[11]]) as usize;
                // `data` starts at byte 12 (`rnum` at data[0], payload at data[1..]).
                if rnum == 4 && size >= 2 && n >= 14 {
                    state.input_mode.store(ev_buf[13], Ordering::Release);
                } else if rnum == 5 && size >= 2 && n >= 14 {
                    state
                        .selective_reporting
                        .store(ev_buf[13], Ordering::Release);
                }
                let reply = build_set_report_reply(req_id, 0);
                let _ = file.write_all(&reply);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptp_input_report_encodes_contacts_clamps_coords_and_sets_metadata() {
        let contacts = [
            PtpContact {
                id: 1,
                tip_down: true,
                confidence: true,
                x: 600,
                y: 400,
            },
            PtpContact {
                id: 2,
                tip_down: false,
                confidence: true,
                x: 9999, // clamps to PTP_WIDTH_UNITS
                y: 9999, // clamps to PTP_HEIGHT_UNITS
            },
        ];
        let frame = encode_ptp_input_report(&contacts, 0x1234, true);
        assert_eq!(frame.len(), PTP_INPUT_REPORT_LEN);
        assert_eq!(frame[0], 0x01);
        // Contact 0: confidence=1 | tip=1<<1 | id=1<<2 = 0b0111 = 7
        assert_eq!(frame[1], 0x07);
        assert_eq!(u16::from_le_bytes([frame[2], frame[3]]), 600);
        assert_eq!(u16::from_le_bytes([frame[4], frame[5]]), 400);
        // Contact 1: confidence=1 | tip=0 | id=2<<2 = 0b1001 = 9
        assert_eq!(frame[6], 0x09);
        assert_eq!(u16::from_le_bytes([frame[7], frame[8]]), PTP_WIDTH_UNITS);
        assert_eq!(u16::from_le_bytes([frame[9], frame[10]]), PTP_HEIGHT_UNITS);
        // Scan time, contact count, button
        assert_eq!(u16::from_le_bytes([frame[26], frame[27]]), 0x1234);
        assert_eq!(frame[28], 2);
        assert_eq!(frame[29], 1);
    }

    #[test]
    fn feature_report_replies_match_ptp_contract() {
        let r2 = build_get_report_reply(7, 2, 3, 3);
        assert_eq!(r2.len(), 14);
        assert_eq!(u32::from_le_bytes([r2[0], r2[1], r2[2], r2[3]]), UHID_GET_REPORT_REPLY);
        assert_eq!(u32::from_le_bytes([r2[4], r2[5], r2[6], r2[7]]), 7);
        assert_eq!(r2[12], 2);
        assert_eq!(r2[13], PTP_MAX_CONTACTS as u8);

        let r3 = build_get_report_reply(8, 3, 3, 3);
        assert_eq!(r3.len(), 269);
        assert_eq!(r3[12], 3);
        assert!(r3[13..269].iter().all(|&b| b == 0xFC));

        let r4 = build_get_report_reply(9, 4, 3, 3);
        assert_eq!(r4[13], 3);

        let unknown = build_get_report_reply(10, 99, 3, 3);
        assert_eq!(u16::from_le_bytes([unknown[8], unknown[9]]), libc::EIO as u16);
    }

    #[test]
    fn live_uhid_ptp_registers_with_hid_multitouch_and_tears_down_cleanly() {
        if !LinuxUhidTouchpad::is_available() {
            return;
        }
        let name = format!("Plugged-In Test PTP {}", std::process::id());
        {
            let pad = LinuxUhidTouchpad::new(&name).expect("create /dev/uhid PTP");
            // Wait up to 1.5 s for kernel `hid-multitouch` probe to switch into PTP mode (3).
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
            while pad.input_mode() != 3 && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(
                pad.get_report_count() > 0,
                "kernel hid-multitouch should query feature reports"
            );
            assert_eq!(
                pad.input_mode(),
                3,
                "hid-multitouch should enable Precision Touchpad input_mode=3"
            );
        }
        // Verify clean teardown: device name must no longer appear in /proc/bus/input/devices.
        std::thread::sleep(std::time::Duration::from_millis(50));
        if let Ok(devices) = std::fs::read_to_string("/proc/bus/input/devices") {
            assert!(
                !devices.contains(&name),
                "virtual /dev/uhid touchpad leaked in /proc/bus/input/devices after Drop"
            );
        }
    }
}
