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
use std::time::{Duration, Instant};

use plugged_in_protocol::ScrollPhase;

use crate::traits::PlatformError;

/// Environment variable that explicitly opts into routing continuous trackpad scrolls through
/// a virtual `/dev/uhid` Precision Touchpad while keeping EIS/uinput as the primary pointer.
pub const PLUGGED_IN_UHID_TOUCHPAD_ENV: &str = "PLUGGED_IN_LINUX_UHID_TOUCHPAD";

/// Parse an opt-in environment flag value (`1`, `true`, `yes`, `on`, case-insensitive).
#[must_use]
pub fn uhid_touchpad_env_enabled(value: Option<&str>) -> bool {
    value.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Returns `true` when the user explicitly opted into the virtual `/dev/uhid` Precision
/// Touchpad backend via [`PLUGGED_IN_UHID_TOUCHPAD_ENV`].
#[must_use]
pub fn uhid_touchpad_opt_in_enabled() -> bool {
    let val = std::env::var(PLUGGED_IN_UHID_TOUCHPAD_ENV).ok();
    uhid_touchpad_env_enabled(val.as_deref())
}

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
    0x85, 0x02, 0x05, 0x0D, 0x09, 0x55, // Contact Count Maximum
    0x09, 0x59, // Pad Type
    0x15, 0x00, 0x25, 0x0F, 0x75, 0x04, 0x95, 0x02, 0xB1, 0x02, // Feature (Data,Var,Abs)
    // Feature Report 3: PTPHQA Certification Blob (256 bytes)
    0x85, 0x03, 0x06, 0x00, 0xFF, // Vendor Defined 0xFF00
    0x09, 0xC5, // PTPHQA
    0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x96, 0x00, 0x01, // Report Count (256)
    0xB1, 0x02, 0xC0, // End Collection (Touch Pad)
    // Configuration Collection
    0x05, 0x0D, // Usage Page (Digitizers)
    0x09, 0x0E, // Usage (Configuration)
    0xA1, 0x01, // Collection (Application)
    0x85, 0x04, // Report ID (4): Input Mode
    0x09, 0x22, // Usage (Finger)
    0xA1, 0x02, 0x09, 0x52, // Input Mode
    0x15, 0x00, 0x25, 0x0F, 0x75, 0x08, 0x95, 0x01, 0xB1, 0x02, 0xC0, 0x85,
    0x05, // Report ID (5): Selective Reporting
    0x09, 0x22, 0xA1, 0x02, 0x09, 0x57, // Surface Switch
    0x09, 0x58, // Button Switch
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x02, 0xB1, 0x02, 0x75, 0x06, 0x95, 0x01, 0xB1, 0x03,
    0xC0, 0xC0,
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

/// Maximum idle time allowed while virtual `/dev/uhid` contacts remain pressed before
/// [`LinuxUhidScrollSink::release_if_stale`] lifts them so a dropped terminal packet can never
/// leave a gesture stuck down.
pub const GESTURE_INACTIVITY_TIMEOUT: Duration = Duration::from_millis(250);

/// Build a fixed-size short `UHID_INPUT2` event for a 30-byte PTP report with zero heap
/// allocations (the kernel zero-extends short writes per `linux/uhid.h`).
const UHID_INPUT2_PTP_EVENT_LEN: usize = 4 + 2 + PTP_INPUT_REPORT_LEN;

#[inline]
fn build_ptp_input2_event(report: &[u8; PTP_INPUT_REPORT_LEN]) -> [u8; UHID_INPUT2_PTP_EVENT_LEN] {
    let mut buf = [0u8; UHID_INPUT2_PTP_EVENT_LEN];
    buf[0..4].copy_from_slice(&UHID_INPUT2.to_le_bytes());
    buf[4..6].copy_from_slice(&(PTP_INPUT_REPORT_LEN as u16).to_le_bytes());
    buf[6..UHID_INPUT2_PTP_EVENT_LEN].copy_from_slice(report);
    buf
}

/// Build a `UHID_GET_REPORT_REPLY` response for kernel feature queries from `hid-multitouch`.
fn build_get_report_reply(
    req_id: u32,
    rnum: u8,
    input_mode: u8,
    selective_reporting: u8,
) -> Vec<u8> {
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

const TWO_FINGER_HALF_SPACING_X: f64 = 90.0;
const TOUCHPAD_CENTER_X: f64 = (PTP_WIDTH_UNITS as f64) * 0.5;
const TOUCHPAD_CENTER_Y: f64 = (PTP_HEIGHT_UNITS as f64) * 0.5;
const TOUCHPAD_EDGE_MARGIN_X: f64 = 30.0;
const TOUCHPAD_EDGE_MARGIN_Y: f64 = 40.0;
const MIN_MID_X: f64 = TWO_FINGER_HALF_SPACING_X + TOUCHPAD_EDGE_MARGIN_X;
const MAX_MID_X: f64 =
    (PTP_WIDTH_UNITS as f64) - TWO_FINGER_HALF_SPACING_X - TOUCHPAD_EDGE_MARGIN_X;
const MIN_MID_Y: f64 = TOUCHPAD_EDGE_MARGIN_Y;
const MAX_MID_Y: f64 = (PTP_HEIGHT_UNITS as f64) - TOUCHPAD_EDGE_MARGIN_Y;
const DEFAULT_SCROLL_UNITS_PER_PX: f64 = 2.0;
const DEFAULT_SCAN_STEP_100US: u16 = 80;

#[inline]
fn next_scan_time_100us(clock: &mut u16) -> u16 {
    *clock = clock.wrapping_add(DEFAULT_SCAN_STEP_100US);
    *clock
}

const PINCH_INITIAL_HALF_SEP: f64 = 150.0;
const PINCH_MIN_HALF_SEP: f64 = 40.0;
const PINCH_MAX_HALF_SEP: f64 = 560.0;
const SWIPE_FINGER_SPACING_X: f64 = 120.0;
const SWIPE_MIN_X: f64 = TOUCHPAD_EDGE_MARGIN_X;
const SWIPE_MAX_X: f64 = (PTP_WIDTH_UNITS as f64) - TOUCHPAD_EDGE_MARGIN_X;
const SWIPE_MIN_Y: f64 = TOUCHPAD_EDGE_MARGIN_Y;
const SWIPE_MAX_Y: f64 = (PTP_HEIGHT_UNITS as f64) - TOUCHPAD_EDGE_MARGIN_Y;

/// One allocation-free multi-contact HID frame (0..=[`PTP_MAX_CONTACTS`] fingers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PtpMultiContactFrame {
    contacts: [PtpContact; PTP_MAX_CONTACTS],
    count: u8,
    scan_time_100us: u16,
}

impl PtpMultiContactFrame {
    #[inline]
    const fn blank_contact() -> PtpContact {
        PtpContact {
            id: 0,
            tip_down: false,
            confidence: false,
            x: 0,
            y: 0,
        }
    }

    #[inline]
    const fn empty(scan_time_100us: u16) -> Self {
        Self {
            contacts: [Self::blank_contact(); PTP_MAX_CONTACTS],
            count: 0,
            scan_time_100us,
        }
    }

    #[inline]
    fn from_slice(contacts: &[PtpContact], scan_time_100us: u16) -> Self {
        let mut arr = [Self::blank_contact(); PTP_MAX_CONTACTS];
        let count = contacts.len().min(PTP_MAX_CONTACTS);
        arr[..count].copy_from_slice(&contacts[..count]);
        Self {
            contacts: arr,
            count: count as u8,
            scan_time_100us,
        }
    }

    #[inline]
    fn contacts(&self) -> &[PtpContact] {
        &self.contacts[..usize::from(self.count)]
    }

    #[cfg(test)]
    #[inline]
    fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Bounded stack sequence of up to 4 multi-contact HID frames for one gesture event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PtpMultiFrameBatch {
    frames: [PtpMultiContactFrame; 4],
    len: usize,
}

impl PtpMultiFrameBatch {
    #[inline]
    const fn new() -> Self {
        Self {
            frames: [PtpMultiContactFrame::empty(0); 4],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, frame: PtpMultiContactFrame) {
        debug_assert!(self.len < self.frames.len());
        if self.len < self.frames.len() {
            self.frames[self.len] = frame;
            self.len += 1;
        }
    }

    #[inline]
    fn as_slice(&self) -> &[PtpMultiContactFrame] {
        &self.frames[..self.len]
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ActiveGesture {
    None,
    Pinch {
        half_sep: f64,
    },
    Swipe {
        finger_count: u8,
        xs: [f64; 4],
        y: f64,
    },
}

/// Pure, allocation-free state machine synthesizing 2-finger pinch and 3/4-finger parallel swipe
/// contact frames inside `[0..=PTP_WIDTH_UNITS] × [0..=PTP_HEIGHT_UNITS]`.
#[derive(Clone, Copy, Debug)]
struct PtpGestureSynthesizer {
    active: ActiveGesture,
}

impl PtpGestureSynthesizer {
    #[inline]
    const fn new() -> Self {
        Self {
            active: ActiveGesture::None,
        }
    }

    #[inline]
    const fn has_active_gesture(&self) -> bool {
        !matches!(self.active, ActiveGesture::None)
    }

    #[inline]
    fn reset(&mut self) {
        self.active = ActiveGesture::None;
    }

    #[inline]
    fn pinch_contacts(half_sep: f64, tip_down: bool, confidence: bool) -> [PtpContact; 2] {
        let clamped_half = half_sep.clamp(PINCH_MIN_HALF_SEP, PINCH_MAX_HALF_SEP);
        let x0 = (TOUCHPAD_CENTER_X - clamped_half)
            .round()
            .clamp(0.0, f64::from(PTP_WIDTH_UNITS)) as u16;
        let x1 = (TOUCHPAD_CENTER_X + clamped_half)
            .round()
            .clamp(0.0, f64::from(PTP_WIDTH_UNITS)) as u16;
        let y = TOUCHPAD_CENTER_Y
            .round()
            .clamp(0.0, f64::from(PTP_HEIGHT_UNITS)) as u16;
        [
            PtpContact {
                id: 0,
                tip_down,
                confidence,
                x: x0,
                y,
            },
            PtpContact {
                id: 1,
                tip_down,
                confidence,
                x: x1,
                y,
            },
        ]
    }

    #[inline]
    fn initial_swipe_xs(finger_count: u8) -> [f64; 4] {
        let mut xs = [TOUCHPAD_CENTER_X; 4];
        let count = usize::from(finger_count.clamp(3, 4));
        let half_span = ((count - 1) as f64) * 0.5 * SWIPE_FINGER_SPACING_X;
        for (i, slot) in xs.iter_mut().take(count).enumerate() {
            *slot = TOUCHPAD_CENTER_X - half_span + (i as f64) * SWIPE_FINGER_SPACING_X;
        }
        xs
    }

    #[inline]
    fn swipe_contacts(
        finger_count: u8,
        xs: &[f64; 4],
        y: f64,
        tip_down: bool,
        confidence: bool,
    ) -> [PtpContact; PTP_MAX_CONTACTS] {
        let mut out = [PtpMultiContactFrame::blank_contact(); PTP_MAX_CONTACTS];
        let count = usize::from(finger_count.clamp(3, 4));
        let y_u16 = y.round().clamp(0.0, f64::from(PTP_HEIGHT_UNITS)) as u16;
        for i in 0..count {
            out[i] = PtpContact {
                id: i as u8,
                tip_down,
                confidence,
                x: xs[i].round().clamp(0.0, f64::from(PTP_WIDTH_UNITS)) as u16,
                y: y_u16,
            };
        }
        out
    }

    fn push_lift_contacts(
        &mut self,
        out: &mut PtpMultiFrameBatch,
        contacts: &[PtpContact],
        confidence: bool,
        scan_clock: &mut u16,
    ) {
        if contacts.is_empty() {
            return;
        }
        let mut lifted = [PtpMultiContactFrame::blank_contact(); PTP_MAX_CONTACTS];
        let count = contacts.len().min(PTP_MAX_CONTACTS);
        for (dst, src) in lifted.iter_mut().zip(contacts.iter()).take(count) {
            *dst = PtpContact {
                id: src.id,
                tip_down: false,
                confidence,
                x: src.x,
                y: src.y,
            };
        }
        let ts_up = next_scan_time_100us(scan_clock);
        out.push(PtpMultiContactFrame::from_slice(&lifted[..count], ts_up));
        let ts_empty = next_scan_time_100us(scan_clock);
        out.push(PtpMultiContactFrame::empty(ts_empty));
    }

    fn push_lift_active(
        &mut self,
        out: &mut PtpMultiFrameBatch,
        confidence: bool,
        scan_clock: &mut u16,
    ) {
        match self.active {
            ActiveGesture::None => {}
            ActiveGesture::Pinch { half_sep } => {
                let c = Self::pinch_contacts(half_sep, false, confidence);
                let ts_up = next_scan_time_100us(scan_clock);
                out.push(PtpMultiContactFrame::from_slice(&c, ts_up));
                let ts_empty = next_scan_time_100us(scan_clock);
                out.push(PtpMultiContactFrame::empty(ts_empty));
                self.active = ActiveGesture::None;
            }
            ActiveGesture::Swipe {
                finger_count,
                xs,
                y,
            } => {
                let c = Self::swipe_contacts(finger_count, &xs, y, false, confidence);
                let ts_up = next_scan_time_100us(scan_clock);
                out.push(PtpMultiContactFrame::from_slice(
                    &c[..usize::from(finger_count)],
                    ts_up,
                ));
                let ts_empty = next_scan_time_100us(scan_clock);
                out.push(PtpMultiContactFrame::empty(ts_empty));
                self.active = ActiveGesture::None;
            }
        }
    }

    fn lift_external_if_needed(
        &mut self,
        out: &mut PtpMultiFrameBatch,
        external_contacts: &[PtpContact],
        scan_clock: &mut u16,
    ) {
        if matches!(self.active, ActiveGesture::None) && !external_contacts.is_empty() {
            self.push_lift_contacts(out, external_contacts, false, scan_clock);
        }
    }

    fn pinch(
        &mut self,
        phase: ScrollPhase,
        scale_delta_q16: i32,
        external_contacts: &[PtpContact],
        scan_clock: &mut u16,
    ) -> PtpMultiFrameBatch {
        let mut out = PtpMultiFrameBatch::new();
        let scale_step = (f64::from(scale_delta_q16) / 65_536.0) * PINCH_INITIAL_HALF_SEP;

        match phase {
            ScrollPhase::MayBegin => {}
            ScrollPhase::Began => {
                if self.has_active_gesture() {
                    self.push_lift_active(&mut out, false, scan_clock);
                } else {
                    self.lift_external_if_needed(&mut out, external_contacts, scan_clock);
                }
                let half_sep = PINCH_INITIAL_HALF_SEP;
                self.active = ActiveGesture::Pinch { half_sep };
                let c = Self::pinch_contacts(half_sep, true, true);
                let ts = next_scan_time_100us(scan_clock);
                out.push(PtpMultiContactFrame::from_slice(&c, ts));
            }
            ScrollPhase::Changed | ScrollPhase::None => {
                let mut half_sep = match self.active {
                    ActiveGesture::Pinch { half_sep } => half_sep,
                    ActiveGesture::Swipe { .. } => {
                        self.push_lift_active(&mut out, false, scan_clock);
                        let init = PINCH_INITIAL_HALF_SEP;
                        let c = Self::pinch_contacts(init, true, true);
                        let ts = next_scan_time_100us(scan_clock);
                        out.push(PtpMultiContactFrame::from_slice(&c, ts));
                        init
                    }
                    ActiveGesture::None => {
                        self.lift_external_if_needed(&mut out, external_contacts, scan_clock);
                        let init = PINCH_INITIAL_HALF_SEP;
                        let c = Self::pinch_contacts(init, true, true);
                        let ts = next_scan_time_100us(scan_clock);
                        out.push(PtpMultiContactFrame::from_slice(&c, ts));
                        init
                    }
                };
                if scale_step.is_finite() {
                    half_sep =
                        (half_sep + scale_step).clamp(PINCH_MIN_HALF_SEP, PINCH_MAX_HALF_SEP);
                }
                self.active = ActiveGesture::Pinch { half_sep };
                let c = Self::pinch_contacts(half_sep, true, true);
                let ts = next_scan_time_100us(scan_clock);
                out.push(PtpMultiContactFrame::from_slice(&c, ts));
            }
            ScrollPhase::Ended => {
                if matches!(self.active, ActiveGesture::Pinch { .. }) {
                    self.push_lift_active(&mut out, true, scan_clock);
                }
            }
            ScrollPhase::Cancelled => {
                if matches!(self.active, ActiveGesture::Pinch { .. }) {
                    self.push_lift_active(&mut out, false, scan_clock);
                }
            }
        }
        out
    }

    fn apply_swipe_delta_clamped(
        finger_count: u8,
        xs: &mut [f64; 4],
        y: &mut f64,
        dx: i32,
        dy: i32,
    ) {
        let count = usize::from(finger_count.clamp(3, 4));
        let mut min_x = xs[0];
        let mut max_x = xs[0];
        for &x in xs.iter().take(count).skip(1) {
            min_x = min_x.min(x);
            max_x = max_x.max(x);
        }
        // Clamp the *group* delta so all fingers translate rigidly and spacing never distorts.
        let min_dx = SWIPE_MIN_X - min_x;
        let max_dx = SWIPE_MAX_X - max_x;
        let clamped_dx = f64::from(dx).clamp(min_dx, max_dx);
        let min_dy = SWIPE_MIN_Y - *y;
        let max_dy = SWIPE_MAX_Y - *y;
        let clamped_dy = f64::from(dy).clamp(min_dy, max_dy);
        for slot in xs.iter_mut().take(count) {
            *slot += clamped_dx;
        }
        *y += clamped_dy;
    }

    fn swipe(
        &mut self,
        phase: ScrollPhase,
        finger_count: u8,
        dx: i32,
        dy: i32,
        external_contacts: &[PtpContact],
        scan_clock: &mut u16,
    ) -> PtpMultiFrameBatch {
        let mut out = PtpMultiFrameBatch::new();

        // Always allow closing an active swipe cleanly even if caller sent finger_count == 0.
        if matches!(phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
            if matches!(self.active, ActiveGesture::Swipe { .. }) {
                self.push_lift_active(&mut out, phase == ScrollPhase::Ended, scan_clock);
            }
            return out;
        }

        if finger_count < 3 {
            return out;
        }
        let fingers = finger_count.min(4);

        match phase {
            ScrollPhase::MayBegin => {}
            ScrollPhase::Began => {
                if self.has_active_gesture() {
                    self.push_lift_active(&mut out, false, scan_clock);
                } else {
                    self.lift_external_if_needed(&mut out, external_contacts, scan_clock);
                }
                let xs = Self::initial_swipe_xs(fingers);
                let y = TOUCHPAD_CENTER_Y;
                self.active = ActiveGesture::Swipe {
                    finger_count: fingers,
                    xs,
                    y,
                };
                let c = Self::swipe_contacts(fingers, &xs, y, true, true);
                let ts = next_scan_time_100us(scan_clock);
                out.push(PtpMultiContactFrame::from_slice(
                    &c[..usize::from(fingers)],
                    ts,
                ));
            }
            ScrollPhase::Changed | ScrollPhase::None => {
                let (mut xs, mut y) = match self.active {
                    ActiveGesture::Swipe {
                        finger_count: active_fingers,
                        xs,
                        y,
                    } if active_fingers == fingers => (xs, y),
                    ActiveGesture::Pinch { .. } | ActiveGesture::Swipe { .. } => {
                        self.push_lift_active(&mut out, false, scan_clock);
                        let init_xs = Self::initial_swipe_xs(fingers);
                        let init_y = TOUCHPAD_CENTER_Y;
                        let c = Self::swipe_contacts(fingers, &init_xs, init_y, true, true);
                        let ts = next_scan_time_100us(scan_clock);
                        out.push(PtpMultiContactFrame::from_slice(
                            &c[..usize::from(fingers)],
                            ts,
                        ));
                        (init_xs, init_y)
                    }
                    ActiveGesture::None => {
                        self.lift_external_if_needed(&mut out, external_contacts, scan_clock);
                        let init_xs = Self::initial_swipe_xs(fingers);
                        let init_y = TOUCHPAD_CENTER_Y;
                        let c = Self::swipe_contacts(fingers, &init_xs, init_y, true, true);
                        let ts = next_scan_time_100us(scan_clock);
                        out.push(PtpMultiContactFrame::from_slice(
                            &c[..usize::from(fingers)],
                            ts,
                        ));
                        (init_xs, init_y)
                    }
                };
                Self::apply_swipe_delta_clamped(fingers, &mut xs, &mut y, dx, dy);
                self.active = ActiveGesture::Swipe {
                    finger_count: fingers,
                    xs,
                    y,
                };
                let c = Self::swipe_contacts(fingers, &xs, y, true, true);
                let ts = next_scan_time_100us(scan_clock);
                out.push(PtpMultiContactFrame::from_slice(
                    &c[..usize::from(fingers)],
                    ts,
                ));
            }
            ScrollPhase::Ended | ScrollPhase::Cancelled => unreachable!(),
        }
        out
    }
}

/// One synthesized Precision Touchpad HID frame (either 0 contacts for lift-off or 2 contacts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtpGestureFrame {
    contacts: [PtpContact; 2],
    count: u8,
    /// Monotonic scan time in `100 us` units (wraps modulo `65536`).
    pub scan_time_100us: u16,
}

impl PtpGestureFrame {
    #[inline]
    const fn two_contacts(c0: PtpContact, c1: PtpContact, scan_time_100us: u16) -> Self {
        Self {
            contacts: [c0, c1],
            count: 2,
            scan_time_100us,
        }
    }

    #[inline]
    const fn empty(scan_time_100us: u16) -> Self {
        let blank = PtpContact {
            id: 0,
            tip_down: false,
            confidence: false,
            x: 0,
            y: 0,
        };
        Self {
            contacts: [blank, blank],
            count: 0,
            scan_time_100us,
        }
    }

    /// Contacts contained in this frame (length `0` or `2`).
    #[inline]
    #[must_use]
    pub fn contacts(&self) -> &[PtpContact] {
        &self.contacts[..usize::from(self.count)]
    }

    /// Returns `true` when this frame carries zero contacts.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Bounded, allocation-free sequence of up to 4 HID frames synthesized for one input event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtpScrollFrames {
    frames: [PtpGestureFrame; 4],
    len: usize,
}

impl Default for PtpScrollFrames {
    fn default() -> Self {
        Self::new()
    }
}

impl PtpScrollFrames {
    #[inline]
    const fn new() -> Self {
        Self {
            frames: [PtpGestureFrame::empty(0); 4],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, frame: PtpGestureFrame) {
        debug_assert!(self.len < self.frames.len());
        if self.len < self.frames.len() {
            self.frames[self.len] = frame;
            self.len += 1;
        }
    }

    /// Ordered frames to emit to [`LinuxUhidTouchpad::send_frame`].
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[PtpGestureFrame] {
        &self.frames[..self.len]
    }

    /// Returns `true` when no frames should be emitted.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Pure, bounded 2-finger Precision Touchpad scroll translator.
///
/// Maps `InputKind::ScrollContinuous` events (`ScrollPhase` packed into `code`, Q24.8 pixel
/// deltas in `val_a`/`val_b`) into clamped 2-finger HID contact frames suitable for
/// `hid-multitouch` / `libinput`, dropping incoming momentum packets so the compositor computes
/// native kinetic inertia directly from finger lift-off.
#[derive(Clone, Copy, Debug)]
pub struct PtpTwoFingerScrollTranslator {
    active: bool,
    mid_x: f64,
    mid_y: f64,
    scan_time_100us: u16,
    units_per_px: f64,
    momentum_suppressed: bool,
}

impl Default for PtpTwoFingerScrollTranslator {
    fn default() -> Self {
        Self::new()
    }
}

impl PtpTwoFingerScrollTranslator {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: false,
            mid_x: TOUCHPAD_CENTER_X,
            mid_y: TOUCHPAD_CENTER_Y,
            scan_time_100us: 0,
            units_per_px: DEFAULT_SCROLL_UNITS_PER_PX,
            momentum_suppressed: false,
        }
    }

    /// Returns `true` while the two virtual fingers are touching the pad.
    #[inline]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    #[inline]
    fn next_scan_time(&mut self) -> u16 {
        self.scan_time_100us = self.scan_time_100us.wrapping_add(DEFAULT_SCAN_STEP_100US);
        self.scan_time_100us
    }

    #[inline]
    fn reset_center(&mut self) {
        self.mid_x = TOUCHPAD_CENTER_X;
        self.mid_y = TOUCHPAD_CENTER_Y;
    }

    #[inline]
    fn apply_delta_clamped(&mut self, val_a: i32, val_b: i32) {
        let dx = (f64::from(val_a) / 256.0) * self.units_per_px;
        let dy = (f64::from(val_b) / 256.0) * self.units_per_px;
        if dx.is_finite() {
            self.mid_x = (self.mid_x + dx).clamp(MIN_MID_X, MAX_MID_X);
        }
        if dy.is_finite() {
            self.mid_y = (self.mid_y + dy).clamp(MIN_MID_Y, MAX_MID_Y);
        }
    }

    #[inline]
    fn synthesize_pair(&self, tip_down: bool, confidence: bool) -> (PtpContact, PtpContact) {
        let x0 = (self.mid_x - TWO_FINGER_HALF_SPACING_X)
            .round()
            .clamp(0.0, f64::from(PTP_WIDTH_UNITS)) as u16;
        let x1 = (self.mid_x + TWO_FINGER_HALF_SPACING_X)
            .round()
            .clamp(0.0, f64::from(PTP_WIDTH_UNITS)) as u16;
        let y = self.mid_y.round().clamp(0.0, f64::from(PTP_HEIGHT_UNITS)) as u16;
        (
            PtpContact {
                id: 0,
                tip_down,
                confidence,
                x: x0,
                y,
            },
            PtpContact {
                id: 1,
                tip_down,
                confidence,
                x: x1,
                y,
            },
        )
    }

    #[inline]
    fn push_pair(&mut self, out: &mut PtpScrollFrames, tip_down: bool, confidence: bool) {
        let (c0, c1) = self.synthesize_pair(tip_down, confidence);
        let ts = self.next_scan_time();
        out.push(PtpGestureFrame::two_contacts(c0, c1, ts));
    }

    #[inline]
    fn push_empty(&mut self, out: &mut PtpScrollFrames) {
        let ts = self.next_scan_time();
        out.push(PtpGestureFrame::empty(ts));
    }

    /// Returns `true` when `translate_continuous` would emit at least one HID contact frame
    /// for `(code, val_a, val_b)` (i.e. not momentum-suppressed, not `MayBegin`, not a zero-delta
    /// `Changed`/`None`, and not a no-op `Ended`/`Cancelled` when scroll is inactive).
    #[inline]
    #[must_use]
    pub fn will_emit_active_scroll(&self, code: u16, val_a: i32, val_b: i32) -> bool {
        let (scroll_phase, momentum_phase) = ScrollPhase::unpack(code);
        if momentum_phase != ScrollPhase::None {
            return false;
        }
        let has_delta = val_a != 0 || val_b != 0;
        match scroll_phase {
            ScrollPhase::MayBegin => false,
            ScrollPhase::Began => true,
            ScrollPhase::Changed | ScrollPhase::None => has_delta,
            ScrollPhase::Ended | ScrollPhase::Cancelled => self.active,
        }
    }

    /// Translate one continuous scroll event into zero or more clamped 2-finger HID frames.
    pub fn translate_continuous(&mut self, code: u16, val_a: i32, val_b: i32) -> PtpScrollFrames {
        let mut out = PtpScrollFrames::new();
        let (scroll_phase, momentum_phase) = ScrollPhase::unpack(code);

        // `libinput` / Wayland computes kinetic coasting natively from real 2-finger lift-off
        // velocity; drop incoming macOS momentum packets to prevent double coasting.
        if momentum_phase != ScrollPhase::None {
            self.momentum_suppressed = true;
            return out;
        }

        let has_delta = val_a != 0 || val_b != 0;
        match scroll_phase {
            ScrollPhase::MayBegin => {
                self.momentum_suppressed = false;
            }
            ScrollPhase::Began => {
                self.momentum_suppressed = false;
                if self.active {
                    self.push_pair(&mut out, false, false);
                    self.push_empty(&mut out);
                }
                self.reset_center();
                self.active = true;
                self.push_pair(&mut out, true, true);
                if has_delta {
                    self.apply_delta_clamped(val_a, val_b);
                    self.push_pair(&mut out, true, true);
                }
            }
            ScrollPhase::Changed | ScrollPhase::None => {
                self.momentum_suppressed = false;
                if !has_delta {
                    return out;
                }
                if !self.active {
                    self.reset_center();
                    self.active = true;
                    self.push_pair(&mut out, true, true);
                }
                self.apply_delta_clamped(val_a, val_b);
                self.push_pair(&mut out, true, true);
            }
            ScrollPhase::Ended => {
                if self.momentum_suppressed && !self.active {
                    return out;
                }
                if self.active {
                    if has_delta {
                        self.apply_delta_clamped(val_a, val_b);
                        self.push_pair(&mut out, true, true);
                    }
                    self.push_pair(&mut out, false, true);
                    self.push_empty(&mut out);
                    self.active = false;
                    self.reset_center();
                }
                self.momentum_suppressed = true;
            }
            ScrollPhase::Cancelled => {
                if self.momentum_suppressed && !self.active {
                    return out;
                }
                if self.active {
                    // `confidence: false` cancels the gesture without imparting fling velocity.
                    self.push_pair(&mut out, false, false);
                    self.push_empty(&mut out);
                    self.active = false;
                    self.reset_center();
                }
                self.momentum_suppressed = true;
            }
        }
        out
    }

    /// Cleanly lift any active virtual fingers (idempotent when already lifted).
    pub fn release_all(&mut self) -> PtpScrollFrames {
        let mut out = PtpScrollFrames::new();
        if self.active {
            self.push_pair(&mut out, false, false);
            self.push_empty(&mut out);
            self.active = false;
            self.reset_center();
        }
        self.momentum_suppressed = false;
        out
    }
}

/// Live Linux `/dev/uhid` Virtual Precision Touchpad device with a persistent kernel feature-report
/// responder thread and deterministic `UHID_DESTROY` teardown on `Drop`.
pub struct LinuxUhidTouchpad {
    file: File,
    state: Arc<SharedResponderState>,
    responder: Option<JoinHandle<()>>,
    has_active_contacts: bool,
    last_contacts: [PtpContact; PTP_MAX_CONTACTS],
    last_contact_count: u8,
    scan_time_100us: u16,
    gestures: PtpGestureSynthesizer,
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

        let create_ev =
            build_create2_event(device_name, "plugged-in/uhid-ptp0", &PTP_REPORT_DESCRIPTOR);
        if let Err(err) = file.write_all(&create_ev) {
            state.stop.store(true, Ordering::Release);
            let _ = responder.join();
            return Err(PlatformError::Io(err));
        }

        Ok(Self {
            file,
            state,
            responder: Some(responder),
            has_active_contacts: false,
            last_contacts: [PtpMultiContactFrame::blank_contact(); PTP_MAX_CONTACTS],
            last_contact_count: 0,
            scan_time_100us: 0,
            gestures: PtpGestureSynthesizer::new(),
        })
    }

    /// Returns `true` when any virtual finger contact (scroll, pinch, or swipe) is held down.
    #[inline]
    #[must_use]
    pub const fn has_active_contacts(&self) -> bool {
        self.has_active_contacts
    }

    /// Returns `true` when a pinch or multi-finger swipe gesture is currently held down.
    #[inline]
    #[must_use]
    pub const fn has_active_gesture(&self) -> bool {
        self.gestures.has_active_gesture()
    }

    #[inline]
    fn next_scan_time(&mut self) -> u16 {
        next_scan_time_100us(&mut self.scan_time_100us)
    }

    #[cfg(test)]
    #[inline]
    fn last_scan_time_100us(&self) -> u16 {
        self.scan_time_100us
    }

    /// Inject one 30-byte Precision Touchpad multi-contact HID frame into the kernel.
    pub fn send_frame(
        &mut self,
        contacts: &[PtpContact],
        scan_time_100us: u16,
        button_down: bool,
    ) -> Result<(), PlatformError> {
        let report = encode_ptp_input_report(contacts, scan_time_100us, button_down);
        let ev = build_ptp_input2_event(&report);
        self.file.write_all(&ev)?;
        self.scan_time_100us = scan_time_100us;
        let active = contacts.iter().any(|c| c.tip_down);
        self.has_active_contacts = active;
        if active {
            let count = contacts.len().min(PTP_MAX_CONTACTS);
            self.last_contacts[..count].copy_from_slice(&contacts[..count]);
            self.last_contact_count = count as u8;
        } else {
            self.last_contact_count = 0;
        }
        Ok(())
    }

    fn send_frame_next_scan(
        &mut self,
        contacts: &[PtpContact],
        button_down: bool,
    ) -> Result<u16, PlatformError> {
        let ts = self.next_scan_time();
        self.send_frame(contacts, ts, button_down)?;
        Ok(ts)
    }

    fn emit_gesture_batch(&mut self, batch: &PtpMultiFrameBatch) -> Result<(), PlatformError> {
        for frame in batch.as_slice() {
            self.send_frame(frame.contacts(), frame.scan_time_100us, false)?;
        }
        Ok(())
    }

    /// Synthesize a 2-finger pinch/magnify gesture on the virtual Precision Touchpad.
    ///
    /// Cleanly lifts any active scroll or swipe contacts before starting a pinch, clamps
    /// symmetric finger separation strictly inside `[40..=560]` around pad centre `(600, 400)`,
    /// and emits a clean finger-up + 0-contact release frame on `Ended`/`Cancelled`.
    pub fn emit_pinch(&mut self, phase: ScrollPhase, scale_delta_q16: i32) -> Result<(), String> {
        let ext_len = usize::from(self.last_contact_count);
        let ext = self.last_contacts;
        let batch = self.gestures.pinch(
            phase,
            scale_delta_q16,
            &ext[..ext_len],
            &mut self.scan_time_100us,
        );
        self.emit_gesture_batch(&batch).map_err(|e| e.to_string())
    }

    /// Synthesize a 3- or 4-finger parallel swipe gesture on the virtual Precision Touchpad.
    ///
    /// `finger_count < 3` is a safe no-op (unless closing an already-active swipe), and
    /// `finger_count > 4` clamps to `4`. Group delta clamping preserves exact inter-finger
    /// spacing against pad edges so `libinput` never misclassifies a swipe as a pinch.
    pub fn emit_swipe(
        &mut self,
        phase: ScrollPhase,
        finger_count: u8,
        dx: i32,
        dy: i32,
    ) -> Result<(), String> {
        let ext_len = usize::from(self.last_contact_count);
        let ext = self.last_contacts;
        let batch = self.gestures.swipe(
            phase,
            finger_count,
            dx,
            dy,
            &ext[..ext_len],
            &mut self.scan_time_100us,
        );
        self.emit_gesture_batch(&batch).map_err(|e| e.to_string())
    }

    /// Lift any active virtual contacts (scroll, pinch, or swipe) with a clean tip-up frame
    /// followed by a 0-contact HID input frame.
    pub fn release_all_contacts(&mut self) -> Result<(), PlatformError> {
        self.gestures.reset();
        if !self.has_active_contacts {
            self.last_contact_count = 0;
            return Ok(());
        }
        let count = usize::from(self.last_contact_count);
        if count > 0 {
            let mut lifted = [PtpMultiContactFrame::blank_contact(); PTP_MAX_CONTACTS];
            for (dst, src) in lifted.iter_mut().zip(self.last_contacts.iter()).take(count) {
                *dst = PtpContact {
                    id: src.id,
                    tip_down: false,
                    confidence: false,
                    x: src.x,
                    y: src.y,
                };
            }
            let ts_up = self.next_scan_time();
            self.send_frame(&lifted[..count], ts_up, false)?;
        }
        let ts_empty = self.next_scan_time();
        self.send_frame(&[], ts_empty, false)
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
        if self.has_active_contacts {
            let count = usize::from(self.last_contact_count);
            if count > 0 {
                let mut lifted = [PtpMultiContactFrame::blank_contact(); PTP_MAX_CONTACTS];
                for (dst, src) in lifted.iter_mut().zip(self.last_contacts.iter()).take(count) {
                    *dst = PtpContact {
                        id: src.id,
                        tip_down: false,
                        confidence: false,
                        x: src.x,
                        y: src.y,
                    };
                }
                let ts_up = self.next_scan_time();
                let up_report = encode_ptp_input_report(&lifted[..count], ts_up, false);
                let _ = self.file.write_all(&build_ptp_input2_event(&up_report));
            }
            let ts_empty = self.next_scan_time();
            let report = encode_ptp_input_report(&[], ts_empty, false);
            let ev = build_ptp_input2_event(&report);
            let _ = self.file.write_all(&ev);
            self.has_active_contacts = false;
            self.last_contact_count = 0;
        }
        self.gestures.reset();
        self.state.stop.store(true, Ordering::Release);
        let destroy = UHID_DESTROY.to_le_bytes();
        let _ = self.file.write_all(&destroy);
        if let Some(handle) = self.responder.take() {
            let _ = handle.join();
        }
    }
}

/// Lazy, opt-in `/dev/uhid` Precision Touchpad scroll sink with automatic safe fallback.
///
/// Never opens `/dev/uhid` unless explicitly enabled (via [`PLUGGED_IN_UHID_TOUCHPAD_ENV`] or
/// [`Self::with_enabled`]) AND `/dev/uhid` is read/write accessible, keeping EIS
/// `ei_pointer_absolute` as the primary desktop pointer inside GNOME.
pub struct LinuxUhidScrollSink {
    translator: PtpTwoFingerScrollTranslator,
    device: Option<LinuxUhidTouchpad>,
    enabled: bool,
    init_attempted: bool,
    last_contact_activity: Option<Instant>,
}

impl LinuxUhidScrollSink {
    /// Construct a disabled sink that never touches `/dev/uhid`.
    #[inline]
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            translator: PtpTwoFingerScrollTranslator::new(),
            device: None,
            enabled: false,
            init_attempted: false,
            last_contact_activity: None,
        }
    }

    /// Construct a sink controlled by an explicit opt-in flag.
    #[inline]
    #[must_use]
    pub const fn with_enabled(enabled: bool) -> Self {
        Self {
            translator: PtpTwoFingerScrollTranslator::new(),
            device: None,
            enabled,
            init_attempted: false,
            last_contact_activity: None,
        }
    }

    /// Construct a sink gated on [`PLUGGED_IN_UHID_TOUCHPAD_ENV`].
    #[must_use]
    pub fn from_env() -> Self {
        Self::with_enabled(uhid_touchpad_opt_in_enabled())
    }

    /// Returns `true` when explicit opt-in is enabled for this sink.
    #[inline]
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns `true` once the virtual `/dev/uhid` Precision Touchpad device has been opened.
    #[inline]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.device.is_some()
    }

    /// Returns `true` when any virtual scroll, pinch, or swipe contact is currently active.
    #[inline]
    #[must_use]
    pub fn has_active_contacts(&self) -> bool {
        self.translator.is_active()
            || self
                .device
                .as_ref()
                .is_some_and(LinuxUhidTouchpad::has_active_contacts)
    }

    /// Remaining duration until active virtual contacts hit [`GESTURE_INACTIVITY_TIMEOUT`],
    /// or `None` when no contact inactivity timer is armed.
    #[inline]
    #[must_use]
    pub fn next_stale_deadline_remaining(&self, now: Instant) -> Option<Duration> {
        let last = self.last_contact_activity?;
        let elapsed = now.saturating_duration_since(last);
        Some(GESTURE_INACTIVITY_TIMEOUT.saturating_sub(elapsed))
    }

    /// Lift any active virtual scroll/pinch/swipe contacts when idle for at least
    /// [`GESTURE_INACTIVITY_TIMEOUT`]. Returns `true` if active contacts were lifted.
    pub fn release_if_stale(&mut self, now: Instant) -> bool {
        let Some(last) = self.last_contact_activity else {
            return false;
        };
        if now.saturating_duration_since(last) < GESTURE_INACTIVITY_TIMEOUT {
            return false;
        }
        let had_active = self.has_active_contacts();
        self.release_all();
        had_active
    }

    #[cfg(test)]
    fn activate_translator_contact_for_test(&mut self, at: Instant) {
        let _ = self.translator.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Began, ScrollPhase::None),
            0,
            0,
        );
        self.last_contact_activity = Some(at);
    }

    #[inline]
    fn sync_activity_after_event(&mut self) {
        if self.has_active_contacts() {
            self.last_contact_activity = Some(Instant::now());
        } else {
            self.last_contact_activity = None;
        }
    }

    fn ensure_device(&mut self) -> bool {
        if !self.enabled {
            return false;
        }
        if self.device.is_some() {
            return true;
        }
        if self.init_attempted {
            return false;
        }
        self.init_attempted = true;
        if !LinuxUhidTouchpad::is_available() {
            return false;
        }
        match LinuxUhidTouchpad::new("plugged-in virtual touchpad") {
            Ok(pad) => {
                self.device = Some(pad);
                true
            }
            Err(err) => {
                eprintln!(
                    "plugged-in /dev/uhid touchpad unavailable (falling back to EIS/uinput): {err}"
                );
                false
            }
        }
    }

    /// Route one `InputKind::ScrollContinuous` event through the virtual Precision Touchpad when
    /// opted-in and available. Returns `true` if handled (caller should skip EIS/uinput scroll),
    /// or `false` to fall back cleanly.
    pub fn try_handle_continuous(&mut self, code: u16, val_a: i32, val_b: i32) -> bool {
        if !self.enabled {
            return false;
        }
        let will_emit = self.translator.will_emit_active_scroll(code, val_a, val_b);
        if self.device.is_none() {
            // Avoid lazily creating a virtual HID device solely to drop a stale momentum packet
            // or no-op event.
            if self.init_attempted || !will_emit {
                return false;
            }
            if !self.ensure_device() {
                return false;
            }
        }

        if will_emit
            && let Some(ref mut pad) = self.device
            && pad.has_active_gesture()
            && let Err(err) = pad.release_all_contacts()
        {
            eprintln!("plugged-in /dev/uhid touchpad gesture lift failed (falling back): {err}");
            self.device = None;
            let _ = self.translator.release_all();
            self.last_contact_activity = None;
            return false;
        }

        let frames = self.translator.translate_continuous(code, val_a, val_b);
        if let Some(ref mut pad) = self.device {
            for frame in frames.as_slice() {
                if let Err(err) = pad.send_frame_next_scan(frame.contacts(), false) {
                    eprintln!(
                        "plugged-in /dev/uhid touchpad write failed (releasing & falling back): {err}"
                    );
                    let _ = pad.release_all_contacts();
                    self.device = None;
                    let _ = self.translator.release_all();
                    self.last_contact_activity = None;
                    return false;
                }
            }
        }
        if will_emit {
            self.sync_activity_after_event();
        }
        true
    }

    /// Route one `InputKind::GesturePinch` event through the virtual Precision Touchpad when
    /// opted-in and available. Clean no-op (returns `false`) when disabled or unavailable.
    pub fn try_handle_pinch(&mut self, phase: ScrollPhase, scale_delta_q16: i32) -> bool {
        if !self.enabled {
            return false;
        }
        if phase == ScrollPhase::MayBegin {
            return self.device.is_some();
        }
        if self.device.is_none() {
            if matches!(phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
                return false;
            }
            if !self.ensure_device() {
                return false;
            }
        }
        let will_emit_pinch = matches!(
            phase,
            ScrollPhase::Began | ScrollPhase::Changed | ScrollPhase::None
        );
        if will_emit_pinch && self.translator.is_active() {
            // Do not leave scroll translator state stale; `emit_pinch` lifts any active
            // contacts tracked by `pad.last_contacts` before starting the pinch.
            let _ = self.translator.release_all();
        }
        if let Some(ref mut pad) = self.device
            && let Err(err) = pad.emit_pinch(phase, scale_delta_q16)
        {
            eprintln!("plugged-in /dev/uhid pinch failed (releasing & detaching): {err}");
            let _ = pad.release_all_contacts();
            self.device = None;
            self.last_contact_activity = None;
            return false;
        }
        self.sync_activity_after_event();
        true
    }

    /// Route one `InputKind::GestureSwipe` event through the virtual Precision Touchpad when
    /// opted-in and available. Clean no-op (returns `false`) when disabled or unavailable.
    pub fn try_handle_swipe(
        &mut self,
        phase: ScrollPhase,
        finger_count: u8,
        dx: i32,
        dy: i32,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        if phase == ScrollPhase::MayBegin {
            return self.device.is_some();
        }
        if self.device.is_none() {
            if finger_count < 3 || matches!(phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
                return false;
            }
            if !self.ensure_device() {
                return false;
            }
        }
        let will_emit_swipe = finger_count >= 3
            && matches!(
                phase,
                ScrollPhase::Began | ScrollPhase::Changed | ScrollPhase::None
            );
        if will_emit_swipe && self.translator.is_active() {
            // Do not leave scroll translator state stale; `emit_swipe` lifts any active
            // contacts tracked by `pad.last_contacts` before starting the swipe.
            let _ = self.translator.release_all();
        }
        if let Some(ref mut pad) = self.device
            && let Err(err) = pad.emit_swipe(phase, finger_count, dx, dy)
        {
            eprintln!("plugged-in /dev/uhid swipe failed (releasing & detaching): {err}");
            let _ = pad.release_all_contacts();
            self.device = None;
            self.last_contact_activity = None;
            return false;
        }
        if will_emit_swipe || matches!(phase, ScrollPhase::Ended | ScrollPhase::Cancelled) {
            self.sync_activity_after_event();
        }
        true
    }

    /// Lift any active virtual fingers and reset gesture state so no gesture ever sticks.
    pub fn release_all(&mut self) {
        let frames = self.translator.release_all();
        if let Some(ref mut pad) = self.device {
            for frame in frames.as_slice() {
                let _ = pad.send_frame_next_scan(frame.contacts(), false);
            }
            let _ = pad.release_all_contacts();
        }
        self.last_contact_activity = None;
    }
}

impl Drop for LinuxUhidScrollSink {
    fn drop(&mut self) {
        self.release_all();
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
        assert_eq!(
            u32::from_le_bytes([r2[0], r2[1], r2[2], r2[3]]),
            UHID_GET_REPORT_REPLY
        );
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
        assert_eq!(
            u16::from_le_bytes([unknown[8], unknown[9]]),
            libc::EIO as u16
        );
    }

    #[test]
    fn uhid_opt_in_env_flag_defaults_off_and_accepts_truthy_values() {
        assert!(!uhid_touchpad_env_enabled(None));
        assert!(!uhid_touchpad_env_enabled(Some("")));
        assert!(!uhid_touchpad_env_enabled(Some("0")));
        assert!(!uhid_touchpad_env_enabled(Some("false")));
        for v in ["1", "true", "YES", " on "] {
            assert!(
                uhid_touchpad_env_enabled(Some(v)),
                "expected true for {v:?}"
            );
        }
    }

    #[test]
    fn two_finger_scroll_began_changed_ended_synthesizes_contacts_and_lifts() {
        let mut tr = PtpTwoFingerScrollTranslator::new();
        assert!(!tr.is_active());

        // Began puts two symmetric fingers down at center (510, 400) & (690, 400).
        let began = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Began, ScrollPhase::None),
            0,
            0,
        );
        assert!(tr.is_active());
        assert_eq!(began.as_slice().len(), 1);
        let c = began.as_slice()[0].contacts();
        assert_eq!(c.len(), 2);
        assert_eq!(
            c[0],
            PtpContact {
                id: 0,
                tip_down: true,
                confidence: true,
                x: 510,
                y: 400
            }
        );
        assert_eq!(
            c[1],
            PtpContact {
                id: 1,
                tip_down: true,
                confidence: true,
                x: 690,
                y: 400
            }
        );

        // Changed shifts both contacts cleanly (256 = 1 px -> 2 units).
        let changed = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            256 * 10,
            -256 * 20,
        );
        assert_eq!(changed.as_slice().len(), 1);
        let c = changed.as_slice()[0].contacts();
        assert_eq!(
            c[0],
            PtpContact {
                id: 0,
                tip_down: true,
                confidence: true,
                x: 530,
                y: 360
            }
        );
        assert_eq!(
            c[1],
            PtpContact {
                id: 1,
                tip_down: true,
                confidence: true,
                x: 710,
                y: 360
            }
        );
        assert!(changed.as_slice()[0].scan_time_100us > began.as_slice()[0].scan_time_100us);

        // Ended emits tip-up (confidence=true) followed by 0-contact frame and resets active state.
        let ended = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Ended, ScrollPhase::None),
            0,
            0,
        );
        assert!(!tr.is_active());
        assert_eq!(ended.as_slice().len(), 2);
        let lift = ended.as_slice()[0].contacts();
        assert_eq!(lift.len(), 2);
        assert!(!lift[0].tip_down && lift[0].confidence);
        assert!(!lift[1].tip_down && lift[1].confidence);
        assert_eq!(lift[0].x, 530);
        assert_eq!(lift[0].y, 360);
        assert!(ended.as_slice()[1].is_empty());

        // Incoming macOS momentum packets are dropped unconditionally.
        let mom = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::None, ScrollPhase::Changed),
            0,
            256 * 50,
        );
        assert!(mom.is_empty());
        assert!(!tr.is_active());
    }

    #[test]
    fn two_finger_scroll_cancelled_clamps_to_ptp_bounds_and_cancels_without_fling() {
        let mut tr = PtpTwoFingerScrollTranslator::new();
        let _ = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Began, ScrollPhase::None),
            0,
            0,
        );

        // Extreme positive delta clamps safely inside PTP_WIDTH_UNITS x PTP_HEIGHT_UNITS.
        let max_move = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            i32::MAX,
            i32::MAX,
        );
        let c_max = max_move.as_slice()[0].contacts();
        assert!(c_max[0].x < c_max[1].x);
        assert!(c_max[1].x <= PTP_WIDTH_UNITS);
        assert!(c_max[0].y <= PTP_HEIGHT_UNITS);
        assert!(c_max[1].y <= PTP_HEIGHT_UNITS);

        // Extreme negative delta clamps safely above 0 with spacing preserved.
        let min_move = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            i32::MIN,
            i32::MIN,
        );
        let c_min = min_move.as_slice()[0].contacts();
        assert!(c_min[0].x < c_min[1].x);
        assert_eq!(c_min[0].x, 30);
        assert_eq!(c_min[1].x, 210);
        assert_eq!(c_min[0].y, 40);

        // Cancelled lifts with confidence=false + 0-contact frame.
        let cancelled = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Cancelled, ScrollPhase::None),
            0,
            0,
        );
        assert!(!tr.is_active());
        assert_eq!(cancelled.as_slice().len(), 2);
        let lift = cancelled.as_slice()[0].contacts();
        assert!(!lift[0].tip_down && !lift[0].confidence);
        assert!(!lift[1].tip_down && !lift[1].confidence);
        assert!(cancelled.as_slice()[1].is_empty());
    }

    #[test]
    fn two_finger_scroll_release_all_lifts_stuck_fingers_and_is_idempotent() {
        let mut tr = PtpTwoFingerScrollTranslator::new();
        // Calling release_all while idle emits nothing.
        assert!(tr.release_all().is_empty());

        // Mid-gesture delta without explicit Began synthesizes touch-down then move.
        let start = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            0,
            256 * 5,
        );
        assert!(tr.is_active());
        assert_eq!(start.as_slice().len(), 2);
        assert_eq!(start.as_slice()[0].contacts()[0].y, 400);
        assert_eq!(start.as_slice()[1].contacts()[0].y, 410);

        // release_all lifts active virtual fingers and emits a trailing 0-contact frame.
        let released = tr.release_all();
        assert!(!tr.is_active());
        assert_eq!(released.as_slice().len(), 2);
        assert!(!released.as_slice()[0].contacts()[0].tip_down);
        assert!(!released.as_slice()[0].contacts()[1].tip_down);
        assert!(released.as_slice()[1].is_empty());

        // Second release_all is a no-op.
        assert!(tr.release_all().is_empty());

        // Disabled sink never activates and always falls back.
        let mut sink = LinuxUhidScrollSink::disabled();
        assert!(!sink.is_enabled());
        assert!(!sink.try_handle_continuous(
            ScrollPhase::pack(ScrollPhase::Began, ScrollPhase::None),
            0,
            256,
        ));
        assert!(!sink.try_handle_pinch(ScrollPhase::Began, 0));
        assert!(!sink.try_handle_swipe(ScrollPhase::Began, 3, 20, 0));
        assert!(!sink.is_active());
        sink.release_all();
    }

    #[test]
    fn pinch_began_changed_ended_and_cancelled_are_symmetric_clamped_and_lift_cleanly() {
        let mut gs = PtpGestureSynthesizer::new();
        let mut clock = 0u16;
        assert!(!gs.has_active_gesture());

        // Began places 2 symmetric contacts at (450, 400) and (750, 400).
        let began = gs.pinch(ScrollPhase::Began, 0, &[], &mut clock);
        assert!(gs.has_active_gesture());
        assert_eq!(began.as_slice().len(), 1);
        let c = began.as_slice()[0].contacts();
        assert_eq!(c.len(), 2);
        assert_eq!(
            c[0],
            PtpContact {
                id: 0,
                tip_down: true,
                confidence: true,
                x: 450,
                y: 400
            }
        );
        assert_eq!(
            c[1],
            PtpContact {
                id: 1,
                tip_down: true,
                confidence: true,
                x: 750,
                y: 400
            }
        );

        // Positive Q16 scale delta (+0.5 = +32768) spreads symmetrically by +75 -> (375, 400) & (825, 400).
        let zoom_in = gs.pinch(ScrollPhase::Changed, 32_768, &[], &mut clock);
        let c = zoom_in.as_slice()[0].contacts();
        assert_eq!(c[0].x, 375);
        assert_eq!(c[1].x, 825);
        assert_eq!(c[0].y, 400);
        assert_eq!(c[1].y, 400);
        assert_eq!(600 - c[0].x, c[1].x - 600);

        // Negative Q16 scale delta (-0.5 = -32768) pinches back to (450, 400) & (750, 400).
        let zoom_out = gs.pinch(ScrollPhase::Changed, -32_768, &[], &mut clock);
        let c = zoom_out.as_slice()[0].contacts();
        assert_eq!(c[0].x, 450);
        assert_eq!(c[1].x, 750);

        // Extreme positive clamps half_sep to 560 -> (40, 400) & (1160, 400).
        let max_spread = gs.pinch(ScrollPhase::Changed, i32::MAX, &[], &mut clock);
        let c = max_spread.as_slice()[0].contacts();
        assert_eq!(c[0].x, 40);
        assert_eq!(c[1].x, 1160);

        // Extreme negative clamps half_sep to 40 -> (560, 400) & (640, 400).
        let min_pinch = gs.pinch(ScrollPhase::Changed, i32::MIN, &[], &mut clock);
        let c = min_pinch.as_slice()[0].contacts();
        assert_eq!(c[0].x, 560);
        assert_eq!(c[1].x, 640);
        assert!(c[0].x < c[1].x);

        // Ended emits tip-up (confidence=true) then 0-contact frame.
        let ended = gs.pinch(ScrollPhase::Ended, 0, &[], &mut clock);
        assert!(!gs.has_active_gesture());
        assert_eq!(ended.as_slice().len(), 2);
        let lift = ended.as_slice()[0].contacts();
        assert_eq!(lift.len(), 2);
        assert!(!lift[0].tip_down && lift[0].confidence);
        assert!(!lift[1].tip_down && lift[1].confidence);
        assert!(ended.as_slice()[1].is_empty());

        // Changed when idle starts pinch cleanly; Cancelled lifts with confidence=false.
        let implicit = gs.pinch(ScrollPhase::Changed, 65_536, &[], &mut clock);
        assert_eq!(implicit.as_slice().len(), 2);
        assert_eq!(implicit.as_slice()[0].contacts()[0].x, 450);
        assert_eq!(implicit.as_slice()[1].contacts()[0].x, 300);
        assert_eq!(implicit.as_slice()[1].contacts()[1].x, 900);

        let cancelled = gs.pinch(ScrollPhase::Cancelled, 0, &[], &mut clock);
        assert!(!gs.has_active_gesture());
        assert_eq!(cancelled.as_slice().len(), 2);
        assert!(!cancelled.as_slice()[0].contacts()[0].tip_down);
        assert!(!cancelled.as_slice()[0].contacts()[0].confidence);
        assert!(cancelled.as_slice()[1].is_empty());
    }

    #[test]
    fn swipe_three_and_four_fingers_preserve_spacing_on_edge_clamp_and_lift_cleanly() {
        let mut gs = PtpGestureSynthesizer::new();
        let mut clock = 0u16;

        // < 3 fingers is a clean no-op.
        assert!(
            gs.swipe(ScrollPhase::Began, 2, 10, 0, &[], &mut clock)
                .as_slice()
                .is_empty()
        );
        assert!(!gs.has_active_gesture());

        // 3-finger swipe starts evenly spaced at x = 480, 600, 720.
        let began3 = gs.swipe(ScrollPhase::Began, 3, 0, 0, &[], &mut clock);
        let c = began3.as_slice()[0].contacts();
        assert_eq!(c.len(), 3);
        assert_eq!((c[0].x, c[1].x, c[2].x), (480, 600, 720));
        assert_eq!((c[0].y, c[1].y, c[2].y), (400, 400, 400));

        // Slamming hard right clamps the whole group rigidly so spacing stays exactly 120.
        let right = gs.swipe(ScrollPhase::Changed, 3, 5000, -5000, &[], &mut clock);
        let c = right.as_slice()[0].contacts();
        assert_eq!(c.len(), 3);
        assert_eq!(c[2].x, 1170);
        assert_eq!(c[1].x - c[0].x, 120);
        assert_eq!(c[2].x - c[1].x, 120);
        assert_eq!((c[0].y, c[1].y, c[2].y), (40, 40, 40));

        // Ended with finger_count == 0 still cleanly releases the active 3-finger swipe.
        let ended3 = gs.swipe(ScrollPhase::Ended, 0, 0, 0, &[], &mut clock);
        assert!(!gs.has_active_gesture());
        assert_eq!(ended3.as_slice().len(), 2);
        let lift = ended3.as_slice()[0].contacts();
        assert_eq!(lift.len(), 3);
        assert!(lift.iter().all(|p| !p.tip_down && p.confidence));
        assert!(ended3.as_slice()[1].is_empty());

        // 4-finger swipe (and >4 clamped to 4) starts at x = 420, 540, 660, 780.
        let began4 = gs.swipe(ScrollPhase::Began, 7, 0, 0, &[], &mut clock);
        let c = began4.as_slice()[0].contacts();
        assert_eq!(c.len(), 4);
        assert_eq!((c[0].x, c[1].x, c[2].x, c[3].x), (420, 540, 660, 780));

        // Slamming hard left clamps rigidly so spacing stays exactly 120 across all 4 contacts.
        let left = gs.swipe(ScrollPhase::Changed, 4, -5000, 5000, &[], &mut clock);
        let c = left.as_slice()[0].contacts();
        assert_eq!(c.len(), 4);
        assert_eq!(c[0].x, 30);
        assert_eq!(c[1].x - c[0].x, 120);
        assert_eq!(c[2].x - c[1].x, 120);
        assert_eq!(c[3].x - c[2].x, 120);
        assert!(c.iter().all(|p| p.y == 760));

        // Cancelled lifts all 4 contacts with confidence=false + 0-contact frame.
        let cancel4 = gs.swipe(ScrollPhase::Cancelled, 4, 0, 0, &[], &mut clock);
        assert!(!gs.has_active_gesture());
        assert_eq!(cancel4.as_slice().len(), 2);
        let lift4 = cancel4.as_slice()[0].contacts();
        assert_eq!(lift4.len(), 4);
        assert!(lift4.iter().all(|p| !p.tip_down && !p.confidence));
        assert!(cancel4.as_slice()[1].is_empty());
    }

    #[test]
    fn active_scroll_to_pinch_transition_lifts_scroll_contacts_before_pinch() {
        let mut gs = PtpGestureSynthesizer::new();
        let mut clock = 0u16;
        let active_scroll = [
            PtpContact {
                id: 0,
                tip_down: true,
                confidence: true,
                x: 510,
                y: 420,
            },
            PtpContact {
                id: 1,
                tip_down: true,
                confidence: true,
                x: 690,
                y: 420,
            },
        ];

        let batch = gs.pinch(ScrollPhase::Began, 0, &active_scroll, &mut clock);
        assert_eq!(batch.as_slice().len(), 3);
        // Frame 0: scroll contacts lifted (tip_down=false, confidence=false) at their last coords.
        let lift = batch.as_slice()[0].contacts();
        assert_eq!(lift.len(), 2);
        assert!(!lift[0].tip_down && !lift[0].confidence && lift[0].x == 510 && lift[0].y == 420);
        assert!(!lift[1].tip_down && !lift[1].confidence && lift[1].x == 690 && lift[1].y == 420);
        // Frame 1: 0-contact separator frame.
        assert!(batch.as_slice()[1].is_empty());
        // Frame 2: new pinch contacts placed cleanly at (450, 400) & (750, 400).
        let pinch = batch.as_slice()[2].contacts();
        assert_eq!(pinch.len(), 2);
        assert!(pinch[0].tip_down && pinch[0].confidence && pinch[0].x == 450 && pinch[0].y == 400);
        assert!(pinch[1].tip_down && pinch[1].confidence && pinch[1].x == 750 && pinch[1].y == 400);
        assert!(gs.has_active_gesture());

        // Switching from active pinch to 3-finger swipe lifts pinch first.
        let to_swipe = gs.swipe(ScrollPhase::Began, 3, 0, 0, &[], &mut clock);
        assert_eq!(to_swipe.as_slice().len(), 3);
        let lift_p = to_swipe.as_slice()[0].contacts();
        assert_eq!(lift_p.len(), 2);
        assert!(lift_p.iter().all(|p| !p.tip_down));
        assert!(to_swipe.as_slice()[1].is_empty());
        let swipe = to_swipe.as_slice()[2].contacts();
        assert_eq!(swipe.len(), 3);
        assert!(swipe.iter().all(|p| p.tip_down && p.confidence));
    }

    #[test]
    fn build_ptp_input2_event_encodes_exact_short_uhid_input2_layout() {
        let mut report = [0u8; PTP_INPUT_REPORT_LEN];
        report[0] = 0x01;
        report[1] = 0x07;
        report[29] = 0x01;
        let ev = build_ptp_input2_event(&report);
        assert_eq!(ev.len(), 36);
        assert_eq!(
            u32::from_le_bytes([ev[0], ev[1], ev[2], ev[3]]),
            UHID_INPUT2
        );
        assert_eq!(
            u16::from_le_bytes([ev[4], ev[5]]),
            PTP_INPUT_REPORT_LEN as u16
        );
        assert_eq!(&ev[6..], &report[..]);
    }

    #[test]
    fn will_emit_active_scroll_ignores_momentum_may_begin_zero_delta_and_idle_end() {
        let mut tr = PtpTwoFingerScrollTranslator::new();
        // Idle translator: momentum, MayBegin, zero-delta, and Ended/Cancelled must all be false.
        assert!(!tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::None, ScrollPhase::Changed),
            0,
            256,
        ));
        assert!(!tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::MayBegin, ScrollPhase::None),
            0,
            256,
        ));
        assert!(!tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            0,
            0,
        ));
        assert!(!tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::Ended, ScrollPhase::None),
            0,
            0,
        ));
        assert!(!tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::Cancelled, ScrollPhase::None),
            0,
            0,
        ));
        assert!(tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::Began, ScrollPhase::None),
            0,
            0,
        ));
        assert!(tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            0,
            128,
        ));

        // Once active, Ended/Cancelled return true; momentum and MayBegin remain false.
        let _ = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Began, ScrollPhase::None),
            0,
            0,
        );
        assert!(tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::Ended, ScrollPhase::None),
            0,
            0,
        ));
        assert!(tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::Cancelled, ScrollPhase::None),
            0,
            0,
        ));
        assert!(!tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::None, ScrollPhase::Changed),
            0,
            256,
        ));
        assert!(!tr.will_emit_active_scroll(
            ScrollPhase::pack(ScrollPhase::MayBegin, ScrollPhase::None),
            0,
            0,
        ));
    }

    #[test]
    fn shared_scan_clock_is_strictly_monotonic_and_wraps_across_scroll_pinch_swipe() {
        let mut tr = PtpTwoFingerScrollTranslator::new();
        let mut gs = PtpGestureSynthesizer::new();
        // Start right before u16 wrap-around to confirm modular monotonicity across wrap.
        let mut clock: u16 = u16::MAX - (DEFAULT_SCAN_STEP_100US / 2);
        let mut timestamps = Vec::new();

        // Scroll segment
        let s1 = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Began, ScrollPhase::None),
            0,
            0,
        );
        for _ in s1.as_slice() {
            timestamps.push(next_scan_time_100us(&mut clock));
        }

        // Pinch segment
        let p1 = gs.pinch(ScrollPhase::Began, 0, &[], &mut clock);
        for f in p1.as_slice() {
            timestamps.push(f.scan_time_100us);
        }

        // Swipe segment
        let sw1 = gs.swipe(ScrollPhase::Began, 3, 0, 0, &[], &mut clock);
        for f in sw1.as_slice() {
            timestamps.push(f.scan_time_100us);
        }

        // Return to scroll segment
        let s2 = tr.translate_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            0,
            256,
        );
        for _ in s2.as_slice() {
            timestamps.push(next_scan_time_100us(&mut clock));
        }

        assert!(timestamps.len() >= 6);
        for pair in timestamps.windows(2) {
            assert_eq!(pair[1].wrapping_sub(pair[0]), DEFAULT_SCAN_STEP_100US);
        }
    }

    #[test]
    fn release_if_stale_lifts_contacts_at_inactivity_timeout() {
        let mut sink = LinuxUhidScrollSink::disabled();
        let start = Instant::now();
        sink.activate_translator_contact_for_test(start);
        assert!(sink.has_active_contacts());
        assert!(sink.next_stale_deadline_remaining(start).is_some());

        // Just before timeout: contacts remain active.
        assert!(
            !sink.release_if_stale(start + GESTURE_INACTIVITY_TIMEOUT - Duration::from_millis(1))
        );
        assert!(sink.has_active_contacts());

        // At timeout boundary: stale contacts lift and timer clears.
        assert!(sink.release_if_stale(start + GESTURE_INACTIVITY_TIMEOUT));
        assert!(!sink.has_active_contacts());
        assert!(
            sink.next_stale_deadline_remaining(start + GESTURE_INACTIVITY_TIMEOUT)
                .is_none()
        );

        // Calling again is a no-op.
        assert!(!sink.release_if_stale(start + GESTURE_INACTIVITY_TIMEOUT * 2));
    }

    #[test]
    fn momentum_scroll_does_not_cancel_active_pinch_on_live_uhid() {
        if !LinuxUhidTouchpad::is_available() {
            return;
        }
        let mut sink = LinuxUhidScrollSink::with_enabled(true);
        assert!(sink.try_handle_pinch(ScrollPhase::Began, 0));
        let pad = sink.device.as_ref().expect("live uhid device");
        assert!(pad.has_active_gesture());
        let ts_after_pinch = pad.last_scan_time_100us();

        // Trailing momentum, MayBegin, zero-delta Changed, and idle scroll Ended must NOT cancel pinch.
        assert!(sink.try_handle_continuous(
            ScrollPhase::pack(ScrollPhase::None, ScrollPhase::Changed),
            0,
            512,
        ));
        assert!(sink.device.as_ref().unwrap().has_active_gesture());
        assert!(sink.try_handle_continuous(
            ScrollPhase::pack(ScrollPhase::MayBegin, ScrollPhase::None),
            0,
            0,
        ));
        assert!(sink.device.as_ref().unwrap().has_active_gesture());
        assert!(sink.try_handle_continuous(
            ScrollPhase::pack(ScrollPhase::Changed, ScrollPhase::None),
            0,
            0,
        ));
        assert!(sink.device.as_ref().unwrap().has_active_gesture());
        assert!(sink.try_handle_continuous(
            ScrollPhase::pack(ScrollPhase::Ended, ScrollPhase::None),
            0,
            0,
        ));
        assert!(sink.device.as_ref().unwrap().has_active_gesture());

        // Real active scroll DOES lift the pinch and advances the shared monotonic scan clock.
        assert!(sink.try_handle_continuous(
            ScrollPhase::pack(ScrollPhase::Began, ScrollPhase::None),
            0,
            256,
        ));
        let pad = sink.device.as_ref().unwrap();
        assert!(!pad.has_active_gesture());
        assert!(sink.translator.is_active());
        assert!(pad.last_scan_time_100us().wrapping_sub(ts_after_pinch) > 0);
        assert!(pad.last_scan_time_100us().wrapping_sub(ts_after_pinch) < 32_768);
        sink.release_all();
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
