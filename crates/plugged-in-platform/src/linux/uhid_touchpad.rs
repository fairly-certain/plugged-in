//! Compatibility re-exports for the clean-room Linux `/dev/uhid` 5-contact Precision Touchpad.
//!
//! The canonical implementation lives in [`super::uhid`]; this module exposes the shared
//! `is_uhid_available` and `TouchpadContact` aliases without duplicating the HID descriptor or
//! `/dev/uhid` lifecycle.

#![forbid(unsafe_code)]

pub use super::uhid::{
    LinuxUhidTouchpad, PTP_HEIGHT_UNITS, PTP_INPUT_REPORT_LEN, PTP_MAX_CONTACTS, PTP_WIDTH_UNITS,
    PtpContact, PtpContact as TouchpadContact, encode_ptp_input_report, ptp_report_descriptor,
    ptp_report_descriptor as ptp_hid_report_descriptor,
};

/// Returns `true` when `/dev/uhid` can be opened read/write by the current user.
#[must_use]
pub fn is_uhid_available() -> bool {
    LinuxUhidTouchpad::is_available()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_ptp_input_report_packs_contacts_scan_time_and_button() {
        let contacts = [
            TouchpadContact {
                id: 0,
                tip_down: true,
                confidence: true,
                x: 500,
                y: 350,
            },
            TouchpadContact {
                id: 1,
                tip_down: true,
                confidence: true,
                x: 700,
                y: 350,
            },
        ];
        let report = encode_ptp_input_report(&contacts, 0x0102, false);
        assert_eq!(report.len(), PTP_INPUT_REPORT_LEN);
        assert_eq!(report[0], 1);
        assert_eq!(report[1], 0x03);
        assert_eq!(report[6], 0x07);
        assert_eq!(u16::from_le_bytes([report[26], report[27]]), 0x0102);
        assert_eq!(report[28], 2);
        assert_eq!(report[29], 0);
        assert!(!ptp_hid_report_descriptor().is_empty());
    }

    #[test]
    fn live_uhid_touchpad_binds_hid_multitouch_and_destroys_cleanly() {
        if !is_uhid_available() {
            return;
        }
        let name = format!("Plugged-In Test PTP facade {}", std::process::id());
        {
            let mut pad = LinuxUhidTouchpad::new(&name).expect("open /dev/uhid PTP");
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
            while pad.input_mode() != 3 && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert_eq!(
                pad.input_mode(),
                3,
                "hid-multitouch should enable Precision Touchpad input_mode=3"
            );

            // Emit a 2-finger gesture frame followed by a finger-up release frame.
            let two_fingers = [
                TouchpadContact {
                    id: 0,
                    tip_down: true,
                    confidence: true,
                    x: 500,
                    y: 400,
                },
                TouchpadContact {
                    id: 1,
                    tip_down: true,
                    confidence: true,
                    x: 680,
                    y: 400,
                },
            ];
            pad.send_frame(&two_fingers, 80, false)
                .expect("emit 2-finger frame");
            pad.release_all_contacts().expect("emit finger-up release");
        }
        let teardown_deadline = std::time::Instant::now() + std::time::Duration::from_millis(1000);
        while let Ok(devices) = std::fs::read_to_string("/proc/bus/input/devices") {
            if !devices.contains(&name) {
                break;
            }
            assert!(
                std::time::Instant::now() < teardown_deadline,
                "virtual /dev/uhid touchpad leaked in /proc/bus/input/devices after Drop"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
