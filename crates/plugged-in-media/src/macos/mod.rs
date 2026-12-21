//! macOS hardware media backends (`VideoToolbox`, `CoreVideo`, `IOSurface`, `CGVirtualDisplay`, `ScreenCaptureKit`).

pub mod audio_capture;
pub mod capture;
pub mod codec;
pub mod ffi;
pub mod virtual_cam;
pub mod virtual_mic;

pub use audio_capture::MacAudioCapturer;

pub use crate::apple::{
    AppleAvcDecoder, AppleHevcDecoder, ApplePixelBuffer, MacAvcDecoder, MacHevcDecoder,
    MacPixelBuffer, ca_media_time_to_monotonic_us, elevate_media_thread_qos,
};
pub use capture::{
    CapturedMacFrame, MacCaptureConfig, MacCaptureStats, MacScreenCapturer, MacVirtualDisplay,
    ScFrameStatus, VirtualDisplayConfig, VirtualDisplayUpdate, extract_sc_pixel_buffer,
    has_screen_capture_permission, inspect_sc_display_time_us, inspect_sc_frame_status,
    online_display_ids, preflight_screen_capture,
};
pub use codec::MacHevcEncoder;
/// Canonical reference-counted latency-critical guard (one OS `NSProcessInfo` activity for the
/// whole process), shared with input capture via `plugged-in-platform`.
pub use plugged_in_platform::LatencyCriticalGuard;

/// Pin the calling media thread to macOS Mach `THREAD_TIME_CONSTRAINT_POLICY` (real-time P-core
/// scheduling, matching CoreAudio/AVFoundation) so low-duty-cycle 60–120Hz frame loops are never
/// demoted to Efficiency cores mid-stream.
pub fn elevate_media_thread_realtime() {
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    #[repr(C)]
    struct ThreadTimeConstraintPolicy {
        period: u32,
        computation: u32,
        constraint: u32,
        preemptible: i32,
    }

    const THREAD_TIME_CONSTRAINT_POLICY: u32 = 2;
    const THREAD_TIME_CONSTRAINT_POLICY_COUNT: u32 = 4;

    unsafe extern "C" {
        fn mach_thread_self() -> u32;
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
        fn thread_policy_set(
            thread: u32,
            flavor: u32,
            policy_info: *const ThreadTimeConstraintPolicy,
            count: u32,
        ) -> i32;
    }

    // SAFETY: Standard macOS Mach kernel calls on the current thread with valid stack structs.
    unsafe {
        let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
        if mach_timebase_info(&mut tb) != 0 || tb.numer == 0 {
            return;
        }
        let ns_to_abs = |ns: u64| -> u32 { ((ns * tb.denom as u64) / tb.numer as u64) as u32 };
        let policy = ThreadTimeConstraintPolicy {
            period: ns_to_abs(8_333_333),      // 120Hz frame period
            computation: ns_to_abs(2_000_000), // 2.0ms typical CPU work per frame
            constraint: ns_to_abs(4_000_000),  // 4.0ms scheduling deadline
            preemptible: 1,
        };
        let _ = thread_policy_set(
            mach_thread_self(),
            THREAD_TIME_CONSTRAINT_POLICY,
            &raw const policy,
            THREAD_TIME_CONSTRAINT_POLICY_COUNT,
        );
    }
}
