//! Shared Apple hardware media backends (`VideoToolbox` HEVC decode, `CoreVideo` `CVPixelBuffer`,
//! `IOSurface` zero-copy Metal sharing, and Mach `CACurrentMediaTime` clock alignment) compiled on
//! both macOS and iPadOS/iOS using pure C framework FFI.

#[cfg(target_os = "ios")]
pub mod audio_output;
pub mod avc_encode;
pub mod codec;
pub mod ffi;
pub mod mic_capture;

pub use avc_encode::AppleAvcEncoder;
pub use codec::{
    AppleAvcDecoder, AppleHevcDecoder, ApplePixelBuffer, MacAvcDecoder, MacHevcDecoder,
    MacPixelBuffer, probe_apple_hevc_decode_chroma, video_chroma_capabilities_from_hw_probe,
};

/// Convert an Apple `CACurrentMediaTime()` / `CAMetalDrawable.presentedTime` timestamp (seconds
/// on the Mach monotonic clock) into [`crate::now_monotonic_us`] microseconds so compositor
/// presentation callbacks align cleanly with viewer-domain telemetry on macOS and iPadOS/iOS.
#[must_use]
pub fn ca_media_time_to_monotonic_us(ca_time_secs: f64) -> u64 {
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    unsafe extern "C" {
        fn mach_absolute_time() -> u64;
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
    }
    let now_us = crate::now_monotonic_us();
    if !ca_time_secs.is_finite() || ca_time_secs <= 0.0 {
        return now_us;
    }
    // SAFETY: Standard read-only Mach kernel monotonic clock queries.
    let now_mach_secs = unsafe {
        let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
        if mach_timebase_info(&mut tb) != 0 || tb.denom == 0 {
            return now_us;
        }
        let ticks = mach_absolute_time() as u128;
        let ns = (ticks * tb.numer as u128) / tb.denom as u128;
        ns as f64 / 1_000_000_000.0
    };
    let delta_us = ((ca_time_secs - now_mach_secs) * 1_000_000.0).round();
    if delta_us >= 0.0 {
        now_us.saturating_add(delta_us as u64)
    } else {
        now_us.saturating_sub((-delta_us) as u64)
    }
}

/// Elevate the calling thread to `QOS_CLASS_USER_INTERACTIVE` (P-cores, lowest wakeup jitter)
/// matching `plugged-in`'s real-time input capture thread invariant across macOS and iPadOS/iOS.
pub fn elevate_media_thread_qos() {
    const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
    unsafe extern "C" {
        fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
    }
    // SAFETY: Standard Apple libpthread QoS hint for the current thread.
    let _ = unsafe { pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) };
}
