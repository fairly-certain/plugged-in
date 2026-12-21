//! macOS-specific `VideoToolbox` encoder FFI bindings, re-exporting all shared Apple
//! `CoreFoundation`, `CoreVideo`, `CoreMedia`, and `VideoToolbox` symbols from
//! [`crate::apple::ffi`].

#![allow(non_camel_case_types, non_upper_case_globals, dead_code)]

pub use crate::apple::ffi::*;

#[link(name = "VideoToolbox", kind = "framework")]
unsafe extern "C" {
    pub static kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder: CFStringRef;
    pub static kVTCompressionPropertyKey_SupportedPresetDictionaries: CFStringRef;
    pub static kVTCompressionPreset_VideoConferencing: CFStringRef;
    pub static kVTCompressionPreset_HighSpeed: CFStringRef;
}
