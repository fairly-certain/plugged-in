//! Clean-room runtime `dlopen` ABI bindings for OS-installed GStreamer 1.x on Linux.
//!
//! Loading `libgstreamer-1.0.so.0` / `libgstapp-1.0.so.0` / `libgstallocators-1.0.so.0` /
//! `libgstvideo-1.0.so.0` dynamically keeps `plugged-in-media` strictly `Apache-2.0 OR MIT`
//! with zero C `-dev` headers required at compile time and keeps OS media libraries
//! user-replaceable.

#![allow(non_camel_case_types, dead_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_ulong, c_void};
use std::ptr;
use std::sync::{Arc, OnceLock};

use libloading::Library;

pub const GST_STATE_NULL: c_int = 1;
pub const GST_STATE_READY: c_int = 2;
pub const GST_STATE_PAUSED: c_int = 3;
pub const GST_STATE_PLAYING: c_int = 4;
pub const GST_STATE_CHANGE_FAILURE: c_int = 0;
pub const GST_STATE_CHANGE_SUCCESS: c_int = 1;
pub const GST_STATE_CHANGE_ASYNC: c_int = 2;
pub const GST_STATE_CHANGE_NO_PREROLL: c_int = 3;

pub const GST_FLOW_OK: c_int = 0;
pub const GST_CLOCK_TIME_NONE: u64 = u64::MAX;
pub const GST_MESSAGE_EOS: c_uint = 1 << 0;
pub const GST_MESSAGE_ERROR: c_uint = 1 << 1;

/// DRM fourcc `NV12` (`u32::from_le_bytes(*b"NV12")`).
pub const DRM_FORMAT_NV12: u32 = u32::from_le_bytes(*b"NV12");
/// DRM fourcc `P010` (`u32::from_le_bytes(*b"P010")` == `0x3031_3050`).
pub const DRM_FORMAT_P010: u32 = 0x3031_3050;

/// Result of a single filtered GStreamer bus poll for `GST_MESSAGE_ERROR | GST_MESSAGE_EOS`.
pub enum GstBusEvent {
    Error(String),
    Eos,
}

/// GLib `GError` struct prefix (`domain`, `code`, NUL-terminated `message`).
#[repr(C)]
pub struct GError {
    pub domain: u32,
    pub code: c_int,
    pub message: *mut c_char,
}

/// GStreamer `GstMiniObject` + `GstBuffer` header prefix (verified on GStreamer 1.x x86_64/arm64).
#[repr(C)]
pub struct GstBufferHeader {
    _mini_object: [u64; 8],
    pub pool: *mut c_void,
    pub pts: u64,
    pub dts: u64,
    pub duration: u64,
    pub offset: u64,
    pub offset_end: u64,
}

#[repr(C)]
pub struct GstMeta {
    pub flags: c_int,
    pub info: *const c_void,
}

#[repr(C)]
pub struct GstVideoMeta {
    pub meta: GstMeta,
    pub buffer: *mut c_void,
    pub flags: c_int,
    pub format: c_int,
    pub id: c_int,
    pub width: c_uint,
    pub height: c_uint,
    pub n_planes: c_uint,
    pub offset: [usize; 4],
    pub stride: [c_int; 4],
}

#[repr(C)]
pub struct GstMapInfo {
    pub memory: *mut c_void,
    pub flags: c_int,
    pub data: *mut u8,
    pub size: usize,
    pub maxsize: usize,
    pub user_data: [*mut c_void; 4],
    pub _gst_reserved: [*mut c_void; 4],
}

pub const GST_MAP_READ: c_int = 1;
pub const GST_MAP_WRITE: c_int = 2;
pub const GST_PAD_PROBE_TYPE_IDLE: c_uint = 1 << 0;
pub const GST_PAD_PROBE_TYPE_BUFFER: c_uint = 1 << 4;
pub const GST_PAD_PROBE_OK: c_int = 1;
pub const GST_PAD_PROBE_REMOVE: c_int = 2;

#[repr(C)]
pub struct GstPadProbeInfo {
    pub probe_type: c_uint,
    pub id: c_ulong,
    pub data: *mut c_void,
    pub offset: u64,
    pub size: c_uint,
}

pub type GstPadProbeCallback = unsafe extern "C" fn(
    pad: *mut c_void,
    info: *mut GstPadProbeInfo,
    user_data: *mut c_void,
) -> c_int;

pub type GDestroyNotify = unsafe extern "C" fn(data: *mut c_void);

pub type ProposeAllocationCb =
    unsafe extern "C" fn(sink: *mut c_void, query: *mut c_void, user_data: *mut c_void) -> c_int;

/// GLib `GValue` (`GType` + 2×64-bit payload union, verified on GLib 2.x x86_64/arm64).
#[repr(C)]
pub struct GValue {
    pub g_type: usize,
    pub data: [u64; 2],
}

/// `G_TYPE_UINT` (`G_TYPE_MAKE_FUNDAMENTAL(7)` = `7 << 2`).
pub const G_TYPE_UINT: usize = 7 << 2;

pub struct GstApi {
    _lib_gst: Library,
    _lib_app: Library,
    _lib_alloc: Library,
    _lib_video: Library,
    _lib_glib: Library,
    _lib_gobject: Library,

    pub gst_init_check:
        unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char, *mut *mut c_void) -> c_int,
    pub gst_parse_launch: unsafe extern "C" fn(*const c_char, *mut *mut c_void) -> *mut c_void,
    pub gst_bin_get_by_name: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void,
    pub gst_element_set_state: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    pub gst_element_get_state:
        unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_int, u64) -> c_int,
    pub gst_element_get_bus: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    pub gst_bus_pop_filtered: unsafe extern "C" fn(*mut c_void, c_uint) -> *mut c_void,
    pub gst_message_get_structure: unsafe extern "C" fn(*mut c_void) -> *const c_void,
    pub gst_structure_get_name: unsafe extern "C" fn(*const c_void) -> *const c_char,
    pub gst_message_parse_error:
        unsafe extern "C" fn(*mut c_void, *mut *mut GError, *mut *mut c_char),
    pub gst_element_send_event: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
    pub gst_pad_send_event: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
    pub gst_element_get_static_pad: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void,
    pub gst_pad_add_probe: unsafe extern "C" fn(
        *mut c_void,
        c_uint,
        GstPadProbeCallback,
        *mut c_void,
        Option<GDestroyNotify>,
    ) -> c_ulong,
    pub gst_pad_remove_probe: unsafe extern "C" fn(*mut c_void, c_ulong),
    pub gst_pad_get_peer: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    pub gst_pad_get_current_caps: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    pub gst_pad_chain: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
    pub gst_object_unref: unsafe extern "C" fn(*mut c_void),
    pub gst_mini_object_ref: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    pub gst_mini_object_copy: unsafe extern "C" fn(*const c_void) -> *mut c_void,
    pub gst_mini_object_unref: unsafe extern "C" fn(*mut c_void),

    pub gst_buffer_new_allocate:
        unsafe extern "C" fn(*mut c_void, usize, *mut c_void) -> *mut c_void,
    pub gst_buffer_fill: unsafe extern "C" fn(*mut c_void, usize, *const c_void, usize) -> usize,
    pub gst_buffer_n_memory: unsafe extern "C" fn(*mut c_void) -> c_uint,
    pub gst_buffer_peek_memory: unsafe extern "C" fn(*mut c_void, c_uint) -> *mut c_void,
    pub gst_buffer_map: unsafe extern "C" fn(*mut c_void, *mut GstMapInfo, c_int) -> c_int,
    pub gst_buffer_unmap: unsafe extern "C" fn(*mut c_void, *mut GstMapInfo),
    pub gst_memory_get_sizes: unsafe extern "C" fn(*mut c_void, *mut usize, *mut usize) -> usize,

    pub gst_sample_get_buffer: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    pub gst_sample_get_caps: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    pub gst_sample_unref: unsafe extern "C" fn(*mut c_void),
    pub gst_caps_to_string: unsafe extern "C" fn(*mut c_void) -> *mut c_char,
    pub gst_caps_get_size: unsafe extern "C" fn(*const c_void) -> c_uint,
    pub gst_caps_get_structure: unsafe extern "C" fn(*const c_void, c_uint) -> *const c_void,
    pub gst_structure_get_int:
        unsafe extern "C" fn(*const c_void, *const c_char, *mut c_int) -> c_int,
    pub gst_query_add_allocation_meta: unsafe extern "C" fn(*mut c_void, usize, *mut c_void),

    pub gst_app_src_push_buffer: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
    pub gst_app_src_end_of_stream: unsafe extern "C" fn(*mut c_void) -> c_int,

    pub gst_app_sink_simple_callbacks_new: unsafe extern "C" fn() -> *mut c_void,
    pub gst_app_sink_simple_callbacks_set_propose_allocation:
        unsafe extern "C" fn(*mut c_void, ProposeAllocationCb, *mut c_void, *mut c_void),
    pub gst_app_sink_set_simple_callbacks: unsafe extern "C" fn(*mut c_void, *mut c_void),
    pub gst_app_sink_try_pull_sample: unsafe extern "C" fn(*mut c_void, u64) -> *mut c_void,
    pub gst_app_sink_is_eos: unsafe extern "C" fn(*mut c_void) -> c_int,

    pub gst_is_dmabuf_memory: unsafe extern "C" fn(*mut c_void) -> c_int,
    pub gst_dmabuf_memory_get_fd: unsafe extern "C" fn(*mut c_void) -> c_int,

    pub gst_video_meta_api_get_type: unsafe extern "C" fn() -> usize,
    pub gst_buffer_get_video_meta: unsafe extern "C" fn(*mut c_void) -> *mut GstVideoMeta,
    pub gst_video_event_new_upstream_force_key_unit:
        unsafe extern "C" fn(u64, c_int, c_uint) -> *mut c_void,

    pub g_free: unsafe extern "C" fn(*mut c_void),
    pub g_error_free: unsafe extern "C" fn(*mut c_void),
    pub g_value_init: unsafe extern "C" fn(*mut GValue, usize) -> *mut GValue,
    pub g_value_set_uint: unsafe extern "C" fn(*mut GValue, c_uint),
    pub g_value_unset: unsafe extern "C" fn(*mut GValue),
    pub g_object_set_property: unsafe extern "C" fn(*mut c_void, *const c_char, *const GValue),
}

// SAFETY: GStreamer C function pointers and `Library` handles are immutable once loaded via
// `OnceLock` and safe to call across threads according to GStreamer's thread-safety guarantees.
unsafe impl Send for GstApi {}
// SAFETY: Same as `Send` — immutable loaded symbol table.
unsafe impl Sync for GstApi {}

macro_rules! load_sym {
    ($lib:expr, $name:literal, $ty:ty) => {{
        // SAFETY: Symbol name matches the official GStreamer 1.x C ABI and `$ty` matches the C signature.
        let sym: libloading::Symbol<'_, $ty> = unsafe {
            $lib.get($name)
                .map_err(|e| format!("missing symbol {}: {e}", String::from_utf8_lossy($name)))?
        };
        *sym
    }};
}

impl GstApi {
    pub fn get() -> Result<&'static Self, String> {
        static API: OnceLock<Result<GstApi, String>> = OnceLock::new();
        API.get_or_init(Self::load).as_ref().map_err(Clone::clone)
    }

    fn load() -> Result<Self, String> {
        // SAFETY: Loading standard OS-installed GStreamer 1.x shared libraries at runtime.
        let (lib_gst, lib_app, lib_alloc, lib_video, lib_glib, lib_gobject) = unsafe {
            let gst = Library::new("libgstreamer-1.0.so.0")
                .map_err(|e| format!("dlopen libgstreamer-1.0.so.0: {e}"))?;
            let app = Library::new("libgstapp-1.0.so.0")
                .map_err(|e| format!("dlopen libgstapp-1.0.so.0: {e}"))?;
            let alloc = Library::new("libgstallocators-1.0.so.0")
                .map_err(|e| format!("dlopen libgstallocators-1.0.so.0: {e}"))?;
            let video = Library::new("libgstvideo-1.0.so.0")
                .map_err(|e| format!("dlopen libgstvideo-1.0.so.0: {e}"))?;
            let glib = Library::new("libglib-2.0.so.0")
                .map_err(|e| format!("dlopen libglib-2.0.so.0: {e}"))?;
            let gobject = Library::new("libgobject-2.0.so.0")
                .map_err(|e| format!("dlopen libgobject-2.0.so.0: {e}"))?;
            (gst, app, alloc, video, glib, gobject)
        };

        let gst_init_check = load_sym!(
            lib_gst,
            b"gst_init_check\0",
            unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char, *mut *mut c_void) -> c_int
        );
        // SAFETY: One-time idempotent GStreamer library initialization with null args.
        let ok = unsafe { gst_init_check(ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) };
        if ok == 0 {
            return Err("gst_init_check returned FALSE".into());
        }

        let api = Self {
            gst_init_check,
            gst_parse_launch: load_sym!(
                lib_gst,
                b"gst_parse_launch\0",
                unsafe extern "C" fn(*const c_char, *mut *mut c_void) -> *mut c_void
            ),
            gst_bin_get_by_name: load_sym!(
                lib_gst,
                b"gst_bin_get_by_name\0",
                unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void
            ),
            gst_element_set_state: load_sym!(
                lib_gst,
                b"gst_element_set_state\0",
                unsafe extern "C" fn(*mut c_void, c_int) -> c_int
            ),
            gst_element_get_state: load_sym!(
                lib_gst,
                b"gst_element_get_state\0",
                unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_int, u64) -> c_int
            ),
            gst_element_get_bus: load_sym!(
                lib_gst,
                b"gst_element_get_bus\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            ),
            gst_bus_pop_filtered: load_sym!(
                lib_gst,
                b"gst_bus_pop_filtered\0",
                unsafe extern "C" fn(*mut c_void, c_uint) -> *mut c_void
            ),
            gst_message_get_structure: load_sym!(
                lib_gst,
                b"gst_message_get_structure\0",
                unsafe extern "C" fn(*mut c_void) -> *const c_void
            ),
            gst_structure_get_name: load_sym!(
                lib_gst,
                b"gst_structure_get_name\0",
                unsafe extern "C" fn(*const c_void) -> *const c_char
            ),
            gst_message_parse_error: load_sym!(
                lib_gst,
                b"gst_message_parse_error\0",
                unsafe extern "C" fn(*mut c_void, *mut *mut GError, *mut *mut c_char)
            ),
            gst_element_send_event: load_sym!(
                lib_gst,
                b"gst_element_send_event\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int
            ),
            gst_pad_send_event: load_sym!(
                lib_gst,
                b"gst_pad_send_event\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int
            ),
            gst_element_get_static_pad: load_sym!(
                lib_gst,
                b"gst_element_get_static_pad\0",
                unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void
            ),
            gst_pad_add_probe: load_sym!(
                lib_gst,
                b"gst_pad_add_probe\0",
                unsafe extern "C" fn(
                    *mut c_void,
                    c_uint,
                    GstPadProbeCallback,
                    *mut c_void,
                    Option<GDestroyNotify>,
                ) -> c_ulong
            ),
            gst_pad_remove_probe: load_sym!(
                lib_gst,
                b"gst_pad_remove_probe\0",
                unsafe extern "C" fn(*mut c_void, c_ulong)
            ),
            gst_pad_get_peer: load_sym!(
                lib_gst,
                b"gst_pad_get_peer\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            ),
            gst_pad_get_current_caps: load_sym!(
                lib_gst,
                b"gst_pad_get_current_caps\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            ),
            gst_pad_chain: load_sym!(
                lib_gst,
                b"gst_pad_chain\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int
            ),
            gst_object_unref: load_sym!(
                lib_gst,
                b"gst_object_unref\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gst_mini_object_ref: load_sym!(
                lib_gst,
                b"gst_mini_object_ref\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            ),
            gst_mini_object_copy: load_sym!(
                lib_gst,
                b"gst_mini_object_copy\0",
                unsafe extern "C" fn(*const c_void) -> *mut c_void
            ),
            gst_mini_object_unref: load_sym!(
                lib_gst,
                b"gst_mini_object_unref\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gst_buffer_new_allocate: load_sym!(
                lib_gst,
                b"gst_buffer_new_allocate\0",
                unsafe extern "C" fn(*mut c_void, usize, *mut c_void) -> *mut c_void
            ),
            gst_buffer_fill: load_sym!(
                lib_gst,
                b"gst_buffer_fill\0",
                unsafe extern "C" fn(*mut c_void, usize, *const c_void, usize) -> usize
            ),
            gst_buffer_n_memory: load_sym!(
                lib_gst,
                b"gst_buffer_n_memory\0",
                unsafe extern "C" fn(*mut c_void) -> c_uint
            ),
            gst_buffer_peek_memory: load_sym!(
                lib_gst,
                b"gst_buffer_peek_memory\0",
                unsafe extern "C" fn(*mut c_void, c_uint) -> *mut c_void
            ),
            gst_buffer_map: load_sym!(
                lib_gst,
                b"gst_buffer_map\0",
                unsafe extern "C" fn(*mut c_void, *mut GstMapInfo, c_int) -> c_int
            ),
            gst_buffer_unmap: load_sym!(
                lib_gst,
                b"gst_buffer_unmap\0",
                unsafe extern "C" fn(*mut c_void, *mut GstMapInfo)
            ),
            gst_memory_get_sizes: load_sym!(
                lib_gst,
                b"gst_memory_get_sizes\0",
                unsafe extern "C" fn(*mut c_void, *mut usize, *mut usize) -> usize
            ),
            gst_sample_get_buffer: load_sym!(
                lib_gst,
                b"gst_sample_get_buffer\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            ),
            gst_sample_get_caps: load_sym!(
                lib_gst,
                b"gst_sample_get_caps\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            ),
            gst_sample_unref: load_sym!(
                lib_gst,
                b"gst_sample_unref\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            gst_caps_to_string: load_sym!(
                lib_gst,
                b"gst_caps_to_string\0",
                unsafe extern "C" fn(*mut c_void) -> *mut c_char
            ),
            gst_caps_get_size: load_sym!(
                lib_gst,
                b"gst_caps_get_size\0",
                unsafe extern "C" fn(*const c_void) -> c_uint
            ),
            gst_caps_get_structure: load_sym!(
                lib_gst,
                b"gst_caps_get_structure\0",
                unsafe extern "C" fn(*const c_void, c_uint) -> *const c_void
            ),
            gst_structure_get_int: load_sym!(
                lib_gst,
                b"gst_structure_get_int\0",
                unsafe extern "C" fn(*const c_void, *const c_char, *mut c_int) -> c_int
            ),
            gst_query_add_allocation_meta: load_sym!(
                lib_gst,
                b"gst_query_add_allocation_meta\0",
                unsafe extern "C" fn(*mut c_void, usize, *mut c_void)
            ),
            gst_app_src_push_buffer: load_sym!(
                lib_app,
                b"gst_app_src_push_buffer\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int
            ),
            gst_app_src_end_of_stream: load_sym!(
                lib_app,
                b"gst_app_src_end_of_stream\0",
                unsafe extern "C" fn(*mut c_void) -> c_int
            ),
            gst_app_sink_simple_callbacks_new: load_sym!(
                lib_app,
                b"gst_app_sink_simple_callbacks_new\0",
                unsafe extern "C" fn() -> *mut c_void
            ),
            gst_app_sink_simple_callbacks_set_propose_allocation: load_sym!(
                lib_app,
                b"gst_app_sink_simple_callbacks_set_propose_allocation\0",
                unsafe extern "C" fn(*mut c_void, ProposeAllocationCb, *mut c_void, *mut c_void)
            ),
            gst_app_sink_set_simple_callbacks: load_sym!(
                lib_app,
                b"gst_app_sink_set_simple_callbacks\0",
                unsafe extern "C" fn(*mut c_void, *mut c_void)
            ),
            gst_app_sink_try_pull_sample: load_sym!(
                lib_app,
                b"gst_app_sink_try_pull_sample\0",
                unsafe extern "C" fn(*mut c_void, u64) -> *mut c_void
            ),
            gst_app_sink_is_eos: load_sym!(
                lib_app,
                b"gst_app_sink_is_eos\0",
                unsafe extern "C" fn(*mut c_void) -> c_int
            ),
            gst_is_dmabuf_memory: load_sym!(
                lib_alloc,
                b"gst_is_dmabuf_memory\0",
                unsafe extern "C" fn(*mut c_void) -> c_int
            ),
            gst_dmabuf_memory_get_fd: load_sym!(
                lib_alloc,
                b"gst_dmabuf_memory_get_fd\0",
                unsafe extern "C" fn(*mut c_void) -> c_int
            ),
            gst_video_meta_api_get_type: load_sym!(
                lib_video,
                b"gst_video_meta_api_get_type\0",
                unsafe extern "C" fn() -> usize
            ),
            gst_buffer_get_video_meta: load_sym!(
                lib_video,
                b"gst_buffer_get_video_meta\0",
                unsafe extern "C" fn(*mut c_void) -> *mut GstVideoMeta
            ),
            gst_video_event_new_upstream_force_key_unit: load_sym!(
                lib_video,
                b"gst_video_event_new_upstream_force_key_unit\0",
                unsafe extern "C" fn(u64, c_int, c_uint) -> *mut c_void
            ),
            g_free: load_sym!(lib_glib, b"g_free\0", unsafe extern "C" fn(*mut c_void)),
            g_error_free: load_sym!(
                lib_glib,
                b"g_error_free\0",
                unsafe extern "C" fn(*mut c_void)
            ),
            g_value_init: load_sym!(
                lib_gobject,
                b"g_value_init\0",
                unsafe extern "C" fn(*mut GValue, usize) -> *mut GValue
            ),
            g_value_set_uint: load_sym!(
                lib_gobject,
                b"g_value_set_uint\0",
                unsafe extern "C" fn(*mut GValue, c_uint)
            ),
            g_value_unset: load_sym!(
                lib_gobject,
                b"g_value_unset\0",
                unsafe extern "C" fn(*mut GValue)
            ),
            g_object_set_property: load_sym!(
                lib_gobject,
                b"g_object_set_property\0",
                unsafe extern "C" fn(*mut c_void, *const c_char, *const GValue)
            ),
            _lib_gst: lib_gst,
            _lib_app: lib_app,
            _lib_alloc: lib_alloc,
            _lib_video: lib_video,
            _lib_glib: lib_glib,
            _lib_gobject: lib_gobject,
        };
        Ok(api)
    }

    /// Set a `guint` GObject property (e.g. `vah265enc` `bitrate` in kbps) without C variadic calls.
    ///
    /// # Safety
    /// `obj` must be a live `GObject` pointer with a writable `guint` property named `name`.
    pub unsafe fn set_uint_property(
        &self,
        obj: *mut c_void,
        name: &str,
        value: u32,
    ) -> Result<(), String> {
        let c_name = CString::new(name).map_err(|_| "property name contained NUL".to_string())?;
        let mut gv = GValue {
            g_type: 0,
            data: [0; 2],
        };
        // SAFETY: `gv` is zero-initialized as required by `g_value_init`, then unset after use.
        unsafe {
            (self.g_value_init)(&mut gv, G_TYPE_UINT);
            (self.g_value_set_uint)(&mut gv, value as c_uint);
            (self.g_object_set_property)(obj, c_name.as_ptr(), &gv);
            (self.g_value_unset)(&mut gv);
        }
        Ok(())
    }

    pub fn parse_launch(&self, pipeline: &str) -> Result<*mut c_void, String> {
        let c_pipe = CString::new(pipeline).map_err(|_| "pipeline contained NUL".to_string())?;
        let mut gerr: *mut c_void = ptr::null_mut();
        // SAFETY: `c_pipe` is NUL-terminated; `gerr` receives an optional GError pointer which we free if non-null.
        let elem = unsafe { (self.gst_parse_launch)(c_pipe.as_ptr(), &mut gerr) };
        if !gerr.is_null() {
            // SAFETY: Free non-null GError and discard any partial pipeline returned alongside an error.
            unsafe {
                (self.g_error_free)(gerr);
                if !elem.is_null() {
                    (self.gst_object_unref)(elem);
                }
            }
            return Err(format!("gst_parse_launch reported error for: {pipeline}"));
        }
        if elem.is_null() {
            return Err(format!("gst_parse_launch failed for pipeline: {pipeline}"));
        }
        Ok(elem)
    }

    /// # Safety
    /// `bin` must be a live `GstBin`/`GstPipeline` pointer.
    pub unsafe fn bin_get_by_name(
        &self,
        bin: *mut c_void,
        name: &str,
    ) -> Result<*mut c_void, String> {
        let c_name = CString::new(name).map_err(|_| "element name contained NUL".to_string())?;
        // SAFETY: Caller guarantees `bin` is a live GstBin/GstPipeline and `c_name` is NUL-terminated.
        let elem = unsafe { (self.gst_bin_get_by_name)(bin, c_name.as_ptr()) };
        if elem.is_null() {
            return Err(format!("element '{name}' not found in GStreamer pipeline"));
        }
        Ok(elem)
    }

    /// Pop the next queued `GST_MESSAGE_ERROR` or `GST_MESSAGE_EOS` from an owned `GstBus`
    /// in a single filtered call so polling for errors never discards a queued EOS message.
    ///
    /// # Safety
    /// `bus` must be a live `GstBus` pointer.
    pub unsafe fn pop_bus_error_or_eos_from_bus(&self, bus: *mut c_void) -> Option<GstBusEvent> {
        if bus.is_null() {
            return None;
        }
        // SAFETY: Caller guarantees `bus` is a live `GstBus`; `msg`, `gerr`, and `debug` are
        // released with their matching GStreamer/GLib free functions.
        unsafe {
            let msg = (self.gst_bus_pop_filtered)(bus, GST_MESSAGE_ERROR | GST_MESSAGE_EOS);
            if msg.is_null() {
                return None;
            }
            let st = (self.gst_message_get_structure)(msg);
            let is_error = if !st.is_null() {
                let name = (self.gst_structure_get_name)(st);
                !name.is_null() && CStr::from_ptr(name).to_bytes() == b"GstMessageError"
            } else {
                false
            };
            if is_error {
                let mut gerr: *mut GError = ptr::null_mut();
                let mut debug: *mut c_char = ptr::null_mut();
                (self.gst_message_parse_error)(msg, &mut gerr, &mut debug);
                let err_text = if !gerr.is_null() && !(*gerr).message.is_null() {
                    CStr::from_ptr((*gerr).message)
                        .to_string_lossy()
                        .into_owned()
                } else {
                    "unknown GStreamer pipeline error".into()
                };
                let debug_text = if !debug.is_null() {
                    Some(CStr::from_ptr(debug).to_string_lossy().into_owned())
                } else {
                    None
                };
                if !gerr.is_null() {
                    (self.g_error_free)(gerr.cast());
                }
                if !debug.is_null() {
                    (self.g_free)(debug.cast());
                }
                (self.gst_mini_object_unref)(msg);
                let formatted = match debug_text {
                    Some(dbg) if !dbg.is_empty() => format!("{err_text} ({dbg})"),
                    _ => err_text,
                };
                Some(GstBusEvent::Error(formatted))
            } else {
                (self.gst_mini_object_unref)(msg);
                Some(GstBusEvent::Eos)
            }
        }
    }

    /// Pop the next queued `GST_MESSAGE_ERROR` from `pipeline`'s `GstBus`, if any.
    ///
    /// # Safety
    /// `pipeline` must be a live `GstPipeline`/`GstElement` pointer.
    pub unsafe fn pop_bus_error(&self, pipeline: *mut c_void) -> Option<String> {
        if pipeline.is_null() {
            return None;
        }
        // SAFETY: Caller guarantees `pipeline` is a live `GstElement`.
        unsafe {
            let bus = (self.gst_element_get_bus)(pipeline);
            if bus.is_null() {
                return None;
            }
            let err = match self.pop_bus_error_or_eos_from_bus(bus) {
                Some(GstBusEvent::Error(e)) => Some(e),
                Some(GstBusEvent::Eos) | None => None,
            };
            (self.gst_object_unref)(bus);
            err
        }
    }

    /// Read `(width, height)` from a `GstPad`'s currently negotiated caps, if both are positive.
    ///
    /// # Safety
    /// `pad` must be null or a live `GstPad*` pointer.
    pub unsafe fn pad_current_video_size(&self, pad: *mut c_void) -> Option<(u32, u32)> {
        if pad.is_null() {
            return None;
        }
        // SAFETY: Caller guarantees `pad` is a live `GstPad`. `gst_pad_get_current_caps` returns
        // an owned `GstCaps*` (or null) released via `gst_mini_object_unref`.
        unsafe {
            let caps = (self.gst_pad_get_current_caps)(pad);
            if caps.is_null() {
                return None;
            }
            let size = if (self.gst_caps_get_size)(caps) > 0 {
                let st = (self.gst_caps_get_structure)(caps, 0);
                if st.is_null() {
                    None
                } else {
                    let mut w: c_int = 0;
                    let mut h: c_int = 0;
                    let got_w = (self.gst_structure_get_int)(st, c"width".as_ptr(), &mut w) != 0;
                    let got_h = (self.gst_structure_get_int)(st, c"height".as_ptr(), &mut h) != 0;
                    if got_w && got_h && w > 0 && h > 0 {
                        Some((w as u32, h as u32))
                    } else {
                        None
                    }
                }
            } else {
                None
            };
            (self.gst_mini_object_unref)(caps);
            size
        }
    }

    /// # Safety
    /// `caps` must be null or a live `GstCaps*` pointer.
    pub unsafe fn caps_to_string(&self, caps: *mut c_void) -> Option<String> {
        if caps.is_null() {
            return None;
        }
        // SAFETY: Caller guarantees `caps` is a valid GstCaps pointer; the returned string is freed via `g_free`.
        unsafe {
            let ptr = (self.gst_caps_to_string)(caps);
            if ptr.is_null() {
                return None;
            }
            let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
            (self.g_free)(ptr.cast());
            Some(s)
        }
    }
}

/// RAII owner of a `GstSample*` keeping the underlying VA-API DMA-BUF surface pinned until
/// the Vulkan GPU submission reading it completes.
pub struct OwnedGstSample {
    api: &'static GstApi,
    raw: *mut c_void,
}

// SAFETY: `GstSample` is ref-counted and read-only after delivery by `appsink`; releasing it
// via `gst_sample_unref` from any thread is thread-safe in GStreamer.
unsafe impl Send for OwnedGstSample {}
// SAFETY: Shared references only inspect immutable metadata/fd handles.
unsafe impl Sync for OwnedGstSample {}

impl OwnedGstSample {
    /// # Safety
    /// `raw` must be an owned, non-null `GstSample*` returned by `gst_app_sink_try_pull_sample`.
    pub unsafe fn from_owned(api: &'static GstApi, raw: *mut c_void) -> Arc<Self> {
        Arc::new(Self { api, raw })
    }

    pub fn raw(&self) -> *mut c_void {
        self.raw
    }
}

impl Drop for OwnedGstSample {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: Balances ownership from `gst_app_sink_try_pull_sample`, returning the
            // DMA-BUF surface back to VA-API's buffer pool.
            unsafe { (self.api.gst_sample_unref)(self.raw) };
        }
    }
}

/// Callback registered via `gst_app_sink_simple_callbacks_set_propose_allocation` so `vah265dec`
/// negotiates zero-copy `video/x-raw(memory:DMABuf),format=DMA_DRM` with `GstVideoMeta`.
///
/// # Safety
/// Invoked directly by GStreamer with valid `sink` and `query` pointers during pad allocation negotiation.
pub unsafe extern "C" fn propose_video_meta_allocation(
    _sink: *mut c_void,
    query: *mut c_void,
    _user_data: *mut c_void,
) -> c_int {
    if let Ok(api) = GstApi::get()
        && !query.is_null()
    {
        // SAFETY: `query` is a valid GstQuery from GStreamer's allocation query callback.
        unsafe {
            let meta_type = (api.gst_video_meta_api_get_type)();
            (api.gst_query_add_allocation_meta)(query, meta_type, ptr::null_mut());
        }
    }
    1
}

/// Parse `drm-format=(string)NV12:0x0200000010401b04` (or `NV12` -> linear `0`) from caps string.
pub fn parse_drm_format_caps(caps_str: &str) -> (u32, u64) {
    let default_fourcc = u32::from_le_bytes(*b"NV12");
    let Some(idx) = caps_str.find("drm-format=") else {
        return (default_fourcc, 0);
    };
    let rest = &caps_str[idx + "drm-format=".len()..];
    let rest = rest.strip_prefix("(string)").unwrap_or(rest);
    let rest = rest.trim_start_matches('"');
    let token = rest.split([',', '"', ' ', ';']).next().unwrap_or("NV12");
    let (fourcc_str, mod_str) = match token.split_once(':') {
        Some((f, m)) => (f, Some(m)),
        None => (token, None),
    };
    let mut f_bytes = [b' '; 4];
    for (i, b) in fourcc_str.bytes().take(4).enumerate() {
        f_bytes[i] = b;
    }
    let fourcc = u32::from_le_bytes(f_bytes);
    let modifier = mod_str
        .and_then(|m| {
            let hex = m
                .strip_prefix("0x")
                .or_else(|| m.strip_prefix("0X"))
                .unwrap_or(m);
            u64::from_str_radix(hex, 16).ok()
        })
        .unwrap_or(0);
    (fourcc, modifier)
}

/// Wait on Linux kernel implicit DMA-BUF write fences (`DMA_BUF_IOCTL_EXPORT_SYNC_FILE` + `poll`)
/// so Vulkan sampling never races VA-API hardware decode completion.
///
/// Retries `EINTR` against a monotonic deadline and returns `Err` on ioctl/poll failure or timeout.
pub fn wait_dmabuf_read_ready(dmabuf_fd: i32, timeout_ms: i32) -> Result<(), String> {
    #[repr(C)]
    struct DmaBufExportSyncFile {
        flags: u32,
        fd: i32,
    }
    const DMA_BUF_SYNC_READ: u32 = 1 << 0;
    // `_IOWR('b', 2, struct dma_buf_export_sync_file)` == 0xC008_6202 on Linux x86_64/arm64.
    const DMA_BUF_IOCTL_EXPORT_SYNC_FILE: libc::c_ulong = 0xC008_6202;

    let mut req = DmaBufExportSyncFile {
        flags: DMA_BUF_SYNC_READ,
        fd: -1,
    };
    // SAFETY: Standard Linux kernel dma-buf ioctl on a valid live dma-buf fd.
    let rc = unsafe { libc::ioctl(dmabuf_fd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, &mut req) };
    if rc != 0 || req.fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("DMA_BUF_IOCTL_EXPORT_SYNC_FILE failed: {err}"));
    }

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms.max(1) as u64);
    let wait_res = loop {
        let rem_ms = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis()
            .min(i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd: req.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `pollfd` for the exported sync_file fd.
        let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if prc > 0 {
            if (pfd.revents & libc::POLLIN) != 0
                && (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) == 0
            {
                break Ok(());
            }
            break Err(format!("sync_file poll revents={:#x}", pfd.revents));
        } else if prc == 0 {
            break Err(format!("DMA-BUF fence timed out after {timeout_ms}ms"));
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) && std::time::Instant::now() < deadline {
                continue;
            }
            break Err(format!("sync_file poll failed: {err}"));
        }
    };

    // SAFETY: Close our owned exported sync_file descriptor.
    unsafe { libc::close(req.fd) };
    wait_res
}
