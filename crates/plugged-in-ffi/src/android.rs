//! Clean-room Android JNI bridge (`dev.pluggedin.surface.PluggedInNativeBridge`) built directly
//! against the official Android NDK `<jni.h>`, `<android/native_window_jni.h>`, and `<android/log.h>`
//! C ABIs with zero external JNI crates.

use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use plugged_in_core::{
    MAX_TOUCH_FINGERS, TouchFramePoint, TouchGestureEngine, TouchMode, TouchPhase, TouchPoint,
    ViewportDisplayGeometry, ViewportInsets, empty_gesture_event_buf, empty_viewport_event_buf,
};
use plugged_in_media::android::{
    ANativeWindow, AndroidAvcEncoder, AndroidSurfaceDecoderFactory, SendNativeWindow,
};
use plugged_in_media::camera::CameraEncodeConfig;
use plugged_in_media::{DecoderFactory, ReceiverVideoCapability, VideoFrame, now_monotonic_us};
use plugged_in_protocol::{DisplayGeometryData, ScreenDialDirection, ViewerSessionGrant};
use plugged_in_session::camera::AndroidAvcCameraEncoder;
use plugged_in_session::{
    CursorUpdate, FramePresentation, PeerDirectory, PinnedViewerConfig, PinnedViewerTransport,
    ScreenShareHandle, ScreenShareHost, SessionConfig, SessionLinkStatus, SessionStats,
    SessionTransportKind, StaticPeerDirectory, TelemetryHub, audio, camera,
    spawn_pinned_viewer_with_camera,
};

use crate::viewport::{
    VIEWPORT_STATE_FLOAT_LEN, ViewportHandle, decode_touch_mode, decode_touch_phase,
    pack_video_size, pack_viewport_snapshot_floats,
};
use crate::{
    CAMERA_FACING_FRONT, CAMERA_STATE_UNAVAILABLE, CursorSnapshot, MIC_STATE_UNAVAILABLE,
    MobileCameraRuntime, MobileSessionMetaContext, PinnedReadyPayload, ProbeStatsSnapshot,
    QUALITY_PRESET_AUTO, SOUND_STATE_OUTPUT_FAILED, SOUND_STATE_UNAVAILABLE,
    TOUCH_ACTION_POINTER_DOWN, TOUCH_ACTION_POINTER_UP, TOUCH_MODE_TRACKPAD, ViewerSessionBackend,
    android_keycode_to_hid, camera_state_str, derive_mic_state, link_status_str, make_key_event,
    make_mouse_button_event, make_pointer_move_event, make_scroll_continuous_event, mic_state_str,
    quality_preset_code, quality_preset_from_code, quality_preset_str, sound_state_code,
    sound_state_str, validate_camera_nv12_ffi,
};

/// C `JNIEnv` (`const struct JNINativeInterface*` from `<jni.h>`).
/// JNI native methods receive `env: *mut JNIEnv` (`JNIEnv*` in C).
pub type JNIEnv = *const *const c_void;
pub type JObject = *mut c_void;
pub type JClass = JObject;
pub type JString = JObject;
pub type JByteArray = JObject;
pub type JIntArray = JObject;
pub type JFloatArray = JObject;
pub type JInt = i32;
pub type JLong = i64;
pub type JFloat = f32;
pub type JBoolean = u8;

struct VsyncNotify {
    state: Mutex<(bool, bool)>,
    cv: Condvar,
}

impl VsyncNotify {
    fn new() -> Self {
        Self {
            state: Mutex::new((false, false)),
            cv: Condvar::new(),
        }
    }

    fn signal_frame(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.0 = true;
            self.cv.notify_one();
        }
    }

    fn stop(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.1 = true;
            self.cv.notify_all();
        }
    }

    fn wait_pending(&self) -> bool {
        let Ok(mut g) = self.state.lock() else {
            return false;
        };
        while !g.0 && !g.1 {
            match self.cv.wait(g) {
                Ok(next) => g = next,
                Err(_) => return false,
            }
        }
        if g.1 {
            return false;
        }
        g.0 = false;
        true
    }
}

fn vsync_registry() -> &'static Mutex<HashMap<JLong, Arc<VsyncNotify>>> {
    static REG: OnceLock<Mutex<HashMap<JLong, Arc<VsyncNotify>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Verified 0-based vtable slot indices in `struct JNINativeInterface` (`<jni.h>`).
const JNI_IDX_GET_STRING_LENGTH: usize = 164;
const JNI_IDX_GET_STRING_CHARS: usize = 165;
const JNI_IDX_RELEASE_STRING_CHARS: usize = 166;
const JNI_IDX_NEW_STRING_UTF: usize = 167;
const JNI_IDX_GET_STRING_UTF_CHARS: usize = 169;
const JNI_IDX_RELEASE_STRING_UTF_CHARS: usize = 170;
const JNI_IDX_GET_ARRAY_LENGTH: usize = 171;
const JNI_IDX_GET_BYTE_ARRAY_REGION: usize = 200;
const JNI_IDX_GET_INT_ARRAY_REGION: usize = 203;
const JNI_IDX_GET_FLOAT_ARRAY_REGION: usize = 205;
const JNI_IDX_SET_INT_ARRAY_REGION: usize = 211;
const JNI_IDX_SET_FLOAT_ARRAY_REGION: usize = 213;
const JNI_IDX_EXCEPTION_CHECK: usize = 228;
const JNI_IDX_GET_DIRECT_BUFFER_ADDRESS: usize = 230;
const JNI_IDX_GET_DIRECT_BUFFER_CAPACITY: usize = 231;

type GetStringLengthFn = unsafe extern "C" fn(*mut JNIEnv, JString) -> JInt;
type GetStringCharsFn = unsafe extern "C" fn(*mut JNIEnv, JString, *mut u8) -> *const u16;
type ReleaseStringCharsFn = unsafe extern "C" fn(*mut JNIEnv, JString, *const u16);
type NewStringUtfFn = unsafe extern "C" fn(*mut JNIEnv, *const c_char) -> JString;
type GetStringUtfCharsFn = unsafe extern "C" fn(*mut JNIEnv, JString, *mut u8) -> *const c_char;
type ReleaseStringUtfCharsFn = unsafe extern "C" fn(*mut JNIEnv, JString, *const c_char);
type GetArrayLengthFn = unsafe extern "C" fn(*mut JNIEnv, JObject) -> JInt;
type GetByteArrayRegionFn = unsafe extern "C" fn(*mut JNIEnv, JByteArray, JInt, JInt, *mut i8);
type GetIntArrayRegionFn = unsafe extern "C" fn(*mut JNIEnv, JIntArray, JInt, JInt, *mut JInt);
type GetFloatArrayRegionFn =
    unsafe extern "C" fn(*mut JNIEnv, JFloatArray, JInt, JInt, *mut JFloat);
type SetIntArrayRegionFn = unsafe extern "C" fn(*mut JNIEnv, JIntArray, JInt, JInt, *const JInt);
type SetFloatArrayRegionFn =
    unsafe extern "C" fn(*mut JNIEnv, JFloatArray, JInt, JInt, *const JFloat);
type ExceptionCheckFn = unsafe extern "C" fn(*mut JNIEnv) -> JBoolean;
type GetDirectBufferAddressFn = unsafe extern "C" fn(*mut JNIEnv, JObject) -> *mut c_void;
type GetDirectBufferCapacityFn = unsafe extern "C" fn(*mut JNIEnv, JObject) -> JLong;

const ANDROID_LOG_INFO: c_int = 4;
const ANDROID_LOG_WARN: c_int = 5;
const ANDROID_LOG_ERROR: c_int = 6;
const LOG_TAG: &CStr = c"PluggedInFFI";

#[link(name = "android")]
unsafe extern "C" {
    fn ANativeWindow_fromSurface(env: *mut JNIEnv, surface: JObject) -> *mut ANativeWindow;
}

#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

fn log_android(prio: c_int, msg: &str) {
    let sanitized = msg.replace('\0', " ");
    if let Ok(cmsg) = CString::new(sanitized) {
        // SAFETY: `LOG_TAG` and `cmsg` are valid NUL-terminated C strings.
        let _ = unsafe { __android_log_write(prio, LOG_TAG.as_ptr(), cmsg.as_ptr()) };
    }
}

/// Convert a Java `String` (`jstring`) to an owned Rust `String`, returning `None` for null or
/// empty strings.
///
/// # Safety
/// `env` must be a valid JNI thread environment pointer and `jstr` must be null or a valid
/// `jstring` reference in `env`.
unsafe fn jstring_to_option(env: *mut JNIEnv, jstr: JString) -> Option<String> {
    if env.is_null() || jstr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `env` is a valid non-null `JNIEnv*`; `*env` is the
    // `JNINativeInterface` function table.
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return None;
    }
    // SAFETY: Indices 169 and 170 are `GetStringUTFChars` and `ReleaseStringUTFChars` per the
    // stable JNI 1.1+ specification and NDK `<jni.h>`.
    let (get_fn, rel_fn): (GetStringUtfCharsFn, ReleaseStringUtfCharsFn) = unsafe {
        (
            std::mem::transmute::<*const c_void, GetStringUtfCharsFn>(
                *vtable.add(JNI_IDX_GET_STRING_UTF_CHARS),
            ),
            std::mem::transmute::<*const c_void, ReleaseStringUtfCharsFn>(
                *vtable.add(JNI_IDX_RELEASE_STRING_UTF_CHARS),
            ),
        )
    };
    // SAFETY: `jstr` is a valid non-null `jstring` in `env`.
    let chars = unsafe { get_fn(env, jstr, ptr::null_mut()) };
    if chars.is_null() {
        return None;
    }
    // SAFETY: `chars` is a NUL-terminated modified-UTF-8 string owned by the JVM until
    // `ReleaseStringUTFChars`.
    let out = unsafe { CStr::from_ptr(chars) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: Releases the buffer obtained from `GetStringUTFChars` above.
    unsafe { rel_fn(env, jstr, chars) };
    if out.is_empty() { None } else { Some(out) }
}

/// Convert a Java `String` (`jstring`) to a strict UTF-8 Rust `String` via UTF-16
/// (`GetStringChars`) so astral-plane characters (emoji / surrogate pairs) round-trip losslessly
/// and unpaired surrogates are rejected rather than replaced.
///
/// # Safety
/// `env` must be a valid JNI thread environment pointer and `jstr` must be null or a valid
/// `jstring` reference in `env`.
unsafe fn jstring_to_utf8_strict(env: *mut JNIEnv, jstr: JString) -> Option<String> {
    if env.is_null() || jstr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `env` is a valid non-null `JNIEnv*`.
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return None;
    }
    // SAFETY: Indices 164, 165, and 166 are `GetStringLength`, `GetStringChars`, and
    // `ReleaseStringChars` verified against NDK 27.0 `<jni.h>`.
    let (len_fn, get_fn, rel_fn): (GetStringLengthFn, GetStringCharsFn, ReleaseStringCharsFn) = unsafe {
        (
            std::mem::transmute::<*const c_void, GetStringLengthFn>(
                *vtable.add(JNI_IDX_GET_STRING_LENGTH),
            ),
            std::mem::transmute::<*const c_void, GetStringCharsFn>(
                *vtable.add(JNI_IDX_GET_STRING_CHARS),
            ),
            std::mem::transmute::<*const c_void, ReleaseStringCharsFn>(
                *vtable.add(JNI_IDX_RELEASE_STRING_CHARS),
            ),
        )
    };
    // SAFETY: `jstr` is a valid non-null `jstring` in `env`.
    let len = unsafe { len_fn(env, jstr) };
    if len <= 0 {
        return None;
    }
    let len_usize = usize::try_from(len).ok()?;
    // SAFETY: `jstr` is a valid non-null `jstring` in `env`.
    let chars = unsafe { get_fn(env, jstr, ptr::null_mut()) };
    if chars.is_null() {
        return None;
    }
    // SAFETY: `chars` points to `len_usize` UTF-16 code units owned by the JVM until release.
    let utf16 = unsafe { std::slice::from_raw_parts(chars, len_usize) };
    let decoded = String::from_utf16(utf16).ok();
    // SAFETY: Releases the UTF-16 buffer obtained from `GetStringChars` above.
    unsafe { rel_fn(env, jstr, chars) };
    decoded
}

/// Allocate a new Java `String` from a Rust `&str`.
///
/// # Safety
/// `env` must be a valid non-null `JNIEnv*` for the current JVM thread.
unsafe fn rust_str_to_jstring(env: *mut JNIEnv, text: &str) -> JString {
    if env.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: Caller guarantees `env` is a valid non-null `JNIEnv*`.
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return ptr::null_mut();
    }
    let clean = text.replace('\0', "");
    let Ok(cstr) = CString::new(clean) else {
        return ptr::null_mut();
    };
    // SAFETY: Index 167 is `NewStringUTF` per `<jni.h>`.
    let new_str_fn: NewStringUtfFn = unsafe {
        std::mem::transmute::<*const c_void, NewStringUtfFn>(*vtable.add(JNI_IDX_NEW_STRING_UTF))
    };
    // SAFETY: `cstr` is a valid NUL-terminated C string and `env` is a valid `JNIEnv*`.
    unsafe { new_str_fn(env, cstr.as_ptr()) }
}

/// Return the element count of a Java array (`jbyteArray`), or `None` on null/invalid input.
///
/// # Safety
/// `env` must be a valid non-null `JNIEnv*` and `arr` must be null or a valid array reference.
unsafe fn jarray_length(env: *mut JNIEnv, arr: JObject) -> Option<usize> {
    if env.is_null() || arr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `env` is a valid non-null `JNIEnv*`.
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return None;
    }
    // SAFETY: Index 171 is `GetArrayLength` verified against NDK 27.0 `<jni.h>`.
    let len_fn: GetArrayLengthFn = unsafe {
        std::mem::transmute::<*const c_void, GetArrayLengthFn>(
            *vtable.add(JNI_IDX_GET_ARRAY_LENGTH),
        )
    };
    // SAFETY: `arr` is a valid non-null `jarray` reference in `env`.
    let len = unsafe { len_fn(env, arr) };
    usize::try_from(len).ok()
}

/// Return `true` if a JNI exception is currently pending on `env`.
///
/// # Safety
/// `env` must be a valid non-null `JNIEnv*` for the current JVM thread.
unsafe fn jni_exception_check(env: *mut JNIEnv) -> bool {
    if env.is_null() {
        return true;
    }
    // SAFETY: Caller guarantees `env` is a valid non-null `JNIEnv*`.
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return true;
    }
    // SAFETY: Index 228 is `ExceptionCheck` verified against NDK 27.0 `<jni.h>`.
    let exc_fn: ExceptionCheckFn = unsafe {
        std::mem::transmute::<*const c_void, ExceptionCheckFn>(*vtable.add(JNI_IDX_EXCEPTION_CHECK))
    };
    // SAFETY: `env` is a valid non-null `JNIEnv*` for the current JVM thread.
    unsafe { exc_fn(env) != 0 }
}

/// Copy `count` bytes from Java `byte[]` into `dst` using `GetByteArrayRegion`.
///
/// Returns `false` if inputs are invalid or if the JVM reports a pending exception via
/// `ExceptionCheck` immediately after the copy.
///
/// # Safety
/// `env` must be a valid non-null `JNIEnv*`, `arr` must be a valid `jbyteArray` with at least
/// `count` bytes, and `count` must fit in `i32`.
unsafe fn copy_jbyte_array_prefix(
    env: *mut JNIEnv,
    arr: JByteArray,
    count: usize,
    dst: &mut Vec<u8>,
) -> bool {
    let Ok(count_i32) = i32::try_from(count) else {
        return false;
    };
    if env.is_null() || arr.is_null() {
        return false;
    }
    // SAFETY: Caller guarantees `env` is a valid non-null `JNIEnv*`.
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return false;
    }
    // SAFETY: Index 200 is `GetByteArrayRegion` verified against NDK 27.0 `<jni.h>`.
    let region_fn: GetByteArrayRegionFn = unsafe {
        std::mem::transmute::<*const c_void, GetByteArrayRegionFn>(
            *vtable.add(JNI_IDX_GET_BYTE_ARRAY_REGION),
        )
    };
    dst.resize(count, 0);
    // SAFETY: `arr` has length `>= count` and `dst` has exact writable capacity `count`.
    unsafe { region_fn(env, arr, 0, count_i32, dst.as_mut_ptr().cast::<i8>()) };
    // SAFETY: `env` is a valid non-null `JNIEnv*`; abort before any further JNI call if the
    // JVM raised an exception (e.g. `ArrayIndexOutOfBoundsException`).
    !unsafe { jni_exception_check(env) }
}

/// Return `(ptr, capacity)` for a direct `java.nio.ByteBuffer`, or `None` if non-direct/null.
///
/// # Safety
/// `env` must be a valid non-null `JNIEnv*` and `buf` must be null or a valid `ByteBuffer` object.
unsafe fn jdirect_buffer_parts(env: *mut JNIEnv, buf: JObject) -> Option<(*const u8, usize)> {
    if env.is_null() || buf.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `env` is a valid non-null `JNIEnv*`.
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return None;
    }
    // SAFETY: Indices 230 and 231 are `GetDirectBufferAddress` / `GetDirectBufferCapacity`
    // verified against NDK 27.0 `<jni.h>`.
    let (addr_fn, cap_fn): (GetDirectBufferAddressFn, GetDirectBufferCapacityFn) = unsafe {
        (
            std::mem::transmute::<*const c_void, GetDirectBufferAddressFn>(
                *vtable.add(JNI_IDX_GET_DIRECT_BUFFER_ADDRESS),
            ),
            std::mem::transmute::<*const c_void, GetDirectBufferCapacityFn>(
                *vtable.add(JNI_IDX_GET_DIRECT_BUFFER_CAPACITY),
            ),
        )
    };
    // SAFETY: `buf` is a valid non-null `ByteBuffer` reference in `env`.
    let ptr = unsafe { addr_fn(env, buf) };
    // SAFETY: `buf` is a valid non-null `ByteBuffer` reference in `env`.
    let cap = unsafe { cap_fn(env, buf) };
    if ptr.is_null() || cap <= 0 {
        return None;
    }
    let len = usize::try_from(cap).ok()?;
    Some((ptr.cast::<u8>(), len))
}

const MAX_PENDING_VSYNC_FRAMES: usize = 256;

/// Map an Android `Choreographer` `frameTimeNanos` (`CLOCK_MONOTONIC` boot-origin nanoseconds)
/// into the process-origin [`now_monotonic_us`] clock domain.
fn android_monotonic_ns_to_session_us(frame_time_ns: i64) -> u64 {
    let session_now_us = now_monotonic_us();
    if frame_time_ns <= 0 {
        return session_now_us;
    }
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid writable `libc::timespec` and `CLOCK_MONOTONIC` is always
    // available on Android/Linux kernels.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return session_now_us;
    }
    let mono_now_ns = (ts.tv_sec as i128)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as i128);
    let delta_us = (i128::from(frame_time_ns) - mono_now_ns) / 1_000;
    let mapped = i128::from(session_now_us).saturating_add(delta_us);
    if mapped <= 0 {
        0
    } else {
        mapped.min(i128::from(u64::MAX)) as u64
    }
}

struct ProbeState {
    snapshot: ProbeStatsSnapshot,
    first_frame_logged: bool,
    drop_logs: u64,
    gesture: TouchGestureEngine,
    input_ignored_at: Option<std::time::Instant>,
}

impl ProbeState {
    fn snapshot(&self) -> ProbeStatsSnapshot {
        let mut snapshot = self.snapshot.clone();
        snapshot.control_elsewhere = self
            .input_ignored_at
            .is_some_and(|at| at.elapsed() < crate::INPUT_IGNORED_FOR);
        snapshot
    }
}

impl ProbeState {
    fn new(
        listen_port: u16,
        dial_host: Option<String>,
        surface_attached: bool,
        pinned: bool,
    ) -> Self {
        let mut snapshot = ProbeStatsSnapshot {
            listen_port,
            dial_host,
            surface_attached,
            pinned,
            ..ProbeStatsSnapshot::default()
        };
        snapshot.backend = if surface_attached {
            "mediacodec-hevc".to_owned()
        } else {
            "mediacodec-hevc-nosurface".to_owned()
        };
        Self {
            snapshot,
            first_frame_logged: false,
            drop_logs: 0,
            gesture: TouchGestureEngine::default(),
            input_ignored_at: None,
        }
    }
}

struct ProbeHost {
    state: Arc<Mutex<ProbeState>>,
    decoder_factory: Arc<AndroidSurfaceDecoderFactory>,
    pending_vsync_frames: Arc<Mutex<VecDeque<(u32, u64)>>>,
    vsync_notify: Arc<VsyncNotify>,
    cursor_packed: Arc<AtomicU64>,
    video_size_packed: Arc<AtomicU64>,
    display_geometry: Arc<Mutex<Option<DisplayGeometryData>>>,
    connected_us: Arc<AtomicU64>,
    first_frame_us: Arc<AtomicU64>,
}

impl ScreenShareHost for ProbeHost {
    fn on_video_frame(&self, _frame: &VideoFrame, _is_warmup: bool) -> FramePresentation {
        // Android hardware decode renders zero-copy directly to `ANativeWindow` via
        // `DecodedOutput::RenderedToSurface` -> `on_surface_rendered`.
        FramePresentation::default()
    }

    fn on_surface_rendered(&self, frame_id: u32, width: u32, height: u32, _decode_done_us: u64) {
        let render_us = now_monotonic_us();
        let _ =
            self.first_frame_us
                .compare_exchange(0, render_us, Ordering::AcqRel, Ordering::Relaxed);
        if width > 0 && height > 0 {
            self.video_size_packed
                .store(pack_video_size(width, height), Ordering::Release);
        }
        if let Ok(mut pending) = self.pending_vsync_frames.lock() {
            if pending.len() >= MAX_PENDING_VSYNC_FRAMES {
                let _ = pending.pop_front();
            }
            pending.push_back((frame_id, render_us));
        }
        self.vsync_notify.signal_frame();
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.last_frame_id = frame_id;
            st.snapshot.width = width;
            st.snapshot.height = height;
            if !st.first_frame_logged {
                st.first_frame_logged = true;
                log_android(
                    ANDROID_LOG_INFO,
                    &format!(
                        "first hardware frame rendered: frame_id={frame_id} {width}x{height} surface={}",
                        self.decoder_factory.has_window()
                    ),
                );
            }
        }
    }

    fn on_transport_discovered(&self, _kind: SessionTransportKind, label: String) {
        log_android(ANDROID_LOG_INFO, &format!("transport discovered: {label}"));
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.transport = Some(label);
        }
    }

    fn on_peer_connected(&self, peer_addr: SocketAddr) {
        let _ = self.connected_us.compare_exchange(
            0,
            now_monotonic_us(),
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
        log_android(ANDROID_LOG_INFO, &format!("peer connected: {peer_addr}"));
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.peer_addr = Some(peer_addr.to_string());
            st.snapshot.notice = Some(format!("connected to {peer_addr}"));
        }
    }

    fn on_peer_disconnected(&self, listen_addr: SocketAddr) {
        log_android(
            ANDROID_LOG_INFO,
            &format!("peer disconnected (endpoint {listen_addr})"),
        );
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.status = link_status_str(SessionLinkStatus::Waiting);
            st.snapshot.peer_addr = None;
            st.snapshot.fps = 0.0;
            st.snapshot.bitrate_mbps = 0.0;
            st.snapshot.notice = Some(format!("waiting on {listen_addr}"));
        }
    }

    fn on_stats(&self, stats: SessionStats) {
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.status = link_status_str(stats.status);
            st.snapshot.width = stats.width;
            st.snapshot.height = stats.height;
            st.snapshot.fps = stats.fps;
            st.snapshot.bitrate_mbps = stats.bitrate_mbps;
            st.snapshot.decode_ms = stats.decode_ms;
            st.snapshot.frames_rendered = stats.frames_rendered;
            st.snapshot.zero_copy = stats.zero_copy;
            st.snapshot.surface_attached = self.decoder_factory.has_window();
            st.snapshot.backend = if stats.zero_copy {
                "mediacodec-hevc (zero-copy)".to_owned()
            } else if st.snapshot.surface_attached {
                "mediacodec-hevc".to_owned()
            } else {
                "mediacodec-hevc-nosurface".to_owned()
            };
            if let Some(notice) = stats.notice {
                st.snapshot.notice = Some(notice);
            }
        }
    }

    fn on_rtt_ms(&self, rtt_ms: f64) {
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.rtt_ms = rtt_ms;
        }
    }

    fn on_input_ignored(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.input_ignored_at = Some(std::time::Instant::now());
        }
    }

    fn on_notice(&self, message: String) {
        log_android(ANDROID_LOG_INFO, &format!("session notice: {message}"));
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.notice = Some(message);
        }
    }

    fn on_cursor(&self, cursor: CursorUpdate) {
        let snap = CursorSnapshot::from_update(cursor);
        self.cursor_packed
            .store(CursorSnapshot::pack_u64(cursor), Ordering::Release);
        self.vsync_notify.signal_frame();
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.cursor = Some(snap);
        }
    }

    fn on_display_geometry(&self, geom: DisplayGeometryData) {
        if let Ok(mut slot) = self.display_geometry.lock() {
            *slot = Some(geom);
        }
        self.vsync_notify.signal_frame();
    }

    fn on_drop_event(
        &self,
        stage: &'static str,
        _capture_seq: u64,
        frame_id: Option<u32>,
        detail: &str,
    ) {
        if let Ok(mut st) = self.state.lock() {
            st.drop_logs = st.drop_logs.saturating_add(1);
            if st.drop_logs <= 5 || st.drop_logs.is_multiple_of(50) {
                log_android(
                    ANDROID_LOG_WARN,
                    &format!("drop stage={stage} frame_id={frame_id:?}: {detail}"),
                );
            }
        }
    }
}

struct PreparedAndroidPinnedViewer {
    transport: PinnedViewerTransport,
    ready_json: String,
}

struct AndroidCameraSlot {
    runtime: MobileCameraRuntime<AndroidAvcCameraEncoder>,
    scratch_y: Vec<u8>,
    scratch_uv: Vec<u8>,
}

struct AndroidViewerHandle {
    session: Option<ViewerSessionBackend>,
    audio_open_failed: bool,
    mic: Option<Mutex<audio::ViewerMicController>>,
    camera: Option<Mutex<AndroidCameraSlot>>,
    decoder_factory: Arc<AndroidSurfaceDecoderFactory>,
    state: Arc<Mutex<ProbeState>>,
    pending_vsync_frames: Arc<Mutex<VecDeque<(u32, u64)>>>,
    vsync_drain_buf: Mutex<VecDeque<(u32, u64)>>,
    cursor_packed: Arc<AtomicU64>,
    video_size_packed: Arc<AtomicU64>,
    display_geometry: Arc<Mutex<Option<DisplayGeometryData>>>,
    input_seq: AtomicU64,
    connected_us: Arc<AtomicU64>,
    first_frame_us: Arc<AtomicU64>,
    meta_ctx: Option<MobileSessionMetaContext>,
    default_flight_path: Option<PathBuf>,
}

fn parse_dial_addr(raw: &str, default_port: u16) -> Result<SocketAddr, String> {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(format!("invalid dial_host '{raw}'"))
}

/// Bind dual-channel (`VO` + `VI`) Seat v2 mutually-pinned viewer endpoints for the requested
/// dial direction (`0` = `ViewerDialsHost`, `1` = `HostDialsViewer`) and return an opaque prepared
/// handle. Query the `PINNED_READY` JSON via `nativeGetPreparedReadyJson(handle)`.
///
/// # Safety
/// Called by the JVM via JNI for
/// `dev.pluggedin.surface.PluggedInNativeBridge.nativePreparePinnedViewerForDirection`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativePreparePinnedViewerForDirection(
    _env: *mut JNIEnv,
    _clazz: JClass,
    direction_code: JInt,
) -> JLong {
    // Overlap Android `AMediaCodec` / Qualcomm Codec2 HAL warm-up with QUIC setup.
    plugged_in_media::prewarm_platform_decoder_async();
    let direction = if direction_code == 1 {
        ScreenDialDirection::HostDialsViewer
    } else {
        ScreenDialDirection::ViewerDialsHost
    };
    let (transport, advert) = match PinnedViewerTransport::bind_for_direction(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        direction,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            log_android(
                ANDROID_LOG_ERROR,
                &format!("prepare_pinned_viewer bind failed: {e}"),
            );
            return 0;
        }
    };
    let payload = PinnedReadyPayload::viewer_from_advertisement(&advert);
    let Ok(ready_json) = serde_json::to_string(&payload) else {
        return 0;
    };
    log_android(ANDROID_LOG_INFO, &format!("PINNED_READY {ready_json}"));
    let prepared = Box::new(PreparedAndroidPinnedViewer {
        transport,
        ready_json,
    });
    Box::into_raw(prepared) as JLong
}

/// Bind dual-channel (`VO` + `VI`) Seat v2 mutually-pinned viewer endpoints in `ViewerDialsHost`
/// mode and return an opaque prepared handle. Query the `PINNED_READY` JSON via
/// `nativeGetPreparedReadyJson(handle)`.
///
/// # Safety
/// Called by the JVM via JNI for
/// `dev.pluggedin.surface.PluggedInNativeBridge.nativePreparePinnedViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativePreparePinnedViewer(
    env: *mut JNIEnv,
    clazz: JClass,
) -> JLong {
    // SAFETY: Delegates directly to `nativePreparePinnedViewerForDirection` in ViewerDialsHost mode.
    unsafe {
        Java_dev_pluggedin_surface_PluggedInNativeBridge_nativePreparePinnedViewerForDirection(
            env, clazz, 0,
        )
    }
}

/// Return the `PINNED_READY` JSON string for a prepared handle returned by
/// `nativePreparePinnedViewer`.
///
/// # Safety
/// `prepared_handle` must be `0` or a live pointer returned by `nativePreparePinnedViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetPreparedReadyJson(
    env: *mut JNIEnv,
    _clazz: JClass,
    prepared_handle: JLong,
) -> JString {
    if prepared_handle == 0 {
        // SAFETY: `env` is a valid JNI environment pointer supplied by the JVM.
        return unsafe { rust_str_to_jstring(env, "") };
    }
    // SAFETY: Caller guarantees `prepared_handle` is a live `PreparedAndroidPinnedViewer`.
    let prepared = unsafe { &*(prepared_handle as *const PreparedAndroidPinnedViewer) };
    // SAFETY: `env` is a valid JNI environment pointer supplied by the JVM.
    unsafe { rust_str_to_jstring(env, &prepared.ready_json) }
}

/// Cancel and free a prepared pinned viewer handle without starting a session.
///
/// # Safety
/// `prepared_handle` must be `0` or a live pointer returned by `nativePreparePinnedViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeCancelPreparedPinnedViewer(
    _env: *mut JNIEnv,
    _clazz: JClass,
    prepared_handle: JLong,
) {
    if prepared_handle == 0 {
        return;
    }
    // SAFETY: Reclaims `Box<PreparedAndroidPinnedViewer>` exactly once.
    unsafe {
        drop(Box::from_raw(
            prepared_handle as *mut PreparedAndroidPinnedViewer,
        ))
    };
}

/// Consume `prepared_handle`, parse `grant_json` (`ViewerSessionGrant`), and spawn a Seat v2
/// dual-channel mutually-pinned viewer (`spawn_pinned_viewer`) with zero-copy `AMediaCodec` ->
/// `ANativeWindow` hardware decode.
///
/// # Safety
/// Called by the JVM via JNI for
/// `dev.pluggedin.surface.PluggedInNativeBridge.nativeStartPinnedViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeStartPinnedViewer(
    env: *mut JNIEnv,
    _clazz: JClass,
    prepared_handle: JLong,
    surface: JObject,
    grant_json: JString,
    trace_path: JString,
    flight_path: JString,
) -> JLong {
    if prepared_handle == 0 {
        return 0;
    }
    // SAFETY: Caller transfers ownership of `PreparedAndroidPinnedViewer` to this call.
    let prepared = unsafe { Box::from_raw(prepared_handle as *mut PreparedAndroidPinnedViewer) };

    // SAFETY: `env` and JNI string arguments are supplied by the JVM on this thread.
    let Some(grant_str) = (unsafe { jstring_to_option(env, grant_json) }) else {
        log_android(ANDROID_LOG_ERROR, "start_pinned_viewer: empty grant_json");
        return 0;
    };
    // SAFETY: `env` and `trace_path` are supplied by the JVM on this thread.
    let trace_str = unsafe { jstring_to_option(env, trace_path) };
    // SAFETY: `env` and `flight_path` are supplied by the JVM on this thread.
    let flight_str = unsafe { jstring_to_option(env, flight_path) };

    let grant = match serde_json::from_str::<ViewerSessionGrant>(&grant_str) {
        Ok(g) => g,
        Err(e) => {
            log_android(
                ANDROID_LOG_ERROR,
                &format!("start_pinned_viewer: invalid grant JSON: {e}"),
            );
            return 0;
        }
    };

    let meta_ctx = MobileSessionMetaContext::from_grant("android", &grant);
    let dial_hint = grant.control_candidates.first().map(|c| c.addr.to_string());
    let listen_port = prepared
        .transport
        .peers()
        .0
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(0);

    let window = if !env.is_null() && !surface.is_null() {
        // SAFETY: `ANativeWindow_fromSurface` acquires a reference on the returned
        // `ANativeWindow*`, which `SendNativeWindow::from_retained_raw` adopts and releases on drop.
        let raw_win = unsafe { ANativeWindow_fromSurface(env, surface) };
        // SAFETY: `raw_win` is either null or newly acquired by `ANativeWindow_fromSurface`.
        unsafe { SendNativeWindow::from_retained_raw(raw_win) }
    } else {
        None
    };

    let surface_attached = window.is_some();
    let decoder_factory = Arc::new(AndroidSurfaceDecoderFactory::new(window));
    let state = Arc::new(Mutex::new(ProbeState::new(
        listen_port,
        dial_hint,
        surface_attached,
        true,
    )));

    let mut cfg = match PinnedViewerConfig::from_grant(&grant, prepared.transport) {
        Ok(c) => c,
        Err(e) => {
            log_android(
                ANDROID_LOG_ERROR,
                &format!("start_pinned_viewer: PinnedViewerConfig::from_grant failed: {e}"),
            );
            return 0;
        }
    };

    let telemetry = match trace_str {
        Some(ref tp) => match TelemetryHub::with_trace_out(&PathBuf::from(tp)) {
            Ok(hub) => Arc::new(hub),
            Err(e) => {
                log_android(ANDROID_LOG_WARN, &format!("trace open failed: {e}"));
                Arc::new(TelemetryHub::in_memory())
            }
        },
        None => Arc::new(TelemetryHub::in_memory()),
    };

    cfg = cfg
        .with_decoder_factory(Arc::clone(&decoder_factory) as Arc<dyn DecoderFactory>)
        .with_telemetry(Arc::clone(&telemetry));

    let pending_vsync_frames = Arc::new(Mutex::new(VecDeque::with_capacity(32)));
    let vsync_notify = Arc::new(VsyncNotify::new());
    let cursor_packed = Arc::new(AtomicU64::new(0));
    let video_size_packed = Arc::new(AtomicU64::new(0));
    let display_geometry = Arc::new(Mutex::new(None));
    let connected_us = Arc::new(AtomicU64::new(0));
    let first_frame_us = Arc::new(AtomicU64::new(0));
    let probe_host = Arc::new(ProbeHost {
        state: Arc::clone(&state),
        decoder_factory: Arc::clone(&decoder_factory),
        pending_vsync_frames: Arc::clone(&pending_vsync_frames),
        vsync_notify: Arc::clone(&vsync_notify),
        cursor_packed: Arc::clone(&cursor_packed),
        video_size_packed: Arc::clone(&video_size_packed),
        display_geometry: Arc::clone(&display_geometry),
        connected_us: Arc::clone(&connected_us),
        first_frame_us: Arc::clone(&first_frame_us),
    });

    plugged_in_media::prewarm_platform_decoder_async();

    log_android(
        ANDROID_LOG_INFO,
        &format!(
            "starting Seat v2 pinned Android viewer: sid={} surface={} trace={:?}",
            grant.session_id, surface_attached, trace_str
        ),
    );

    let track = audio::desktop_track(&grant.session_binding_token);
    let (playback, audio_open_failed) =
        match audio::desktop_playback(track).map(audio::AudioPlayback::wait_for_user) {
            Ok(pb) => (Some(pb), false),
            Err(err) => {
                log_android(
                    ANDROID_LOG_WARN,
                    &format!("audio playback unavailable, continuing video-only: {err}"),
                );
                if let Ok(mut st) = state.lock() {
                    st.snapshot.notice = Some(format!("audio playback unavailable: {err}"));
                }
                (None, true)
            }
        };

    // Derive uplink mic track using the same session generation as the host while choosing
    // `preferred_mic_codec()` (verified 5 ms Opus or automatic PCM S16LE fallback).
    let base_mic_track = audio::desktop_mic_track_for_binding(&grant.session_binding_token);
    let mic_track = plugged_in_media::audio::MicTrack {
        codec: audio::preferred_mic_codec(),
        generation: base_mic_track.generation,
    };
    let (mic_source, mic_grant) = audio::MicSource::pending(mic_track);
    let (mic, mic_grant_opt) = match audio::desktop_mic_capture(mic_source, mic_track) {
        Ok(ctrl) => (Some(Mutex::new(ctrl)), Some(mic_grant)),
        Err(err) => {
            log_android(ANDROID_LOG_WARN, &format!("mic uplink unavailable: {err}"));
            (None, None)
        }
    };

    // Uplink camera starts dormant with no `AMediaCodec` encoder allocated until active.
    let camera_track = camera::desktop_camera_track_for_binding(&grant.session_binding_token);
    let (camera_source, camera_grant) = camera::CameraSource::pending(camera_track);
    let camera_rt = MobileCameraRuntime::new(
        camera_source,
        Box::new(|width, height, fps, bitrate_kbps| {
            AndroidAvcEncoder::new(CameraEncodeConfig {
                width,
                height,
                fps,
                bitrate_kbps,
            })
            .map(AndroidAvcCameraEncoder)
            .map_err(|e| e.to_string())
        }),
    );

    let pinned_handle = spawn_pinned_viewer_with_camera(
        cfg,
        probe_host,
        playback,
        mic_grant_opt,
        Some(camera_grant),
    );

    let handle = Box::new(AndroidViewerHandle {
        session: Some(ViewerSessionBackend::Pinned {
            handle: pinned_handle,
            telemetry,
        }),
        audio_open_failed,
        mic,
        camera: Some(Mutex::new(AndroidCameraSlot {
            runtime: camera_rt,
            scratch_y: Vec::new(),
            scratch_uv: Vec::new(),
        })),
        decoder_factory,
        state,
        pending_vsync_frames,
        vsync_drain_buf: Mutex::new(VecDeque::with_capacity(32)),
        cursor_packed,
        video_size_packed,
        display_geometry,
        input_seq: AtomicU64::new(0),
        connected_us,
        first_frame_us,
        meta_ctx: Some(meta_ctx),
        default_flight_path: flight_str.map(PathBuf::from),
    });

    let raw_id = Box::into_raw(handle) as JLong;
    if let Ok(mut reg) = vsync_registry().lock() {
        reg.insert(raw_id, vsync_notify);
    }
    raw_id
}

/// Start a legacy unpinned `plugged-in-session` Android viewer with hardware `AMediaCodec`
/// decoding onto the supplied Android `Surface` (`ANativeWindow`).
///
/// # Safety
/// Called by the JVM via JNI for `dev.pluggedin.surface.PluggedInNativeBridge.nativeStartViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeStartViewer(
    env: *mut JNIEnv,
    _clazz: JClass,
    surface: JObject,
    listen_port: JInt,
    dial_host: JString,
    trace_path: JString,
    flight_path: JString,
) -> JLong {
    let port: u16 = if (1..=65534).contains(&listen_port) {
        listen_port as u16
    } else {
        24940
    };

    // SAFETY: `env` and JNI string arguments are supplied by the JVM on this thread.
    let dial_str = unsafe { jstring_to_option(env, dial_host) };
    // SAFETY: `env` and `trace_path` are supplied by the JVM on this thread.
    let trace_str = unsafe { jstring_to_option(env, trace_path) };
    // SAFETY: `env` and `flight_path` are supplied by the JVM on this thread.
    let flight_str = unsafe { jstring_to_option(env, flight_path) };

    let window = if !env.is_null() && !surface.is_null() {
        // SAFETY: `ANativeWindow_fromSurface` acquires a reference on the returned
        // `ANativeWindow*`, which `SendNativeWindow::from_retained_raw` adopts and releases on drop.
        let raw_win = unsafe { ANativeWindow_fromSurface(env, surface) };
        // SAFETY: `raw_win` is either null or newly acquired by `ANativeWindow_fromSurface`.
        unsafe { SendNativeWindow::from_retained_raw(raw_win) }
    } else {
        None
    };

    let surface_attached = window.is_some();
    let decoder_factory = Arc::new(AndroidSurfaceDecoderFactory::new(window));
    let state = Arc::new(Mutex::new(ProbeState::new(
        port,
        dial_str.clone(),
        surface_attached,
        false,
    )));

    let listen_addr = SocketAddr::from(([0, 0, 0, 0], port));
    let mut cfg = SessionConfig::new(listen_addr)
        .with_decoder_factory(Arc::clone(&decoder_factory) as Arc<dyn DecoderFactory>)
        .with_peer_directory(Arc::new(StaticPeerDirectory::default()) as Arc<dyn PeerDirectory>)
        .with_receiver_video_capability(ReceiverVideoCapability::hevc_1080p60());
    cfg.use_noop_injector = true;

    if let Some(ref dial) = dial_str {
        match parse_dial_addr(dial, port) {
            Ok(addr) => {
                cfg = cfg.with_viewer_dial_target(addr);
            }
            Err(err) => {
                log_android(ANDROID_LOG_ERROR, &err);
                if let Ok(mut st) = state.lock() {
                    st.snapshot.notice = Some(err);
                }
            }
        }
    }

    if let Some(ref tp) = trace_str {
        cfg = cfg.with_trace_out(PathBuf::from(tp));
    }

    let pending_vsync_frames = Arc::new(Mutex::new(VecDeque::with_capacity(32)));
    let vsync_notify = Arc::new(VsyncNotify::new());
    let cursor_packed = Arc::new(AtomicU64::new(0));
    let video_size_packed = Arc::new(AtomicU64::new(0));
    let display_geometry = Arc::new(Mutex::new(None));
    let connected_us = Arc::new(AtomicU64::new(0));
    let first_frame_us = Arc::new(AtomicU64::new(0));
    let probe_host = Arc::new(ProbeHost {
        state: Arc::clone(&state),
        decoder_factory: Arc::clone(&decoder_factory),
        pending_vsync_frames: Arc::clone(&pending_vsync_frames),
        vsync_notify: Arc::clone(&vsync_notify),
        cursor_packed: Arc::clone(&cursor_packed),
        video_size_packed: Arc::clone(&video_size_packed),
        display_geometry: Arc::clone(&display_geometry),
        connected_us: Arc::clone(&connected_us),
        first_frame_us: Arc::clone(&first_frame_us),
    });

    plugged_in_media::prewarm_platform_decoder_async();

    log_android(
        ANDROID_LOG_INFO,
        &format!(
            "starting Android viewer: listen={listen_addr} dial={:?} surface={} trace={:?}",
            cfg.viewer_dial_target, surface_attached, trace_str
        ),
    );

    let session = ScreenShareHandle::spawn(cfg, probe_host);

    let handle = Box::new(AndroidViewerHandle {
        session: Some(ViewerSessionBackend::Legacy(session)),
        audio_open_failed: false,
        mic: None,
        camera: None,
        decoder_factory,
        state,
        pending_vsync_frames,
        vsync_drain_buf: Mutex::new(VecDeque::with_capacity(32)),
        cursor_packed,
        video_size_packed,
        display_geometry,
        input_seq: AtomicU64::new(0),
        connected_us,
        first_frame_us,
        meta_ctx: None,
        default_flight_path: flight_str.map(PathBuf::from),
    });

    let raw_id = Box::into_raw(handle) as JLong;
    if let Ok(mut reg) = vsync_registry().lock() {
        reg.insert(raw_id, vsync_notify);
    }
    raw_id
}

/// Swap or clear the active Android `Surface` (`ANativeWindow`) attached to the hardware decoder.
///
/// # Safety
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer` or
/// `nativeStartPinnedViewer` not yet freed by `nativeStopViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeUpdateSurface(
    env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    surface: JObject,
) {
    if handle == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };

    let window = if !env.is_null() && !surface.is_null() {
        // SAFETY: `ANativeWindow_fromSurface` returns a newly acquired `ANativeWindow*`.
        let raw_win = unsafe { ANativeWindow_fromSurface(env, surface) };
        // SAFETY: Adopts ownership of the reference returned by `ANativeWindow_fromSurface`.
        unsafe { SendNativeWindow::from_retained_raw(raw_win) }
    } else {
        None
    };

    let attached = window.is_some();
    viewer.decoder_factory.set_window(window);
    if let Ok(mut st) = viewer.state.lock() {
        st.snapshot.surface_attached = attached;
        if !st.snapshot.zero_copy {
            st.snapshot.backend = if attached {
                "mediacodec-hevc".to_owned()
            } else {
                "mediacodec-hevc-nosurface".to_owned()
            };
        }
    }
    log_android(
        ANDROID_LOG_INFO,
        &format!("updated ANativeWindow surface: attached={attached}"),
    );
}

/// Report an asynchronous Android `Choreographer` Vsync presentation timestamp (`frameTimeNanos`
/// from Android `CLOCK_MONOTONIC`) for all surface-rendered frames awaiting vsync confirmation.
///
/// # Safety
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer` /
/// `nativeStartPinnedViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeNotifyVsync(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    last_frame_id: JInt,
    frame_time_ns: JLong,
) {
    if handle == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(ref session) = viewer.session else {
        return;
    };

    let Ok(mut drained) = viewer.vsync_drain_buf.lock() else {
        return;
    };
    drained.clear();
    if let Ok(mut q) = viewer.pending_vsync_frames.lock() {
        std::mem::swap(&mut *q, &mut *drained);
    }

    if drained.is_empty() && last_frame_id <= 0 {
        return;
    }

    let vsync_us = android_monotonic_ns_to_session_us(frame_time_ns);
    if drained.is_empty() {
        session.frame_presented(last_frame_id as u32, vsync_us);
        return;
    }

    for (fid, render_us) in drained.drain(..) {
        // Clamp only if `frameTimeNanos` slightly precedes `render_us` due to vsync phase.
        let present_ts_us = vsync_us.max(render_us);
        session.frame_presented(fid, present_ts_us);
    }
}

/// Translate an Android unbuffered touch event through [`TouchGestureEngine`] into zero-alloc
/// 32-byte [`InputEvent`]s (`MouseAbs`, `MouseButton`, `ScrollContinuous`) and forward them over
/// the `InteractiveVoice` control channel.
///
/// `action` packs `action_masked | ((pointer_id & 0xFFFF) << 8)` (backwards-compatible with
/// single-pointer callers passing raw `MotionEvent.getActionMasked()` with pointer_id 0).
///
/// # Safety
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer` /
/// `nativeStartPinnedViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSendTouch(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    action: JInt,
    norm_x: JFloat,
    norm_y: JFloat,
    ts_us: JLong,
) {
    if handle == 0 {
        return;
    }
    let action_masked = action & 0xFF;
    let pointer_id = ((action >> 8) & 0xFFFF) as u32;
    let phase = match action_masked {
        crate::TOUCH_ACTION_DOWN | TOUCH_ACTION_POINTER_DOWN => TouchPhase::Down,
        crate::TOUCH_ACTION_MOVE => TouchPhase::Move,
        crate::TOUCH_ACTION_UP | TOUCH_ACTION_POINTER_UP => TouchPhase::Up,
        crate::TOUCH_ACTION_CANCEL => TouchPhase::Cancel,
        _ => return,
    };

    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(ref session) = viewer.session else {
        return;
    };
    let gesture_ts_us = if ts_us > 0 {
        ts_us as u64
    } else {
        now_monotonic_us()
    };

    let mut events = empty_gesture_event_buf();
    let count = viewer
        .state
        .lock()
        .ok()
        .map(|mut st| {
            st.gesture.process_touch(
                TouchPoint::new(pointer_id, norm_x, norm_y),
                phase,
                gesture_ts_us,
                &mut events,
            )
        })
        .unwrap_or(0);

    let forward_ts_us = now_monotonic_us();
    for ev in &events[..count] {
        session.forward_input(crate::stamp_event_seq_and_time(
            &viewer.input_seq,
            *ev,
            forward_ts_us,
        ));
    }
}

/// Switch Android touch gesture mode (`0 = Direct`, `1 = Trackpad`).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSetTouchMode(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    mode: JInt,
) {
    if handle == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let target = if mode == TOUCH_MODE_TRACKPAD {
        TouchMode::Trackpad
    } else {
        TouchMode::Direct
    };
    let forward_ts_us = now_monotonic_us();
    let mut cancel_events = empty_gesture_event_buf();
    let cancel_count = viewer
        .state
        .lock()
        .ok()
        .map(|mut st| {
            let n = st.gesture.cancel_all(forward_ts_us, &mut cancel_events);
            st.gesture.set_mode(target);
            n
        })
        .unwrap_or(0);
    if let Some(ref session) = viewer.session {
        for ev in &cancel_events[..cancel_count] {
            session.forward_input(crate::stamp_event_seq_and_time(
                &viewer.input_seq,
                *ev,
                forward_ts_us,
            ));
        }
    }
}

/// Forward a direct normalized pointer move (mouse or stylus hover).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSendPointerMove(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    norm_x: JFloat,
    norm_y: JFloat,
    _ts_us: JLong,
) {
    if handle == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(ref session) = viewer.session else {
        return;
    };
    session.forward_input(make_pointer_move_event(
        &viewer.input_seq,
        norm_x,
        norm_y,
        now_monotonic_us(),
    ));
}

/// Forward a mouse/stylus button press or release (`0=left`, `1=right`, `2=middle`).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSendMouseButton(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    button: JInt,
    pressed: JBoolean,
    _ts_us: JLong,
) {
    if handle == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(ref session) = viewer.session else {
        return;
    };
    session.forward_input(make_mouse_button_event(
        &viewer.input_seq,
        button.clamp(0, 15) as u16,
        pressed != 0,
        now_monotonic_us(),
    ));
}

/// Forward a continuous pixel-precision scroll event (mouse wheel / trackpad scroll).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSendScroll(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    dx_px: JFloat,
    dy_px: JFloat,
    phase: JInt,
    _ts_us: JLong,
) {
    if handle == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(ref session) = viewer.session else {
        return;
    };
    session.forward_input(make_scroll_continuous_event(
        &viewer.input_seq,
        dx_px,
        dy_px,
        phase,
        now_monotonic_us(),
    ));
}

/// Forward a hardware keyboard `KeyEvent` (`androidKeyCode` -> USB HID Usage Page `0x07`).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSendKey(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    android_keycode: JInt,
    pressed: JBoolean,
    _ts_us: JLong,
) -> JBoolean {
    if handle == 0 {
        return 0;
    }
    let Some(hid) = android_keycode_to_hid(android_keycode) else {
        return 0;
    };
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(ref session) = viewer.session else {
        return 0;
    };
    session.forward_input(make_key_event(
        &viewer.input_seq,
        hid,
        pressed != 0,
        now_monotonic_us(),
    ));
    1
}

/// Forward a direct USB HID Usage Page `0x07` key press or release event.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSendKeyHid(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    hid_usage: JInt,
    pressed: JBoolean,
    _ts_us: JLong,
) {
    if handle == 0 || hid_usage <= 0 || hid_usage > i32::from(u16::MAX) {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(ref session) = viewer.session else {
        return;
    };
    session.forward_input(make_key_event(
        &viewer.input_seq,
        hid_usage as u16,
        pressed != 0,
        now_monotonic_us(),
    ));
}

/// Return `true` when the active pinned session supports reliable UTF-8 text commits.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_supportsTextCommit(
    _env: *mut JNIEnv,
    _cls: JClass,
    handle: JLong,
) -> JBoolean {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let Some(ViewerSessionBackend::Pinned { handle, .. }) = (unsafe { viewer_session(handle) })
    else {
        return 0;
    };
    JBoolean::from(handle.supports_text_commit())
}

/// Queue a reliable UTF-8 text commit over the active pinned session's control channel.
/// Uses UTF-16 (`GetStringChars`) to preserve astral-plane Unicode losslessly.
///
/// # Safety
/// `env` must be valid, `handle` must be `0` or a live handle, and `text` must be null or a
/// valid `jstring`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_sendTextCommit(
    env: *mut JNIEnv,
    _cls: JClass,
    handle: JLong,
    text: JString,
) -> JBoolean {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let Some(ViewerSessionBackend::Pinned { handle, .. }) = (unsafe { viewer_session(handle) })
    else {
        return 0;
    };
    // SAFETY: `env` and `text` are valid JNI arguments on this thread.
    let Some(utf8) = (unsafe { jstring_to_utf8_strict(env, text) }) else {
        return 0;
    };
    JBoolean::from(handle.send_text_commit(&utf8))
}

/// Cancel any queued, not-yet-sent UTF-8 text commits on the active pinned session.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_cancelTextCommits(
    _env: *mut JNIEnv,
    _cls: JClass,
    handle: JLong,
) {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    if let Some(ViewerSessionBackend::Pinned { handle, .. }) = unsafe { viewer_session(handle) } {
        handle.cancel_pending_text_commits();
    }
}

/// Read the latest explicit display geometry into `out_geom` (`int[7]`):
/// `[display_id, generation, logical_w, logical_h, scale_milli, encoded_w, encoded_h]`.
///
/// # Safety
/// `env` must be valid, `handle` must be `0` or a live handle, and `out_geom` must be null or a
/// valid `jintArray`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_getDisplayGeometry(
    env: *mut JNIEnv,
    _cls: JClass,
    handle: JLong,
    out_geom: JIntArray,
) -> JBoolean {
    if handle == 0 || env.is_null() || out_geom.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(g) = viewer.display_geometry.lock().ok().and_then(|slot| *slot) else {
        return 0;
    };
    // SAFETY: Valid JNI env and array checked for null; vtable indices verified against NDK 27.0.
    unsafe {
        let vtable = *env;
        if vtable.is_null() {
            return 0;
        }
        let get_len: GetArrayLengthFn = std::mem::transmute(*vtable.add(JNI_IDX_GET_ARRAY_LENGTH));
        if get_len(env, out_geom) < 7 {
            return 0;
        }
        let packed: [JInt; 7] = [
            g.display_id as i32,
            g.generation as i32,
            i32::from(g.logical_w),
            i32::from(g.logical_h),
            i32::from(g.scale_milli),
            i32::from(g.encoded_w),
            i32::from(g.encoded_h),
        ];
        let set_region: SetIntArrayRegionFn =
            std::mem::transmute(*vtable.add(JNI_IDX_SET_INT_ARRAY_REGION));
        set_region(env, out_geom, 0, 7, packed.as_ptr());
        JBoolean::from(!jni_exception_check(env))
    }
}

/// Send an ungated 3x redundant `ReleaseAll` burst to clear any held remote keys/buttons.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeReleaseAll(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) {
    if handle == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    if let Some(ref session) = viewer.session {
        session.release_all_now();
    }
}

/// Request an immediate recovery IDR keyframe from the remote host.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeForceKeyframe(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) {
    if handle == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    if let Some(ref session) = viewer.session {
        session.force_keyframe();
    }
}

/// Lock-free 64-bit packed separated `PICR` cursor snapshot for 120 Hz `PluggedInCursorOverlayView`
/// updates.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetPackedCursor(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JLong {
    if handle == 0 {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    viewer.cursor_packed.load(Ordering::Acquire) as JLong
}

/// Freeze and dump the always-on ~1 MiB `rtrb` flight-recorder ring to `path`.
///
/// # Safety
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer` /
/// `nativeStartPinnedViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeDumpFlightRecorder(
    env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    path: JString,
    reason: JString,
) {
    if handle == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(ref session) = viewer.session else {
        return;
    };
    // SAFETY: `env` and JNI string args are valid on this thread.
    let path_opt = unsafe { jstring_to_option(env, path) }
        .map(PathBuf::from)
        .or_else(|| viewer.default_flight_path.clone());
    // SAFETY: `env` and `reason` are valid on this thread.
    let reason_str =
        unsafe { jstring_to_option(env, reason) }.unwrap_or_else(|| "android_probe".to_owned());

    if let Some(out_path) = path_opt {
        log_android(
            ANDROID_LOG_INFO,
            &format!(
                "dumping flight recorder to {} (reason={reason_str})",
                out_path.display()
            ),
        );
        session.dump_flight_recorder(out_path, reason_str);
    }
}

/// Return the latest live viewer stats snapshot serialized as a JSON string.
///
/// # Safety
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer` /
/// `nativeStartPinnedViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetStatsJson(
    env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JString {
    if handle == 0 {
        // SAFETY: `env` is a valid JNI environment pointer supplied by the JVM.
        return unsafe { rust_str_to_jstring(env, "{\"status\":\"stopped\"}") };
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let json = viewer
        .state
        .lock()
        .ok()
        .map(|st| st.snapshot())
        .and_then(|mut snap| {
            if let Some(sound) = viewer
                .session
                .as_ref()
                .and_then(ViewerSessionBackend::sound_state)
            {
                snap.sound_state = sound_state_str(sound);
                snap.sound_state_code = sound_state_code(sound);
            } else if viewer.audio_open_failed {
                snap.sound_state = "output_failed";
                snap.sound_state_code = SOUND_STATE_OUTPUT_FAILED;
            }
            if let Some(preset) = viewer
                .session
                .as_ref()
                .and_then(ViewerSessionBackend::quality_preset)
            {
                snap.quality_preset = quality_preset_str(preset);
                snap.quality_preset_code = quality_preset_code(preset);
            }
            let mic_code = android_mic_state_code(viewer);
            snap.mic_state = mic_state_str(mic_code);
            snap.mic_state_code = mic_code;
            let (cam_code, cam_facing) = android_camera_state_and_facing(viewer);
            snap.camera_state = camera_state_str(cam_code);
            snap.camera_state_code = cam_code;
            snap.camera_facing = cam_facing;
            crate::wan_hud::global().decorate(&mut snap, viewer.session.as_ref());
            serde_json::to_string(&snap).ok()
        })
        .unwrap_or_else(|| "{\"status\":\"error\"}".to_owned());

    // SAFETY: `env` is a valid JNI environment pointer supplied by the JVM.
    unsafe { rust_str_to_jstring(env, &json) }
}

/// Borrow the session backend of a live handle (`None` for `0` / stopped handles).
///
/// # Safety
/// `handle` must be `0` or a live `AndroidViewerHandle` pointer for the returned lifetime.
unsafe fn viewer_session<'a>(handle: JLong) -> Option<&'a ViewerSessionBackend> {
    if handle == 0 {
        return None;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    viewer.session.as_ref()
}

/// Return the viewer's current sound state code (`SOUND_STATE_*`).
/// Null handles or legacy sessions return `SOUND_STATE_UNAVAILABLE`.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetSoundState(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JInt {
    if handle == 0 {
        return JInt::from(SOUND_STATE_UNAVAILABLE);
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    if let Some(state) = viewer
        .session
        .as_ref()
        .and_then(ViewerSessionBackend::sound_state)
    {
        return JInt::from(sound_state_code(state));
    }
    if viewer.audio_open_failed {
        return JInt::from(SOUND_STATE_OUTPUT_FAILED);
    }
    JInt::from(SOUND_STATE_UNAVAILABLE)
}

/// Mute (`muted != 0`) or unmute (`muted == 0`) local viewer audio playback.
/// Returns `1` when forwarded to a live pinned session, `0` otherwise.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSetAudioMuted(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    muted: JBoolean,
) -> JBoolean {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let Some(session @ ViewerSessionBackend::Pinned { .. }) = (unsafe { viewer_session(handle) })
    else {
        return 0;
    };
    session.set_audio_muted(muted != 0);
    1
}

/// Cancel a pending viewer sound request.
/// Returns `1` when forwarded to a live pinned session, `0` otherwise.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeCancelSoundRequest(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JBoolean {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let Some(session @ ViewerSessionBackend::Pinned { .. }) = (unsafe { viewer_session(handle) })
    else {
        return 0;
    };
    session.cancel_sound_request();
    1
}

fn android_mic_state_code(viewer: &AndroidViewerHandle) -> u8 {
    let Some(mic_mu) = viewer.mic.as_ref() else {
        return MIC_STATE_UNAVAILABLE;
    };
    let Ok(mic) = mic_mu.lock() else {
        return MIC_STATE_UNAVAILABLE;
    };
    derive_mic_state(
        mic.is_enabled(),
        mic.requested(),
        mic.revoked(),
        mic.failed(),
    )
}

fn android_camera_state_and_facing(viewer: &AndroidViewerHandle) -> (u8, u8) {
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return (CAMERA_STATE_UNAVAILABLE, CAMERA_FACING_FRONT);
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return (CAMERA_STATE_UNAVAILABLE, CAMERA_FACING_FRONT);
    };
    (cam.runtime.state_code(), cam.runtime.facing_code())
}

/// Current process-monotonic timestamp in microseconds for camera frame capture stamping.
#[unsafe(no_mangle)]
pub extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeMonotonicUs(
    _env: *mut JNIEnv,
    _clazz: JClass,
) -> JLong {
    i64::try_from(now_monotonic_us()).unwrap_or(i64::MAX)
}

/// Return the viewer's current quality preset code (`QUALITY_PRESET_*`).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetQualityPreset(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JInt {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let Some(preset) =
        (unsafe { viewer_session(handle) }).and_then(ViewerSessionBackend::quality_preset)
    else {
        return JInt::from(QUALITY_PRESET_AUTO);
    };
    JInt::from(quality_preset_code(preset))
}

/// Update the viewer's live quality preset (`QUALITY_PRESET_*`).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSetQualityPreset(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    preset_code: JInt,
) -> JBoolean {
    let Some(preset) = quality_preset_from_code(preset_code) else {
        return 0;
    };
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let Some(session) = (unsafe { viewer_session(handle) }) else {
        return 0;
    };
    JBoolean::from(session.set_quality_preset(preset))
}

/// Return the viewer's current uplink microphone state (`MIC_STATE_*`).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetMicState(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JInt {
    if handle == 0 {
        return JInt::from(MIC_STATE_UNAVAILABLE);
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    JInt::from(android_mic_state_code(viewer))
}

/// Enable or disable local viewer microphone uplink.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSetMicEnabled(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    enabled: JBoolean,
) -> JBoolean {
    if handle == 0 {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(mic_mu) = viewer.mic.as_ref() else {
        return 0;
    };
    let Ok(mic) = mic_mu.lock() else {
        return 0;
    };
    if enabled != 0 {
        if mic.revoked() || mic.failed() {
            return 0;
        }
        let _ = mic.authorise();
        mic.set_enabled(true);
    } else {
        mic.set_enabled(false);
    }
    1
}

/// Return the viewer's current uplink camera state (`CAMERA_STATE_*`).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetCameraState(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JInt {
    if handle == 0 {
        return JInt::from(CAMERA_STATE_UNAVAILABLE);
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    JInt::from(android_camera_state_and_facing(viewer).0)
}

/// Return `true` ONLY when local camera is enabled AND an active host camera grant exists
/// (`CAMERA_STATE_LIVE`), so mobile clients gate hardware camera capture on host grant.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeIsCameraCaptureWanted(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JBoolean {
    if handle == 0 {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return 0;
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return 0;
    };
    JBoolean::from(cam.runtime.capture_wanted())
}

/// Return the viewer's current uplink camera lens facing (`CAMERA_FACING_*`).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetCameraFacing(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JInt {
    if handle == 0 {
        return JInt::from(CAMERA_FACING_FRONT);
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    JInt::from(android_camera_state_and_facing(viewer).1)
}

/// Enable or disable local viewer camera uplink.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeSetCameraEnabled(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    enabled: JBoolean,
) -> JBoolean {
    if handle == 0 {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return 0;
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return 0;
    };
    JBoolean::from(cam.runtime.set_enabled(enabled != 0))
}

/// Toggle local uplink camera facing (`Front <-> Back`) and drop any active encoder.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeFlipCamera(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JBoolean {
    if handle == 0 {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return 0;
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return 0;
    };
    let _ = cam.runtime.flip();
    1
}

/// Submit one NV12 camera frame from Java `byte[]` planes.
/// Fast-returns `0` before copying any pixel bytes when camera is disabled/muted/unrequested.
///
/// # Safety
/// `env` must be valid, `handle` must be `0` or a live handle, and `y`/`uv` must be valid
/// `jbyteArray` references (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativePushCameraNv12(
    env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    y: JByteArray,
    uv: JByteArray,
    width: JInt,
    height: JInt,
    y_stride: JInt,
    uv_stride: JInt,
    facing_code: JInt,
    rotation_deg: JInt,
    capture_ts_us: JLong,
) -> JBoolean {
    if handle == 0 || env.is_null() || y.is_null() || uv.is_null() || capture_ts_us <= 0 {
        return 0;
    }
    // SAFETY: `env`, `y`, and `uv` are valid JNI arguments supplied by the JVM on this thread.
    let (Some(y_len), Some(uv_len)) = (unsafe { jarray_length(env, y) }, unsafe {
        jarray_length(env, uv)
    }) else {
        return 0;
    };
    let Some(layout) = validate_camera_nv12_ffi(
        width,
        height,
        y_stride,
        uv_stride,
        y_len,
        uv_len,
        facing_code,
        rotation_deg,
    ) else {
        return 0;
    };
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return 0;
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return 0;
    };
    // Fast-return before copying bytes across JNI when camera is inactive or facing mismatches.
    if !cam.runtime.is_push_eligible(layout.facing) {
        return 0;
    }
    let cam_slot = &mut *cam;
    // Copy full `stride * rows` when the Java array provides it so `push_nv12` can pass the
    // scratch slice straight through with zero repacking; otherwise copy the validated minimum
    // strided length and let `push_nv12` pack it.
    let h = layout.height as usize;
    let y_copy_len = layout
        .y_stride
        .checked_mul(h)
        .filter(|&full| full <= y_len)
        .unwrap_or(layout.y_min_len);
    let uv_copy_len = layout
        .uv_stride
        .checked_mul(h / 2)
        .filter(|&full| full <= uv_len)
        .unwrap_or(layout.uv_min_len);
    // SAFETY: `y_copy_len <= y_len` and lengths were validated against `layout.y_min_len`.
    // Abort immediately on JNI exception before issuing a second JNI call for the UV plane.
    if !unsafe { copy_jbyte_array_prefix(env, y, y_copy_len, &mut cam_slot.scratch_y) } {
        return 0;
    }
    // SAFETY: `uv_copy_len <= uv_len` and lengths were validated against `layout.uv_min_len`.
    if !unsafe { copy_jbyte_array_prefix(env, uv, uv_copy_len, &mut cam_slot.scratch_uv) } {
        return 0;
    }
    JBoolean::from(cam_slot.runtime.push_nv12(
        &cam_slot.scratch_y,
        &cam_slot.scratch_uv,
        layout,
        capture_ts_us as u64,
    ))
}

/// Submit one NV12 camera frame from direct `java.nio.ByteBuffer` planes already sliced to
/// `[position(), limit())` with explicit `y_len` / `uv_len` bounds.
/// Fast-returns `0` before reading pixel memory when camera is disabled/muted/unrequested.
///
/// # Safety
/// `env` must be valid, `handle` must be `0` or a live handle, and `y_buf`/`uv_buf` must be
/// valid direct `ByteBuffer` references (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativePushCameraNv12Direct(
    env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    y_buf: JObject,
    y_len: JInt,
    uv_buf: JObject,
    uv_len: JInt,
    width: JInt,
    height: JInt,
    y_stride: JInt,
    uv_stride: JInt,
    facing_code: JInt,
    rotation_deg: JInt,
    capture_ts_us: JLong,
) -> JBoolean {
    if handle == 0 || env.is_null() || y_buf.is_null() || uv_buf.is_null() || capture_ts_us <= 0 {
        return 0;
    }
    let (Ok(y_len), Ok(uv_len)) = (usize::try_from(y_len), usize::try_from(uv_len)) else {
        return 0;
    };
    if y_len > isize::MAX as usize || uv_len > isize::MAX as usize {
        return 0;
    }
    // SAFETY: `env`, `y_buf`, and `uv_buf` are valid JNI arguments on this thread.
    let (Some((y_ptr, y_cap)), Some((uv_ptr, uv_cap))) =
        (unsafe { jdirect_buffer_parts(env, y_buf) }, unsafe {
            jdirect_buffer_parts(env, uv_buf)
        })
    else {
        return 0;
    };
    if y_cap < y_len || uv_cap < uv_len {
        return 0;
    }
    let Some(layout) = validate_camera_nv12_ffi(
        width,
        height,
        y_stride,
        uv_stride,
        y_len,
        uv_len,
        facing_code,
        rotation_deg,
    ) else {
        return 0;
    };
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    let Some(cam_mu) = viewer.camera.as_ref() else {
        return 0;
    };
    let Ok(mut cam) = cam_mu.lock() else {
        return 0;
    };
    if !cam.runtime.is_push_eligible(layout.facing) {
        return 0;
    }
    // SAFETY: `y_ptr` is non-null, `y_cap >= y_len`, `y_len <= isize::MAX`, and
    // `validate_camera_nv12_ffi` verified `y_len >= layout.y_min_len`. Passing the full validated
    // length lets `push_nv12` take its zero-copy full-stride path when available.
    let y_slice = unsafe { std::slice::from_raw_parts(y_ptr, y_len) };
    // SAFETY: `uv_ptr` is non-null, `uv_cap >= uv_len`, `uv_len <= isize::MAX`, and
    // `validate_camera_nv12_ffi` verified `uv_len >= layout.uv_min_len`.
    let uv_slice = unsafe { std::slice::from_raw_parts(uv_ptr, uv_len) };
    JBoolean::from(
        cam.runtime
            .push_nv12(y_slice, uv_slice, layout, capture_ts_us as u64),
    )
}

/// Live companion carrier tier code (`CarrierTier::to_code`; `IrohRelay` clamped = `0x84`).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetCarrierTier(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> c_int {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let session = unsafe { viewer_session(handle) };
    let (tier, path) = crate::wan_hud::backend_link(session);
    c_int::from(
        crate::wan_hud::global()
            .snapshot(tier, path)
            .carrier_tier_code,
    )
}

/// Forward a `ConnectivityManager.NetworkCallback` transition (`kind`: `0` Wi-Fi, `1`
/// cellular, `2` ethernet, other = offline; optional `networkHandle` string). Rebinds the
/// pinned viewer's `quinn` endpoints and, when Tier 3 is active, its `iroh` rig at once.
///
/// # Safety
/// `handle` must be `0` or a live handle; `env` must be valid; `network_id` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeNotifyNetworkChange(
    env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    kind: c_int,
    network_id: JString,
) {
    // SAFETY: `env` is a valid JNI env and `network_id` is null or a live `jstring`.
    let network_id = unsafe { jstring_to_option(env, network_id) };
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    if let Some(session) = unsafe { viewer_session(handle) } {
        session.notify_network_change(crate::mobile_network_kind_from_code(kind), network_id);
    }
}

/// `true` while relayed over HTTPS/TCP and clamped (`Relayed · Low-Bandwidth` pill).
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeIsRelayedLowBandwidth(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JBoolean {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let session = unsafe { viewer_session(handle) };
    let (tier, path) = crate::wan_hud::backend_link(session);
    JBoolean::from(crate::wan_hud::global().is_relayed_low_bandwidth(tier, &path))
}

/// WAN HUD JSON (tier, pill, stress state, latest 10 Hz waterfall sample).
///
/// # Safety
/// `handle` must be `0` or a live handle; `env` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetWanHudJson(
    env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JString {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let session = unsafe { viewer_session(handle) };
    let (tier, path) = crate::wan_hud::backend_link(session);
    let json = serde_json::to_string(&crate::wan_hud::global().snapshot(tier, path))
        .unwrap_or_else(|_| "{}".to_owned());
    // SAFETY: `env` is a valid JNI environment pointer supplied by the JVM.
    unsafe { rust_str_to_jstring(env, &json) }
}

/// Start a stress preset (`path_roam`, `netem_loss_2pct`, `abr_keyframe_sweep`).
///
/// # Safety
/// `handle` must be `0` or a live handle; `env` / `preset` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeStressStart(
    env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
    preset: JString,
) -> JBoolean {
    // SAFETY: `env` and `preset` are valid on this thread.
    let Some(preset) = (unsafe { jstring_to_option(env, preset) }) else {
        return 0;
    };
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let session = unsafe { viewer_session(handle) };
    JBoolean::from(crate::wan_hud::global().stress_start(&preset, session))
}

/// Stop any running stress preset locally and on the host.
///
/// # Safety
/// `handle` must be `0` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeStressStop(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let session = unsafe { viewer_session(handle) };
    crate::wan_hud::global().stress_stop(session);
}

/// Export the ratchet-compatible flight-recorder bundle JSON (`SCHEMA.md`).
///
/// # Safety
/// `handle` must be `0` or a live handle; `env` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeExportFlightRecorderBundleJson(
    env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JString {
    // SAFETY: Caller guarantees `handle` is `0` or a live handle.
    let session = unsafe { viewer_session(handle) };
    let json = crate::wan_hud::global().export_bundle_json(session);
    // SAFETY: `env` is a valid JNI environment pointer supplied by the JVM.
    unsafe { rust_str_to_jstring(env, &json) }
}

/// Block until at least one hardware-decoded frame has rendered to the Android surface and needs
/// an on-demand `Choreographer` vsync callback, or return `false` (`0`) when `handle` stops.
///
/// Memory-safe even if called concurrently with `nativeStopViewer` (looks up an `Arc<VsyncNotify>`
/// from the synchronized registry without dereferencing the raw handle pointer).
///
/// # Safety
/// Called by the JVM via JNI for
/// `dev.pluggedin.surface.PluggedInNativeBridge.nativeWaitPendingVsync`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeWaitPendingVsync(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JBoolean {
    if handle == 0 {
        return 0;
    }
    let notify = vsync_registry()
        .lock()
        .ok()
        .and_then(|reg| reg.get(&handle).cloned());
    match notify {
        Some(n) => u8::from(n.wait_pending()),
        None => 0,
    }
}

/// Helper: write packed [`ViewportSnapshot`] into a Java `float[11]` array without heap allocs.
unsafe fn jni_write_viewport_state(
    env: *mut JNIEnv,
    out_state: JFloatArray,
    snap: plugged_in_core::ViewportSnapshot,
) {
    if env.is_null() || out_state.is_null() {
        return;
    }
    // SAFETY: Valid JNI env and array pointer; verified vtable slots from NDK `<jni.h>`.
    unsafe {
        let vtable = *env;
        let get_len: GetArrayLengthFn = std::mem::transmute(*vtable.add(JNI_IDX_GET_ARRAY_LENGTH));
        let len = get_len(env, out_state);
        if len < VIEWPORT_STATE_FLOAT_LEN as JInt {
            return;
        }
        let packed = pack_viewport_snapshot_floats(snap);
        let set_region: SetFloatArrayRegionFn =
            std::mem::transmute(*vtable.add(JNI_IDX_SET_FLOAT_ARRAY_REGION));
        set_region(
            env,
            out_state,
            0,
            VIEWPORT_STATE_FLOAT_LEN as JInt,
            packed.as_ptr(),
        );
    }
}

unsafe fn jni_forward_viewport_events(
    session_handle: JLong,
    events: &[plugged_in_protocol::InputEvent],
) {
    if session_handle == 0 || events.is_empty() {
        return;
    }
    // SAFETY: Caller guarantees `session_handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(session_handle as *const AndroidViewerHandle) };
    if let Some(ref session) = viewer.session {
        let forward_ts_us = now_monotonic_us();
        for ev in events {
            session.forward_input(crate::stamp_event_seq_and_time(
                &viewer.input_seq,
                *ev,
                forward_ts_us,
            ));
        }
    }
}

/// Return the latest decoded video frame dimensions packed as `(width << 32) | height` (`0` if
/// no frame has rendered yet).
///
/// # Safety
/// `handle` must be `0` or a live `AndroidViewerHandle` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeGetVideoSizePacked(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) -> JLong {
    if handle == 0 {
        return 0;
    }
    // SAFETY: Caller guarantees `handle` is a live `AndroidViewerHandle` pointer.
    let viewer = unsafe { &*(handle as *const AndroidViewerHandle) };
    viewer.video_size_packed.load(Ordering::Acquire) as JLong
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportCreate(
    _env: *mut JNIEnv,
    _clazz: JClass,
    mode: JInt,
) -> JLong {
    let handle = Box::new(ViewportHandle::new(decode_touch_mode(mode)));
    Box::into_raw(handle) as JLong
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportDestroy(
    _env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Reclaims the `Box<ViewportHandle>` created by `nativeViewportCreate`.
    unsafe { drop(Box::from_raw(vp as *mut ViewportHandle)) };
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportSetLayout(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    view_w: JFloat,
    view_h: JFloat,
    inset_top: JFloat,
    inset_bottom: JFloat,
    inset_left: JFloat,
    inset_right: JFloat,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let snap = handle.set_layout(
        view_w,
        view_h,
        ViewportInsets::new(inset_top, inset_bottom, inset_left, inset_right),
    );
    // SAFETY: Valid JNI env and array checked inside helper.
    unsafe { jni_write_viewport_state(env, out_state, snap) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportSetVideoSize(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    video_w: JInt,
    video_h: JInt,
    out_state: JFloatArray,
) {
    if vp == 0 || video_w <= 0 || video_h <= 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let snap = handle.set_video_size(video_w as u32, video_h as u32);
    // SAFETY: Valid JNI env and array checked inside helper.
    unsafe { jni_write_viewport_state(env, out_state, snap) };
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_viewportSetDisplayGeometry(
    env: *mut JNIEnv,
    _cls: JClass,
    vp_handle: JLong,
    display_id: JInt,
    generation: JInt,
    logical_w: JInt,
    logical_h: JInt,
    scale_milli: JInt,
    encoded_w: JInt,
    encoded_h: JInt,
    out_state: JFloatArray,
) {
    let is_clear = display_id == 0
        && logical_w == 0
        && logical_h == 0
        && scale_milli == 0
        && encoded_w == 0
        && encoded_h == 0;
    if vp_handle == 0
        || (!is_clear && (logical_w <= 0 || logical_h <= 0 || encoded_w <= 0 || encoded_h <= 0))
    {
        return;
    }
    // SAFETY: Caller guarantees `vp_handle` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp_handle as *const ViewportHandle) };
    let snap = handle.set_display_geometry(ViewportDisplayGeometry {
        display_id: display_id as u32,
        generation: generation as u32,
        logical_w: logical_w as u32,
        logical_h: logical_h as u32,
        scale_milli: scale_milli.max(0) as u32,
        encoded_w: encoded_w as u32,
        encoded_h: encoded_h as u32,
    });
    // SAFETY: Valid JNI env and array checked inside helper.
    unsafe { jni_write_viewport_state(env, out_state, snap) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportResetDisplaySession(
    _env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    handle.reset_display_session();
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportSetReduceMotion(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    reduce_motion: JBoolean,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let snap = handle.set_reduce_motion(reduce_motion != 0);
    // SAFETY: Valid JNI env and array checked inside helper.
    unsafe { jni_write_viewport_state(env, out_state, snap) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportSetMode(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    session_handle: JLong,
    mode: JInt,
    ts_us: JLong,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let event_ts = if ts_us > 0 {
        ts_us as u64
    } else {
        now_monotonic_us()
    };
    let mut events = empty_viewport_event_buf();
    let (n, snap) = handle.set_mode(decode_touch_mode(mode), event_ts, &mut events);
    // SAFETY: Caller guarantees `session_handle` is 0 or live.
    unsafe {
        jni_forward_viewport_events(session_handle, &events[..n]);
        jni_write_viewport_state(env, out_state, snap);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportSyncCursor(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    norm_x: JFloat,
    norm_y: JFloat,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let snap = handle.sync_remote_cursor(norm_x, norm_y);
    // SAFETY: Valid JNI env and array checked inside helper.
    unsafe { jni_write_viewport_state(env, out_state, snap) };
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportTouchFrame(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    session_handle: JLong,
    ids: JIntArray,
    xs: JFloatArray,
    ys: JFloatArray,
    phases: JIntArray,
    count: JInt,
    ts_us: JLong,
    out_state: JFloatArray,
) {
    if vp == 0 || env.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let mut buf = [TouchFramePoint::new(0, 0.0, 0.0, TouchPhase::Move); MAX_TOUCH_FINGERS];
    let mut len = 0usize;

    if count > 0 && !ids.is_null() && !xs.is_null() && !ys.is_null() && !phases.is_null() {
        let cap = (count as usize).min(MAX_TOUCH_FINGERS);
        let mut id_arr = [0i32; MAX_TOUCH_FINGERS];
        let mut x_arr = [0.0f32; MAX_TOUCH_FINGERS];
        let mut y_arr = [0.0f32; MAX_TOUCH_FINGERS];
        let mut ph_arr = [0i32; MAX_TOUCH_FINGERS];
        // SAFETY: Valid JNI env & arrays; cap <= array lengths checked via `GetArrayLength`.
        let valid = unsafe {
            let vtable = *env;
            let get_len: GetArrayLengthFn =
                std::mem::transmute(*vtable.add(JNI_IDX_GET_ARRAY_LENGTH));
            let min_len = get_len(env, ids)
                .min(get_len(env, xs))
                .min(get_len(env, ys))
                .min(get_len(env, phases));
            if min_len >= cap as JInt {
                let get_ints: GetIntArrayRegionFn =
                    std::mem::transmute(*vtable.add(JNI_IDX_GET_INT_ARRAY_REGION));
                let get_floats: GetFloatArrayRegionFn =
                    std::mem::transmute(*vtable.add(JNI_IDX_GET_FLOAT_ARRAY_REGION));
                get_ints(env, ids, 0, cap as JInt, id_arr.as_mut_ptr());
                get_floats(env, xs, 0, cap as JInt, x_arr.as_mut_ptr());
                get_floats(env, ys, 0, cap as JInt, y_arr.as_mut_ptr());
                get_ints(env, phases, 0, cap as JInt, ph_arr.as_mut_ptr());
                true
            } else {
                false
            }
        };
        if valid {
            for i in 0..cap {
                if let Some(phase) = decode_touch_phase(ph_arr[i]) {
                    buf[len] = TouchFramePoint::new(id_arr[i] as u32, x_arr[i], y_arr[i], phase);
                    len += 1;
                }
            }
        }
    }

    let event_ts = if ts_us > 0 {
        ts_us as u64
    } else {
        now_monotonic_us()
    };
    let mut events = empty_viewport_event_buf();
    let (n, snap) = handle.process_frame(&buf[..len], event_ts, &mut events);
    // SAFETY: Caller guarantees `session_handle` is 0 or live.
    unsafe {
        jni_forward_viewport_events(session_handle, &events[..n]);
        jni_write_viewport_state(env, out_state, snap);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportTick(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    session_handle: JLong,
    ts_us: JLong,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let event_ts = if ts_us > 0 {
        ts_us as u64
    } else {
        now_monotonic_us()
    };
    let mut events = empty_viewport_event_buf();
    let (n, snap) = handle.tick(event_ts, &mut events);
    // SAFETY: Caller guarantees `session_handle` is 0 or live.
    unsafe {
        jni_forward_viewport_events(session_handle, &events[..n]);
        jni_write_viewport_state(env, out_state, snap);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportToggleZoom(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    ts_us: JLong,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let event_ts = if ts_us > 0 {
        ts_us as u64
    } else {
        now_monotonic_us()
    };
    let snap = handle.toggle_zoom(event_ts);
    // SAFETY: Valid JNI env and array checked inside helper.
    unsafe { jni_write_viewport_state(env, out_state, snap) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportResetFit(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    ts_us: JLong,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let event_ts = if ts_us > 0 {
        ts_us as u64
    } else {
        now_monotonic_us()
    };
    let snap = handle.reset_fit(event_ts);
    // SAFETY: Valid JNI env and array checked inside helper.
    unsafe { jni_write_viewport_state(env, out_state, snap) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportZoomBy(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    factor: JFloat,
    ts_us: JLong,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let event_ts = if ts_us > 0 {
        ts_us as u64
    } else {
        now_monotonic_us()
    };
    let snap = handle.zoom_by(factor, event_ts);
    // SAFETY: Valid JNI env and array checked inside helper.
    unsafe { jni_write_viewport_state(env, out_state, snap) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportPanBy(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    dx_pt: JFloat,
    dy_pt: JFloat,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let snap = handle.pan_by(dx_pt, dy_pt);
    // SAFETY: Valid JNI env and array checked inside helper.
    unsafe { jni_write_viewport_state(env, out_state, snap) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportCancel(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    session_handle: JLong,
    ts_us: JLong,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let event_ts = if ts_us > 0 {
        ts_us as u64
    } else {
        now_monotonic_us()
    };
    let mut events = empty_viewport_event_buf();
    let (n, snap) = handle.cancel(event_ts, &mut events);
    // SAFETY: Caller guarantees `session_handle` is 0 or live.
    unsafe {
        jni_forward_viewport_events(session_handle, &events[..n]);
        jni_write_viewport_state(env, out_state, snap);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeViewportGet(
    env: *mut JNIEnv,
    _clazz: JClass,
    vp: JLong,
    out_state: JFloatArray,
) {
    if vp == 0 {
        return;
    }
    // SAFETY: Caller guarantees `vp` is a live `ViewportHandle`.
    let handle = unsafe { &*(vp as *const ViewportHandle) };
    let snap = handle.take_snapshot();
    // SAFETY: Valid JNI env and array checked inside helper.
    unsafe { jni_write_viewport_state(env, out_state, snap) };
}

/// Shut down the live Android viewer session, emit final `SessionMeta` + flush traces (when
/// running in Seat v2 pinned mode), and free the boxed native handle.
///
/// # Safety
/// `handle` must be `0` or a live pointer that is not used again after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_surface_PluggedInNativeBridge_nativeStopViewer(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) {
    if handle == 0 {
        return;
    }
    log_android(ANDROID_LOG_INFO, "stopping Android viewer handle");
    if let Ok(mut reg) = vsync_registry().lock()
        && let Some(notify) = reg.remove(&handle)
    {
        notify.stop();
    }
    // SAFETY: Reconstructs the `Box<AndroidViewerHandle>` allocated on start, stops uplinks
    // first, joins the viewer thread, flushes telemetry, and frees it exactly once.
    let mut viewer = unsafe { Box::from_raw(handle as *mut AndroidViewerHandle) };
    if let Some(mic_mu) = viewer.mic.take() {
        if let Ok(mic) = mic_mu.lock() {
            mic.stop();
        }
        drop(mic_mu);
    }
    if let Some(cam_mu) = viewer.camera.take()
        && let Ok(cam) = cam_mu.into_inner()
    {
        cam.runtime.revoke_and_drop();
    }
    viewer.decoder_factory.set_window(None);

    let telemetry = viewer
        .session
        .as_ref()
        .and_then(|s| s.pinned_telemetry().cloned());
    if let Some(session) = viewer.session.take() {
        session.shutdown();
        drop(session);
    }

    if let (Some(hub), Some(meta_ctx)) = (telemetry, viewer.meta_ctx.as_ref()) {
        let (width, height) = viewer
            .state
            .lock()
            .ok()
            .map(|st| (st.snapshot.width, st.snapshot.height))
            .unwrap_or((1920, 1080));
        meta_ctx.emit_to_hub(
            &hub,
            width,
            height,
            viewer.connected_us.load(Ordering::Acquire),
            viewer.first_frame_us.load(Ordering::Acquire),
            "nominal",
        );
        if let Some(ref flight_path) = viewer.default_flight_path {
            let _ = hub.dump_flight_recorder(flight_path, "android_session_stop");
        }
        drop(hub);
    }
    drop(viewer);
}
