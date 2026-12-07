//! Clean-room Android JNI bridge (`dev.pluggedin.probe.NativeBridge`) built directly against
//! the official Android NDK `<jni.h>`, `<android/native_window_jni.h>`, and `<android/log.h>`
//! C ABIs with zero external JNI crates.

use std::collections::VecDeque;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex};

use plugged_in_core::{TouchGestureEngine, TouchPhase, TouchPoint, empty_gesture_event_buf};
use plugged_in_media::android::{ANativeWindow, AndroidSurfaceDecoderFactory, SendNativeWindow};
use plugged_in_media::{DecoderFactory, VideoFrame, now_monotonic_us};
use plugged_in_session::{
    FramePresentation, PeerDirectory, ScreenShareHandle, ScreenShareHost, SessionCommand,
    SessionConfig, SessionLinkStatus, SessionStats, SessionTransportKind, StaticPeerDirectory,
};

use crate::{ProbeStatsSnapshot, link_status_str};

/// C `JNIEnv` (`const struct JNINativeInterface*` from `<jni.h>`).
/// JNI native methods receive `env: *mut JNIEnv` (`JNIEnv*` in C).
pub type JNIEnv = *const *const c_void;
pub type JObject = *mut c_void;
pub type JClass = JObject;
pub type JString = JObject;
pub type JInt = i32;
pub type JLong = i64;
pub type JFloat = f32;

/// Verified 0-based vtable slot indices in `struct JNINativeInterface` (`<jni.h>`).
const JNI_IDX_NEW_STRING_UTF: usize = 167;
const JNI_IDX_GET_STRING_UTF_CHARS: usize = 169;
const JNI_IDX_RELEASE_STRING_UTF_CHARS: usize = 170;

type NewStringUtfFn = unsafe extern "C" fn(*mut JNIEnv, *const c_char) -> JString;
type GetStringUtfCharsFn = unsafe extern "C" fn(*mut JNIEnv, JString, *mut u8) -> *const c_char;
type ReleaseStringUtfCharsFn = unsafe extern "C" fn(*mut JNIEnv, JString, *const c_char);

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
    let out = unsafe { CStr::from_ptr(chars) }.to_string_lossy().into_owned();
    // SAFETY: Releases the buffer obtained from `GetStringUTFChars` above.
    unsafe { rel_fn(env, jstr, chars) };
    if out.is_empty() { None } else { Some(out) }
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

const MAX_PENDING_VSYNC_FRAMES: usize = 256;

/// Android `MotionEvent.ACTION_POINTER_DOWN` / `ACTION_POINTER_UP`.
const TOUCH_ACTION_POINTER_DOWN: i32 = 5;
const TOUCH_ACTION_POINTER_UP: i32 = 6;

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
}

impl ProbeState {
    fn new(listen_port: u16, dial_host: Option<String>, surface_attached: bool) -> Self {
        let mut snapshot = ProbeStatsSnapshot {
            listen_port,
            dial_host,
            surface_attached,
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
        }
    }
}

struct ProbeHost {
    state: Arc<Mutex<ProbeState>>,
    decoder_factory: Arc<AndroidSurfaceDecoderFactory>,
    pending_vsync_frames: Arc<Mutex<VecDeque<(u32, u64)>>>,
}

impl ScreenShareHost for ProbeHost {
    fn on_video_frame(&self, _frame: &VideoFrame, _is_warmup: bool) -> FramePresentation {
        // Android hardware decode renders zero-copy directly to `ANativeWindow` via
        // `DecodedOutput::RenderedToSurface` -> `on_surface_rendered`.
        FramePresentation::default()
    }

    fn on_surface_rendered(
        &self,
        frame_id: u32,
        width: u32,
        height: u32,
        _decode_done_us: u64,
    ) {
        let render_us = now_monotonic_us();
        if let Ok(mut pending) = self.pending_vsync_frames.lock() {
            if pending.len() >= MAX_PENDING_VSYNC_FRAMES {
                let _ = pending.pop_front();
            }
            pending.push_back((frame_id, render_us));
        }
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

    fn on_notice(&self, message: String) {
        log_android(ANDROID_LOG_INFO, &format!("session notice: {message}"));
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.notice = Some(message);
        }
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

struct AndroidViewerHandle {
    session: ScreenShareHandle,
    decoder_factory: Arc<AndroidSurfaceDecoderFactory>,
    state: Arc<Mutex<ProbeState>>,
    pending_vsync_frames: Arc<Mutex<VecDeque<(u32, u64)>>>,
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

/// Start a live `plugged-in-session` Android viewer with hardware `AMediaCodec` decoding onto
/// the supplied Android `Surface` (`ANativeWindow`).
///
/// # Safety
/// Called by the JVM via JNI for `dev.pluggedin.probe.NativeBridge.nativeStartViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_probe_NativeBridge_nativeStartViewer(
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
    )));

    let listen_addr = SocketAddr::from(([0, 0, 0, 0], port));
    let mut cfg = SessionConfig::new(listen_addr)
        .with_decoder_factory(Arc::clone(&decoder_factory) as Arc<dyn DecoderFactory>)
        .with_peer_directory(Arc::new(StaticPeerDirectory::default()) as Arc<dyn PeerDirectory>);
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
    let probe_host = Arc::new(ProbeHost {
        state: Arc::clone(&state),
        decoder_factory: Arc::clone(&decoder_factory),
        pending_vsync_frames: Arc::clone(&pending_vsync_frames),
    });

    log_android(
        ANDROID_LOG_INFO,
        &format!(
            "starting Android viewer: listen={listen_addr} dial={:?} surface={} trace={:?}",
            cfg.viewer_dial_target, surface_attached, trace_str
        ),
    );

    let session = ScreenShareHandle::spawn(cfg, probe_host);

    let handle = Box::new(AndroidViewerHandle {
        session,
        decoder_factory,
        state,
        pending_vsync_frames,
        default_flight_path: flight_str.map(PathBuf::from),
    });

    Box::into_raw(handle) as JLong
}

/// Swap or clear the active Android `Surface` (`ANativeWindow`) attached to the hardware decoder.
///
/// # Safety
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer` not yet freed by
/// `nativeStopViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_probe_NativeBridge_nativeUpdateSurface(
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
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_probe_NativeBridge_nativeNotifyVsync(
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

    let drained: VecDeque<(u32, u64)> = viewer
        .pending_vsync_frames
        .lock()
        .ok()
        .map(|mut q| std::mem::take(&mut *q))
        .unwrap_or_default();

    if drained.is_empty() && last_frame_id <= 0 {
        return;
    }

    let vsync_us = android_monotonic_ns_to_session_us(frame_time_ns);
    if drained.is_empty() {
        viewer.session.frame_presented(last_frame_id as u32, vsync_us);
        return;
    }

    for (fid, render_us) in drained {
        // Clamp only if `frameTimeNanos` slightly precedes `render_us` due to vsync phase.
        let present_ts_us = vsync_us.max(render_us);
        viewer.session.frame_presented(fid, present_ts_us);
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
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_probe_NativeBridge_nativeSendTouch(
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
    let event_ts_us = if ts_us > 0 {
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
            st.gesture
                .process_touch(TouchPoint::new(pointer_id, norm_x, norm_y), phase, event_ts_us, &mut events)
        })
        .unwrap_or(0);

    for ev in &events[..count] {
        viewer.session.send(SessionCommand::ForwardInput(*ev));
    }
}

/// Freeze and dump the always-on ~1 MiB `rtrb` flight-recorder ring to `path`.
///
/// # Safety
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_probe_NativeBridge_nativeDumpFlightRecorder(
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
        viewer.session.dump_flight_recorder(out_path, reason_str);
    }
}

/// Return the latest live viewer stats snapshot serialized as a JSON string.
///
/// # Safety
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_probe_NativeBridge_nativeGetStatsJson(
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
        .and_then(|st| serde_json::to_string(&st.snapshot).ok())
        .unwrap_or_else(|| "{\"status\":\"error\"}".to_owned());

    // SAFETY: `env` is a valid JNI environment pointer supplied by the JVM.
    unsafe { rust_str_to_jstring(env, &json) }
}

/// Shut down the live Android viewer session and free the boxed native handle.
///
/// # Safety
/// `handle` must be `0` or a live pointer returned by `nativeStartViewer` that is not used again
/// after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_pluggedin_probe_NativeBridge_nativeStopViewer(
    _env: *mut JNIEnv,
    _clazz: JClass,
    handle: JLong,
) {
    if handle == 0 {
        return;
    }
    log_android(ANDROID_LOG_INFO, "stopping Android viewer handle");
    // SAFETY: Reconstructs the `Box<AndroidViewerHandle>` originally created by
    // `nativeStartViewer` via `Box::into_raw`, shutting down and freeing it exactly once.
    let viewer = unsafe { Box::from_raw(handle as *mut AndroidViewerHandle) };
    viewer.decoder_factory.set_window(None);
    viewer.session.shutdown();
    drop(viewer);
}
