//! Clean-room Apple iPadOS/iOS C FFI bridge for `CAMetalLayer` / `IOSurface` zero-copy video
//! presentation and `plugged-in-session` viewer lifecycle management.

use std::ffi::{CStr, CString, c_char, c_void};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use plugged_in_media::apple::ca_media_time_to_monotonic_us;
use plugged_in_media::{
    DecoderFactory, FrameBacking, NativeDecoderFactory, VideoFrame, now_monotonic_us,
};
use plugged_in_session::{
    FramePresentation, PeerDirectory, ScreenShareHandle, ScreenShareHost, SessionCommand,
    SessionConfig, SessionLinkStatus, SessionStats, SessionTransportKind, StaticPeerDirectory,
};

use crate::{ProbeStatsSnapshot, link_status_str, touch_to_input_events};

/// C callback invoked from the session decode thread whenever a new hardware-decoded video frame
/// is ready for zero-copy Metal presentation.
///
/// Ownership contract: `iosurface_retained` carries a `+1` CoreFoundation retain count from
/// `CFRetain(CVPixelBufferGetIOSurface(...))`. The receiver MUST balance it with `CFRelease`
/// (e.g. Swift `Unmanaged<IOSurfaceRef>.fromOpaque(ptr).takeRetainedValue()`).
pub type IosFrameCallback = extern "C" fn(
    ctx: *mut c_void,
    frame_id: u32,
    width: u32,
    height: u32,
    iosurface_retained: *mut c_void,
);

/// Opaque callback context pointer passed by Swift/C caller.
struct SendCtx(*mut c_void);

// SAFETY: The caller of `plugged_in_ios_start_viewer` guarantees `cb_ctx` is safe to pass to
// `frame_cb` from background threads and remains valid until `plugged_in_ios_stop_viewer` returns.
unsafe impl Send for SendCtx {}
// SAFETY: `cb_ctx` is only forwarded as an opaque pointer to the thread-safe `frame_cb`.
unsafe impl Sync for SendCtx {}

struct AppleProbeState {
    snapshot: ProbeStatsSnapshot,
}

impl AppleProbeState {
    fn new(listen_port: u16, dial_host: Option<String>, surface_attached: bool) -> Self {
        let mut snapshot = ProbeStatsSnapshot {
            listen_port,
            dial_host,
            surface_attached,
            ..ProbeStatsSnapshot::default()
        };
        snapshot.backend = "videotoolbox-hevc".to_owned();
        Self { snapshot }
    }
}

struct AppleProbeHost {
    state: Arc<Mutex<AppleProbeState>>,
    active: Arc<AtomicBool>,
    presented_frames: Arc<AtomicU64>,
    frame_cb: Option<IosFrameCallback>,
    cb_ctx: SendCtx,
}

impl ScreenShareHost for AppleProbeHost {
    fn on_video_frame(&self, frame: &VideoFrame, is_warmup: bool) -> FramePresentation {
        if is_warmup || !self.active.load(Ordering::Acquire) {
            return FramePresentation {
                presented: false,
                zero_copy: frame.is_gpu_backed(),
                used_nv12_renderer: true,
                gpu_ms: 0.0,
            };
        }

        match &frame.backing {
            FrameBacking::MacPixelBuffer(pb) => {
                if let Some(cb) = self.frame_cb {
                    let iosurface = pb.iosurface_retained_ptr();
                    if !iosurface.is_null() {
                        cb(
                            self.cb_ctx.0,
                            frame.frame_id,
                            frame.width,
                            frame.height,
                            iosurface,
                        );
                        if let Ok(mut st) = self.state.lock() {
                            st.snapshot.last_frame_id = frame.frame_id;
                            st.snapshot.width = frame.width;
                            st.snapshot.height = frame.height;
                            st.snapshot.zero_copy = true;
                            st.snapshot.surface_attached = true;
                            st.snapshot.backend = "videotoolbox-hevc (zero-copy)".to_owned();
                        }
                        return FramePresentation {
                            presented: true,
                            zero_copy: true,
                            used_nv12_renderer: true,
                            gpu_ms: 0.0,
                        };
                    }
                    if let Ok(mut st) = self.state.lock() {
                        st.snapshot.last_frame_id = frame.frame_id;
                        st.snapshot.width = frame.width;
                        st.snapshot.height = frame.height;
                        st.snapshot.zero_copy = false;
                        st.snapshot.backend = "videotoolbox-hevc (no-iosurface)".to_owned();
                    }
                    FramePresentation {
                        presented: false,
                        zero_copy: false,
                        used_nv12_renderer: false,
                        gpu_ms: 0.0,
                    }
                } else {
                    let has_iosurface = pb.has_iosurface();
                    if let Ok(mut st) = self.state.lock() {
                        st.snapshot.last_frame_id = frame.frame_id;
                        st.snapshot.width = frame.width;
                        st.snapshot.height = frame.height;
                        st.snapshot.zero_copy = has_iosurface;
                        st.snapshot.surface_attached = false;
                    }
                    FramePresentation {
                        presented: false,
                        zero_copy: has_iosurface,
                        used_nv12_renderer: false,
                        gpu_ms: 0.0,
                    }
                }
            }
            FrameBacking::CpuNv12(_) => FramePresentation::default(),
        }
    }

    fn presented_frame_count(&self) -> Option<u64> {
        if self.frame_cb.is_some() {
            let count = self.presented_frames.load(Ordering::Relaxed);
            if count > 0 {
                return Some(count);
            }
        }
        None
    }

    fn on_transport_discovered(&self, _kind: SessionTransportKind, label: String) {
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.transport = Some(label);
        }
    }

    fn on_peer_connected(&self, peer_addr: SocketAddr) {
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.peer_addr = Some(peer_addr.to_string());
            st.snapshot.notice = Some(format!("connected to {peer_addr}"));
        }
    }

    fn on_peer_disconnected(&self, listen_addr: SocketAddr) {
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
            st.snapshot.backend = if stats.zero_copy {
                "videotoolbox-hevc (zero-copy)".to_owned()
            } else {
                "videotoolbox-hevc".to_owned()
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
        if let Ok(mut st) = self.state.lock() {
            st.snapshot.notice = Some(message);
        }
    }
}

struct IosViewerHandle {
    session: ScreenShareHandle,
    state: Arc<Mutex<AppleProbeState>>,
    active: Arc<AtomicBool>,
    presented_frames: Arc<AtomicU64>,
    input_seq: AtomicU64,
}

/// Convert an optional NUL-terminated C string pointer into `Option<String>`.
///
/// # Safety
/// `ptr` must be null or point to a valid NUL-terminated C string for the duration of this call.
unsafe fn cstr_to_option(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string.
    let s = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
    if s.is_empty() { None } else { Some(s) }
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

/// Start a live `plugged-in-session` iPadOS/iOS viewer backed by Apple hardware `VideoToolbox`
/// HEVC decode (`IOSurface` zero-copy) and register `frame_cb` for `CAMetalLayer` presentation.
///
/// Returns an opaque non-null handle that must later be released with
/// [`plugged_in_ios_stop_viewer`].
///
/// # Safety
/// - `dial_host` and `trace_path` must be null or valid NUL-terminated UTF-8 C strings.
/// - If `frame_cb` is `Some`, `cb_ctx` must remain valid and thread-safe until
///   [`plugged_in_ios_stop_viewer`] completes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_start_viewer(
    listen_port: u16,
    dial_host: *const c_char,
    trace_path: *const c_char,
    frame_cb: Option<IosFrameCallback>,
    cb_ctx: *mut c_void,
) -> *mut c_void {
    let port = if listen_port == 0 { 24940 } else { listen_port };

    // SAFETY: Caller guarantees `dial_host` and `trace_path` are null or valid C strings.
    let dial_str = unsafe { cstr_to_option(dial_host) };
    // SAFETY: Caller guarantees `trace_path` is null or a valid C string.
    let trace_str = unsafe { cstr_to_option(trace_path) };

    let state = Arc::new(Mutex::new(AppleProbeState::new(
        port,
        dial_str.clone(),
        frame_cb.is_some(),
    )));
    let active = Arc::new(AtomicBool::new(true));
    let presented_frames = Arc::new(AtomicU64::new(0));

    let listen_addr = SocketAddr::from(([0, 0, 0, 0], port));
    let mut cfg = SessionConfig::new(listen_addr)
        .with_decoder_factory(Arc::new(NativeDecoderFactory) as Arc<dyn DecoderFactory>)
        .with_peer_directory(Arc::new(StaticPeerDirectory::default()) as Arc<dyn PeerDirectory>);
    cfg.use_noop_injector = true;

    if let Some(ref dial) = dial_str {
        match parse_dial_addr(dial, port) {
            Ok(addr) => {
                cfg = cfg.with_viewer_dial_target(addr);
            }
            Err(err) => {
                if let Ok(mut st) = state.lock() {
                    st.snapshot.notice = Some(err);
                }
            }
        }
    }

    if let Some(ref tp) = trace_str {
        cfg = cfg.with_trace_out(PathBuf::from(tp));
    }

    let host = Arc::new(AppleProbeHost {
        state: Arc::clone(&state),
        active: Arc::clone(&active),
        presented_frames: Arc::clone(&presented_frames),
        frame_cb,
        cb_ctx: SendCtx(cb_ctx),
    });

    let session = ScreenShareHandle::spawn(cfg, host);

    let handle = Box::new(IosViewerHandle {
        session,
        state,
        active,
        presented_frames,
        input_seq: AtomicU64::new(0),
    });

    Box::into_raw(handle).cast::<c_void>()
}

/// Report an asynchronous `CAMetalDrawable.presentedTime` (seconds on Apple's Mach monotonic
/// clock) back into `plugged-in-session` telemetry (`to_vsync` boundary).
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`] not yet
/// freed by [`plugged_in_ios_stop_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_frame_presented(
    handle: *mut c_void,
    frame_id: u32,
    ca_presented_time_secs: f64,
) {
    if handle.is_null() || frame_id == 0 {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let present_ts_us = ca_media_time_to_monotonic_us(ca_presented_time_secs);
    viewer.presented_frames.fetch_add(1, Ordering::Relaxed);
    viewer.session.frame_presented(frame_id, present_ts_us);
}

/// Translate a normalized touch event (`norm_x, norm_y in [0.0, 1.0]`) into 32-byte wire
/// `InputEvent`s (`MouseAbs` / `MouseButton`) and forward over `SessionRole::Input`.
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_send_touch(
    handle: *mut c_void,
    action: i32,
    norm_x: f32,
    norm_y: f32,
    ts_us: u64,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    let event_ts_us = if ts_us > 0 { ts_us } else { now_monotonic_us() };
    let events = touch_to_input_events(&viewer.input_seq, action, norm_x, norm_y, event_ts_us);
    for ev in events.into_iter().flatten() {
        viewer.session.send(SessionCommand::ForwardInput(ev));
    }
}

/// Request an immediate recovery IDR keyframe (useful after foreground resume on iPadOS).
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_force_keyframe(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    viewer.session.send(SessionCommand::ForceKeyframe);
}

/// Send an ungated 3x redundant `ReleaseAll` burst (call when iPadOS app moves to background).
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_release_all_keys(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    viewer.session.send(SessionCommand::ReleaseAllNow);
}

/// Freeze and dump the always-on ~1 MiB `rtrb` flight-recorder ring to `path` as JSONL.
///
/// # Safety
/// - `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`].
/// - `path` and `reason` must be null or valid NUL-terminated UTF-8 C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_dump_flight_recorder(
    handle: *mut c_void,
    path: *const c_char,
    reason: *const c_char,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
    let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
    // SAFETY: Caller guarantees `path` and `reason` are null or valid C strings.
    let Some(out_path) = (unsafe { cstr_to_option(path) }) else {
        return;
    };
    // SAFETY: Caller guarantees `reason` is null or a valid C string.
    let reason_str = unsafe { cstr_to_option(reason) }.unwrap_or_else(|| "ios_probe".to_owned());
    viewer
        .session
        .dump_flight_recorder(PathBuf::from(out_path), reason_str);
}

/// Return the latest live viewer stats snapshot serialized as a heap-allocated NUL-terminated
/// UTF-8 JSON C string. The caller MUST free the returned pointer via
/// [`plugged_in_ios_free_string`].
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_get_stats_json(handle: *mut c_void) -> *mut c_char {
    let json = if handle.is_null() {
        "{\"status\":\"stopped\"}".to_owned()
    } else {
        // SAFETY: Caller guarantees `handle` is a live `IosViewerHandle` pointer.
        let viewer = unsafe { &*handle.cast::<IosViewerHandle>() };
        viewer
            .state
            .lock()
            .ok()
            .and_then(|st| serde_json::to_string(&st.snapshot).ok())
            .unwrap_or_else(|| "{\"status\":\"error\"}".to_owned())
    };

    let clean = json.replace('\0', "");
    match CString::new(clean) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Free a C string previously returned by [`plugged_in_ios_get_stats_json`].
///
/// # Safety
/// `ptr` must be null or a pointer returned by [`plugged_in_ios_get_stats_json`] that has not
/// yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Reclaims the `CString` allocated by `CString::into_raw` in `plugged_in_ios_get_stats_json`.
    unsafe { drop(CString::from_raw(ptr)) };
}

/// Shut down the live iPadOS/iOS viewer session and free the opaque native handle.
///
/// # Safety
/// `handle` must be null or a live handle returned by [`plugged_in_ios_start_viewer`] that is not
/// used again after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugged_in_ios_stop_viewer(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Reconstructs the `Box<IosViewerHandle>` originally created by
    // `plugged_in_ios_start_viewer`, disables frame callbacks, shuts down the session, and frees it.
    let viewer = unsafe { Box::from_raw(handle.cast::<IosViewerHandle>()) };
    viewer.active.store(false, Ordering::Release);
    viewer.session.shutdown();
    drop(viewer);
}
