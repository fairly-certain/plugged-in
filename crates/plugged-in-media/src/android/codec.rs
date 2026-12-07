//! Clean-room Android NDK `AMediaCodec` hardware HEVC decoder (`video/hevc`).
//!
//! Derived strictly from the official Android NDK C headers:
//! - `<media/NdkMediaCodec.h>`
//! - `<media/NdkMediaFormat.h>`
//! - `<media/NdkMediaError.h>`
//! - `<android/native_window.h>`
//!
//! Renders zero-copy directly onto a retained `ANativeWindow*` (e.g. from an Android
//! `SurfaceView`) when attached, emitting [`DecodedOutput::RenderedToSurface`], or
//! discards output buffers cleanly when running without a surface ([`DecodedOutput::Discarded`]).

use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, c_char, c_long, c_void};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::decoder::{DecodedOutput, DecoderFactory, VideoDecoder};
use crate::now_monotonic_us;
use crate::types::{ColorMatrix, EncodedFrame, HevcParamSets, MediaError, PixelFormat};

/// Opaque Android NDK native window handle (`struct ANativeWindow` in `<android/native_window.h>`).
#[repr(C)]
pub struct ANativeWindow {
    _private: [u8; 0],
}

/// Opaque Android NDK codec handle (`struct AMediaCodec` in `<media/NdkMediaCodec.h>`).
#[repr(C)]
struct AMediaCodec {
    _private: [u8; 0],
}

/// Opaque Android NDK format handle (`struct AMediaFormat` in `<media/NdkMediaFormat.h>`).
#[repr(C)]
struct AMediaFormat {
    _private: [u8; 0],
}

/// Opaque Android NDK crypto handle (`struct AMediaCrypto` in `<media/NdkMediaCrypto.h>`).
#[repr(C)]
struct AMediaCrypto {
    _private: [u8; 0],
}

/// Exact C layout of `struct AMediaCodecBufferInfo` from `<media/NdkMediaCodec.h>`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct AMediaCodecBufferInfo {
    offset: i32,
    size: i32,
    presentation_time_us: i64,
    flags: u32,
}

const AMEDIA_OK: i32 = 0;
const AMEDIACODEC_BUFFER_FLAG_KEY_FRAME: u32 = 1;
const AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED: isize = -3;
const AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED: isize = -2;
const AMEDIACODEC_INFO_TRY_AGAIN_LATER: isize = -1;

const MIME_HEVC: &CStr = c"video/hevc";
const OPERATING_RATE_FPS: i32 = 120;
const PRIORITY_REALTIME: i32 = 0;
const INPUT_DEQUEUE_TIMEOUT_US: i64 = 5_000;
const OUTPUT_FIRST_POLL_TIMEOUT_US: i64 = 2_000;
const MAX_IN_FLIGHT_META: usize = 64;

#[link(name = "android")]
unsafe extern "C" {
    fn ANativeWindow_acquire(window: *mut ANativeWindow);
    fn ANativeWindow_release(window: *mut ANativeWindow);
}

#[link(name = "mediandk")]
unsafe extern "C" {
    static AMEDIAFORMAT_KEY_MIME: *const c_char;
    static AMEDIAFORMAT_KEY_WIDTH: *const c_char;
    static AMEDIAFORMAT_KEY_HEIGHT: *const c_char;
    static AMEDIAFORMAT_KEY_LOW_LATENCY: *const c_char;
    static AMEDIAFORMAT_KEY_PRIORITY: *const c_char;
    static AMEDIAFORMAT_KEY_OPERATING_RATE: *const c_char;
    static AMEDIAFORMAT_KEY_CSD_0: *const c_char;

    fn AMediaCodec_createDecoderByType(mime_type: *const c_char) -> *mut AMediaCodec;
    fn AMediaCodec_delete(codec: *mut AMediaCodec) -> i32;
    fn AMediaCodec_configure(
        codec: *mut AMediaCodec,
        format: *const AMediaFormat,
        surface: *mut ANativeWindow,
        crypto: *mut AMediaCrypto,
        flags: u32,
    ) -> i32;
    fn AMediaCodec_start(codec: *mut AMediaCodec) -> i32;
    fn AMediaCodec_stop(codec: *mut AMediaCodec) -> i32;
    fn AMediaCodec_flush(codec: *mut AMediaCodec) -> i32;
    fn AMediaCodec_getInputBuffer(
        codec: *mut AMediaCodec,
        idx: usize,
        out_size: *mut usize,
    ) -> *mut u8;
    fn AMediaCodec_dequeueInputBuffer(codec: *mut AMediaCodec, timeout_us: i64) -> isize;
    fn AMediaCodec_queueInputBuffer(
        codec: *mut AMediaCodec,
        idx: usize,
        offset: c_long,
        size: usize,
        time: u64,
        flags: u32,
    ) -> i32;
    fn AMediaCodec_dequeueOutputBuffer(
        codec: *mut AMediaCodec,
        info: *mut AMediaCodecBufferInfo,
        timeout_us: i64,
    ) -> isize;
    fn AMediaCodec_releaseOutputBuffer(codec: *mut AMediaCodec, idx: usize, render: bool) -> i32;
    fn AMediaCodec_setOutputSurface(codec: *mut AMediaCodec, surface: *mut ANativeWindow) -> i32;
    fn AMediaCodec_getName(codec: *mut AMediaCodec, out_name: *mut *mut c_char) -> i32;
    fn AMediaCodec_releaseName(codec: *mut AMediaCodec, name: *mut c_char);

    fn AMediaFormat_new() -> *mut AMediaFormat;
    fn AMediaFormat_delete(format: *mut AMediaFormat) -> i32;
    fn AMediaFormat_setInt32(format: *mut AMediaFormat, name: *const c_char, value: i32);
    fn AMediaFormat_setString(format: *mut AMediaFormat, name: *const c_char, value: *const c_char);
    fn AMediaFormat_setBuffer(
        format: *mut AMediaFormat,
        name: *const c_char,
        data: *const c_void,
        size: usize,
    );
}

/// Thread-safe retained wrapper around an Android `ANativeWindow*`.
///
/// Acquires a reference on [`Clone`] or [`Self::acquire_raw`] and releases it on [`Drop`] via
/// `ANativeWindow_release`.
pub struct SendNativeWindow {
    ptr: NonNull<ANativeWindow>,
}

// SAFETY: Android's `ANativeWindow` reference count (`acquire`/`release`) is atomic and
// thread-safe, and `AMediaCodec_configure` / `AMediaCodec_setOutputSurface` accept a retained
// `ANativeWindow*` created on a UI/JNI thread and passed to the decoder thread.
unsafe impl Send for SendNativeWindow {}
// SAFETY: Sharing immutable access to `SendNativeWindow` only reads the pointer or clones via
// thread-safe `ANativeWindow_acquire`.
unsafe impl Sync for SendNativeWindow {}

impl SendNativeWindow {
    /// Wrap a raw `ANativeWindow*` whose reference count was **already** incremented by the
    /// caller (for example, directly returned by `ANativeWindow_fromSurface`).
    ///
    /// # Safety
    /// `ptr` must either be null or a valid, retained `ANativeWindow*` whose ownership is
    /// transferred to this `SendNativeWindow`.
    pub unsafe fn from_retained_raw(ptr: *mut ANativeWindow) -> Option<Self> {
        NonNull::new(ptr).map(|nn| Self { ptr: nn })
    }

    /// Acquire a new reference to a borrowed `ANativeWindow*` via `ANativeWindow_acquire`.
    ///
    /// # Safety
    /// `ptr` must either be null or a valid `ANativeWindow*` alive for the duration of this call.
    pub unsafe fn acquire_raw(ptr: *mut ANativeWindow) -> Option<Self> {
        let nn = NonNull::new(ptr)?;
        // SAFETY: Caller guarantees `nn` points to a valid `ANativeWindow`.
        unsafe { ANativeWindow_acquire(nn.as_ptr()) };
        Some(Self { ptr: nn })
    }

    /// Raw pointer to the retained `ANativeWindow`.
    #[inline]
    pub fn as_ptr(&self) -> *mut ANativeWindow {
        self.ptr.as_ptr()
    }
}

impl Clone for SendNativeWindow {
    fn clone(&self) -> Self {
        // SAFETY: `self.ptr` is a valid retained `ANativeWindow*`; incrementing its refcount
        // produces a second independent owner that will release on drop.
        unsafe { ANativeWindow_acquire(self.ptr.as_ptr()) };
        Self { ptr: self.ptr }
    }
}

impl Drop for SendNativeWindow {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` owns one reference acquired via `ANativeWindow_fromSurface` or
        // `ANativeWindow_acquire`; releasing it exactly once on drop balances the refcount.
        unsafe { ANativeWindow_release(self.ptr.as_ptr()) };
    }
}

impl std::fmt::Debug for SendNativeWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendNativeWindow")
            .field("ptr", &self.ptr)
            .finish()
    }
}

/// Build Annex-B `csd-0` (`00 00 00 01 || VPS || 00 00 00 01 || SPS || 00 00 00 01 || PPS`).
fn build_hevc_csd0(ps: &HevcParamSets) -> Vec<u8> {
    const START_CODE: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
    let mut csd = Vec::with_capacity(ps.vps.len() + ps.sps.len() + ps.pps.len() + 12);
    csd.extend_from_slice(&START_CODE);
    csd.extend_from_slice(&ps.vps);
    csd.extend_from_slice(&START_CODE);
    csd.extend_from_slice(&ps.sps);
    csd.extend_from_slice(&START_CODE);
    csd.extend_from_slice(&ps.pps);
    csd
}

#[derive(Clone, Copy, Debug)]
struct InFlightFrame {
    reasm_done_us: u64,
    width: u32,
    height: u32,
}

/// Hardware HEVC decoder backed by Android NDK `AMediaCodec`.
///
/// Lazy-initializes on the first keyframe carrying [`HevcParamSets`], configures
/// `low-latency = 1`, `priority = 0`, `operating-rate = 120`, and `csd-0`, and renders
/// zero-copy directly to an attached `ANativeWindow*` when available.
pub struct AndroidHevcDecoder {
    codec: Option<NonNull<AMediaCodec>>,
    codec_started: bool,
    configured_with_surface: bool,
    active_window: Option<SendNativeWindow>,
    shared_window: Option<Arc<Mutex<Option<SendNativeWindow>>>>,
    shared_generation: Option<Arc<AtomicU64>>,
    applied_generation: u64,
    width: u32,
    height: u32,
    codec_name: Option<String>,
    backend_tag: &'static str,
    annex_b_buf: Vec<u8>,
    in_flight: HashMap<u32, InFlightFrame>,
    pending: VecDeque<Result<DecodedOutput, MediaError>>,
    notify: Option<Arc<dyn Fn() + Send + Sync>>,
}

// SAFETY: `AndroidHevcDecoder` owns its `AMediaCodec*` exclusively and is only accessed via
// `&mut self` (`VideoDecoder: Send`). Android NDK `AMediaCodec` supports being used from a single
// owning thread after creation/transfer.
unsafe impl Send for AndroidHevcDecoder {}

impl AndroidHevcDecoder {
    /// Create a new lazy-initialized Android HEVC decoder targeting an optional `ANativeWindow`.
    #[must_use]
    pub fn new(width: u32, height: u32, window: Option<SendNativeWindow>) -> Self {
        Self {
            codec: None,
            codec_started: false,
            configured_with_surface: false,
            active_window: window,
            shared_window: None,
            shared_generation: None,
            applied_generation: 0,
            width,
            height,
            codec_name: None,
            backend_tag: "mediacodec-hevc",
            annex_b_buf: Vec::with_capacity(256 * 1024),
            in_flight: HashMap::with_capacity(MAX_IN_FLIGHT_META),
            pending: VecDeque::with_capacity(16),
            notify: None,
        }
    }

    fn with_shared_surface(
        width: u32,
        height: u32,
        shared_window: Arc<Mutex<Option<SendNativeWindow>>>,
        shared_generation: Arc<AtomicU64>,
        notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let initial_gen = shared_generation.load(Ordering::Acquire);
        let initial_win = shared_window.lock().ok().and_then(|g| g.clone());
        let mut dec = Self::new(width, height, initial_win);
        dec.shared_window = Some(shared_window);
        dec.shared_generation = Some(shared_generation);
        dec.applied_generation = initial_gen;
        dec.notify = notify;
        dec
    }

    /// Underlying Android MediaCodec component name (e.g. `"c2.qti.hevc.decoder"`) once started.
    #[must_use]
    pub fn codec_name(&self) -> Option<&str> {
        self.codec_name.as_deref()
    }

    fn teardown_codec(&mut self) {
        if let Some(codec) = self.codec.take() {
            if self.codec_started {
                // SAFETY: `codec` is a valid started `AMediaCodec*` owned exclusively by `self`.
                let _ = unsafe { AMediaCodec_stop(codec.as_ptr()) };
                self.codec_started = false;
            }
            // SAFETY: `codec` is a valid `AMediaCodec*` owned exclusively by `self` and will not
            // be used again after `take()`.
            let _ = unsafe { AMediaCodec_delete(codec.as_ptr()) };
        }
        self.configured_with_surface = false;
        self.in_flight.clear();
    }

    /// Synchronize with any surface attach/swap/detach performed by the JNI layer.
    /// Returns `true` if the codec was torn down and must be reinitialized on the next keyframe.
    fn sync_shared_surface(&mut self) -> bool {
        let (Some(shared_gen), Some(shared_win)) = (&self.shared_generation, &self.shared_window)
        else {
            return false;
        };
        let current_gen = shared_gen.load(Ordering::Acquire);
        if current_gen == self.applied_generation {
            return false;
        }
        let next_window = shared_win.lock().ok().and_then(|g| g.clone());
        self.applied_generation = current_gen;

        if let Some(codec) = self.codec {
            match (&next_window, self.configured_with_surface) {
                (Some(win), true) => {
                    // SAFETY: `codec` is configured with an output surface and `win` is a retained
                    // `ANativeWindow*`. On failure we fall back to teardown + keyframe re-init.
                    let st = unsafe { AMediaCodec_setOutputSurface(codec.as_ptr(), win.as_ptr()) };
                    if st == AMEDIA_OK {
                        self.active_window = next_window;
                        return false;
                    }
                    self.active_window = next_window;
                    self.teardown_codec();
                    return true;
                }
                _ => {
                    // Transitioning None <-> Some surface requires re-configuring `AMediaCodec`.
                    self.active_window = next_window;
                    self.teardown_codec();
                    return true;
                }
            }
        }

        self.active_window = next_window;
        false
    }

    fn configure_and_start(
        &mut self,
        width: u32,
        height: u32,
        ps: &HevcParamSets,
    ) -> Result<(), MediaError> {
        self.teardown_codec();

        // SAFETY: `MIME_HEVC` is a static NUL-terminated C string `"video/hevc"`.
        let raw_codec = unsafe { AMediaCodec_createDecoderByType(MIME_HEVC.as_ptr()) };
        let codec = NonNull::new(raw_codec).ok_or_else(|| {
            MediaError::Unavailable("AMediaCodec_createDecoderByType(\"video/hevc\") failed".into())
        })?;

        // SAFETY: `AMediaFormat_new` allocates a new `AMediaFormat` with no preconditions.
        let raw_fmt = unsafe { AMediaFormat_new() };
        let Some(fmt) = NonNull::new(raw_fmt) else {
            // SAFETY: `codec` was just created and is not started.
            let _ = unsafe { AMediaCodec_delete(codec.as_ptr()) };
            return Err(MediaError::Unavailable("AMediaFormat_new() failed".into()));
        };

        let csd0 = build_hevc_csd0(ps);

        // SAFETY: `fmt` is a valid `AMediaFormat*`; all `AMEDIAFORMAT_KEY_*` externs are API 30+
        // symbols in `libmediandk.so`; `csd0` is valid for the duration of `setBuffer` (which
        // copies the bytes into the format per NDK documentation).
        unsafe {
            AMediaFormat_setString(fmt.as_ptr(), AMEDIAFORMAT_KEY_MIME, MIME_HEVC.as_ptr());
            AMediaFormat_setInt32(fmt.as_ptr(), AMEDIAFORMAT_KEY_WIDTH, width as i32);
            AMediaFormat_setInt32(fmt.as_ptr(), AMEDIAFORMAT_KEY_HEIGHT, height as i32);
            AMediaFormat_setInt32(fmt.as_ptr(), AMEDIAFORMAT_KEY_LOW_LATENCY, 1);
            AMediaFormat_setInt32(fmt.as_ptr(), AMEDIAFORMAT_KEY_PRIORITY, PRIORITY_REALTIME);
            AMediaFormat_setInt32(
                fmt.as_ptr(),
                AMEDIAFORMAT_KEY_OPERATING_RATE,
                OPERATING_RATE_FPS,
            );
            AMediaFormat_setBuffer(
                fmt.as_ptr(),
                AMEDIAFORMAT_KEY_CSD_0,
                csd0.as_ptr().cast::<c_void>(),
                csd0.len(),
            );
        }

        let surface_ptr = self
            .active_window
            .as_ref()
            .map_or(ptr::null_mut(), SendNativeWindow::as_ptr);

        // SAFETY: `codec` is unconfigured, `fmt` is populated, `surface_ptr` is either null or a
        // retained `ANativeWindow*` held in `self.active_window` across the codec's lifetime.
        let cfg_status = unsafe {
            AMediaCodec_configure(codec.as_ptr(), fmt.as_ptr(), surface_ptr, ptr::null_mut(), 0)
        };
        // SAFETY: `fmt` is no longer needed after `AMediaCodec_configure`.
        let _ = unsafe { AMediaFormat_delete(fmt.as_ptr()) };

        if cfg_status != AMEDIA_OK {
            // SAFETY: `codec` failed configuration and must be deleted.
            let _ = unsafe { AMediaCodec_delete(codec.as_ptr()) };
            return Err(MediaError::OsStatus {
                context: "AMediaCodec_configure",
                status: cfg_status,
            });
        }

        // SAFETY: `codec` was configured successfully above.
        let start_status = unsafe { AMediaCodec_start(codec.as_ptr()) };
        if start_status != AMEDIA_OK {
            // SAFETY: `codec` failed to start and must be deleted.
            let _ = unsafe { AMediaCodec_delete(codec.as_ptr()) };
            return Err(MediaError::OsStatus {
                context: "AMediaCodec_start",
                status: start_status,
            });
        }

        // Query the selected MediaCodec component name (e.g. `c2.qti.hevc.decoder`) for telemetry.
        let mut name_ptr: *mut c_char = ptr::null_mut();
        // SAFETY: `codec` is valid and `name_ptr` is a valid out-pointer; if `AMediaCodec_getName`
        // returns `AMEDIA_OK` and a non-null string, we release it with `AMediaCodec_releaseName`.
        let name_status = unsafe { AMediaCodec_getName(codec.as_ptr(), &mut name_ptr) };
        if name_status == AMEDIA_OK && !name_ptr.is_null() {
            // SAFETY: `name_ptr` is a valid NUL-terminated string owned by `AMediaCodec` until
            // `AMediaCodec_releaseName`.
            let name_str = unsafe { CStr::from_ptr(name_ptr) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: Releases the string returned by `AMediaCodec_getName`.
            unsafe { AMediaCodec_releaseName(codec.as_ptr(), name_ptr) };
            self.backend_tag = classify_backend_tag(&name_str);
            self.codec_name = Some(name_str);
        } else {
            self.backend_tag = "mediacodec-hevc";
            self.codec_name = None;
        }

        self.codec = Some(codec);
        self.codec_started = true;
        self.configured_with_surface = !surface_ptr.is_null();
        self.width = width;
        self.height = height;
        Ok(())
    }

    fn drain_outputs(&mut self, first_timeout_us: i64) {
        let Some(codec) = self.codec else {
            return;
        };
        let mut timeout = first_timeout_us;
        let mut produced = false;

        loop {
            let mut info = AMediaCodecBufferInfo::default();
            // SAFETY: `codec` is started and `info` is a valid writable `AMediaCodecBufferInfo`.
            let idx = unsafe { AMediaCodec_dequeueOutputBuffer(codec.as_ptr(), &mut info, timeout) };
            timeout = 0;

            if idx >= 0 {
                let decode_done_us = now_monotonic_us();
                let render = self.configured_with_surface;
                // SAFETY: `idx` was just returned by `AMediaCodec_dequeueOutputBuffer` and is
                // non-negative; releasing with `render = true` renders zero-copy to the attached
                // `ANativeWindow`.
                let rel_status =
                    unsafe { AMediaCodec_releaseOutputBuffer(codec.as_ptr(), idx as usize, render) };
                if rel_status != AMEDIA_OK {
                    self.pending.push_back(Err(MediaError::OsStatus {
                        context: "AMediaCodec_releaseOutputBuffer",
                        status: rel_status,
                    }));
                    produced = true;
                    break;
                }

                let frame_id = info.presentation_time_us.max(0) as u32;
                let meta = self.in_flight.remove(&frame_id).unwrap_or(InFlightFrame {
                    reasm_done_us: decode_done_us,
                    width: self.width,
                    height: self.height,
                });

                let out = if render {
                    DecodedOutput::RenderedToSurface {
                        frame_id,
                        width: meta.width,
                        height: meta.height,
                        decode_done_us,
                        reasm_done_us: meta.reasm_done_us,
                    }
                } else {
                    DecodedOutput::Discarded {
                        frame_id,
                        width: meta.width,
                        height: meta.height,
                        decode_done_us,
                        reasm_done_us: meta.reasm_done_us,
                    }
                };
                self.pending.push_back(Ok(out));
                produced = true;
            } else if idx == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED
                || idx == AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED
            {
                continue;
            } else if idx == AMEDIACODEC_INFO_TRY_AGAIN_LATER {
                break;
            } else {
                self.pending.push_back(Err(MediaError::OsStatus {
                    context: "AMediaCodec_dequeueOutputBuffer",
                    status: idx as i32,
                }));
                produced = true;
                break;
            }
        }

        if produced && let Some(ref cb) = self.notify {
            cb();
        }
    }
}

impl Drop for AndroidHevcDecoder {
    fn drop(&mut self) {
        self.teardown_codec();
    }
}

impl VideoDecoder for AndroidHevcDecoder {
    fn backend_name(&self) -> &'static str {
        self.backend_tag
    }

    fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError> {
        let surface_reinit = self.sync_shared_surface();
        let dims_changed =
            self.codec.is_some() && (frame.width != self.width || frame.height != self.height);

        if surface_reinit || dims_changed || self.codec.is_none() {
            let Some(ps) = frame.param_sets.as_ref().filter(|ps| !ps.is_empty()) else {
                if dims_changed {
                    self.teardown_codec();
                }
                return Err(MediaError::AwaitingKeyframe);
            };
            if !frame.is_keyframe {
                return Err(MediaError::AwaitingKeyframe);
            }
            let w = frame.width.max(16);
            let h = frame.height.max(16);
            self.configure_and_start(w, h, ps)?;
        }

        // Non-blocking drain first so any previously completed buffers are freed back to the codec.
        self.drain_outputs(0);

        frame.to_annex_b_streaming(&mut self.annex_b_buf, false, false)?;
        if self.annex_b_buf.is_empty() {
            return Err(MediaError::InvalidBitstream(
                "empty Annex-B HEVC access unit".into(),
            ));
        }

        let Some(codec) = self.codec else {
            return Err(MediaError::AwaitingKeyframe);
        };

        // Dequeue an input buffer; if transiently full, drain outputs once and retry.
        // SAFETY: `codec` is a valid started `AMediaCodec*`.
        let mut input_idx =
            unsafe { AMediaCodec_dequeueInputBuffer(codec.as_ptr(), INPUT_DEQUEUE_TIMEOUT_US) };
        if input_idx == AMEDIACODEC_INFO_TRY_AGAIN_LATER {
            self.drain_outputs(0);
            // SAFETY: `codec` is a valid started `AMediaCodec*`.
            input_idx =
                unsafe { AMediaCodec_dequeueInputBuffer(codec.as_ptr(), INPUT_DEQUEUE_TIMEOUT_US) };
        }
        if input_idx < 0 {
            return Err(MediaError::FrameDropped(format!(
                "AMediaCodec_dequeueInputBuffer timed out / status={input_idx}"
            )));
        }

        let idx = input_idx as usize;
        let mut buf_cap: usize = 0;
        // SAFETY: `idx` was just dequeued from `codec`; `buf_cap` receives the buffer capacity.
        let buf_ptr =
            unsafe { AMediaCodec_getInputBuffer(codec.as_ptr(), idx, &mut buf_cap) };
        if buf_ptr.is_null() || buf_cap < self.annex_b_buf.len() {
            // Return the unused input buffer to the codec with size 0 so it doesn't leak.
            // SAFETY: `idx` is a valid dequeued input buffer index.
            let _ = unsafe {
                AMediaCodec_queueInputBuffer(codec.as_ptr(), idx, 0, 0, u64::from(frame.frame_id), 0)
            };
            return Err(MediaError::InvalidBitstream(format!(
                "AMediaCodec input buffer too small (cap={buf_cap}, needed={})",
                self.annex_b_buf.len()
            )));
        }

        // SAFETY: `buf_ptr` is valid for writes up to `buf_cap >= self.annex_b_buf.len()` bytes
        // and does not overlap `self.annex_b_buf`.
        unsafe {
            ptr::copy_nonoverlapping(self.annex_b_buf.as_ptr(), buf_ptr, self.annex_b_buf.len());
        }

        let flags = if frame.is_keyframe {
            AMEDIACODEC_BUFFER_FLAG_KEY_FRAME
        } else {
            0
        };

        // SAFETY: `idx` is a valid dequeued input buffer filled with `self.annex_b_buf.len()`
        // bytes. Passing `frame.frame_id` as `presentationTimeUs` lets output buffers correlate
        // back to the exact `frame_id`.
        let q_status = unsafe {
            AMediaCodec_queueInputBuffer(
                codec.as_ptr(),
                idx,
                0,
                self.annex_b_buf.len(),
                u64::from(frame.frame_id),
                flags,
            )
        };
        if q_status != AMEDIA_OK {
            return Err(MediaError::OsStatus {
                context: "AMediaCodec_queueInputBuffer",
                status: q_status,
            });
        }

        if self.in_flight.len() >= MAX_IN_FLIGHT_META {
            let min_keep = frame.frame_id.saturating_sub(32);
            self.in_flight.retain(|&fid, _| fid >= min_keep);
        }
        self.in_flight.insert(
            frame.frame_id,
            InFlightFrame {
                reasm_done_us,
                width: frame.width,
                height: frame.height,
            },
        );

        // Drain any immediately completed output frames (brief poll on first dequeue).
        self.drain_outputs(OUTPUT_FIRST_POLL_TIMEOUT_US);
        Ok(())
    }

    fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>> {
        if self.pending.is_empty() {
            self.drain_outputs(0);
        }
        self.pending.pop_front()
    }

    fn reset(&mut self) {
        if let Some(codec) = self.codec
            && self.codec_started
        {
            // SAFETY: `codec` is in executing state; flushing discards queued buffers cleanly.
            let _ = unsafe { AMediaCodec_flush(codec.as_ptr()) };
        }
        self.in_flight.clear();
        self.pending.clear();
    }

    fn on_frame_ready_notify(&mut self, cb: Arc<dyn Fn() + Send + Sync>) {
        self.notify = Some(cb);
    }
}

fn classify_backend_tag(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.contains("qti") || lower.contains("qcom") {
        "mediacodec-qti-hevc"
    } else if lower.contains("google") || lower.starts_with("c2.android.") {
        "mediacodec-sw-hevc"
    } else {
        "mediacodec-hw-hevc"
    }
}

/// [`DecoderFactory`] for Android `SurfaceView` sessions supporting dynamic `ANativeWindow*`
/// attach, swap, and detach from JNI `SurfaceHolder.Callback` events.
#[derive(Clone, Debug)]
pub struct AndroidSurfaceDecoderFactory {
    window: Arc<Mutex<Option<SendNativeWindow>>>,
    generation: Arc<AtomicU64>,
}

impl AndroidSurfaceDecoderFactory {
    /// Construct a factory with an optional initial retained `ANativeWindow`.
    #[must_use]
    pub fn new(initial_window: Option<SendNativeWindow>) -> Self {
        Self {
            window: Arc::new(Mutex::new(initial_window)),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Replace or clear the target `ANativeWindow` safely across threads.
    /// Active [`AndroidHevcDecoder`] instances created by this factory will adopt the new surface
    /// on the next submitted frame via `AMediaCodec_setOutputSurface` (or re-configure cleanly).
    pub fn set_window(&self, window: Option<SendNativeWindow>) {
        if let Ok(mut guard) = self.window.lock() {
            *guard = window;
            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    /// Returns `true` if a non-null `ANativeWindow` is currently attached.
    #[must_use]
    pub fn has_window(&self) -> bool {
        self.window.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Shared surface slot handle for direct inspection/integration.
    #[must_use]
    pub fn window_slot(&self) -> Arc<Mutex<Option<SendNativeWindow>>> {
        Arc::clone(&self.window)
    }
}

impl Default for AndroidSurfaceDecoderFactory {
    fn default() -> Self {
        Self::new(None)
    }
}

impl DecoderFactory for AndroidSurfaceDecoderFactory {
    fn create(
        &self,
        width: u32,
        height: u32,
        _pixel_format: PixelFormat,
        _matrix: ColorMatrix,
        notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Box<dyn VideoDecoder>, MediaError> {
        Ok(Box::new(AndroidHevcDecoder::with_shared_surface(
            width,
            height,
            Arc::clone(&self.window),
            Arc::clone(&self.generation),
            notify,
        )))
    }
}
