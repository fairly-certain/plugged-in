//! macOS `ScreenCaptureKit` host desktop audio capture (`SCStreamOutputTypeAudio`).
//!
//! Captures 48 kHz stereo desktop audio excluding the current process, converts
//! samples to interleaved native-endian `i16` stereo bytes via the portable
//! [`crate::audio_output::pcm`] helpers, and forwards them over a bounded
//! non-blocking channel so the ScreenCaptureKit audio callback never blocks.

use std::ffi::{c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use block2::RcBlock;
use objc2::runtime::{AnyClass, AnyObject, ClassBuilder, Sel};

use crate::audio_output::pcm::{AudioFormatSpec, convert_buffers_to_i16_stereo};
use crate::macos::capture::has_screen_capture_permission;
use crate::macos::ffi;

const AUDIO_OUTPUT_TYPE: isize = 1; // SCStreamOutputTypeAudio
const CHANNEL_CAPACITY: usize = 32;
const CANCEL_POLL: Duration = Duration::from_millis(25);

/// Timestamped chunk of interleaved native-endian `i16` stereo PCM bytes
/// captured directly in the ScreenCaptureKit audio callback.
#[derive(Debug, Clone)]
pub struct CapturedAudioChunk {
    pub pcm: Vec<u8>,
    pub captured: Instant,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct AudioStreamBasicDescription {
    m_sample_rate: f64,
    m_format_id: u32,
    m_format_flags: u32,
    m_bytes_per_packet: u32,
    m_frames_per_packet: u32,
    m_bytes_per_frame: u32,
    m_channels_per_frame: u32,
    m_bits_per_channel: u32,
    m_reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct AudioBuffer {
    m_number_channels: u32,
    m_data_byte_size: u32,
    m_data: *mut c_void,
}

// On 64-bit macOS, `AudioBufferList` has a 4-byte `mNumberBuffers`, 4 bytes of
// padding, and a flexible array of 16-byte `AudioBuffer` structs. Two slots cover
// both interleaved (1 buffer) and non-interleaved stereo (2 buffers).
#[repr(C)]
struct AudioBufferList2 {
    m_number_buffers: u32,
    m_buffers: [AudioBuffer; 2],
}

#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    fn CMSampleBufferDataIsReady(sbuf: ffi::CMSampleBufferRef) -> u8;
    fn CMAudioFormatDescriptionGetStreamBasicDescription(
        desc: ffi::CMFormatDescriptionRef,
    ) -> *const AudioStreamBasicDescription;
    fn CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
        sbuf: ffi::CMSampleBufferRef,
        buffer_list_size_needed_out: *mut usize,
        buffer_list_out: *mut AudioBufferList2,
        buffer_list_size: usize,
        block_buffer_structure_allocator: ffi::CFAllocatorRef,
        block_buffer_memory_allocator: ffi::CFAllocatorRef,
        flags: u32,
        block_buffer_out: *mut ffi::CMBlockBufferRef,
    ) -> ffi::OSStatus;
}

struct BlockBufferGuard(ffi::CMBlockBufferRef);

impl Drop for BlockBufferGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Retained by `CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer`.
            unsafe { ffi::CFRelease(self.0.cast()) };
        }
    }
}

/// RAII wrapper for a retained Objective-C object transferred across a channel so
/// unconsumed results are released automatically if the receiver cancels early.
struct RetainedObj(*mut c_void);

// SAFETY: Owns a retained Objective-C reference (`SCDisplay`) that is safe to release
// from any thread via `objc_msgSend(..., release)`.
unsafe impl Send for RetainedObj {}

impl RetainedObj {
    fn into_raw(mut self) -> *mut c_void {
        let ptr = self.0;
        self.0 = ptr::null_mut();
        ptr
    }
}

impl Drop for RetainedObj {
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn sel_registerName(name: *const c_char) -> *mut c_void;
            fn objc_msgSend();
        }
        // SAFETY: Releases the retained Objective-C object owned by `self`.
        unsafe {
            let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            msg_void(self.0, sel_registerName(c"release".as_ptr()));
        }
    }
}

struct ScAudioSharedState {
    stopping: AtomicBool,
    stopped: AtomicBool,
    overruns: AtomicU64,
    tx: SyncSender<CapturedAudioChunk>,
    last_error: Mutex<Option<String>>,
}

impl ScAudioSharedState {
    fn new(tx: SyncSender<CapturedAudioChunk>) -> Self {
        Self {
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            overruns: AtomicU64::new(0),
            tx,
            last_error: Mutex::new(None),
        }
    }

    fn deliver_pcm(&self, pcm: Vec<u8>, captured: Instant) {
        match self.tx.try_send(CapturedAudioChunk { pcm, captured }) {
            Ok(()) | Err(TrySendError::Disconnected(_)) => {}
            Err(TrySendError::Full(_)) => {
                self.overruns.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn record_error_nonblocking(&self, msg: String) {
        if let Ok(mut guard) = self.last_error.try_lock()
            && guard.is_none()
        {
            *guard = Some(msg);
        }
    }

    fn stop(&self, cause: String) {
        if let Ok(mut guard) = self.last_error.lock()
            && guard.is_none()
        {
            *guard = Some(cause);
        }
        self.stopped.store(true, Ordering::Release);
    }
}

unsafe fn sc_error_string(error: *mut c_void) -> String {
    // SAFETY: ScreenCaptureKit supplies a borrowed NSError or nil for this callback.
    let code = unsafe { error.cast::<AnyObject>().as_ref() }.map(|object| {
        // SAFETY: `NSError.code` returns `NSInteger`, pointer-sized on macOS.
        unsafe { objc2::msg_send![object, code] }
    });
    crate::decoder::screen_capture_stop(code, has_screen_capture_permission()).to_string()
}

unsafe fn extract_audio_i16_stereo(
    sample_buffer: ffi::CMSampleBufferRef,
) -> Result<Option<Vec<u8>>, String> {
    if sample_buffer.is_null() {
        return Ok(None);
    }
    // SAFETY: `sample_buffer` is a valid `CMSampleBufferRef` for the duration of the callback.
    unsafe {
        if CMSampleBufferDataIsReady(sample_buffer) == 0 {
            return Ok(None);
        }
        let fmt_desc = ffi::CMSampleBufferGetFormatDescription(sample_buffer);
        if fmt_desc.is_null() {
            return Ok(None);
        }
        let asbd_ptr = CMAudioFormatDescriptionGetStreamBasicDescription(fmt_desc);
        if asbd_ptr.is_null() {
            return Ok(None);
        }
        let asbd = *asbd_ptr;
        let Some(spec) = AudioFormatSpec::from_asbd(
            asbd.m_sample_rate,
            asbd.m_format_id,
            asbd.m_format_flags,
            asbd.m_channels_per_frame,
            asbd.m_bits_per_channel,
            asbd.m_bytes_per_frame,
        ) else {
            return Err(format!(
                "unsupported audio format: rate={} id=0x{:08x} flags=0x{:x} ch={} bits={} bpf={}",
                asbd.m_sample_rate,
                asbd.m_format_id,
                asbd.m_format_flags,
                asbd.m_channels_per_frame,
                asbd.m_bits_per_channel,
                asbd.m_bytes_per_frame,
            ));
        };

        let mut needed_size: usize = 0;
        let mut abl = AudioBufferList2 {
            m_number_buffers: 0,
            m_buffers: [
                AudioBuffer {
                    m_number_channels: 0,
                    m_data_byte_size: 0,
                    m_data: ptr::null_mut(),
                },
                AudioBuffer {
                    m_number_channels: 0,
                    m_data_byte_size: 0,
                    m_data: ptr::null_mut(),
                },
            ],
        };
        let mut block_buf: ffi::CMBlockBufferRef = ptr::null_mut();
        let status = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
            sample_buffer,
            &mut needed_size,
            &mut abl,
            size_of::<AudioBufferList2>(),
            ptr::null(),
            ptr::null(),
            0,
            &mut block_buf,
        );
        // Always release `block_buf` even if `status != 0` or an early return fires.
        let _block_guard = BlockBufferGuard(block_buf);
        if status != 0 {
            return Err(format!(
                "CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer failed: {status}"
            ));
        }
        if needed_size > size_of::<AudioBufferList2>() {
            return Err(format!(
                "audio buffer list too large: {needed_size} > {}",
                size_of::<AudioBufferList2>()
            ));
        }
        extract_audio_from_buffer_list(spec, &abl)
    }
}

unsafe fn extract_audio_from_buffer_list(
    spec: AudioFormatSpec,
    abl: &AudioBufferList2,
) -> Result<Option<Vec<u8>>, String> {
    let count = abl.m_number_buffers as usize;
    if count == 0 || count > 2 {
        return Err(format!("unsupported audio buffer count: {count}"));
    }

    let mut out = Vec::new();
    // SAFETY: Caller guarantees each non-null buffer pointer in `abl` is valid for
    // `m_data_byte_size` readable bytes for the duration of this call.
    let converted = unsafe {
        if count == 1 {
            let b0 = abl.m_buffers[0];
            if b0.m_data.is_null() || b0.m_data_byte_size == 0 {
                return Ok(None);
            }
            let s0 =
                std::slice::from_raw_parts(b0.m_data.cast::<u8>(), b0.m_data_byte_size as usize);
            convert_buffers_to_i16_stereo(spec, &[s0], &mut out)
        } else {
            let b0 = abl.m_buffers[0];
            let b1 = abl.m_buffers[1];
            if b0.m_data.is_null()
                || b1.m_data.is_null()
                || b0.m_data_byte_size == 0
                || b1.m_data_byte_size == 0
            {
                return Ok(None);
            }
            let s0 =
                std::slice::from_raw_parts(b0.m_data.cast::<u8>(), b0.m_data_byte_size as usize);
            let s1 =
                std::slice::from_raw_parts(b1.m_data.cast::<u8>(), b1.m_data_byte_size as usize);
            convert_buffers_to_i16_stereo(spec, &[s0, s1], &mut out)
        }
    };
    if !converted {
        return Err(format!(
            "audio buffer count {count} did not match format {spec:?}"
        ));
    }
    if out.is_empty() {
        return Ok(None);
    }
    Ok(Some(out))
}

unsafe extern "C" fn sc_audio_did_output_sample(
    this: *mut AnyObject,
    _cmd: Sel,
    _stream: *mut c_void,
    sample_buffer: ffi::CMSampleBufferRef,
    output_type: isize,
) {
    if output_type != AUDIO_OUTPUT_TYPE || this.is_null() || sample_buffer.is_null() {
        return;
    }
    // SAFETY: `this` is a live `PluggedInScAudioOutput` whose `_state` ivar owns an
    // `Arc<ScAudioSharedState>` reclaimed only in `dealloc` after all callbacks finish.
    let state_ptr = unsafe {
        let obj = &*this;
        let ivar = obj
            .class()
            .instance_variable(c"_state")
            .expect("_state ivar exists");
        *ivar.load::<*mut c_void>(obj)
    };
    if state_ptr.is_null() {
        return;
    }
    // SAFETY: Borrowed reference to live `ScAudioSharedState`.
    let state = unsafe { &*(state_ptr as *const ScAudioSharedState) };
    if state.stopping.load(Ordering::Relaxed) || state.stopped.load(Ordering::Acquire) {
        return;
    }
    let captured = Instant::now();
    // SAFETY: `sample_buffer` is a valid `CMSampleBufferRef` for this callback's duration.
    match unsafe { extract_audio_i16_stereo(sample_buffer) } {
        Ok(Some(pcm_bytes)) => state.deliver_pcm(pcm_bytes, captured),
        Ok(None) => {}
        Err(err) => {
            state.record_error_nonblocking(err);
        }
    }
}

unsafe extern "C" fn sc_audio_delegate_did_stop(
    this: *mut AnyObject,
    _cmd: Sel,
    _stream: *mut c_void,
    error: *mut c_void,
) {
    if this.is_null() {
        return;
    }
    // SAFETY: `this` is a live `PluggedInScAudioOutput` whose `_state` ivar points to
    // the live `Arc<ScAudioSharedState>`.
    let state_ptr = unsafe {
        let obj = &*this;
        let ivar = obj
            .class()
            .instance_variable(c"_state")
            .expect("_state ivar exists");
        *ivar.load::<*mut c_void>(obj)
    };
    if state_ptr.is_null() {
        return;
    }
    // SAFETY: Borrowed reference to live `ScAudioSharedState`.
    let state = unsafe { &*(state_ptr as *const ScAudioSharedState) };
    // SAFETY: `error` is a borrowed NSError or nil provided by ScreenCaptureKit.
    state.stop(unsafe { sc_error_string(error) });
}

unsafe extern "C" fn sc_audio_dealloc(this: *mut AnyObject, _cmd: Sel) {
    if this.is_null() {
        return;
    }
    #[repr(C)]
    struct ObjcSuper {
        receiver: *mut c_void,
        super_class: *const c_void,
    }
    #[link(name = "objc", kind = "dylib")]
    unsafe extern "C" {
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSendSuper();
    }
    // SAFETY: Reclaims the `Arc<ScAudioSharedState>` owned by this Obj-C instance exactly
    // once when its refcount hits 0 (after all SCK/GCD callbacks exit), then calls `[super dealloc]`.
    unsafe {
        let obj = &mut *this;
        let ivar = obj
            .class()
            .instance_variable(c"_state")
            .expect("_state ivar exists");
        let slot = ivar.load_mut::<*mut c_void>(obj);
        let state_ptr = *slot;
        *slot = ptr::null_mut();
        if !state_ptr.is_null() {
            drop(Arc::from_raw(state_ptr as *const ScAudioSharedState));
        }
        let super_cls = AnyClass::get(c"NSObject").expect("NSObject class");
        let mut sup = ObjcSuper {
            receiver: this.cast(),
            super_class: (super_cls as *const AnyClass).cast(),
        };
        let msg_super: unsafe extern "C" fn(*mut ObjcSuper, *mut c_void) =
            std::mem::transmute(objc_msgSendSuper as *const c_void);
        msg_super(&mut sup, sel_registerName(c"dealloc".as_ptr()));
    }
}

fn sc_audio_output_class() -> &'static AnyClass {
    static CLS: OnceLock<&'static AnyClass> = OnceLock::new();
    CLS.get_or_init(|| {
        let super_cls = AnyClass::get(c"NSObject").expect("NSObject class");
        let mut builder =
            ClassBuilder::new(c"PluggedInScAudioOutput", super_cls).expect("unique Obj-C class");
        builder.add_ivar::<*mut c_void>(c"_state");
        // SAFETY: Method signatures match `SCStreamOutput`, `SCStreamDelegate`, and `NSObject::dealloc`.
        unsafe {
            builder.add_method(
                Sel::register(c"stream:didOutputSampleBuffer:ofType:"),
                sc_audio_did_output_sample
                    as unsafe extern "C" fn(
                        *mut AnyObject,
                        Sel,
                        *mut c_void,
                        ffi::CMSampleBufferRef,
                        isize,
                    ),
            );
            builder.add_method(
                Sel::register(c"stream:didStopWithError:"),
                sc_audio_delegate_did_stop
                    as unsafe extern "C" fn(*mut AnyObject, Sel, *mut c_void, *mut c_void),
            );
            builder.add_method(
                Sel::register(c"dealloc"),
                sc_audio_dealloc as unsafe extern "C" fn(*mut AnyObject, Sel),
            );
        }
        builder.register()
    })
}

/// Live macOS `ScreenCaptureKit` desktop audio capturer delivering 48 kHz
/// interleaved native-endian `i16` stereo byte chunks.
pub struct MacAudioCapturer {
    stream: *mut c_void,
    output_obj: *mut c_void,
    queue: *mut c_void,
    state: Arc<ScAudioSharedState>,
    rx: Mutex<mpsc::Receiver<CapturedAudioChunk>>,
}

// SAFETY: Owns retained Obj-C `SCStream` + delegate + serial GCD queue; callbacks
// communicate exclusively through `Arc<ScAudioSharedState>`, and `Drop` stops the
// stream before releasing handles. `output_obj`'s `dealloc` owns its own `Arc`.
unsafe impl Send for MacAudioCapturer {}

impl std::fmt::Debug for MacAudioCapturer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacAudioCapturer")
            .field("overruns", &self.overruns())
            .finish_non_exhaustive()
    }
}

impl MacAudioCapturer {
    /// Start capturing desktop audio from the primary display (excluding this process).
    pub fn start() -> Result<Self, String> {
        Self::start_with_cancel(|| false)
    }

    /// Start capturing desktop audio while rechecking `is_cancelled` before and after
    /// display discovery and immediately prior to invoking `startCaptureWithCompletionHandler:`
    /// so revoked consent never starts ScreenCaptureKit.
    pub fn start_with_cancel<F>(mut is_cancelled: F) -> Result<Self, String>
    where
        F: FnMut() -> bool,
    {
        objc2::rc::autoreleasepool(|_| Self::start_inner(&mut is_cancelled))
    }

    fn start_inner(is_cancelled: &mut dyn FnMut() -> bool) -> Result<Self, String> {
        if is_cancelled() {
            return Err("audio capture cancelled before start".into());
        }
        if !has_screen_capture_permission() {
            return Err(
                "macOS Screen Recording TCC permission not granted (System Settings -> Privacy & Security -> Screen Recording)"
                    .into(),
            );
        }

        #[link(name = "CoreGraphics", kind = "framework")]
        unsafe extern "C" {
            fn CGMainDisplayID() -> u32;
        }
        #[link(name = "ScreenCaptureKit", kind = "framework")]
        unsafe extern "C" {}
        #[link(name = "Foundation", kind = "framework")]
        unsafe extern "C" {}
        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn objc_getClass(name: *const c_char) -> *mut c_void;
            fn sel_registerName(name: *const c_char) -> *mut c_void;
            fn objc_msgSend();
        }
        unsafe extern "C" {
            fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
            fn dispatch_release(obj: *mut c_void);
        }

        // Ensure CoreGraphics connection exists before `SCShareableContent` in CLI/headless runs.
        // SAFETY: Read-only CoreGraphics display ID query.
        let main_display_id = unsafe { CGMainDisplayID() };

        // SAFETY: Official ScreenCaptureKit + Foundation + libdispatch calls with exact ARM64
        // integer widths (`bool`, `isize`, `usize`, `u32`, `CMTime` by value).
        unsafe {
            let sel_alloc = sel_registerName(c"alloc".as_ptr());
            let sel_init = sel_registerName(c"init".as_ptr());
            let sel_retain = sel_registerName(c"retain".as_ptr());
            let sel_release = sel_registerName(c"release".as_ptr());

            let msg_0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_u32: unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32 =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_usize: unsafe extern "C" fn(*mut c_void, *mut c_void) -> usize =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_idx: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_usize: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_isize: unsafe extern "C" fn(*mut c_void, *mut c_void, isize) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_bool: unsafe extern "C" fn(*mut c_void, *mut c_void, bool) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_set_cmtime: unsafe extern "C" fn(*mut c_void, *mut c_void, ffi::CMTime) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let msg_responds: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> bool =
                std::mem::transmute(objc_msgSend as *const c_void);

            let cls_content = objc_getClass(c"SCShareableContent".as_ptr());
            let cls_filter = objc_getClass(c"SCContentFilter".as_ptr());
            let cls_sc_cfg = objc_getClass(c"SCStreamConfiguration".as_ptr());
            let cls_stream = objc_getClass(c"SCStream".as_ptr());
            let cls_array = objc_getClass(c"NSArray".as_ptr());
            if cls_content.is_null()
                || cls_filter.is_null()
                || cls_sc_cfg.is_null()
                || cls_stream.is_null()
                || cls_array.is_null()
            {
                return Err("ScreenCaptureKit runtime classes unavailable".into());
            }

            let deadline = Instant::now() + Duration::from_millis(1200);
            let sc_display: *mut c_void = loop {
                let (tx, rx) = mpsc::sync_channel::<Result<Option<RetainedObj>, String>>(1);
                let block = RcBlock::new(move |content: *mut c_void, error: *mut c_void| {
                    if !error.is_null() || content.is_null() {
                        let _ = tx.send(Err(sc_error_string(error)));
                        return;
                    }
                    let displays = msg_0(content, sel_registerName(c"displays".as_ptr()));
                    let count = if displays.is_null() {
                        0
                    } else {
                        msg_usize(displays, sel_registerName(c"count".as_ptr()))
                    };
                    let mut chosen: *mut c_void = ptr::null_mut();
                    for idx in 0..count {
                        let d =
                            msg_idx(displays, sel_registerName(c"objectAtIndex:".as_ptr()), idx);
                        if d.is_null() {
                            continue;
                        }
                        let did = msg_u32(d, sel_registerName(c"displayID".as_ptr()));
                        if did == main_display_id {
                            chosen = d;
                            break;
                        }
                        if chosen.is_null() {
                            chosen = d;
                        }
                    }
                    let owned = if chosen.is_null() {
                        None
                    } else {
                        let _ = msg_0(chosen, sel_retain);
                        Some(RetainedObj(chosen))
                    };
                    // If `rx` has already been dropped on cancellation, `owned` drops here
                    // (or inside `rx` when `rx` drops) and releases the retained `SCDisplay`.
                    let _ = tx.send(Ok(owned));
                });

                let msg_get_content: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    bool,
                    bool,
                    *const c_void,
                ) = std::mem::transmute(objc_msgSend as *const c_void);
                msg_get_content(
                    cls_content,
                    sel_registerName(
                        c"getShareableContentExcludingDesktopWindows:onScreenWindowsOnly:completionHandler:"
                            .as_ptr(),
                    ),
                    true,
                    true,
                    (&*block as *const block2::Block<_>).cast::<c_void>(),
                );

                let wait_deadline = Instant::now() + Duration::from_secs(5);
                let res = loop {
                    if is_cancelled() {
                        return Err("audio capture cancelled during display discovery".into());
                    }
                    let slice = wait_deadline
                        .saturating_duration_since(Instant::now())
                        .min(CANCEL_POLL);
                    match rx.recv_timeout(slice) {
                        Ok(v) => break Ok(v),
                        Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < wait_deadline => {}
                        Err(_) => break Err("SCShareableContent timed out after 5s".into()),
                    }
                };
                match res {
                    Ok(Ok(Some(display))) => {
                        if is_cancelled() {
                            drop(display);
                            return Err("audio capture cancelled after display discovery".into());
                        }
                        break display.into_raw();
                    }
                    Ok(Ok(None)) if Instant::now() < deadline => {
                        if is_cancelled() {
                            return Err("audio capture cancelled during display discovery".into());
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Ok(Ok(None)) => return Err("SCDisplay not found for audio capture".into()),
                    Ok(Err(e)) => return Err(e),
                    Err(e) => return Err(e),
                }
            };

            let empty_arr = msg_0(cls_array, sel_registerName(c"array".as_ptr()));
            let msg_init_filter: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const c_void);
            let filter = msg_init_filter(
                msg_0(cls_filter, sel_alloc),
                sel_registerName(c"initWithDisplay:excludingWindows:".as_ptr()),
                sc_display,
                empty_arr,
            );
            msg_void(sc_display, sel_release);
            if filter.is_null() {
                return Err("SCContentFilter initWithDisplay failed".into());
            }

            let sc_cfg = msg_0(msg_0(cls_sc_cfg, sel_alloc), sel_init);
            if sc_cfg.is_null() {
                msg_void(filter, sel_release);
                return Err("SCStreamConfiguration init failed".into());
            }
            let sel_responds = sel_registerName(c"respondsToSelector:".as_ptr());
            let sel_captures_audio = sel_registerName(c"setCapturesAudio:".as_ptr());
            if !msg_responds(sc_cfg, sel_responds, sel_captures_audio) {
                msg_void(sc_cfg, sel_release);
                msg_void(filter, sel_release);
                return Err("ScreenCaptureKit audio capture requires macOS 13+".into());
            }

            msg_set_bool(sc_cfg, sel_captures_audio, true);
            let sel_excludes_self = sel_registerName(c"setExcludesCurrentProcessAudio:".as_ptr());
            if msg_responds(sc_cfg, sel_responds, sel_excludes_self) {
                msg_set_bool(sc_cfg, sel_excludes_self, true);
            }
            msg_set_isize(sc_cfg, sel_registerName(c"setSampleRate:".as_ptr()), 48_000);
            msg_set_isize(sc_cfg, sel_registerName(c"setChannelCount:".as_ptr()), 2);
            // Minimal video configuration since ScreenCaptureKit requires valid dimensions.
            // No screen stream output is registered.
            msg_set_usize(sc_cfg, sel_registerName(c"setWidth:".as_ptr()), 2);
            msg_set_usize(sc_cfg, sel_registerName(c"setHeight:".as_ptr()), 2);
            msg_set_cmtime(
                sc_cfg,
                sel_registerName(c"setMinimumFrameInterval:".as_ptr()),
                ffi::CMTime::new(10, 1),
            );
            msg_set_bool(sc_cfg, sel_registerName(c"setShowsCursor:".as_ptr()), false);
            msg_set_isize(sc_cfg, sel_registerName(c"setQueueDepth:".as_ptr()), 3);

            let (tx, rx) = mpsc::sync_channel::<CapturedAudioChunk>(CHANNEL_CAPACITY);
            let state = Arc::new(ScAudioSharedState::new(tx));
            let state_raw = Arc::into_raw(Arc::clone(&state));

            let out_cls = sc_audio_output_class();
            let output_obj = msg_0(
                msg_0((out_cls as *const AnyClass).cast_mut().cast(), sel_alloc),
                sel_init,
            );
            let ivar = out_cls
                .instance_variable(c"_state")
                .expect("_state ivar exists");
            *ivar.load_mut::<*mut c_void>(&mut *output_obj.cast::<AnyObject>()) =
                state_raw as *mut c_void;

            let msg_init_stream: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const c_void);
            let stream = msg_init_stream(
                msg_0(cls_stream, sel_alloc),
                sel_registerName(c"initWithFilter:configuration:delegate:".as_ptr()),
                filter,
                sc_cfg,
                output_obj,
            );
            msg_void(filter, sel_release);
            msg_void(sc_cfg, sel_release);
            if stream.is_null() {
                msg_void(output_obj, sel_release);
                return Err("SCStream init failed for audio capture".into());
            }

            let queue = dispatch_queue_create(
                c"com.fairlycertain.pluggedin.sck.audio".as_ptr(),
                ptr::null(),
            );
            if queue.is_null() {
                msg_void(stream, sel_release);
                msg_void(output_obj, sel_release);
                return Err("dispatch_queue_create failed for audio capture".into());
            }

            let mut ns_err: *mut c_void = ptr::null_mut();
            let msg_add_out: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                isize,
                *mut c_void,
                *mut *mut c_void,
            ) -> bool = std::mem::transmute(objc_msgSend as *const c_void);
            let added = msg_add_out(
                stream,
                sel_registerName(c"addStreamOutput:type:sampleHandlerQueue:error:".as_ptr()),
                output_obj,
                AUDIO_OUTPUT_TYPE,
                queue,
                &mut ns_err,
            );
            if !added {
                let err_msg = if ns_err.is_null() {
                    "SCStream addStreamOutput failed for audio".into()
                } else {
                    sc_error_string(ns_err)
                };
                dispatch_release(queue);
                msg_void(stream, sel_release);
                msg_void(output_obj, sel_release);
                return Err(err_msg);
            }

            if is_cancelled() {
                let mut rem_err: *mut c_void = ptr::null_mut();
                let msg_rem: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    *mut c_void,
                    isize,
                    *mut *mut c_void,
                ) -> bool = std::mem::transmute(objc_msgSend as *const c_void);
                let _ = msg_rem(
                    stream,
                    sel_registerName(c"removeStreamOutput:type:error:".as_ptr()),
                    output_obj,
                    AUDIO_OUTPUT_TYPE,
                    &mut rem_err,
                );
                dispatch_release(queue);
                msg_void(stream, sel_release);
                msg_void(output_obj, sel_release);
                return Err("audio capture cancelled before ScreenCaptureKit start".into());
            }

            let (start_tx, start_rx) = mpsc::sync_channel::<Result<(), String>>(1);
            let start_block = RcBlock::new(move |err: *mut c_void| {
                if err.is_null() {
                    let _ = start_tx.send(Ok(()));
                } else {
                    let _ = start_tx.send(Err(sc_error_string(err)));
                }
            });
            let msg_start: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void) =
                std::mem::transmute(objc_msgSend as *const c_void);
            msg_start(
                stream,
                sel_registerName(c"startCaptureWithCompletionHandler:".as_ptr()),
                (&*start_block as *const block2::Block<_>).cast::<c_void>(),
            );

            let capturer = Self {
                stream,
                output_obj,
                queue,
                state,
                rx: Mutex::new(rx),
            };
            let start_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if is_cancelled() {
                    drop(capturer);
                    return Err("audio capture cancelled during ScreenCaptureKit start".into());
                }
                let slice = start_deadline
                    .saturating_duration_since(Instant::now())
                    .min(CANCEL_POLL);
                match start_rx.recv_timeout(slice) {
                    Ok(Ok(())) => {
                        if is_cancelled() {
                            drop(capturer);
                            return Err(
                                "audio capture cancelled after ScreenCaptureKit start".into()
                            );
                        }
                        return Ok(capturer);
                    }
                    Ok(Err(e)) => {
                        drop(capturer);
                        return Err(e);
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < start_deadline => {}
                    Err(_) => {
                        drop(capturer);
                        return Err("SCStream startCapture timed out after 5s for audio".into());
                    }
                }
            }
        }
    }

    /// Receive the next timestamped chunk of interleaved native-endian `i16` stereo PCM bytes.
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<CapturedAudioChunk, mpsc::RecvTimeoutError> {
        self.rx
            .lock()
            .map_err(|_| mpsc::RecvTimeoutError::Disconnected)?
            .recv_timeout(timeout)
    }

    /// Returns the first capture or stream-stop error observed, if any.
    pub fn last_error(&self) -> Option<String> {
        self.state.last_error.lock().ok()?.clone()
    }

    /// Cumulative number of audio chunks dropped due to a full capture channel.
    pub fn overruns(&self) -> u64 {
        self.state.overruns.load(Ordering::Relaxed)
    }
}

impl Drop for MacAudioCapturer {
    fn drop(&mut self) {
        self.state.stopping.store(true, Ordering::SeqCst);

        #[link(name = "objc", kind = "dylib")]
        unsafe extern "C" {
            fn sel_registerName(name: *const c_char) -> *mut c_void;
            fn objc_msgSend();
        }
        unsafe extern "C" {
            fn dispatch_release(obj: *mut c_void);
        }

        objc2::rc::autoreleasepool(|_| {
            // SAFETY: Wait for `stopCaptureWithCompletionHandler:` (bounded 2 s), remove the
            // audio output, and release our retained Obj-C and GCD handles. `output_obj`'s
            // `dealloc` reclaims its `Arc<ScAudioSharedState>` only after SCK/GCD drop their
            // final reference, preventing use-after-free on late callbacks.
            unsafe {
                let sel_release = sel_registerName(c"release".as_ptr());
                let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                    std::mem::transmute(objc_msgSend as *const c_void);

                if !self.stream.is_null() {
                    let (stop_tx, stop_rx) = mpsc::sync_channel::<()>(1);
                    let stop_block = RcBlock::new(move |_err: *mut c_void| {
                        let _ = stop_tx.send(());
                    });
                    let msg_stop: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void) =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    msg_stop(
                        self.stream,
                        sel_registerName(c"stopCaptureWithCompletionHandler:".as_ptr()),
                        (&*stop_block as *const block2::Block<_>).cast::<c_void>(),
                    );
                    let _ = stop_rx.recv_timeout(Duration::from_secs(2));

                    let mut ns_err: *mut c_void = ptr::null_mut();
                    let msg_rem: unsafe extern "C" fn(
                        *mut c_void,
                        *mut c_void,
                        *mut c_void,
                        isize,
                        *mut *mut c_void,
                    ) -> bool = std::mem::transmute(objc_msgSend as *const c_void);
                    let _ = msg_rem(
                        self.stream,
                        sel_registerName(c"removeStreamOutput:type:error:".as_ptr()),
                        self.output_obj,
                        AUDIO_OUTPUT_TYPE,
                        &mut ns_err,
                    );
                }

                if !self.queue.is_null() {
                    dispatch_release(self.queue);
                }
                if !self.stream.is_null() {
                    msg_void(self.stream, sel_release);
                }
                if !self.output_obj.is_null() {
                    msg_void(self.output_obj, sel_release);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_buffer_list2_matches_arm64_abi_layout() {
        assert_eq!(size_of::<AudioBuffer>(), 16);
        assert_eq!(size_of::<AudioBufferList2>(), 40);
        assert_eq!(align_of::<AudioBufferList2>(), 8);
    }

    #[test]
    fn buffer_list_delivery_preserves_pcm_timestamps_and_counts_overruns() {
        let mut left = [0.0f32; 240];
        let mut right = [0.0f32; 240];
        for i in 0..240 {
            let s = (i as f32 * 440.0 * std::f32::consts::TAU / 48_000.0).sin() * 0.5;
            left[i] = s;
            right[i] = -s;
        }
        let abl = AudioBufferList2 {
            m_number_buffers: 2,
            m_buffers: [
                AudioBuffer {
                    m_number_channels: 1,
                    m_data_byte_size: (left.len() * size_of::<f32>()) as u32,
                    m_data: left.as_mut_ptr().cast(),
                },
                AudioBuffer {
                    m_number_channels: 1,
                    m_data_byte_size: (right.len() * size_of::<f32>()) as u32,
                    m_data: right.as_mut_ptr().cast(),
                },
            ],
        };
        let spec = AudioFormatSpec::from_asbd(48_000.0, 0x6c70_636d, 0x29, 2, 32, 4)
            .expect("48 kHz non-interleaved f32 stereo");
        // SAFETY: `left` and `right` remain live for the duration of extraction.
        let pcm = unsafe { extract_audio_from_buffer_list(spec, &abl) }
            .expect("extract stereo f32")
            .expect("non-empty PCM");
        assert_eq!(pcm.len(), 240 * 4);
        let samples: Vec<i16> = pcm
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| i16::from_ne_bytes(*b))
            .collect();
        assert!(samples.iter().any(|&v| v.abs() > 8_000));
        assert_eq!(samples[10], -samples[11]);

        let (tx, rx) = mpsc::sync_channel(1);
        let state = ScAudioSharedState::new(tx);
        let t0 = Instant::now();
        state.deliver_pcm(pcm.clone(), t0);
        state.deliver_pcm(pcm, Instant::now());
        assert_eq!(state.overruns.load(Ordering::Relaxed), 1);
        let chunk = rx.recv_timeout(Duration::from_millis(10)).expect("chunk");
        assert_eq!(chunk.captured, t0);
        assert_eq!(chunk.pcm.len(), 240 * 4);
    }

    #[test]
    fn start_with_cancel_aborts_before_starting_screencapturekit() {
        let err = MacAudioCapturer::start_with_cancel(|| true)
            .expect_err("pre-cancelled start must abort before ScreenCaptureKit");
        assert!(err.contains("cancelled"));
    }

    #[test]
    fn mac_audio_capturer_respects_tcc_when_unauthorised() {
        if !has_screen_capture_permission() {
            let err = MacAudioCapturer::start()
                .expect_err("must fail closed without Screen Recording TCC");
            assert!(err.contains("TCC") || err.contains("Screen Recording"));
        }
    }
}
