//! Linux viewer microphone capture via runtime `dlopen("libpulse.so.0")`.
//!
//! Uses `pa_stream_connect_record` with a `pa_proplist` carrying
//! `media.role = "phone"`, `application.name = "Plugged-In"`, and
//! `media.name = "Plugged-In Microphone"` so PipeWire / WirePlumber apply
//! voice-communication echo-cancellation routing without hardcoding device names.
//!
//! Zero subprocesses and zero compile-time C `-dev` headers.

use crate::audio::MIC_PCM_BYTES;
use libloading::Library;
use std::collections::VecDeque;
use std::ffi::{c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

const SAMPLE_RATE: u32 = 48_000;
const CHANNELS: u8 = 1;
const FRAME_BYTES: usize = 2; // Mono signed 16-bit PCM.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_QUEUE_CHUNKS: usize = 32;
const MAX_HOLE_SAMPLES: usize = 4_096;

// pulse/sample.h
const PA_SAMPLE_S16LE: i32 = 3;

// pulse/context.h
const PA_CONTEXT_READY: i32 = 4;
const PA_CONTEXT_FAILED: i32 = 5;
const PA_CONTEXT_TERMINATED: i32 = 6;
const PA_CONTEXT_NOAUTOSPAWN: u32 = 0x0001;

// pulse/stream.h
const PA_STREAM_READY: i32 = 2;
const PA_STREAM_FAILED: i32 = 3;
const PA_STREAM_TERMINATED: i32 = 4;
const PA_STREAM_ADJUST_LATENCY: u32 = 0x2000;

// Opaque C handles from libpulse.so.0.
enum PaThreadedMainloop {}
enum PaMainloopApi {}
enum PaContext {}
enum PaStream {}
enum PaChannelMap {}
enum PaSpawnApi {}
enum PaProplist {}

#[repr(C)]
#[derive(Clone, Copy)]
struct PaSampleSpec {
    format: i32,
    rate: u32,
    channels: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PaBufferAttr {
    maxlength: u32,
    tlength: u32,
    prebuf: u32,
    minreq: u32,
    fragsize: u32,
}

type PaContextNotifyCb = Option<unsafe extern "C" fn(*mut PaContext, *mut c_void)>;
type PaStreamNotifyCb = Option<unsafe extern "C" fn(*mut PaStream, *mut c_void)>;
type PaStreamRequestCb = Option<unsafe extern "C" fn(*mut PaStream, usize, *mut c_void)>;

type PaThreadedMainloopNew = unsafe extern "C" fn() -> *mut PaThreadedMainloop;
type PaThreadedMainloopFree = unsafe extern "C" fn(*mut PaThreadedMainloop);
type PaThreadedMainloopStart = unsafe extern "C" fn(*mut PaThreadedMainloop) -> i32;
type PaThreadedMainloopStop = unsafe extern "C" fn(*mut PaThreadedMainloop);
type PaThreadedMainloopLock = unsafe extern "C" fn(*mut PaThreadedMainloop);
type PaThreadedMainloopUnlock = unsafe extern "C" fn(*mut PaThreadedMainloop);
type PaThreadedMainloopGetApi = unsafe extern "C" fn(*mut PaThreadedMainloop) -> *mut PaMainloopApi;

type PaProplistNew = unsafe extern "C" fn() -> *mut PaProplist;
type PaProplistFree = unsafe extern "C" fn(*mut PaProplist);
type PaProplistSets = unsafe extern "C" fn(*mut PaProplist, *const c_char, *const c_char) -> i32;

type PaContextNew = unsafe extern "C" fn(*mut PaMainloopApi, *const c_char) -> *mut PaContext;
type PaContextUnref = unsafe extern "C" fn(*mut PaContext);
type PaContextSetStateCallback =
    unsafe extern "C" fn(*mut PaContext, PaContextNotifyCb, *mut c_void);
type PaContextConnect =
    unsafe extern "C" fn(*mut PaContext, *const c_char, u32, *const PaSpawnApi) -> i32;
type PaContextDisconnect = unsafe extern "C" fn(*mut PaContext);
type PaContextGetState = unsafe extern "C" fn(*const PaContext) -> i32;

type PaStreamNewWithProplist = unsafe extern "C" fn(
    *mut PaContext,
    *const c_char,
    *const PaSampleSpec,
    *const PaChannelMap,
    *mut PaProplist,
) -> *mut PaStream;
type PaStreamUnref = unsafe extern "C" fn(*mut PaStream);
type PaStreamSetStateCallback = unsafe extern "C" fn(*mut PaStream, PaStreamNotifyCb, *mut c_void);
type PaStreamSetReadCallback = unsafe extern "C" fn(*mut PaStream, PaStreamRequestCb, *mut c_void);
type PaStreamConnectRecord =
    unsafe extern "C" fn(*mut PaStream, *const c_char, *const PaBufferAttr, u32) -> i32;
type PaStreamDisconnect = unsafe extern "C" fn(*mut PaStream) -> i32;
type PaStreamGetState = unsafe extern "C" fn(*const PaStream) -> i32;
type PaStreamPeek = unsafe extern "C" fn(*mut PaStream, *mut *const c_void, *mut usize) -> i32;
type PaStreamDrop = unsafe extern "C" fn(*mut PaStream) -> i32;

struct ProplistGuard {
    ptr: *mut PaProplist,
    free: PaProplistFree,
}

impl Drop for ProplistGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was returned by `pa_proplist_new` and is freed exactly once.
            unsafe { (self.free)(self.ptr) };
            self.ptr = ptr::null_mut();
        }
    }
}

struct PulseRecordApi {
    mainloop_new: PaThreadedMainloopNew,
    mainloop_free: PaThreadedMainloopFree,
    mainloop_start: PaThreadedMainloopStart,
    mainloop_stop: PaThreadedMainloopStop,
    mainloop_lock: PaThreadedMainloopLock,
    mainloop_unlock: PaThreadedMainloopUnlock,
    mainloop_get_api: PaThreadedMainloopGetApi,
    proplist_new: PaProplistNew,
    proplist_free: PaProplistFree,
    proplist_sets: PaProplistSets,
    context_new: PaContextNew,
    context_unref: PaContextUnref,
    context_set_state_callback: PaContextSetStateCallback,
    context_connect: PaContextConnect,
    context_disconnect: PaContextDisconnect,
    context_get_state: PaContextGetState,
    stream_new_with_proplist: PaStreamNewWithProplist,
    stream_unref: PaStreamUnref,
    stream_set_state_callback: PaStreamSetStateCallback,
    stream_set_read_callback: PaStreamSetReadCallback,
    stream_connect_record: PaStreamConnectRecord,
    stream_disconnect: PaStreamDisconnect,
    stream_get_state: PaStreamGetState,
    stream_peek: PaStreamPeek,
    stream_drop: PaStreamDrop,
}

impl PulseRecordApi {
    fn load(lib: &Library) -> Result<Self, String> {
        let err = |e: libloading::Error| format!("libpulse symbol unavailable: {e}");
        // SAFETY: Symbol names and signatures match the frozen PulseAudio C ABI
        // (`pulse/thread-mainloop.h`, `pulse/proplist.h`, `pulse/context.h`, `pulse/stream.h`).
        // Returned function pointers are only called while `lib` remains loaded.
        unsafe {
            Ok(Self {
                mainloop_new: *lib.get(b"pa_threaded_mainloop_new\0").map_err(err)?,
                mainloop_free: *lib.get(b"pa_threaded_mainloop_free\0").map_err(err)?,
                mainloop_start: *lib.get(b"pa_threaded_mainloop_start\0").map_err(err)?,
                mainloop_stop: *lib.get(b"pa_threaded_mainloop_stop\0").map_err(err)?,
                mainloop_lock: *lib.get(b"pa_threaded_mainloop_lock\0").map_err(err)?,
                mainloop_unlock: *lib.get(b"pa_threaded_mainloop_unlock\0").map_err(err)?,
                mainloop_get_api: *lib.get(b"pa_threaded_mainloop_get_api\0").map_err(err)?,
                proplist_new: *lib.get(b"pa_proplist_new\0").map_err(err)?,
                proplist_free: *lib.get(b"pa_proplist_free\0").map_err(err)?,
                proplist_sets: *lib.get(b"pa_proplist_sets\0").map_err(err)?,
                context_new: *lib.get(b"pa_context_new\0").map_err(err)?,
                context_unref: *lib.get(b"pa_context_unref\0").map_err(err)?,
                context_set_state_callback: *lib
                    .get(b"pa_context_set_state_callback\0")
                    .map_err(err)?,
                context_connect: *lib.get(b"pa_context_connect\0").map_err(err)?,
                context_disconnect: *lib.get(b"pa_context_disconnect\0").map_err(err)?,
                context_get_state: *lib.get(b"pa_context_get_state\0").map_err(err)?,
                stream_new_with_proplist: *lib
                    .get(b"pa_stream_new_with_proplist\0")
                    .map_err(err)?,
                stream_unref: *lib.get(b"pa_stream_unref\0").map_err(err)?,
                stream_set_state_callback: *lib
                    .get(b"pa_stream_set_state_callback\0")
                    .map_err(err)?,
                stream_set_read_callback: *lib
                    .get(b"pa_stream_set_read_callback\0")
                    .map_err(err)?,
                stream_connect_record: *lib.get(b"pa_stream_connect_record\0").map_err(err)?,
                stream_disconnect: *lib.get(b"pa_stream_disconnect\0").map_err(err)?,
                stream_get_state: *lib.get(b"pa_stream_get_state\0").map_err(err)?,
                stream_peek: *lib.get(b"pa_stream_peek\0").map_err(err)?,
                stream_drop: *lib.get(b"pa_stream_drop\0").map_err(err)?,
            })
        }
    }
}

struct ChunkQueue {
    queue: Mutex<VecDeque<(Vec<i16>, Instant)>>,
    cv: Condvar,
}

impl ChunkQueue {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::with_capacity(MAX_QUEUE_CHUNKS)),
            cv: Condvar::new(),
        }
    }

    fn push(&self, pcm: Vec<i16>, captured_at: Instant) {
        if pcm.is_empty() {
            return;
        }
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if q.len() >= MAX_QUEUE_CHUNKS {
            q.pop_front();
        }
        q.push_back((pcm, captured_at));
        self.cv.notify_one();
    }

    fn wake(&self) {
        let _q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        self.cv.notify_all();
    }

    fn pop_timeout(&self, timeout: Duration) -> Option<(Vec<i16>, Instant)> {
        let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(chunk) = guard.pop_front() {
            return Some(chunk);
        }
        let (mut guard, _) = self
            .cv
            .wait_timeout(guard, timeout)
            .unwrap_or_else(PoisonError::into_inner);
        guard.pop_front()
    }
}

struct CallbackState {
    chunks: Arc<ChunkQueue>,
    wait_mu: Mutex<u64>,
    wait_cv: Condvar,
    context_state: AtomicI32,
    stream_state: AtomicI32,
    failed: AtomicBool,
    context_get_state: PaContextGetState,
    stream_get_state: PaStreamGetState,
    stream_peek: PaStreamPeek,
    stream_drop: PaStreamDrop,
}

impl CallbackState {
    fn notify_state(&self, target: &AtomicI32, state: i32, failed_states: &[i32]) {
        target.store(state, Ordering::Release);
        if failed_states.contains(&state) {
            self.failed.store(true, Ordering::Release);
            self.chunks.wake();
        }
        let mut seq = self.wait_mu.lock().unwrap_or_else(PoisonError::into_inner);
        *seq = seq.wrapping_add(1);
        self.wait_cv.notify_all();
    }
}

unsafe extern "C" fn context_state_cb(ctx: *mut PaContext, userdata: *mut c_void) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ctx.is_null() || userdata.is_null() {
            return;
        }
        // SAFETY: `userdata` is a live `Box<CallbackState>` owned by `LinuxMicCapture` until
        // after callbacks are cleared and `pa_threaded_mainloop_stop` + `free` complete.
        unsafe {
            let state = &*userdata.cast::<CallbackState>();
            let cur = (state.context_get_state)(ctx);
            state.notify_state(
                &state.context_state,
                cur,
                &[PA_CONTEXT_FAILED, PA_CONTEXT_TERMINATED],
            );
        }
    }));
}

unsafe extern "C" fn stream_state_cb(stream: *mut PaStream, userdata: *mut c_void) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if stream.is_null() || userdata.is_null() {
            return;
        }
        // SAFETY: `userdata` is a live `Box<CallbackState>` owned by `LinuxMicCapture` until
        // after callbacks are cleared and `pa_threaded_mainloop_stop` + `free` complete.
        unsafe {
            let state = &*userdata.cast::<CallbackState>();
            let cur = (state.stream_get_state)(stream);
            state.notify_state(
                &state.stream_state,
                cur,
                &[PA_STREAM_FAILED, PA_STREAM_TERMINATED],
            );
        }
    }));
}

unsafe extern "C" fn read_cb(stream: *mut PaStream, _nbytes: usize, userdata: *mut c_void) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if stream.is_null() || userdata.is_null() {
            return;
        }
        // SAFETY: `userdata` is a live `Box<CallbackState>` owned by `LinuxMicCapture` until
        // after callbacks are cleared and `pa_threaded_mainloop_stop` + `free` complete.
        let state = unsafe { &*userdata.cast::<CallbackState>() };
        if state.failed.load(Ordering::Acquire) {
            return;
        }
        loop {
            let mut data: *const c_void = ptr::null();
            let mut nbytes: usize = 0;
            // SAFETY: `stream` is live for this callback; `data` and `nbytes` are valid outs.
            let rc = unsafe { (state.stream_peek)(stream, &mut data, &mut nbytes) };
            if rc < 0 {
                state.failed.store(true, Ordering::Release);
                state.chunks.wake();
                break;
            }
            if nbytes == 0 {
                break;
            }
            if data.is_null() {
                // PulseAudio hole: push bounded zeroed samples and ALWAYS drop the hole.
                let hole_samples = (nbytes / FRAME_BYTES).min(MAX_HOLE_SAMPLES);
                if hole_samples > 0 {
                    state.chunks.push(vec![0i16; hole_samples], Instant::now());
                }
                // SAFETY: `pa_stream_peek` reported a hole of `nbytes > 0`; must call drop.
                let drc = unsafe { (state.stream_drop)(stream) };
                if drc < 0 {
                    state.failed.store(true, Ordering::Release);
                    state.chunks.wake();
                    break;
                }
                continue;
            }
            let usable = nbytes & !(FRAME_BYTES - 1);
            if usable > 0 {
                let mut raw = vec![0u8; usable];
                // SAFETY: PulseAudio guarantees `[data, data + nbytes)` is valid for reads until
                // `pa_stream_drop` returns. Copying raw bytes avoids unaligned `&[i16]` UB.
                unsafe {
                    ptr::copy_nonoverlapping(data.cast::<u8>(), raw.as_mut_ptr(), usable);
                }
                let mut pcm = Vec::with_capacity(usable / FRAME_BYTES);
                for &pair in raw.as_chunks::<2>().0 {
                    pcm.push(i16::from_le_bytes(pair));
                }
                state.chunks.push(pcm, Instant::now());
            }
            // SAFETY: Always release every non-zero buffer returned by `pa_stream_peek`.
            let drc = unsafe { (state.stream_drop)(stream) };
            if drc < 0 {
                state.failed.store(true, Ordering::Release);
                state.chunks.wake();
                break;
            }
        }
    }));
}

fn wait_for_state(
    state: &CallbackState,
    target: &AtomicI32,
    ready: i32,
    failed: &[i32],
    deadline: Instant,
    label: &str,
) -> Result<(), String> {
    loop {
        let guard = state.wait_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let cur = target.load(Ordering::Acquire);
        if cur == ready {
            return Ok(());
        }
        if failed.contains(&cur) {
            return Err(format!("{label} failed (state {cur})"));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("{label} timed out"));
        }
        let _ = state
            .wait_cv
            .wait_timeout(guard, deadline.saturating_duration_since(now))
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// Live Linux PulseAudio / PipeWire microphone capture stream (`48 kHz` mono S16LE).
/// Dropping this handle immediately clears callbacks, disconnects, and releases the
/// recording stream so the PipeWire capture indicator turns off immediately.
pub struct LinuxMicCapture {
    api: PulseRecordApi,
    mainloop: *mut PaThreadedMainloop,
    context: *mut PaContext,
    stream: *mut PaStream,
    callback_state: *mut CallbackState,
    chunks: Arc<ChunkQueue>,
    mainloop_started: bool,
    context_connected: bool,
    stream_connected: bool,
    // Keep `libpulse.so.0` loaded until after `Drop` tears down PulseAudio handles and
    // frees `callback_state`.
    _lib: Library,
}

// SAFETY: Exclusively owned by one capture worker thread. PulseAudio callbacks execute on
// the internal threaded mainloop and synchronise via atomics, `ChunkQueue`, and `wait_mu`.
unsafe impl Send for LinuxMicCapture {}

impl LinuxMicCapture {
    /// Open and start capturing 48 kHz mono S16LE audio from the default voice-communication
    /// microphone source via `libpulse.so.0`.
    pub fn open() -> Result<Self, String> {
        // SAFETY: Runtime load of system PulseAudio client library (also provided by PipeWire-Pulse).
        let lib = unsafe { Library::new("libpulse.so.0") }
            .map_err(|e| format!("PulseAudio unavailable: {e}"))?;
        let api = PulseRecordApi::load(&lib)?;

        let chunks = Arc::new(ChunkQueue::new());
        let callback_state = Box::into_raw(Box::new(CallbackState {
            chunks: Arc::clone(&chunks),
            wait_mu: Mutex::new(0),
            wait_cv: Condvar::new(),
            context_state: AtomicI32::new(0),
            stream_state: AtomicI32::new(0),
            failed: AtomicBool::new(false),
            context_get_state: api.context_get_state,
            stream_get_state: api.stream_get_state,
            stream_peek: api.stream_peek,
            stream_drop: api.stream_drop,
        }));

        let mut capture = Self {
            api,
            mainloop: ptr::null_mut(),
            context: ptr::null_mut(),
            stream: ptr::null_mut(),
            callback_state,
            chunks,
            mainloop_started: false,
            context_connected: false,
            stream_connected: false,
            _lib: lib,
        };

        // SAFETY: Strict libpulse lifecycle; any early return runs `Drop` which clears callbacks,
        // disconnects and unrefs stream/context, stops and frees mainloop, then frees callback_state.
        unsafe {
            capture.mainloop = (capture.api.mainloop_new)();
            if capture.mainloop.is_null() {
                return Err("pa_threaded_mainloop_new failed".into());
            }
            let ml_api = (capture.api.mainloop_get_api)(capture.mainloop);
            if ml_api.is_null() {
                return Err("pa_threaded_mainloop_get_api returned null".into());
            }
            capture.context = (capture.api.context_new)(ml_api, c"Plugged-In".as_ptr());
            if capture.context.is_null() {
                return Err("pa_context_new failed".into());
            }
            (capture.api.context_set_state_callback)(
                capture.context,
                Some(context_state_cb),
                capture.callback_state.cast(),
            );
            if (capture.api.mainloop_start)(capture.mainloop) < 0 {
                return Err("pa_threaded_mainloop_start failed".into());
            }
            capture.mainloop_started = true;

            (capture.api.mainloop_lock)(capture.mainloop);
            let rc = (capture.api.context_connect)(
                capture.context,
                ptr::null(),
                PA_CONTEXT_NOAUTOSPAWN,
                ptr::null(),
            );
            let initial_ctx_state = (capture.api.context_get_state)(capture.context);
            (*capture.callback_state)
                .context_state
                .store(initial_ctx_state, Ordering::Release);
            (capture.api.mainloop_unlock)(capture.mainloop);
            if rc < 0 {
                return Err(format!("pa_context_connect failed ({rc})"));
            }
            capture.context_connected = true;

            let deadline = Instant::now() + CONNECT_TIMEOUT;
            let state_ref = &*capture.callback_state;
            wait_for_state(
                state_ref,
                &state_ref.context_state,
                PA_CONTEXT_READY,
                &[PA_CONTEXT_FAILED, PA_CONTEXT_TERMINATED],
                deadline,
                "PulseAudio mic capture context",
            )?;

            let spec = PaSampleSpec {
                format: PA_SAMPLE_S16LE,
                rate: SAMPLE_RATE,
                channels: CHANNELS,
            };
            let attr = PaBufferAttr {
                maxlength: u32::MAX,
                tlength: u32::MAX,
                prebuf: u32::MAX,
                minreq: u32::MAX,
                fragsize: MIC_PCM_BYTES as u32,
            };

            let proplist_ptr = (capture.api.proplist_new)();
            if proplist_ptr.is_null() {
                return Err("pa_proplist_new failed".into());
            }
            let proplist = ProplistGuard {
                ptr: proplist_ptr,
                free: capture.api.proplist_free,
            };
            let _ = (capture.api.proplist_sets)(
                proplist.ptr,
                c"media.role".as_ptr(),
                c"phone".as_ptr(),
            );
            let _ = (capture.api.proplist_sets)(
                proplist.ptr,
                c"application.name".as_ptr(),
                c"Plugged-In".as_ptr(),
            );
            let _ = (capture.api.proplist_sets)(
                proplist.ptr,
                c"media.name".as_ptr(),
                c"Plugged-In Microphone".as_ptr(),
            );

            (capture.api.mainloop_lock)(capture.mainloop);
            capture.stream = (capture.api.stream_new_with_proplist)(
                capture.context,
                c"Plugged-In Microphone".as_ptr(),
                &spec,
                ptr::null(),
                proplist.ptr,
            );
            drop(proplist);
            if capture.stream.is_null() {
                (capture.api.mainloop_unlock)(capture.mainloop);
                return Err("pa_stream_new_with_proplist failed".into());
            }
            (capture.api.stream_set_state_callback)(
                capture.stream,
                Some(stream_state_cb),
                capture.callback_state.cast(),
            );
            (capture.api.stream_set_read_callback)(
                capture.stream,
                Some(read_cb),
                capture.callback_state.cast(),
            );
            let src = (capture.api.stream_connect_record)(
                capture.stream,
                ptr::null(),
                &attr,
                PA_STREAM_ADJUST_LATENCY,
            );
            let initial_stream_state = (capture.api.stream_get_state)(capture.stream);
            (*capture.callback_state)
                .stream_state
                .store(initial_stream_state, Ordering::Release);
            (capture.api.mainloop_unlock)(capture.mainloop);
            if src < 0 {
                return Err(format!("pa_stream_connect_record failed ({src})"));
            }
            capture.stream_connected = true;

            wait_for_state(
                state_ref,
                &state_ref.stream_state,
                PA_STREAM_READY,
                &[PA_STREAM_FAILED, PA_STREAM_TERMINATED],
                deadline,
                "PulseAudio mic capture stream",
            )?;
        }
        Ok(capture)
    }

    /// Check whether the PulseAudio context and record stream remain healthy.
    pub fn check_healthy(&self) -> Result<(), String> {
        if self.callback_state.is_null() {
            return Err("PulseAudio mic capture state unavailable".into());
        }
        // SAFETY: `callback_state` stays live until `Drop`.
        let state = unsafe { &*self.callback_state };
        if state.failed.load(Ordering::Acquire) {
            return Err("PulseAudio mic capture stream failed".into());
        }
        let s = state.stream_state.load(Ordering::Acquire);
        if s == PA_STREAM_FAILED || s == PA_STREAM_TERMINATED {
            return Err(format!("PulseAudio mic capture stream ended (state {s})"));
        }
        let c = state.context_state.load(Ordering::Acquire);
        if c == PA_CONTEXT_FAILED || c == PA_CONTEXT_TERMINATED {
            return Err(format!("PulseAudio mic capture context ended (state {c})"));
        }
        Ok(())
    }

    /// Wait up to `timeout` for the next captured mono PCM chunk.
    pub fn poll_chunk(&mut self, timeout: Duration) -> Result<Option<(Vec<i16>, Instant)>, String> {
        self.check_healthy()?;
        Ok(self.chunks.pop_timeout(timeout))
    }
}

impl Drop for LinuxMicCapture {
    fn drop(&mut self) {
        // SAFETY: Strict teardown order guarantees no callback can run during or after freeing
        // `callback_state`: lock mainloop, clear all callbacks, disconnect and unref stream
        // and context, unlock, stop and free mainloop, then drop `Box<CallbackState>`.
        unsafe {
            if self.mainloop_started && !self.mainloop.is_null() {
                (self.api.mainloop_lock)(self.mainloop);
            }
            if !self.stream.is_null() {
                (self.api.stream_set_read_callback)(self.stream, None, ptr::null_mut());
                (self.api.stream_set_state_callback)(self.stream, None, ptr::null_mut());
                if self.stream_connected {
                    let _ = (self.api.stream_disconnect)(self.stream);
                    self.stream_connected = false;
                }
                (self.api.stream_unref)(self.stream);
                self.stream = ptr::null_mut();
            }
            if !self.context.is_null() {
                (self.api.context_set_state_callback)(self.context, None, ptr::null_mut());
                if self.context_connected {
                    (self.api.context_disconnect)(self.context);
                    self.context_connected = false;
                }
                (self.api.context_unref)(self.context);
                self.context = ptr::null_mut();
            }
            if self.mainloop_started && !self.mainloop.is_null() {
                (self.api.mainloop_unlock)(self.mainloop);
                (self.api.mainloop_stop)(self.mainloop);
                self.mainloop_started = false;
            }
            if !self.mainloop.is_null() {
                (self.api.mainloop_free)(self.mainloop);
                self.mainloop = ptr::null_mut();
            }
            if !self.callback_state.is_null() {
                drop(Box::from_raw(self.callback_state));
                self.callback_state = ptr::null_mut();
            }
        }
    }
}
