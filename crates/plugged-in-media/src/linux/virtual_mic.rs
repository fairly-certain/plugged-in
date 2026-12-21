//! Zero-root Linux PipeWire virtual microphone (`Audio/Source`: `"Plugged-In Microphone"`).
//!
//! Creates a per-session PipeWire loopback pair (`pw-loopback` supervised with
//! `PR_SET_PDEATHSIG = SIGKILL` so the OS node vanishes even on host `SIGKILL`):
//! - Internal feed sink (`Audio/Sink`, `priority.session=0`, unique name) targeted by
//!   our verified runtime-`dlopen` `libpulse.so.0` mono 48 kHz S16LE playback stream.
//! - Public virtual microphone (`Audio/Source`, `node.name=PluggedInMic`,
//!   `node.description="Plugged-In Microphone"`).
//!
//! Privacy / fail-closed deadman:
//! - [`VirtualMicRing`] is a bounded lock-free mono ring buffer with a hard `40 ms`
//!   silence deadman. If no fresh uplink packet arrives within `40 ms`, every pull
//!   outputs pure zeros (`0i16`) and discards stale audio.
//! - Calling [`VirtualMic::revoke`] or dropping [`VirtualMic`] immediately zeroes the
//!   ring, closes the PulseAudio feeder, and terminates `pw-loopback` so the OS input
//!   device disappears cleanly.

use crate::audio::MIC_SAMPLES;
pub use crate::audio_output::virtual_mic_ring::{
    VIRTUAL_MIC_DEADMAN_US, VIRTUAL_MIC_RING_CAPACITY, VirtualMicRing,
};
use libloading::Library;
use std::ffi::{CString, c_char, c_void};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const VIRTUAL_MIC_NODE_NAME: &str = "PluggedInMic";
pub const VIRTUAL_MIC_DESCRIPTION: &str = "Plugged-In Microphone";

const SAMPLE_RATE: u32 = 48_000;
const CHANNELS: u8 = 1;
const FRAME_BYTES: usize = 2; // Mono signed 16-bit PCM.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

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
/// `pulse/def.h`: prevent PulseAudio/PipeWire from moving this stream to another sink/source.
const PA_STREAM_DONT_MOVE: u32 = 0x0200;
const PA_STREAM_ADJUST_LATENCY: u32 = 0x2000;
const PA_SEEK_RELATIVE: i32 = 0;

// 10 ms target latency, 5 ms minimum request (mono S16LE at 48 kHz = 480 B / 5 ms).
const MINREQ_BYTES: u32 = (MIC_SAMPLES * FRAME_BYTES) as u32;
const TLENGTH_BYTES: u32 = MINREQ_BYTES * 2;
const MAXLENGTH_BYTES: u32 = (VIRTUAL_MIC_RING_CAPACITY * FRAME_BYTES) as u32;
const PREBUF_BYTES: u32 = MINREQ_BYTES;

static MIC_NONCE: AtomicU64 = AtomicU64::new(1);

// --- Verified frozen libpulse.so.0 ABI bindings (mirrors linux/audio_output.rs) ---

enum PaThreadedMainloop {}
enum PaMainloopApi {}
enum PaContext {}
enum PaStream {}
enum PaChannelMap {}
enum PaCvolume {}
enum PaSpawnApi {}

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
type PaFreeCb = Option<unsafe extern "C" fn(*mut c_void)>;

type PaThreadedMainloopNew = unsafe extern "C" fn() -> *mut PaThreadedMainloop;
type PaThreadedMainloopFree = unsafe extern "C" fn(*mut PaThreadedMainloop);
type PaThreadedMainloopStart = unsafe extern "C" fn(*mut PaThreadedMainloop) -> i32;
type PaThreadedMainloopStop = unsafe extern "C" fn(*mut PaThreadedMainloop);
type PaThreadedMainloopLock = unsafe extern "C" fn(*mut PaThreadedMainloop);
type PaThreadedMainloopUnlock = unsafe extern "C" fn(*mut PaThreadedMainloop);
type PaThreadedMainloopGetApi = unsafe extern "C" fn(*mut PaThreadedMainloop) -> *mut PaMainloopApi;

type PaContextNew = unsafe extern "C" fn(*mut PaMainloopApi, *const c_char) -> *mut PaContext;
type PaContextUnref = unsafe extern "C" fn(*mut PaContext);
type PaContextSetStateCallback =
    unsafe extern "C" fn(*mut PaContext, PaContextNotifyCb, *mut c_void);
type PaContextConnect =
    unsafe extern "C" fn(*mut PaContext, *const c_char, u32, *const PaSpawnApi) -> i32;
type PaContextDisconnect = unsafe extern "C" fn(*mut PaContext);
type PaContextGetState = unsafe extern "C" fn(*const PaContext) -> i32;

type PaStreamNew = unsafe extern "C" fn(
    *mut PaContext,
    *const c_char,
    *const PaSampleSpec,
    *const PaChannelMap,
) -> *mut PaStream;
type PaStreamUnref = unsafe extern "C" fn(*mut PaStream);
type PaStreamSetStateCallback = unsafe extern "C" fn(*mut PaStream, PaStreamNotifyCb, *mut c_void);
type PaStreamSetWriteCallback = unsafe extern "C" fn(*mut PaStream, PaStreamRequestCb, *mut c_void);
type PaStreamConnectPlayback = unsafe extern "C" fn(
    *mut PaStream,
    *const c_char,
    *const PaBufferAttr,
    u32,
    *const PaCvolume,
    *mut PaStream,
) -> i32;
type PaStreamDisconnect = unsafe extern "C" fn(*mut PaStream) -> i32;
type PaStreamGetState = unsafe extern "C" fn(*const PaStream) -> i32;
type PaStreamBeginWrite = unsafe extern "C" fn(*mut PaStream, *mut *mut c_void, *mut usize) -> i32;
type PaStreamCancelWrite = unsafe extern "C" fn(*mut PaStream) -> i32;
type PaStreamWrite =
    unsafe extern "C" fn(*mut PaStream, *const c_void, usize, PaFreeCb, i64, i32) -> i32;

struct PulseApi {
    mainloop_new: PaThreadedMainloopNew,
    mainloop_free: PaThreadedMainloopFree,
    mainloop_start: PaThreadedMainloopStart,
    mainloop_stop: PaThreadedMainloopStop,
    mainloop_lock: PaThreadedMainloopLock,
    mainloop_unlock: PaThreadedMainloopUnlock,
    mainloop_get_api: PaThreadedMainloopGetApi,
    context_new: PaContextNew,
    context_unref: PaContextUnref,
    context_set_state_callback: PaContextSetStateCallback,
    context_connect: PaContextConnect,
    context_disconnect: PaContextDisconnect,
    context_get_state: PaContextGetState,
    stream_new: PaStreamNew,
    stream_unref: PaStreamUnref,
    stream_set_state_callback: PaStreamSetStateCallback,
    stream_set_write_callback: PaStreamSetWriteCallback,
    stream_connect_playback: PaStreamConnectPlayback,
    stream_disconnect: PaStreamDisconnect,
    stream_get_state: PaStreamGetState,
    stream_begin_write: PaStreamBeginWrite,
    stream_cancel_write: PaStreamCancelWrite,
    stream_write: PaStreamWrite,
}

impl PulseApi {
    fn load(lib: &Library) -> Result<Self, String> {
        let err = |e: libloading::Error| format!("libpulse symbol unavailable: {e}");
        // SAFETY: Symbol names and function signatures match the frozen PulseAudio C ABI.
        // Function pointers are only invoked while `lib` remains loaded.
        unsafe {
            Ok(Self {
                mainloop_new: *lib.get(b"pa_threaded_mainloop_new\0").map_err(err)?,
                mainloop_free: *lib.get(b"pa_threaded_mainloop_free\0").map_err(err)?,
                mainloop_start: *lib.get(b"pa_threaded_mainloop_start\0").map_err(err)?,
                mainloop_stop: *lib.get(b"pa_threaded_mainloop_stop\0").map_err(err)?,
                mainloop_lock: *lib.get(b"pa_threaded_mainloop_lock\0").map_err(err)?,
                mainloop_unlock: *lib.get(b"pa_threaded_mainloop_unlock\0").map_err(err)?,
                mainloop_get_api: *lib.get(b"pa_threaded_mainloop_get_api\0").map_err(err)?,
                context_new: *lib.get(b"pa_context_new\0").map_err(err)?,
                context_unref: *lib.get(b"pa_context_unref\0").map_err(err)?,
                context_set_state_callback: *lib
                    .get(b"pa_context_set_state_callback\0")
                    .map_err(err)?,
                context_connect: *lib.get(b"pa_context_connect\0").map_err(err)?,
                context_disconnect: *lib.get(b"pa_context_disconnect\0").map_err(err)?,
                context_get_state: *lib.get(b"pa_context_get_state\0").map_err(err)?,
                stream_new: *lib.get(b"pa_stream_new\0").map_err(err)?,
                stream_unref: *lib.get(b"pa_stream_unref\0").map_err(err)?,
                stream_set_state_callback: *lib
                    .get(b"pa_stream_set_state_callback\0")
                    .map_err(err)?,
                stream_set_write_callback: *lib
                    .get(b"pa_stream_set_write_callback\0")
                    .map_err(err)?,
                stream_connect_playback: *lib.get(b"pa_stream_connect_playback\0").map_err(err)?,
                stream_disconnect: *lib.get(b"pa_stream_disconnect\0").map_err(err)?,
                stream_get_state: *lib.get(b"pa_stream_get_state\0").map_err(err)?,
                stream_begin_write: *lib.get(b"pa_stream_begin_write\0").map_err(err)?,
                stream_cancel_write: *lib.get(b"pa_stream_cancel_write\0").map_err(err)?,
                stream_write: *lib.get(b"pa_stream_write\0").map_err(err)?,
            })
        }
    }
}

struct CallbackState {
    ring: Arc<VirtualMicRing>,
    wait_mu: Mutex<u64>,
    wait_cv: Condvar,
    context_state: AtomicI32,
    stream_state: AtomicI32,
    write_failed: AtomicBool,
    context_get_state: PaContextGetState,
    stream_get_state: PaStreamGetState,
    stream_begin_write: PaStreamBeginWrite,
    stream_cancel_write: PaStreamCancelWrite,
    stream_write: PaStreamWrite,
}

impl CallbackState {
    fn notify_state(&self, target: &AtomicI32, state: i32) {
        target.store(state, Ordering::Release);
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
        // SAFETY: `userdata` is a live `Box<CallbackState>` owned by `PulseMonoFeeder` until after
        // callbacks are cleared and `pa_threaded_mainloop_stop` + `free` complete.
        unsafe {
            let state = &*userdata.cast::<CallbackState>();
            let cur = (state.context_get_state)(ctx);
            state.notify_state(&state.context_state, cur);
        }
    }));
}

unsafe extern "C" fn stream_state_cb(stream: *mut PaStream, userdata: *mut c_void) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if stream.is_null() || userdata.is_null() {
            return;
        }
        // SAFETY: `userdata` is a live `Box<CallbackState>` owned by `PulseMonoFeeder` until after
        // callbacks are cleared and `pa_threaded_mainloop_stop` + `free` complete.
        unsafe {
            let state = &*userdata.cast::<CallbackState>();
            let cur = (state.stream_get_state)(stream);
            state.notify_state(&state.stream_state, cur);
        }
    }));
}

/// Fill a PulseAudio write buffer via an initialised stack scratch buffer so we never construct
/// `&mut [i16]` over uninitialised PulseAudio memory or rely on destination alignment.
///
/// # Safety
/// `data_ptr` must be valid for writes of at least `usable` bytes.
unsafe fn fill_mono_pcm_buffer(ring: &VirtualMicRing, data_ptr: *mut c_void, usable: usize) {
    debug_assert!(usable.is_multiple_of(FRAME_BYTES));
    let mut dst = data_ptr.cast::<u8>();
    let mut left = usable;
    let mut scratch = [0i16; 256];
    let now_us = crate::now_monotonic_us();
    while left >= FRAME_BYTES {
        let chunk_samples = (left / FRAME_BYTES).min(scratch.len());
        let chunk_bytes = chunk_samples * FRAME_BYTES;
        ring.pull_at(&mut scratch[..chunk_samples], now_us);
        // SAFETY: `dst` stays within `[data_ptr, data_ptr + usable)` and does not overlap `scratch`.
        unsafe {
            ptr::copy_nonoverlapping(scratch.as_ptr().cast::<u8>(), dst, chunk_bytes);
            dst = dst.add(chunk_bytes);
        }
        left -= chunk_bytes;
    }
}

unsafe extern "C" fn write_cb(stream: *mut PaStream, nbytes: usize, userdata: *mut c_void) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if stream.is_null() || userdata.is_null() || nbytes < FRAME_BYTES {
            return;
        }
        // SAFETY: `userdata` is a live `Box<CallbackState>` owned by `PulseMonoFeeder` until after
        // callbacks are cleared and `pa_threaded_mainloop_stop` + `free` complete.
        let state = unsafe { &*userdata.cast::<CallbackState>() };
        if state.write_failed.load(Ordering::Acquire) {
            return;
        }
        let mut remaining = nbytes;
        while remaining >= FRAME_BYTES {
            let mut data_ptr: *mut c_void = ptr::null_mut();
            let mut granted = remaining;
            // SAFETY: `stream` is live for this callback; `data_ptr` and `granted` are valid outs.
            let rc = unsafe { (state.stream_begin_write)(stream, &mut data_ptr, &mut granted) };
            if rc != 0 || data_ptr.is_null() {
                state.write_failed.store(true, Ordering::Release);
                break;
            }
            let usable = granted & !(FRAME_BYTES - 1);
            if usable == 0 {
                // SAFETY: Release empty reservation from `pa_stream_begin_write`.
                unsafe {
                    let _ = (state.stream_cancel_write)(stream);
                }
                break;
            }
            // SAFETY: PulseAudio grants exclusive write access to `[data_ptr, data_ptr + granted)`.
            unsafe {
                fill_mono_pcm_buffer(&state.ring, data_ptr, usable);
            }
            // SAFETY: `data_ptr` came from `pa_stream_begin_write`; `free_cb = None` transfers back.
            let wrc = unsafe {
                (state.stream_write)(stream, data_ptr, usable, None, 0, PA_SEEK_RELATIVE)
            };
            if wrc != 0 {
                state.write_failed.store(true, Ordering::Release);
                break;
            }
            remaining = remaining.saturating_sub(usable);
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

struct PulseMonoFeeder {
    api: PulseApi,
    mainloop: *mut PaThreadedMainloop,
    context: *mut PaContext,
    stream: *mut PaStream,
    callback_state: *mut CallbackState,
    mainloop_started: bool,
    context_connected: bool,
    stream_connected: bool,
    // Keep libpulse.so.0 loaded until after Drop tears down handles and frees callback_state.
    _lib: Library,
}

// SAFETY: Exclusively owned by `VirtualMic`. PulseAudio callbacks synchronise via
// `pa_threaded_mainloop_lock`, `VirtualMicRing` atomics, and `CallbackState::wait_mu`.
unsafe impl Send for PulseMonoFeeder {}

impl PulseMonoFeeder {
    fn open(target_sink: &str, ring: Arc<VirtualMicRing>) -> Result<Self, String> {
        let dev_cstr = CString::new(target_sink)
            .map_err(|_| "virtual mic sink name contains interior NUL".to_owned())?;
        // SAFETY: Load system PulseAudio client library (also provided by PipeWire-Pulse).
        let lib = unsafe { Library::new("libpulse.so.0") }
            .map_err(|e| format!("PulseAudio unavailable: {e}"))?;
        let api = PulseApi::load(&lib)?;

        let callback_state = Box::into_raw(Box::new(CallbackState {
            ring,
            wait_mu: Mutex::new(0),
            wait_cv: Condvar::new(),
            context_state: AtomicI32::new(0),
            stream_state: AtomicI32::new(0),
            write_failed: AtomicBool::new(false),
            context_get_state: api.context_get_state,
            stream_get_state: api.stream_get_state,
            stream_begin_write: api.stream_begin_write,
            stream_cancel_write: api.stream_cancel_write,
            stream_write: api.stream_write,
        }));

        let mut feeder = Self {
            api,
            mainloop: ptr::null_mut(),
            context: ptr::null_mut(),
            stream: ptr::null_mut(),
            callback_state,
            mainloop_started: false,
            context_connected: false,
            stream_connected: false,
            _lib: lib,
        };

        let deadline = Instant::now() + CONNECT_TIMEOUT;
        // SAFETY: Strict libpulse lifecycle; any early error runs `Drop` in reverse order.
        unsafe {
            feeder.mainloop = (feeder.api.mainloop_new)();
            if feeder.mainloop.is_null() {
                return Err("pa_threaded_mainloop_new failed".into());
            }
            let ml_api = (feeder.api.mainloop_get_api)(feeder.mainloop);
            if ml_api.is_null() {
                return Err("pa_threaded_mainloop_get_api returned null".into());
            }
            feeder.context = (feeder.api.context_new)(ml_api, c"plugged-in-mic".as_ptr());
            if feeder.context.is_null() {
                return Err("pa_context_new failed".into());
            }
            (feeder.api.context_set_state_callback)(
                feeder.context,
                Some(context_state_cb),
                feeder.callback_state.cast(),
            );
            if (feeder.api.mainloop_start)(feeder.mainloop) < 0 {
                return Err("pa_threaded_mainloop_start failed".into());
            }
            feeder.mainloop_started = true;

            (feeder.api.mainloop_lock)(feeder.mainloop);
            let rc = (feeder.api.context_connect)(
                feeder.context,
                ptr::null(),
                PA_CONTEXT_NOAUTOSPAWN,
                ptr::null(),
            );
            let initial_ctx_state = (feeder.api.context_get_state)(feeder.context);
            (*feeder.callback_state)
                .context_state
                .store(initial_ctx_state, Ordering::Release);
            (feeder.api.mainloop_unlock)(feeder.mainloop);
            if rc < 0 {
                return Err(format!("pa_context_connect failed ({rc})"));
            }
            feeder.context_connected = true;

            let state_ref = &*feeder.callback_state;
            wait_for_state(
                state_ref,
                &state_ref.context_state,
                PA_CONTEXT_READY,
                &[PA_CONTEXT_FAILED, PA_CONTEXT_TERMINATED],
                deadline,
                "PulseAudio mic context",
            )?;

            let spec = PaSampleSpec {
                format: PA_SAMPLE_S16LE,
                rate: SAMPLE_RATE,
                channels: CHANNELS,
            };
            let attr = PaBufferAttr {
                maxlength: MAXLENGTH_BYTES,
                tlength: TLENGTH_BYTES,
                prebuf: PREBUF_BYTES,
                minreq: MINREQ_BYTES,
                fragsize: u32::MAX,
            };

            // Retry briefly while pw-loopback finishes registering the internal sink.
            loop {
                (feeder.api.mainloop_lock)(feeder.mainloop);
                feeder.stream = (feeder.api.stream_new)(
                    feeder.context,
                    c"virtual-mic-feed".as_ptr(),
                    &spec,
                    ptr::null(),
                );
                if feeder.stream.is_null() {
                    (feeder.api.mainloop_unlock)(feeder.mainloop);
                    return Err("pa_stream_new failed".into());
                }
                (feeder.api.stream_set_state_callback)(
                    feeder.stream,
                    Some(stream_state_cb),
                    feeder.callback_state.cast(),
                );
                (feeder.api.stream_set_write_callback)(
                    feeder.stream,
                    Some(write_cb),
                    feeder.callback_state.cast(),
                );
                let src = (feeder.api.stream_connect_playback)(
                    feeder.stream,
                    dev_cstr.as_ptr(),
                    &attr,
                    PA_STREAM_ADJUST_LATENCY | PA_STREAM_DONT_MOVE,
                    ptr::null(),
                    ptr::null_mut(),
                );
                let initial_stream_state = (feeder.api.stream_get_state)(feeder.stream);
                (*feeder.callback_state)
                    .stream_state
                    .store(initial_stream_state, Ordering::Release);
                (feeder.api.mainloop_unlock)(feeder.mainloop);
                if src < 0 {
                    return Err(format!("pa_stream_connect_playback failed ({src})"));
                }
                feeder.stream_connected = true;

                match wait_for_state(
                    state_ref,
                    &state_ref.stream_state,
                    PA_STREAM_READY,
                    &[PA_STREAM_FAILED, PA_STREAM_TERMINATED],
                    deadline,
                    "PulseAudio virtual mic stream",
                ) {
                    Ok(()) => return Ok(feeder),
                    Err(e) => {
                        (feeder.api.mainloop_lock)(feeder.mainloop);
                        (feeder.api.stream_set_write_callback)(
                            feeder.stream,
                            None,
                            ptr::null_mut(),
                        );
                        (feeder.api.stream_set_state_callback)(
                            feeder.stream,
                            None,
                            ptr::null_mut(),
                        );
                        let _ = (feeder.api.stream_disconnect)(feeder.stream);
                        feeder.stream_connected = false;
                        (feeder.api.stream_unref)(feeder.stream);
                        feeder.stream = ptr::null_mut();
                        (feeder.api.mainloop_unlock)(feeder.mainloop);
                        if Instant::now() >= deadline {
                            return Err(e);
                        }
                        thread::sleep(Duration::from_millis(40));
                    }
                }
            }
        }
    }
    fn check_healthy(&self) -> Result<(), String> {
        if self.callback_state.is_null() {
            return Err("PulseAudio virtual mic state unavailable".into());
        }
        // SAFETY: `callback_state` remains live until `Drop`.
        let state = unsafe { &*self.callback_state };
        if state.write_failed.load(Ordering::Acquire) {
            return Err("PulseAudio virtual mic stream write failed".into());
        }
        let s = state.stream_state.load(Ordering::Acquire);
        if s == PA_STREAM_FAILED || s == PA_STREAM_TERMINATED {
            return Err(format!("PulseAudio virtual mic stream ended (state {s})"));
        }
        let c = state.context_state.load(Ordering::Acquire);
        if c == PA_CONTEXT_FAILED || c == PA_CONTEXT_TERMINATED {
            return Err(format!("PulseAudio virtual mic context ended (state {c})"));
        }
        Ok(())
    }
}

impl Drop for PulseMonoFeeder {
    fn drop(&mut self) {
        // SAFETY: Strict teardown order guarantees no callback executes during or after
        // dropping `Box<CallbackState>`.
        unsafe {
            if self.mainloop_started && !self.mainloop.is_null() {
                (self.api.mainloop_lock)(self.mainloop);
            }
            if !self.stream.is_null() {
                (self.api.stream_set_write_callback)(self.stream, None, ptr::null_mut());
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

/// Active zero-root Linux PipeWire virtual microphone (`"Plugged-In Microphone"`).
///
/// Dropping or calling [`Self::revoke`] zeroes the audio ring, closes the PulseAudio
/// feeder, and kills `pw-loopback` so the OS input device vanishes cleanly.
pub struct VirtualMic {
    ring: Arc<VirtualMicRing>,
    feeder: Option<PulseMonoFeeder>,
    stop_tx: Option<mpsc::Sender<()>>,
    supervisor: Option<JoinHandle<()>>,
    supervisor_failed: Arc<AtomicBool>,
    supervisor_error: Arc<Mutex<Option<String>>>,
    sink_name: String,
    source_node_name: String,
}

impl VirtualMic {
    /// Spawn `pw-loopback` exposing `"Plugged-In Microphone"` with a session-unique
    /// `node.name` (`PluggedInMic-{pid}-{nonce}`) and attach a mono 48 kHz S16LE
    /// PulseAudio feeder targeting its internal sink with `PA_STREAM_DONT_MOVE`.
    pub fn open() -> Result<Self, String> {
        let pid = std::process::id();
        let nonce = MIC_NONCE.fetch_add(1, Ordering::Relaxed);
        let group = format!("plugged_in_mic_{pid}_{nonce}");
        let sink_name = format!("{group}_sink");
        let source_node_name = format!("{VIRTUAL_MIC_NODE_NAME}-{pid}-{nonce}");
        let capture_props = format!(
            "media.class=Audio/Sink node.name={sink_name} node.description=\"Plugged-In Microphone Feed\" audio.rate=48000 audio.channels=1 audio.position=[MONO] priority.session=0 node.virtual=true"
        );
        let playback_props = format!(
            "media.class=Audio/Source node.name={source_node_name} node.description=\"{VIRTUAL_MIC_DESCRIPTION}\" audio.rate=48000 audio.channels=1 audio.position=[MONO] node.virtual=true"
        );

        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let supervisor_failed = Arc::new(AtomicBool::new(false));
        let supervisor_error = Arc::new(Mutex::new(None::<String>));
        let sup_failed = Arc::clone(&supervisor_failed);
        let sup_error = Arc::clone(&supervisor_error);
        // Keep the spawning thread alive for the full lifetime of `pw-loopback` so
        // `PR_SET_PDEATHSIG = SIGKILL` only fires if our process dies (not when a
        // short-lived caller thread returns).
        let supervisor = thread::Builder::new()
            .name("plugged-in-virtual-mic-sup".into())
            .spawn(move || {
                let mut cmd = Command::new("pw-loopback");
                cmd.args([
                    "-n",
                    &group,
                    "-c",
                    "1",
                    "-m",
                    "[ MONO ]",
                    "-l",
                    "10",
                    &format!("--capture-props={capture_props}"),
                    &format!("--playback-props={playback_props}"),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
                // SAFETY: `getpid()` is always safe and returns the parent TGID/PID.
                let parent_pid = unsafe { libc::getpid() };
                // SAFETY: `pre_exec` runs strictly async-signal-safe `prctl`, `getppid`,
                // and `_exit` between `fork` and `exec` to bind child lifetime to our process.
                unsafe {
                    cmd.pre_exec(move || {
                        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::getppid() != parent_pid {
                            libc::_exit(1);
                        }
                        Ok(())
                    });
                }
                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = format!("pw-loopback unavailable: {e}");
                        *sup_error.lock().unwrap_or_else(PoisonError::into_inner) =
                            Some(msg.clone());
                        sup_failed.store(true, Ordering::Release);
                        let _ = ready_tx.send(Err(msg));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                loop {
                    match stop_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => match child.try_wait() {
                            Ok(Some(status)) => {
                                let msg = format!("pw-loopback exited unexpectedly ({status})");
                                *sup_error.lock().unwrap_or_else(PoisonError::into_inner) =
                                    Some(msg);
                                sup_failed.store(true, Ordering::Release);
                                return;
                            }
                            Err(e) => {
                                let msg = format!("pw-loopback status check failed: {e}");
                                *sup_error.lock().unwrap_or_else(PoisonError::into_inner) =
                                    Some(msg);
                                sup_failed.store(true, Ordering::Release);
                                return;
                            }
                            Ok(None) => {}
                        },
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
            })
            .map_err(|e| format!("failed to spawn virtual mic supervisor: {e}"))?;

        match ready_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = supervisor.join();
                return Err(e);
            }
            Err(_) => {
                drop(stop_tx);
                let _ = supervisor.join();
                return Err("pw-loopback startup timed out".into());
            }
        }

        let ring = Arc::new(VirtualMicRing::new());
        let feeder = match PulseMonoFeeder::open(&sink_name, Arc::clone(&ring)) {
            Ok(f) => f,
            Err(e) => {
                ring.revoke();
                let _ = stop_tx.send(());
                let _ = supervisor.join();
                return Err(e);
            }
        };

        Ok(Self {
            ring,
            feeder: Some(feeder),
            stop_tx: Some(stop_tx),
            supervisor: Some(supervisor),
            supervisor_failed,
            supervisor_error,
            sink_name,
            source_node_name,
        })
    }

    #[must_use]
    pub fn sink_name(&self) -> &str {
        &self.sink_name
    }

    #[must_use]
    pub fn source_node_name(&self) -> &str {
        &self.source_node_name
    }

    #[must_use]
    pub fn ring(&self) -> Arc<VirtualMicRing> {
        Arc::clone(&self.ring)
    }

    /// Check whether both the `pw-loopback` child process and the PulseAudio feeder
    /// stream remain healthy.
    pub fn check_healthy(&self) -> Result<(), String> {
        if self.supervisor_failed.load(Ordering::Acquire) {
            let msg = self
                .supervisor_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
                .unwrap_or_else(|| "pw-loopback exited unexpectedly".into());
            return Err(msg);
        }
        let feeder = self
            .feeder
            .as_ref()
            .ok_or_else(|| "virtual mic feeder closed".to_owned())?;
        feeder.check_healthy()
    }

    /// Push fresh 48 kHz mono PCM into the virtual microphone ring.
    pub fn push(&self, pcm: &[i16]) -> bool {
        self.ring.push(pcm)
    }

    /// Push fresh 48 kHz mono PCM stamped at monotonic microseconds `now_us`.
    pub fn push_at(&self, pcm: &[i16], now_us: u64) -> bool {
        self.ring.push_at(pcm, now_us)
    }

    /// Push fresh 48 kHz mono PCM only if [`VirtualMicRing::clear_gen`] still matches
    /// `expected_gen` and the ring is not revoked.
    pub fn push_pcm_if_gen(&self, pcm: &[i16], expected_gen: u64) -> bool {
        self.ring.push_if_gen(pcm, expected_gen)
    }

    /// Push 48 kHz mono PCM preserving its packet arrival timestamp `origin_ts_us`, only
    /// if [`VirtualMicRing::clear_gen`] still matches `expected_gen` and the ring is not revoked.
    pub fn push_pcm_at_origin_if_gen(
        &self,
        pcm: &[i16],
        origin_ts_us: u64,
        expected_gen: u64,
    ) -> bool {
        self.ring
            .push_with_origin_if_gen(pcm, origin_ts_us, expected_gen)
    }

    /// Zero any queued PCM without destroying the virtual microphone device.
    pub fn clear(&self) {
        self.ring.clear();
    }

    /// Immediately zero the ring, disconnect the audio feeder, and destroy the
    /// PipeWire `"Plugged-In Microphone"` source node.
    pub fn revoke(&mut self) {
        self.ring.revoke();
        drop(self.feeder.take());
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(sup) = self.supervisor.take() {
            let _ = sup.join();
        }
    }
}

impl Drop for VirtualMic {
    fn drop(&mut self) {
        self.revoke();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_pipewire_virtual_mic_appears_and_vanishes_on_drop() {
        // Gate cleanly on environments without a live PipeWire/PulseAudio daemon.
        let Ok(probe) = Command::new("pactl")
            .args(["list", "sources", "short"])
            .output()
        else {
            return;
        };
        if !probe.status.success() {
            return;
        }
        if Command::new("pw-loopback")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_err()
        {
            return;
        }

        let mut mic = VirtualMic::open().expect("open PipeWire VirtualMic");
        let sink_name = mic.sink_name().to_owned();
        let source_node = mic.source_node_name().to_owned();
        assert!(source_node.starts_with(&format!("{VIRTUAL_MIC_NODE_NAME}-")));
        let wait_for = |node: &str, want_present: bool, label: &str| {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let out = Command::new("pactl")
                    .args(["list", "sources"])
                    .output()
                    .expect("pactl list sources");
                let text = String::from_utf8_lossy(&out.stdout);
                let found = text.contains(node) && text.contains(VIRTUAL_MIC_DESCRIPTION);
                if found == want_present {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for {label} (found={found}, want={want_present})"
                );
                thread::sleep(Duration::from_millis(25));
            }
        };
        wait_for(&source_node, true, "Plugged-In Microphone to appear");
        assert!(mic.check_healthy().is_ok());

        // Push a short 440 Hz tone burst and confirm sink stays registered and healthy.
        let mut tone = [0i16; MIC_SAMPLES];
        for (i, slot) in tone.iter_mut().enumerate() {
            let t = i as f32 / 48_000.0;
            *slot = ((t * 440.0 * std::f32::consts::TAU).sin() * 8_000.0) as i16;
        }
        assert!(mic.push(&tone));
        let sinks = Command::new("pactl")
            .args(["list", "sinks", "short"])
            .output()
            .expect("pactl list sinks short");
        assert!(String::from_utf8_lossy(&sinks.stdout).contains(&sink_name));

        let drop_start = Instant::now();
        mic.revoke();
        drop(mic);
        let drop_elapsed = drop_start.elapsed();
        assert!(
            drop_elapsed < Duration::from_secs(1),
            "VirtualMic teardown took too long: {drop_elapsed:?}"
        );
        wait_for(&source_node, false, "Plugged-In Microphone to disappear");
    }

    #[test]
    fn live_pipewire_two_simultaneous_virtual_mics_have_unique_names_and_independent_teardown() {
        let Ok(probe) = Command::new("pactl")
            .args(["list", "sources", "short"])
            .output()
        else {
            return;
        };
        if !probe.status.success() {
            return;
        }
        if Command::new("pw-loopback")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_err()
        {
            return;
        }

        let mut mic1 = VirtualMic::open().expect("open first PipeWire VirtualMic");
        let mut mic2 = VirtualMic::open().expect("open second PipeWire VirtualMic");
        let node1 = mic1.source_node_name().to_owned();
        let node2 = mic2.source_node_name().to_owned();
        assert_ne!(
            node1, node2,
            "concurrent sessions must use unique source node names"
        );

        let wait_short = |node: &str, want_present: bool, label: &str| {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let out = Command::new("pactl")
                    .args(["list", "sources", "short"])
                    .output()
                    .expect("pactl list sources short");
                let text = String::from_utf8_lossy(&out.stdout);
                let found = text.contains(node);
                if found == want_present {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for {label} ({node}: found={found}, want={want_present})"
                );
                thread::sleep(Duration::from_millis(25));
            }
        };

        wait_short(&node1, true, "first virtual mic to appear");
        wait_short(&node2, true, "second virtual mic to appear");
        assert!(mic1.check_healthy().is_ok());
        assert!(mic2.check_healthy().is_ok());

        // Dropping the first removes ONLY the first; the second stays present and healthy.
        mic1.revoke();
        drop(mic1);
        wait_short(&node1, false, "first virtual mic to disappear");
        wait_short(&node2, true, "second virtual mic to remain present");
        assert!(mic2.check_healthy().is_ok());

        // Dropping the second removes it too.
        mic2.revoke();
        drop(mic2);
        wait_short(&node2, false, "second virtual mic to disappear");
    }
}
