//! Linux PulseAudio/PipeWire stereo output pulling PCM from the bounded ring.
//!
//! Runtime `dlopen` of `libpulse.so.0` keeps `plugged-in-media` free of compile-time
//! C `-dev` headers and ensures video-only or silent sessions never load libpulse
//! or open an audio device.
use crate::audio::{Codec, DeviceClockMetrics, DeviceClockStats, FRAMES, SAMPLES, Tick};
pub use crate::audio_output::{
    CAPACITY, CubicAsrc, OutputProgress, Reserve, Ring, adjust, play_transition,
};
use crate::linux::opus::Decoder;
use io_fabric_audio::codec::PacketLossConcealer;
use libloading::Library;
use std::ffi::{c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

const SAMPLE_RATE: u32 = 48_000;
const CHANNELS: u8 = 2;
const BYTES: usize = size_of::<[i16; SAMPLES]>();
const FRAME_BYTES: usize = 4; // Stereo signed 16-bit PCM.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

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
const PA_SEEK_RELATIVE: i32 = 0;

// pulse/def.h buffer attributes: 10 ms target latency, 5 ms min request.
// Use automatic prebuffering (one 5 ms block) so PulseAudio starts playback
// automatically as soon as the first block is written without manual uncorking.
const TLENGTH_BYTES: u32 = 1920;
const MINREQ_BYTES: u32 = 960;
const MAXLENGTH_BYTES: u32 = (CAPACITY * FRAME_BYTES) as u32;
const PREBUF_BYTES: u32 = MINREQ_BYTES;

// Opaque C handles from libpulse.so.0.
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
        // SAFETY: Symbol names and function signatures match the frozen PulseAudio C ABI
        // (`pulse/thread-mainloop.h`, `pulse/context.h`, `pulse/stream.h`). Returned function
        // pointers are only called while `lib` remains loaded.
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
    ring: Arc<Ring>,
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
        // SAFETY: `userdata` is a live `Box<CallbackState>` owned by `Device` until after
        // callbacks are cleared and `pa_threaded_mainloop_stop` + `free` complete. `ctx` is
        // passed by PulseAudio for the duration of this callback.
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
        // SAFETY: `userdata` is a live `Box<CallbackState>` owned by `Device` until after
        // callbacks are cleared and `pa_threaded_mainloop_stop` + `free` complete. `stream` is
        // passed by PulseAudio for the duration of this callback.
        unsafe {
            let state = &*userdata.cast::<CallbackState>();
            let cur = (state.stream_get_state)(stream);
            state.notify_state(&state.stream_state, cur);
        }
    }));
}

/// Fill a PulseAudio write buffer from `ring` via an initialised stack scratch buffer so we never
/// construct a `&mut [i16]` over uninitialised PulseAudio memory or rely on pointer alignment.
/// `usable` must already be rounded down to a multiple of `FRAME_BYTES`.
///
/// # Safety
/// `data_ptr` must be valid for writes of at least `usable` bytes for the duration of the call.
unsafe fn fill_pcm_buffer(ring: &Ring, data_ptr: *mut c_void, usable: usize) {
    debug_assert!(usable.is_multiple_of(FRAME_BYTES));
    let mut dst = data_ptr.cast::<u8>();
    let mut left = usable;
    let mut scratch = [0i16; 512];
    while left >= FRAME_BYTES {
        let chunk_samples = (left / 2).min(scratch.len()) & !1usize;
        let chunk_bytes = chunk_samples * 2;
        ring.pull(&mut scratch[..chunk_samples]);
        // SAFETY: `dst` remains within `[data_ptr, data_ptr + usable)` and does not overlap
        // the stack `scratch` buffer; writing raw bytes requires no prior initialisation.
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
        // SAFETY: `userdata` is a live `Box<CallbackState>` owned by `Device` until after
        // callbacks are cleared and `pa_threaded_mainloop_stop` + `free` complete.
        let state = unsafe { &*userdata.cast::<CallbackState>() };
        if state.write_failed.load(Ordering::Acquire) {
            return;
        }
        let mut remaining = nbytes;
        while remaining >= FRAME_BYTES {
            let mut data_ptr: *mut c_void = ptr::null_mut();
            let mut granted = remaining;
            // SAFETY: `stream` is live for this callback; `data_ptr` and `granted` are valid out
            // parameters initialised to our requested byte count.
            let rc = unsafe { (state.stream_begin_write)(stream, &mut data_ptr, &mut granted) };
            if rc != 0 {
                state.write_failed.store(true, Ordering::Release);
                break;
            }
            if data_ptr.is_null() {
                state.write_failed.store(true, Ordering::Release);
                break;
            }
            let usable = granted & !(FRAME_BYTES - 1);
            if usable == 0 {
                // SAFETY: `pa_stream_begin_write` succeeded with a non-null buffer that cannot
                // hold a complete stereo frame (including `granted == 0`); cancel the reservation.
                unsafe {
                    let _ = (state.stream_cancel_write)(stream);
                }
                break;
            }
            // SAFETY: PulseAudio grants exclusive write access to `[data_ptr, data_ptr + granted)`
            // until `pa_stream_write` returns; `usable <= granted`.
            unsafe {
                fill_pcm_buffer(&state.ring, data_ptr, usable);
            }
            // SAFETY: `data_ptr` came directly from `pa_stream_begin_write`; passing `free_cb =
            // None` hands buffer ownership back to PulseAudio.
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
        let remaining = deadline.saturating_duration_since(now);
        let _ = state
            .wait_cv
            .wait_timeout(guard, remaining)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

struct Device {
    api: PulseApi,
    mainloop: *mut PaThreadedMainloop,
    context: *mut PaContext,
    stream: *mut PaStream,
    callback_state: *mut CallbackState,
    ring: Arc<Ring>,
    mainloop_started: bool,
    context_connected: bool,
    stream_connected: bool,
    running: bool,
    // Keep `libpulse.so.0` loaded until after `Drop::drop` tears down PulseAudio handles and
    // frees `callback_state`.
    _lib: Library,
}

// SAFETY: `Device` is exclusively owned by a single `Output` worker. PulseAudio callbacks run on
// the internal threaded mainloop and synchronise through `pa_threaded_mainloop_lock`, `Ring`
// atomics, and `CallbackState::wait_mu`.
unsafe impl Send for Device {}

impl Device {
    fn open(silenced: Arc<AtomicBool>, metrics: Arc<DeviceClockMetrics>) -> Result<Self, String> {
        // SAFETY: Load system PulseAudio client library (also provided by PipeWire-Pulse).
        let lib = unsafe { Library::new("libpulse.so.0") }
            .map_err(|e| format!("PulseAudio unavailable: {e}"))?;
        let api = PulseApi::load(&lib)?;

        let ring = Arc::new(Ring::with_controls(silenced, metrics));
        let callback_state = Box::into_raw(Box::new(CallbackState {
            ring: Arc::clone(&ring),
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

        let mut device = Self {
            api,
            mainloop: ptr::null_mut(),
            context: ptr::null_mut(),
            stream: ptr::null_mut(),
            callback_state,
            ring,
            mainloop_started: false,
            context_connected: false,
            stream_connected: false,
            running: false,
            _lib: lib,
        };

        // SAFETY: Calls follow libpulse lifecycle: create mainloop, create context, register
        // callback, start mainloop, connect context. Any early return runs `Drop` which safely
        // clears callbacks, disconnects, unrefs, stops, frees mainloop, then frees `callback_state`.
        unsafe {
            device.mainloop = (device.api.mainloop_new)();
            if device.mainloop.is_null() {
                return Err("pa_threaded_mainloop_new failed".into());
            }
            let ml_api = (device.api.mainloop_get_api)(device.mainloop);
            if ml_api.is_null() {
                return Err("pa_threaded_mainloop_get_api returned null".into());
            }
            device.context = (device.api.context_new)(ml_api, c"plugged-in".as_ptr());
            if device.context.is_null() {
                return Err("pa_context_new failed".into());
            }
            (device.api.context_set_state_callback)(
                device.context,
                Some(context_state_cb),
                device.callback_state.cast(),
            );
            if (device.api.mainloop_start)(device.mainloop) < 0 {
                return Err("pa_threaded_mainloop_start failed".into());
            }
            device.mainloop_started = true;

            (device.api.mainloop_lock)(device.mainloop);
            let rc = (device.api.context_connect)(
                device.context,
                ptr::null(),
                PA_CONTEXT_NOAUTOSPAWN,
                ptr::null(),
            );
            let initial_ctx_state = (device.api.context_get_state)(device.context);
            (*device.callback_state)
                .context_state
                .store(initial_ctx_state, Ordering::Release);
            (device.api.mainloop_unlock)(device.mainloop);
            if rc < 0 {
                return Err(format!("pa_context_connect failed ({rc})"));
            }
            device.context_connected = true;

            let deadline = Instant::now() + CONNECT_TIMEOUT;
            let state_ref = &*device.callback_state;
            wait_for_state(
                state_ref,
                &state_ref.context_state,
                PA_CONTEXT_READY,
                &[PA_CONTEXT_FAILED, PA_CONTEXT_TERMINATED],
                deadline,
                "PulseAudio context",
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

            (device.api.mainloop_lock)(device.mainloop);
            device.stream =
                (device.api.stream_new)(device.context, c"audio".as_ptr(), &spec, ptr::null());
            if device.stream.is_null() {
                (device.api.mainloop_unlock)(device.mainloop);
                return Err("pa_stream_new failed".into());
            }
            (device.api.stream_set_state_callback)(
                device.stream,
                Some(stream_state_cb),
                device.callback_state.cast(),
            );
            (device.api.stream_set_write_callback)(
                device.stream,
                Some(write_cb),
                device.callback_state.cast(),
            );
            let src = (device.api.stream_connect_playback)(
                device.stream,
                ptr::null(),
                &attr,
                PA_STREAM_ADJUST_LATENCY,
                ptr::null(),
                ptr::null_mut(),
            );
            let initial_stream_state = (device.api.stream_get_state)(device.stream);
            (*device.callback_state)
                .stream_state
                .store(initial_stream_state, Ordering::Release);
            (device.api.mainloop_unlock)(device.mainloop);
            if src < 0 {
                return Err(format!("pa_stream_connect_playback failed ({src})"));
            }
            device.stream_connected = true;

            wait_for_state(
                state_ref,
                &state_ref.stream_state,
                PA_STREAM_READY,
                &[PA_STREAM_FAILED, PA_STREAM_TERMINATED],
                deadline,
                "PulseAudio playback stream",
            )?;
            device.running = true;
        }
        Ok(device)
    }

    fn clear(&mut self) -> Result<(), String> {
        // Silence any racing write callback before teardown so shutdown and mute never leak
        // buffered frames or record spurious underruns.
        self.ring.silence_for_stop();
        self.running = false;
        Ok(())
    }

    fn check_healthy(&self) -> Result<(), String> {
        if self.callback_state.is_null() {
            return Err("PulseAudio playback state unavailable".into());
        }
        // SAFETY: `callback_state` remains live until `Drop`.
        let state = unsafe { &*self.callback_state };
        if state.write_failed.load(Ordering::Acquire) {
            return Err("PulseAudio stream write failed".into());
        }
        let s = state.stream_state.load(Ordering::Acquire);
        if s == PA_STREAM_FAILED || s == PA_STREAM_TERMINATED {
            return Err(format!("PulseAudio playback stream ended (state {s})"));
        }
        let c = state.context_state.load(Ordering::Acquire);
        if c == PA_CONTEXT_FAILED || c == PA_CONTEXT_TERMINATED {
            return Err(format!("PulseAudio context ended (state {c})"));
        }
        Ok(())
    }

    fn submit(&mut self, pcm: &[i16]) -> Result<bool, String> {
        self.check_healthy()?;
        Ok(self.ring.push(pcm))
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.clear();
        // SAFETY: Strict teardown order prevents any callback from executing during or after
        // freeing `callback_state`: lock mainloop, clear all callbacks, disconnect and unref
        // stream and context, unlock, stop and free mainloop, then drop `Box<CallbackState>`.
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

pub struct Output {
    device: Option<Device>,
    opus: Option<Decoder>,
    plc: PacketLossConcealer,
    asrc: CubicAsrc,
    last_was_pcm: bool,
    previous: Option<u64>,
    progress: OutputProgress,
    reserve: Reserve,
    silenced: Arc<AtomicBool>,
    metrics: Arc<DeviceClockMetrics>,
}

impl Output {
    /// Check codec availability before asking a peer for sound. Silent
    /// sessions and old peers never load libpulse or open an audio device.
    pub fn open(codec: Codec) -> Result<Self, String> {
        Self::open_with_controls(
            codec,
            Arc::new(AtomicBool::new(false)),
            Arc::new(DeviceClockMetrics::new()),
        )
    }

    /// Open decoder with a caller-owned silence gate (for synchronous mute/stop
    /// fencing) and shared lock-free device-clock telemetry counters.
    pub fn open_with_controls(
        codec: Codec,
        silenced: Arc<AtomicBool>,
        metrics: Arc<DeviceClockMetrics>,
    ) -> Result<Self, String> {
        let _ = crate::now_monotonic_us();
        let opus = (codec == Codec::Opus).then(Decoder::stereo).transpose()?;
        Ok(Self {
            device: None,
            opus,
            plc: PacketLossConcealer::new(SAMPLE_RATE, usize::from(CHANNELS), FRAMES),
            asrc: CubicAsrc::default(),
            last_was_pcm: false,
            previous: None,
            progress: OutputProgress::default(),
            reserve: Reserve::default(),
            silenced,
            metrics,
        })
    }

    /// Whether the underlying PulseAudio/PipeWire stream handle is currently open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.device.is_some()
    }

    /// Open and start the PulseAudio/PipeWire output stream with an empty unprimed ring
    /// so backend negotiation completes before streaming starts. No-op when already open.
    pub fn warm(&mut self) -> Result<(), String> {
        if self.device.is_some() {
            return Ok(());
        }
        let device = Device::open(Arc::clone(&self.silenced), Arc::clone(&self.metrics))?;
        self.progress.mark_started(crate::now_monotonic_us());
        self.device = Some(device);
        Ok(())
    }

    /// Snapshot lock-free device-clock telemetry collected so far.
    #[must_use]
    pub fn telemetry(&self) -> DeviceClockStats {
        self.metrics.snapshot()
    }

    /// Active jitter-reserve target in stereo frames (3 blocks steady-state,
    /// rising to 6 blocks after trouble while `Reserve` holds protection).
    #[must_use]
    pub fn target_frames(&self) -> usize {
        self.reserve.target_frames()
    }

    /// Active jitter-reserve target rounded up to whole 5 ms blocks.
    #[must_use]
    pub fn target_blocks(&self) -> usize {
        self.reserve.target_blocks()
    }

    /// Feed an observed inter-packet arrival gap (microseconds) so `Reserve`
    /// can raise its adaptive floor during Wi-Fi jitter bursts.
    pub fn observe_arrival_gap_us(&mut self, gap_us: u64) {
        self.reserve.observe_arrival_gap_us(gap_us);
    }

    /// Discard queued PCM and reset decoder/reserve state without stopping
    /// the PulseAudio/PipeWire stream.
    pub fn silence_buffer(&mut self) -> Result<(), String> {
        self.previous = None;
        if let Some(dec) = &mut self.opus {
            dec.reset();
        }
        self.plc.reset();
        self.asrc.reset();
        self.last_was_pcm = false;
        self.reserve.reset();
        if let Some(device) = &self.device {
            device.ring.flush_silence();
        }
        Ok(())
    }

    /// Synchronously discard all queued data, close the device stream, and reset codec history.
    pub fn clear(&mut self) -> Result<(), String> {
        self.previous = None;
        if let Some(dec) = &mut self.opus {
            dec.reset();
        }
        self.plc.reset();
        self.asrc.reset();
        self.last_was_pcm = false;
        self.progress = OutputProgress::default();
        self.reserve.reset();
        if let Some(mut device) = self.device.take() {
            device.clear()?;
        }
        Ok(())
    }

    fn running_frames(&self) -> Option<usize> {
        self.device.as_ref()?.ring.running_frames()
    }

    /// Recheck a draining Opus stream before hardware runs out of PCM.
    pub fn concealment_wait(&self) -> Option<Duration> {
        self.opus.as_ref()?;
        self.reserve.wake(self.running_frames()?)
    }

    /// Cover a short delivery pause without advancing the packet fence.
    pub fn conceal_if_due(&mut self) -> Result<(), String> {
        if self.opus.is_some()
            && self
                .running_frames()
                .is_some_and(|n| self.reserve.bridge(n))
        {
            self.metrics.record_concealed_block();
            self.decode(None, self.last_was_pcm, FRAMES)?;
        }
        Ok(())
    }

    /// Leave compressed packets in the reorder queue when PCM is full.
    /// Reserve room for the maximum protected `+2` adjusted block (`FRAMES + 2`)
    /// so `Ring::push` never rejects a dequeued tick.
    /// Keep the stall watchdog active even while no writes are attempted.
    pub fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
        if let Some(device) = &self.device
            && let Err(err) = device.check_healthy()
        {
            if let Some(mut failed) = self.device.take() {
                let _ = failed.clear();
            }
            self.reserve.reset();
            return Err(err);
        }
        let (physical, logical) = self
            .device
            .as_ref()
            .map_or((0, 0), |device| device.ring.occupancy());
        if physical > CAPACITY - (FRAMES + 2) {
            if self.progress.restart(false, crate::now_monotonic_us())? {
                self.metrics.record_device_restart();
                if let Some(mut device) = self.device.take() {
                    let _ = device.clear();
                }
                self.reserve.reset();
            }
            return Ok(None);
        }
        Ok(Some(logical))
    }

    pub fn play(&mut self, tick: Tick) -> Result<(), String> {
        let (id, data, is_pcm) = match tick {
            Tick::Wait => return Ok(()),
            Tick::Gap(id) => (id, None, self.last_was_pcm || self.opus.is_none()),
            Tick::Data(id, payload) => (id, Some(payload), self.opus.is_none()),
            Tick::Pcm(id, payload) => (id, Some(payload), true),
        };
        let running_frames = self.running_frames();
        let (reset_decoder, frames) = play_transition(
            &mut self.reserve,
            &mut self.previous,
            id,
            data.is_some(),
            running_frames,
        );
        if (reset_decoder || (self.last_was_pcm && !is_pcm))
            && let Some(dec) = &mut self.opus
        {
            dec.reset();
        }
        let Some(frames) = frames else {
            return Ok(());
        };
        self.decode(data, is_pcm, frames)
    }

    fn decode(&mut self, data: Option<Vec<u8>>, is_pcm: bool, frames: usize) -> Result<(), String> {
        let mut pcm = [0; SAMPLES];
        if !is_pcm && let Some(dec) = &mut self.opus {
            match data.as_deref() {
                Some(bytes) => {
                    let _ = dec.decode(bytes, &mut pcm);
                }
                None => {
                    let _ = dec.conceal(&mut pcm);
                }
            }
            self.last_was_pcm = false;
        } else if let Some(bytes) = data.filter(|data| data.len() == BYTES) {
            for (dst, src) in pcm.iter_mut().zip(bytes.as_chunks::<2>().0) {
                *dst = i16::from_le_bytes(*src);
            }
            self.plc.feed_good_frame(&mut pcm);
            self.last_was_pcm = true;
        } else {
            self.plc.conceal_frame(&mut pcm);
        }
        // Keep 6 dB of headroom without changing the system output volume.
        pcm.iter_mut().for_each(|v| *v /= 2);
        if self.device.is_none() {
            let device = Device::open(Arc::clone(&self.silenced), Arc::clone(&self.metrics))?;
            self.progress.mark_started(crate::now_monotonic_us());
            self.asrc.reset();
            self.device = Some(device);
        }
        let mut adjusted = [0; SAMPLES + 4];
        let samples = self.asrc.process(&pcm, frames, &mut adjusted);
        let accepted = match self
            .device
            .as_mut()
            .expect("prepared device")
            .submit(samples)
        {
            Ok(accepted) => accepted,
            Err(err) => {
                if let Some(mut failed) = self.device.take() {
                    let _ = failed.clear();
                }
                self.reserve.reset();
                return Err(err);
            }
        };
        let now_us = crate::now_monotonic_us();
        if self.progress.restart(accepted, now_us)? {
            // Discard the stalled queue. Only a subsequent due tick may
            // open output again. No packet replay or change to permission.
            self.metrics.record_device_restart();
            if let Some(mut device) = self.device.take() {
                let _ = device.clear();
            }
            self.reserve.reset();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_session_never_opens_output() {
        let mut output = Output::open(Codec::PcmS16Le).unwrap();
        assert!(!output.is_open());
        output.play(Tick::Wait).unwrap();
        output.clear().unwrap();
        assert!(!output.is_open());
        assert_eq!(output.writable_reserve().unwrap(), Some(0));
        assert!(output.concealment_wait().is_none());
    }

    #[test]
    fn fill_pcm_buffer_handles_uninit_aligned_and_unaligned_destinations() {
        use std::mem::MaybeUninit;

        let silenced = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let ring = Ring::with_controls(silenced, metrics);
        for _ in 0..4 {
            assert!(ring.push(&[0x1234i16; SAMPLES]));
        }

        // Aligned uninitialised destination (primed with 4 blocks = 960 frames, pull 240 frames).
        let mut aligned = vec![MaybeUninit::<u8>::uninit(); SAMPLES * 2];
        // SAFETY: `aligned` owns `SAMPLES * 2` writable bytes.
        unsafe { fill_pcm_buffer(&ring, aligned.as_mut_ptr().cast(), SAMPLES * 2) };
        let aligned_bytes: Vec<u8> = aligned
            .into_iter()
            // SAFETY: `fill_pcm_buffer` initialised every byte in `0..SAMPLES * 2`.
            .map(|b| unsafe { b.assume_init() })
            .collect();
        for chunk in aligned_bytes.as_chunks::<2>().0 {
            assert_eq!(i16::from_le_bytes(*chunk), 0x1234);
        }

        // Unaligned uninitialised destination (offset by 1 byte; ring still primed with 720 frames).
        let mut raw = vec![MaybeUninit::<u8>::uninit(); SAMPLES * 2 + 1];
        // SAFETY: `raw[1..]` owns `SAMPLES * 2` writable bytes at an odd address.
        unsafe { fill_pcm_buffer(&ring, raw.as_mut_ptr().add(1).cast(), SAMPLES * 2) };
        let unaligned_bytes: Vec<u8> = raw
            .into_iter()
            .skip(1)
            // SAFETY: `fill_pcm_buffer` initialised every byte in `1..=SAMPLES * 2`.
            .map(|b| unsafe { b.assume_init() })
            .collect();
        for chunk in unaligned_bytes.as_chunks::<2>().0 {
            assert_eq!(i16::from_le_bytes(*chunk), 0x1234);
        }
    }

    #[test]
    fn pa_struct_layouts_match_frozen_pulse_abi() {
        assert_eq!(size_of::<PaSampleSpec>(), 12);
        assert_eq!(align_of::<PaSampleSpec>(), 4);
        assert_eq!(size_of::<PaBufferAttr>(), 20);
        assert_eq!(align_of::<PaBufferAttr>(), 4);
        assert_eq!(PREBUF_BYTES, MINREQ_BYTES);
    }

    #[test]
    fn write_cb_cancels_zero_byte_reservation_and_latches_write_errors() {
        use std::sync::atomic::AtomicUsize;

        static CANCEL_CALLS: AtomicUsize = AtomicUsize::new(0);
        static WRITE_CALLS: AtomicUsize = AtomicUsize::new(0);
        static mut DUMMY_BUF: [u8; SAMPLES * 2] = [0; SAMPLES * 2];

        unsafe extern "C" fn dummy_ctx_state(_: *const PaContext) -> i32 {
            PA_CONTEXT_READY
        }
        unsafe extern "C" fn dummy_stream_state(_: *const PaStream) -> i32 {
            PA_STREAM_READY
        }
        unsafe extern "C" fn begin_zero(
            _: *mut PaStream,
            data: *mut *mut c_void,
            nbytes: *mut usize,
        ) -> i32 {
            // SAFETY: Test caller supplies valid out pointers.
            unsafe {
                *data = std::ptr::addr_of_mut!(DUMMY_BUF).cast();
                *nbytes = 0;
            }
            0
        }
        unsafe extern "C" fn begin_ok(
            _: *mut PaStream,
            data: *mut *mut c_void,
            nbytes: *mut usize,
        ) -> i32 {
            // SAFETY: Test caller supplies valid out pointers.
            unsafe {
                *data = std::ptr::addr_of_mut!(DUMMY_BUF).cast();
                *nbytes = (*nbytes).min(SAMPLES * 2);
            }
            0
        }
        unsafe extern "C" fn cancel_count(_: *mut PaStream) -> i32 {
            CANCEL_CALLS.fetch_add(1, Ordering::Relaxed);
            0
        }
        unsafe extern "C" fn write_fail(
            _: *mut PaStream,
            _: *const c_void,
            _: usize,
            _: PaFreeCb,
            _: i64,
            _: i32,
        ) -> i32 {
            WRITE_CALLS.fetch_add(1, Ordering::Relaxed);
            -1
        }

        let ring = Arc::new(Ring::with_controls(
            Arc::new(AtomicBool::new(false)),
            Arc::new(DeviceClockMetrics::new()),
        ));
        for _ in 0..4 {
            assert!(ring.push(&[0x0102i16; SAMPLES]));
        }
        let before = ring.occupancy().0;

        // 1. Successful 0-byte reservation must cancel without consuming ring frames.
        CANCEL_CALLS.store(0, Ordering::Relaxed);
        let mut state = CallbackState {
            ring: Arc::clone(&ring),
            wait_mu: Mutex::new(0),
            wait_cv: Condvar::new(),
            context_state: AtomicI32::new(PA_CONTEXT_READY),
            stream_state: AtomicI32::new(PA_STREAM_READY),
            write_failed: AtomicBool::new(false),
            context_get_state: dummy_ctx_state,
            stream_get_state: dummy_stream_state,
            stream_begin_write: begin_zero,
            stream_cancel_write: cancel_count,
            stream_write: write_fail,
        };
        let mut fake_stream = 0u8;
        // SAFETY: Non-null dummy stream pointer is only forwarded to our test callbacks.
        unsafe {
            write_cb(
                std::ptr::addr_of_mut!(fake_stream).cast(),
                SAMPLES * 2,
                std::ptr::addr_of_mut!(state).cast(),
            );
        }
        assert_eq!(CANCEL_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(ring.occupancy().0, before);
        assert!(!state.write_failed.load(Ordering::Acquire));

        // 2. Failed write latches `write_failed` and stops later callbacks from draining `ring`.
        WRITE_CALLS.store(0, Ordering::Relaxed);
        state.stream_begin_write = begin_ok;
        // SAFETY: Non-null dummy stream pointer is only forwarded to our test callbacks.
        unsafe {
            write_cb(
                std::ptr::addr_of_mut!(fake_stream).cast(),
                SAMPLES * 2,
                std::ptr::addr_of_mut!(state).cast(),
            );
        }
        assert_eq!(WRITE_CALLS.load(Ordering::Relaxed), 1);
        assert!(state.write_failed.load(Ordering::Acquire));
        let after_first_fail = ring.occupancy().0;
        // SAFETY: Second callback after latch must return immediately without pulling frames.
        unsafe {
            write_cb(
                std::ptr::addr_of_mut!(fake_stream).cast(),
                SAMPLES * 2,
                std::ptr::addr_of_mut!(state).cast(),
            );
        }
        assert_eq!(WRITE_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(ring.occupancy().0, after_first_fail);
    }

    #[test]
    fn wait_for_state_reports_failure_and_timeout_promptly() {
        // SAFETY: Load system libpulse only to resolve function pointers for the test state.
        let Ok(lib) = (unsafe { Library::new("libpulse.so.0") }) else {
            return;
        };
        let Ok(api) = PulseApi::load(&lib) else {
            return;
        };
        let state = CallbackState {
            ring: Arc::new(Ring::with_controls(
                Arc::new(AtomicBool::new(false)),
                Arc::new(DeviceClockMetrics::new()),
            )),
            wait_mu: Mutex::new(0),
            wait_cv: Condvar::new(),
            context_state: AtomicI32::new(PA_CONTEXT_FAILED),
            stream_state: AtomicI32::new(0),
            write_failed: AtomicBool::new(false),
            context_get_state: api.context_get_state,
            stream_get_state: api.stream_get_state,
            stream_begin_write: api.stream_begin_write,
            stream_cancel_write: api.stream_cancel_write,
            stream_write: api.stream_write,
        };
        let err = wait_for_state(
            &state,
            &state.context_state,
            PA_CONTEXT_READY,
            &[PA_CONTEXT_FAILED, PA_CONTEXT_TERMINATED],
            Instant::now() + Duration::from_secs(1),
            "test context",
        )
        .unwrap_err();
        assert!(err.contains("failed"));

        let err = wait_for_state(
            &state,
            &state.stream_state,
            PA_STREAM_READY,
            &[PA_STREAM_FAILED, PA_STREAM_TERMINATED],
            Instant::now() + Duration::from_millis(20),
            "test stream",
        )
        .unwrap_err();
        assert!(err.contains("timed out"));
    }

    #[test]
    fn silence_buffer_and_observe_gap_work_without_open_device() {
        let mut output = Output::open(Codec::PcmS16Le).unwrap();
        assert_eq!(output.target_blocks(), 3);
        output.observe_arrival_gap_us(25_000);
        assert!(output.target_blocks() >= 4);
        output.silence_buffer().unwrap();
        assert_eq!(output.target_blocks(), 3);
        assert!(!output.is_open());
        assert_eq!(output.telemetry().underruns, 0);
    }
}
