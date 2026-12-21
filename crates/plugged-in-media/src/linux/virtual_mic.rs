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
use libloading::Library;
use std::ffi::{CString, c_char, c_void};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI16, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const VIRTUAL_MIC_NODE_NAME: &str = "PluggedInMic";
pub const VIRTUAL_MIC_DESCRIPTION: &str = "Plugged-In Microphone";
/// Hard privacy deadman: if no fresh packet arrives within 40 ms (8 blocks of 5 ms),
/// output pure zeros and discard stale buffered samples.
pub const VIRTUAL_MIC_DEADMAN_US: u64 = 40_000;
/// Backing power-of-two ring capacity in mono samples (~85.3 ms at 48 kHz).
const RING_SLOTS: usize = 4096;
const RING_MASK: usize = RING_SLOTS - 1;
/// Logical max queued depth in mono samples (16 * 5 ms = 80 ms).
pub const VIRTUAL_MIC_RING_CAPACITY: usize = 16 * MIC_SAMPLES;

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

/// Sentinel indicating no PCM packet has ever been pushed or the ring was cleared/revoked.
const NO_TIMESTAMP: u64 = u64::MAX;

/// Bounded mono `i16` ring buffer with a hard `40 ms` silence deadman.
///
/// The real-time PulseAudio consumer (`pull_at`) is 100% lock-free and wait-free:
/// it only reads atomics and never acquires a mutex. Producers (`push_at`) and
/// `clear()`/`revoke()` serialise via `producer_lock` so a stalled producer can
/// never publish pre-clear PCM after an even->odd->even epoch transition.
pub struct VirtualMicRing {
    slots: Box<[AtomicI16]>,
    read_idx: AtomicUsize,
    write_idx: AtomicUsize,
    last_push_us: AtomicU64,
    epoch: AtomicU64,
    clear_gen: AtomicU64,
    revoked: AtomicBool,
    producer_lock: Mutex<()>,
}

impl Default for VirtualMicRing {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualMicRing {
    #[must_use]
    pub fn new() -> Self {
        let mut v = Vec::with_capacity(RING_SLOTS);
        v.resize_with(RING_SLOTS, || AtomicI16::new(0));
        Self {
            slots: v.into_boxed_slice(),
            read_idx: AtomicUsize::new(0),
            write_idx: AtomicUsize::new(0),
            last_push_us: AtomicU64::new(NO_TIMESTAMP),
            epoch: AtomicU64::new(0),
            clear_gen: AtomicU64::new(0),
            revoked: AtomicBool::new(false),
            producer_lock: Mutex::new(()),
        }
    }

    /// Monotonic generation incremented atomically whenever `clear()` or `revoke()` runs.
    #[must_use]
    pub fn clear_gen(&self) -> u64 {
        self.clear_gen.load(Ordering::Acquire)
    }

    /// Push fresh mono PCM stamped with monotonic microseconds `now_us`.
    /// On overflow, drops the oldest samples so latency stays bounded at
    /// [`VIRTUAL_MIC_RING_CAPACITY`]. If existing buffered samples have already
    /// reached or passed the `40 ms` deadman, they are discarded before appending.
    /// Returns `false` if revoked or empty.
    pub fn push_at(&self, pcm: &[i16], now_us: u64) -> bool {
        self.push_at_inner(pcm, now_us, None)
    }

    /// Push fresh mono PCM stamped with monotonic microseconds `now_us` only if
    /// [`Self::clear_gen`] still equals `expected_gen` and the ring is not revoked.
    /// Returns `false` without writing any samples if `clear()` or `revoke()` ran.
    pub fn push_at_if_gen(&self, pcm: &[i16], now_us: u64, expected_gen: u64) -> bool {
        self.push_at_inner(pcm, now_us, Some(expected_gen))
    }

    /// Push fresh mono PCM stamped with [`crate::now_monotonic_us`] only if
    /// [`Self::clear_gen`] still equals `expected_gen` and the ring is not revoked.
    pub fn push_if_gen(&self, pcm: &[i16], expected_gen: u64) -> bool {
        self.push_at_if_gen(pcm, crate::now_monotonic_us(), expected_gen)
    }

    fn push_at_inner(&self, pcm: &[i16], now_us: u64, expected_gen: Option<u64>) -> bool {
        if pcm.is_empty() || self.revoked.load(Ordering::Acquire) {
            return false;
        }
        if let Some(expected) = expected_gen
            && self.clear_gen.load(Ordering::Acquire) != expected
        {
            return false;
        }
        // Serialise with clear()/revoke() so no producer can stall across an
        // epoch bump and publish pre-clear PCM under a new even epoch.
        let _guard = self
            .producer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.revoked.load(Ordering::Acquire) {
            return false;
        }
        if let Some(expected) = expected_gen
            && self.clear_gen.load(Ordering::Acquire) != expected
        {
            return false;
        }
        // Discard stale buffered samples that already hit the 40 ms deadman before
        // appending fresh PCM so expired audio can never replay after a quiet gap.
        let last = self.last_push_us.load(Ordering::Acquire);
        if last != NO_TIMESTAMP && now_us.saturating_sub(last) >= VIRTUAL_MIC_DEADMAN_US {
            self.clear_under_lock();
        }
        // Only copy at most the newest VIRTUAL_MIC_RING_CAPACITY samples.
        let src = if pcm.len() > VIRTUAL_MIC_RING_CAPACITY {
            &pcm[pcm.len() - VIRTUAL_MIC_RING_CAPACITY..]
        } else {
            pcm
        };
        let w = self.write_idx.load(Ordering::Relaxed);
        let new_w = w.wrapping_add(src.len());
        let min_r = new_w.wrapping_sub(VIRTUAL_MIC_RING_CAPACITY);
        // Drop oldest samples if we would exceed VIRTUAL_MIC_RING_CAPACITY.
        loop {
            let r = self.read_idx.load(Ordering::Acquire);
            if (min_r.wrapping_sub(r) as isize) <= 0 {
                break;
            }
            if self
                .read_idx
                .compare_exchange_weak(r, min_r, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
        for (i, &sample) in src.iter().enumerate() {
            self.slots[w.wrapping_add(i) & RING_MASK].store(sample, Ordering::Relaxed);
        }
        self.write_idx.store(new_w, Ordering::Release);
        // Reserve NO_TIMESTAMP (u64::MAX) exclusively as the "no fresh packet / cleared" sentinel.
        self.last_push_us
            .store(now_us.min(NO_TIMESTAMP - 1), Ordering::Release);
        true
    }

    /// Push fresh mono PCM stamped with [`crate::now_monotonic_us`].
    pub fn push(&self, pcm: &[i16]) -> bool {
        self.push_at(pcm, crate::now_monotonic_us())
    }

    /// Pull mono PCM into `out` at monotonic time `now_us`.
    ///
    /// Lock-free and wait-free for the real-time audio callback.
    /// Returns the number of live samples copied. Whenever the ring is revoked,
    /// cleared, empty, or stale (`now_us - last_push_us >= 40 ms`), the remaining
    /// (or entire) output slice is filled with pure `0i16`. When the `40 ms`
    /// deadman trips, stale samples are drained so they can never replay later.
    pub fn pull_at(&self, out: &mut [i16], now_us: u64) -> usize {
        if out.is_empty() {
            return 0;
        }
        let e1 = self.epoch.load(Ordering::Acquire);
        if self.revoked.load(Ordering::Acquire) || (e1 & 1) != 0 {
            out.fill(0);
            return 0;
        }
        let last = self.last_push_us.load(Ordering::Acquire);
        if last == NO_TIMESTAMP || now_us.saturating_sub(last) >= VIRTUAL_MIC_DEADMAN_US {
            // Hard deadman: drain stale samples only if epoch has not changed,
            // so a concurrent clear + fresh push cannot have its new samples drained.
            if self.epoch.load(Ordering::Acquire) == e1 {
                let w = self.write_idx.load(Ordering::Acquire);
                let r = self.read_idx.load(Ordering::Acquire);
                if r != w && self.epoch.load(Ordering::Acquire) == e1 {
                    let _ =
                        self.read_idx
                            .compare_exchange(r, w, Ordering::AcqRel, Ordering::Acquire);
                }
            }
            out.fill(0);
            return 0;
        }
        let r = self.read_idx.load(Ordering::Acquire);
        let w = self.write_idx.load(Ordering::Acquire);
        let avail = w.wrapping_sub(r).min(VIRTUAL_MIC_RING_CAPACITY);
        let take = avail.min(out.len());
        for (i, dst) in out[..take].iter_mut().enumerate() {
            *dst = self.slots[r.wrapping_add(i) & RING_MASK].load(Ordering::Relaxed);
        }
        if take < out.len() {
            out[take..].fill(0);
        }
        // Advance `read_idx` only forward relative to any concurrent overflow drop.
        let new_r = r.wrapping_add(take);
        let mut cur_r = r;
        while (new_r.wrapping_sub(cur_r) as isize) > 0 {
            match self.read_idx.compare_exchange_weak(
                cur_r,
                new_r,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur_r = actual,
            }
        }
        let e2 = self.epoch.load(Ordering::Acquire);
        if e1 != e2 || self.revoked.load(Ordering::Acquire) {
            out.fill(0);
            return 0;
        }
        take
    }

    /// Pull mono PCM using [`crate::now_monotonic_us`].
    pub fn pull(&self, out: &mut [i16]) -> usize {
        self.pull_at(out, crate::now_monotonic_us())
    }

    /// Current approximate buffered sample count (diagnostic/testing).
    #[must_use]
    pub fn len(&self) -> usize {
        let r = self.read_idx.load(Ordering::Acquire);
        let w = self.write_idx.load(Ordering::Acquire);
        w.wrapping_sub(r).min(VIRTUAL_MIC_RING_CAPACITY)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    fn zero_and_drain(&self) {
        self.last_push_us.store(NO_TIMESTAMP, Ordering::Release);
        let w = self.write_idx.load(Ordering::Acquire);
        self.read_idx.store(w, Ordering::Release);
        for slot in &self.slots {
            slot.store(0, Ordering::Relaxed);
        }
    }

    fn clear_under_lock(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.clear_gen.fetch_add(1, Ordering::AcqRel);
        self.zero_and_drain();
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// Zero and drain all buffered samples without permanently revoking the ring.
    pub fn clear(&self) {
        let _guard = self
            .producer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.clear_under_lock();
    }

    /// Permanently revoke the ring, zeroing and draining all buffered samples.
    pub fn revoke(&self) {
        // Flip revoked first so the RT pull callback outputs zeros immediately
        // without waiting for any in-flight producer copy to finish.
        self.revoked.store(true, Ordering::Release);
        let _guard = self
            .producer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.clear_under_lock();
    }
}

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
    fn ring_deadman_outputs_pure_zeros_after_40ms_and_never_replays() {
        let ring = VirtualMicRing::new();
        let tone = [12_345i16; MIC_SAMPLES];
        let t0 = 1_000_000u64;
        assert!(ring.push_at(&tone, t0));

        // Fresh pull strictly under 40 ms yields live audio.
        let mut out = [0i16; MIC_SAMPLES];
        assert_eq!(
            ring.pull_at(&mut out, t0 + VIRTUAL_MIC_DEADMAN_US - 1),
            MIC_SAMPLES
        );
        assert!(out.iter().all(|&s| s == 12_345));

        // Push another block and hit the exact 40 ms boundary: MUST output pure zeros and drain.
        assert!(ring.push_at(&tone, t0));
        out.fill(999);
        assert_eq!(ring.pull_at(&mut out, t0 + VIRTUAL_MIC_DEADMAN_US), 0);
        assert!(out.iter().all(|&s| s == 0));
        assert!(ring.is_empty());

        // Even if queried with an older timestamp later, drained stale audio cannot replay.
        out.fill(999);
        assert_eq!(ring.pull_at(&mut out, t0 + 1_000), 0);
        assert!(out.iter().all(|&s| s == 0));
    }

    #[test]
    fn ring_push_after_deadman_discards_stale_samples_without_replay() {
        let ring = VirtualMicRing::new();
        let stale_a = [1_111i16; MIC_SAMPLES];
        let fresh_b = [2_222i16; MIC_SAMPLES];
        // Push A at t = 0, wait 50 ms with no pull, push B.
        assert!(ring.push_at(&stale_a, 0));
        assert!(ring.push_at(&fresh_b, 50_000));
        let mut out = [999i16; MIC_SAMPLES];
        assert_eq!(ring.pull_at(&mut out, 50_000), MIC_SAMPLES);
        assert!(
            out.iter().all(|&s| s == 2_222),
            "stale sample A replayed instead of fresh B: {:?}",
            &out[..4]
        );
        // Nothing else remains buffered.
        assert!(ring.is_empty());
        out.fill(999);
        assert_eq!(ring.pull_at(&mut out, 50_000), 0);
        assert!(out.iter().all(|&s| s == 0));
    }

    #[test]
    fn ring_concurrent_push_clear_pull_never_leaks_pre_clear_sentinel() {
        const SENTINEL_PRE: i16 = 0x5555;
        const SENTINEL_POST: i16 = 0x1111;

        for round in 0..50u64 {
            let ring = Arc::new(VirtualMicRing::new());
            let stop_pre = Arc::new(AtomicBool::new(false));
            let cleared = Arc::new(AtomicBool::new(false));
            let stop_all = Arc::new(AtomicBool::new(false));
            let t_base = (round + 1) * 100_000;

            let p_ring = Arc::clone(&ring);
            let p_stop = Arc::clone(&stop_pre);
            let pre_producer = thread::spawn(move || {
                let pre = [SENTINEL_PRE; MIC_SAMPLES];
                let mut i = 0u64;
                while !p_stop.load(Ordering::Acquire) {
                    p_ring.push_at(&pre, t_base + i);
                    i = i.wrapping_add(1);
                }
            });

            let k_ring = Arc::clone(&ring);
            let k_stop = Arc::clone(&stop_pre);
            let clearer = thread::spawn(move || {
                while !k_stop.load(Ordering::Acquire) {
                    k_ring.clear();
                    thread::yield_now();
                }
            });

            let c_ring = Arc::clone(&ring);
            let c_cleared = Arc::clone(&cleared);
            let c_stop = Arc::clone(&stop_all);
            let consumer = thread::spawn(move || {
                let mut buf = [0i16; MIC_SAMPLES];
                while !c_stop.load(Ordering::Acquire) {
                    let is_after_clear = c_cleared.load(Ordering::Acquire);
                    let n = c_ring.pull_at(&mut buf, t_base + 5_000);
                    if is_after_clear {
                        assert!(
                            !buf[..n].contains(&SENTINEL_PRE),
                            "pre-clear sentinel leaked after clear() completed in round {round}"
                        );
                    }
                    for &s in &buf[..n] {
                        assert!(
                            s == SENTINEL_PRE || s == SENTINEL_POST,
                            "unexpected sample {s:#x} in round {round}"
                        );
                    }
                }
            });

            thread::sleep(Duration::from_micros(300));
            stop_pre.store(true, Ordering::Release);
            pre_producer.join().unwrap();
            clearer.join().unwrap();

            // Once pre-clear producers have exited and clear() completes, no
            // concurrent consumer may ever observe SENTINEL_PRE (even when new
            // SENTINEL_POST frames immediately begin publishing).
            ring.clear();
            cleared.store(true, Ordering::Release);
            let post = [SENTINEL_POST; MIC_SAMPLES];
            for j in 0..20u64 {
                assert!(ring.push_at(&post, t_base + 5_000 + j));
            }
            thread::sleep(Duration::from_micros(150));
            stop_all.store(true, Ordering::Release);
            consumer.join().unwrap();
        }
    }

    #[test]
    fn ring_push_if_gen_discards_pre_clear_pcm_after_clear_and_revoke() {
        let ring = VirtualMicRing::new();
        let pre_clear = [0x3333i16; MIC_SAMPLES];
        let post_clear = [0x4444i16; MIC_SAMPLES];

        let gen0 = ring.clear_gen();
        assert!(ring.push_at_if_gen(&pre_clear, 10_000, gen0));

        // Simulate mute clearing the ring while an in-flight decoder still holds gen0.
        ring.clear();
        let gen1 = ring.clear_gen();
        assert_ne!(gen0, gen1);
        assert!(!ring.push_at_if_gen(&pre_clear, 11_000, gen0));
        assert!(ring.is_empty());

        let mut out = [999i16; MIC_SAMPLES];
        assert_eq!(ring.pull_at(&mut out, 11_000), 0);
        assert!(out.iter().all(|&s| s == 0));

        // Fresh packet captured at gen1 publishes normally.
        assert!(ring.push_at_if_gen(&post_clear, 12_000, gen1));
        assert_eq!(ring.pull_at(&mut out, 12_000), MIC_SAMPLES);
        assert!(out.iter().all(|&s| s == 0x4444));

        // Revoke also bumps clear_gen and rejects both old and new gens.
        ring.revoke();
        let gen2 = ring.clear_gen();
        assert_ne!(gen1, gen2);
        assert!(!ring.push_at_if_gen(&post_clear, 13_000, gen1));
        assert!(!ring.push_at_if_gen(&post_clear, 13_000, gen2));
    }

    #[test]
    fn ring_timestamp_zero_hits_exact_40ms_deadman_boundary() {
        let ring = VirtualMicRing::new();
        let tone = [7_777i16; MIC_SAMPLES];
        let fresh = [8_888i16; MIC_SAMPLES];

        // At t = 0, pull at 39_999 us returns live audio; 40_000 us returns pure zeros.
        assert!(ring.push_at(&tone, 0));
        let mut out = [0i16; MIC_SAMPLES];
        assert_eq!(
            ring.pull_at(&mut out, VIRTUAL_MIC_DEADMAN_US - 1),
            MIC_SAMPLES
        );
        assert!(out.iter().all(|&s| s == 7_777));

        assert!(ring.push_at(&tone, 0));
        out.fill(999);
        assert_eq!(ring.pull_at(&mut out, VIRTUAL_MIC_DEADMAN_US), 0);
        assert!(out.iter().all(|&s| s == 0));
        assert!(ring.is_empty());

        // push_at(..., 0) followed by push_at(..., 40_000) must discard the t = 0 sample.
        assert!(ring.push_at(&tone, 0));
        assert!(ring.push_at(&fresh, VIRTUAL_MIC_DEADMAN_US));
        out.fill(999);
        assert_eq!(ring.pull_at(&mut out, VIRTUAL_MIC_DEADMAN_US), MIC_SAMPLES);
        assert!(out.iter().all(|&s| s == 8_888));
        assert!(ring.is_empty());
    }

    #[test]
    fn ring_clear_revoke_and_overflow_drop_oldest() {
        let ring = VirtualMicRing::new();
        let t0 = 5_000_000u64;
        let blocks = 20usize; // > 16-block capacity -> oldest 4 blocks dropped.
        for b in 0..blocks {
            let sample = (b as i16) + 1;
            assert!(ring.push_at(&[sample; MIC_SAMPLES], t0 + b as u64 * 100));
        }
        assert_eq!(ring.len(), VIRTUAL_MIC_RING_CAPACITY);
        let mut out = [0i16; MIC_SAMPLES];
        assert_eq!(ring.pull_at(&mut out, t0 + 2_000), MIC_SAMPLES);
        // First surviving block is index 4 -> sample value 5.
        assert!(out.iter().all(|&s| s == 5));

        ring.clear();
        assert!(ring.is_empty());
        out.fill(77);
        assert_eq!(ring.pull_at(&mut out, t0 + 2_000), 0);
        assert!(out.iter().all(|&s| s == 0));

        // Still usable after clear, permanently dead after revoke.
        assert!(ring.push_at(&[42i16; MIC_SAMPLES], t0 + 3_000));
        ring.revoke();
        assert!(ring.is_revoked());
        assert!(!ring.push_at(&[42i16; MIC_SAMPLES], t0 + 4_000));
        out.fill(77);
        assert_eq!(ring.pull_at(&mut out, t0 + 4_000), 0);
        assert!(out.iter().all(|&s| s == 0));
    }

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
