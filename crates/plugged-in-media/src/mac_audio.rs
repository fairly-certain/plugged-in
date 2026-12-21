//! The Mac default output unit pulls stereo PCM from a bounded ring.
#[cfg(target_os = "macos")]
use crate::audio::{Codec, DeviceClockStats, Tick};
use crate::audio::{DeviceClockMetrics, FRAMES, SAMPLES};
#[cfg_attr(not(target_os = "macos"), path = "mac_audio/reserve.rs")]
mod reserve;
#[cfg(target_os = "macos")]
use libloading::Library;
#[cfg(target_os = "macos")]
use std::ffi::c_void;
#[cfg(target_os = "macos")]
use std::ptr::{self, NonNull};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

#[cfg(target_os = "macos")]
type Decode = unsafe extern "C" fn(*mut c_void, *const u8, i32, *mut i16, i32, i32) -> i32;
#[cfg(target_os = "macos")]
type Destroy = unsafe extern "C" fn(*mut c_void);
#[cfg(target_os = "macos")]
type Create = unsafe extern "C" fn(i32, i32, *mut i32) -> *mut c_void;
#[cfg(target_os = "macos")]
type Reset = unsafe extern "C" fn(*mut c_void, i32, ...) -> i32;

#[cfg(target_os = "macos")]
struct Opus {
    state: NonNull<c_void>,
    decode: Decode,
    destroy: Destroy,
    ctl: Reset,
    _library: Library,
}

// Only resolve a sibling framework in the app bundle, never relative to
// a terminal's current directory or to an unbundled temporary executable.
fn bundled_opus(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let dir = exe.parent()?;
    if !dir.ends_with("Contents/MacOS") {
        return None;
    }
    Some(dir.parent()?.join("Frameworks/libopus.0.dylib"))
}

#[cfg(target_os = "macos")]
impl Opus {
    fn open() -> Result<Self, String> {
        #[cfg(target_arch = "aarch64")]
        const PATH: &str = "/opt/homebrew/opt/opus/lib/libopus.0.dylib";
        #[cfg(not(target_arch = "aarch64"))]
        const PATH: &str = "/usr/local/opt/opus/lib/libopus.0.dylib";
        let bundled = std::env::current_exe()
            .ok()
            .as_deref()
            .and_then(bundled_opus);
        // SAFETY: Prefer the signed bundle's ABI-v0 library. Development
        // builds may use Homebrew. Signatures match opus.h, and the handle
        // stays alive until after the decoder is destroyed.
        unsafe {
            let library = bundled
                .and_then(|path| Library::new(path).ok())
                .map_or_else(|| Library::new(PATH), Ok)
                .map_err(|e| format!("Opus unavailable: {e}"))?;
            let create = *library
                .get::<Create>(b"opus_decoder_create")
                .map_err(|e| e.to_string())?;
            let decode = *library
                .get::<Decode>(b"opus_decode")
                .map_err(|e| e.to_string())?;
            let destroy = *library
                .get::<Destroy>(b"opus_decoder_destroy")
                .map_err(|e| e.to_string())?;
            let ctl = *library
                .get::<Reset>(b"opus_decoder_ctl")
                .map_err(|e| e.to_string())?;
            let mut error = 0;
            let state = NonNull::new(create(48000, 2, &mut error))
                .ok_or_else(|| format!("Opus decoder creation failed: {error}"))?;
            Ok(Self {
                state,
                decode,
                destroy,
                ctl,
                _library: library,
            })
        }
    }

    fn reset(&mut self) {
        // SAFETY: Exclusive live decoder. OPUS_RESET_STATE has no argument.
        unsafe {
            (self.ctl)(self.state.as_ptr(), 4028);
        }
    }

    fn render(&mut self, data: Option<&[u8]>, pcm: &mut [i16; SAMPLES]) {
        let (p, len) = match data {
            Some(bytes) if (1..=960).contains(&bytes.len()) => (bytes.as_ptr(), bytes.len() as i32),
            Some(_) => {
                pcm.fill(0);
                return;
            }
            None => (ptr::null(), 0), // Conceal one lost block.
        };
        // SAFETY: Decoder owns two channels. Both slices live for this call,
        // with capacity for FRAMES samples per channel. Null/zero requests PLC.
        let n = unsafe {
            (self.decode)(
                self.state.as_ptr(),
                p,
                len,
                pcm.as_mut_ptr(),
                FRAMES as i32,
                0,
            )
        };
        if n != FRAMES as i32 {
            pcm.fill(0);
            self.reset();
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for Opus {
    fn drop(&mut self) {
        // SAFETY: The worker is the sole owner of this decoder.
        unsafe { (self.destroy)(self.state.as_ptr()) }
    }
}

// AudioToolbox/AudioUnit.h and CoreAudioTypes/AudioStreamBasicDescription.
// All packets are native-endian interleaved stereo PCM on supported Macs.
#[cfg(target_os = "macos")]
#[repr(C)]
struct Format {
    rate: f64,
    format: u32,
    flags: u32,
    packet_bytes: u32,
    packet_frames: u32,
    frame_bytes: u32,
    channels: u32,
    bits: u32,
    reserved: u32,
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct Component {
    kind: u32,
    subtype: u32,
    manufacturer: u32,
    flags: u32,
    mask: u32,
}

#[cfg(target_os = "macos")]
type Handle = *mut c_void;
#[cfg(target_os = "macos")]
#[repr(C)]
struct Buffer {
    channels: u32,
    bytes: u32,
    data: *mut i16,
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct BufferList {
    count: u32,
    first: Buffer,
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct Callback {
    render: unsafe extern "C" fn(Handle, *mut u32, *const c_void, u32, u32, *mut BufferList) -> i32,
    context: Handle,
}

#[cfg(target_os = "macos")]
#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    fn AudioComponentFindNext(previous: Handle, desc: *const Component) -> Handle;
    fn AudioComponentInstanceNew(component: Handle, unit: *mut Handle) -> i32;
    fn AudioComponentInstanceDispose(unit: Handle) -> i32;
    fn AudioUnitSetProperty(
        unit: Handle,
        id: u32,
        scope: u32,
        element: u32,
        data: *const c_void,
        size: u32,
    ) -> i32;
    fn AudioUnitInitialize(unit: Handle) -> i32;
    fn AudioUnitUninitialize(unit: Handle) -> i32;
    fn AudioOutputUnitStart(unit: Handle) -> i32;
    fn AudioOutputUnitStop(unit: Handle) -> i32;
}

// A single decoder publishes complete stereo blocks. A single device
// callback consumes any number of frames. No allocation, locks or codec
// work on the audio thread. Power-of-two indexing survives counter wrap.
// 4096 frames = 85.33 ms at 48 kHz so 1024-frame Bluetooth A2DP callbacks
// retain comfortable headroom above the 20 ms reprime floor.
const CAPACITY: usize = 4096;
struct Ring {
    frames: [AtomicU32; CAPACITY],
    head: AtomicUsize,
    tail: AtomicUsize,
    floor: AtomicUsize,
    flush_seq: AtomicU64,
    seen_flush_seq: AtomicU64,
    primed: AtomicBool,
    resume: AtomicBool,
    stopping: AtomicBool,
    silenced: Arc<AtomicBool>,
    metrics: Arc<DeviceClockMetrics>,
}

impl Ring {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_controls(
            Arc::new(AtomicBool::new(false)),
            Arc::new(DeviceClockMetrics::new()),
        )
    }

    fn with_controls(silenced: Arc<AtomicBool>, metrics: Arc<DeviceClockMetrics>) -> Self {
        // Pre-warm the process-global monotonic clock before any real-time
        // audio callback runs.
        let _ = crate::now_monotonic_us();
        Self {
            frames: [const { AtomicU32::new(0) }; CAPACITY],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            floor: AtomicUsize::new(0),
            flush_seq: AtomicU64::new(0),
            seen_flush_seq: AtomicU64::new(0),
            primed: AtomicBool::new(false),
            resume: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            silenced,
            metrics,
        }
    }

    fn silence_for_stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    /// Discard queued PCM without stopping the AudioUnit or suspending
    /// Bluetooth A2DP. The consumer thread remains the sole writer of `tail`,
    /// advancing it to `floor` on its next pull when `flush_seq` advances.
    fn flush_silence(&self) {
        let head = self.head.load(Ordering::Relaxed);
        self.floor.store(head, Ordering::Release);
        self.flush_seq.fetch_add(1, Ordering::Release);
        self.primed.store(false, Ordering::Relaxed);
        self.resume.store(true, Ordering::Relaxed);
    }

    /// Return `(physical, logical)` buffered frame counts, where `logical`
    /// excludes frames already invalidated by a pending `flush_silence`.
    fn occupancy(&self) -> (usize, usize) {
        let seen = self.seen_flush_seq.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        let seq = self.flush_seq.load(Ordering::Acquire);
        let floor = self.floor.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        let physical = head.wrapping_sub(tail);
        let logical = if seq != seen {
            let drop_count = floor.wrapping_sub(tail);
            if drop_count <= physical {
                head.wrapping_sub(floor)
            } else {
                physical
            }
        } else {
            physical
        };
        (physical, logical)
    }

    fn running_frames(&self) -> Option<usize> {
        if !self.primed.load(Ordering::Acquire) {
            return None;
        }
        Some(self.occupancy().1)
    }

    fn push(&self, pcm: &[i16]) -> bool {
        let frames = pcm.len() / 2;
        debug_assert!(frames.abs_diff(FRAMES) <= 2 && pcm.len().is_multiple_of(2));
        let head = self.head.load(Ordering::Relaxed);
        if head.wrapping_sub(self.tail.load(Ordering::Acquire)) > CAPACITY - frames {
            self.metrics.record_rejected_write();
            return false;
        }
        for (i, &[l, r]) in pcm.as_chunks::<2>().0.iter().enumerate() {
            let frame = l as u16 as u32 | ((r as u32) << 16);
            self.frames[head.wrapping_add(i) % CAPACITY].store(frame, Ordering::Relaxed);
        }
        self.head
            .store(head.wrapping_add(frames), Ordering::Release);
        true
    }

    fn pull(&self, out: &mut [i16]) {
        self.pull_at(out, crate::now_monotonic_us());
    }

    fn pull_at(&self, out: &mut [i16], now_us: u64) {
        // Intentional mute or shutdown immediately outputs silence and never
        // counts as device starvation.
        if self.stopping.load(Ordering::Acquire) || self.silenced.load(Ordering::Acquire) {
            out.fill(0);
            self.primed.store(false, Ordering::Relaxed);
            self.resume.store(true, Ordering::Relaxed);
            self.metrics.record_silenced_pull(now_us);
            return;
        }
        let mut tail = self.tail.load(Ordering::Relaxed);
        // Load `flush_seq` (Acquire) before `floor` and `head` so a pending
        // flush only applies while `seq != seen_flush_seq`, preventing a stale
        // `floor` from aliasing valid frames after `usize` counter wrap.
        let mut seq = self.flush_seq.load(Ordering::Acquire);
        let seen_seq = self.seen_flush_seq.load(Ordering::Relaxed);
        let mut primed = self.primed.load(Ordering::Relaxed);
        let head = if seq != seen_seq {
            let floor = self.floor.load(Ordering::Acquire);
            let head = self.head.load(Ordering::Acquire);
            let drop_count = floor.wrapping_sub(tail);
            if drop_count != 0 && drop_count <= head.wrapping_sub(tail) {
                tail = floor;
                self.tail.store(tail, Ordering::Release);
            }
            self.seen_flush_seq.store(seq, Ordering::Release);
            self.primed.store(false, Ordering::Relaxed);
            self.resume.store(true, Ordering::Relaxed);
            primed = false;
            head
        } else {
            self.head.load(Ordering::Acquire)
        };
        let ready = head.wrapping_sub(tail);
        let wanted = out.len() / 2;
        // Rebuild 20 ms after a shortfall. Larger device pulls need at
        // least one full callback buffered, bounded by the producer limit.
        let threshold = wanted.clamp(4 * FRAMES, CAPACITY - FRAMES);
        if !primed && ready < threshold {
            out.fill(0);
            self.metrics.record_priming_pull(now_us);
            return;
        }
        let count = ready.min(wanted);
        for (i, pair) in out[..count * 2]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .enumerate()
        {
            let frame = self.frames[tail.wrapping_add(i) % CAPACITY].load(Ordering::Relaxed);
            *pair = [frame as i16, (frame >> 16) as i16];
        }
        // Only the callback touches resume. Taper at most 1 ms of real
        // samples around a hard outage, without adding a frame of delay.
        if count > 0 && self.resume.load(Ordering::Relaxed) {
            let n = count.min(48);
            for (i, pair) in out[..n * 2].as_chunks_mut::<2>().0.iter_mut().enumerate() {
                for sample in pair {
                    *sample = (i32::from(*sample) * i as i32 / n as i32) as i16;
                }
            }
        }
        if count < wanted {
            let n = count.min(48);
            for (i, pair) in out[(count - n) * 2..count * 2]
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .rev()
                .enumerate()
            {
                for sample in pair {
                    *sample = (i32::from(*sample) * i as i32 / n as i32) as i16;
                }
            }
        }
        // Recheck the silence/stop/flush fence before committing PCM or starvation counters so a
        // concurrent mute(), flush_silence(), or Device::clear() racing this callback emits silence
        // without recording a spurious underrun. Once this callback returns, only frames already
        // inside Core Audio's active hardware IO buffer can still play before AudioOutputUnitStop
        // returns.
        if self.stopping.load(Ordering::Acquire) || self.silenced.load(Ordering::Acquire) {
            out.fill(0);
            self.primed.store(false, Ordering::Relaxed);
            self.resume.store(true, Ordering::Relaxed);
            self.metrics.record_silenced_pull(now_us);
            return;
        }
        let recheck_seq = self.flush_seq.load(Ordering::Acquire);
        if recheck_seq != seq {
            let recheck_floor = self.floor.load(Ordering::Acquire);
            let recheck_head = self.head.load(Ordering::Acquire);
            let recheck_drop = recheck_floor.wrapping_sub(tail);
            if recheck_drop != 0 && recheck_drop <= recheck_head.wrapping_sub(tail) {
                self.tail.store(recheck_floor, Ordering::Release);
            }
            seq = recheck_seq;
            self.seen_flush_seq.store(seq, Ordering::Release);
            out.fill(0);
            self.primed.store(false, Ordering::Relaxed);
            self.resume.store(true, Ordering::Relaxed);
            self.metrics.record_silenced_pull(now_us);
            return;
        }
        if count < wanted {
            self.metrics.record_underrun(count, wanted - count, now_us);
        } else {
            self.metrics.record_consumed(count, now_us);
        }
        self.resume.store(count < wanted, Ordering::Relaxed);
        out[count * 2..].fill(0);
        self.primed.store(count == wanted, Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(count), Ordering::Release);
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn render(
    context: Handle,
    _: *mut u32,
    _: *const c_void,
    _: u32,
    frames: u32,
    buffers: *mut BufferList,
) -> i32 {
    if frames == 0 {
        return 0;
    }
    // SAFETY: DefaultOutput supplies writable buffers for this invocation.
    // We negotiated one packed stereo buffer. Reject unexpected layouts.
    unsafe {
        if buffers.is_null() || (*buffers).count != 1 {
            return -50;
        }
        let buf = &mut (*buffers).first;
        if buf.channels != 2 || buf.data.is_null() || frames > buf.bytes / 4 {
            return -50;
        }
        let out = std::slice::from_raw_parts_mut(buf.data, frames as usize * 2);
        // The worker retains the ring until synchronous disposal.
        (&*context.cast::<Ring>()).pull(out);
    }
    0
}

#[cfg(target_os = "macos")]
const BYTES: u32 = size_of::<[i16; SAMPLES]>() as u32;
#[cfg(target_os = "macos")]
const FORMAT: Format = Format {
    rate: 48000.,
    format: u32::from_be_bytes(*b"lpcm"),
    flags: 4 | 8, // kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked
    packet_bytes: 4,
    packet_frames: 1,
    frame_bytes: 4,
    channels: 2,
    bits: 16,
    reserved: 0,
};

#[cfg(target_os = "macos")]
fn status(code: i32) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("AudioUnit error {code}"))
    }
}

#[cfg(target_os = "macos")]
struct Device {
    unit: Handle,
    ring: Arc<Ring>,
    initialised: bool,
    running: bool,
}

#[cfg(target_os = "macos")]
impl Device {
    fn open(silenced: Arc<AtomicBool>, metrics: Arc<DeviceClockMetrics>) -> Result<Self, String> {
        let desc = Component {
            kind: u32::from_be_bytes(*b"auou"),
            subtype: u32::from_be_bytes(*b"def "),
            manufacturer: u32::from_be_bytes(*b"appl"),
            flags: 0,
            mask: 0,
        };
        // SAFETY: AudioToolbox AUComponent.h and AudioUnitProperties.h.
        // Set the client format and callback on input scope, output bus 0.
        // The system converts to the current hardware rate and layout.
        unsafe {
            let component = AudioComponentFindNext(ptr::null_mut(), &desc);
            if component.is_null() {
                return Err("Missing default audio output".into());
            }
            let mut unit = ptr::null_mut();
            status(AudioComponentInstanceNew(component, &mut unit))?;
            let mut device = Self {
                unit,
                ring: Arc::new(Ring::with_controls(silenced, metrics)),
                initialised: false,
                running: false,
            };
            let callback = Callback {
                render,
                context: Arc::as_ptr(&device.ring).cast_mut().cast(),
            };
            status(AudioUnitSetProperty(
                unit,
                8,
                1,
                0,
                ptr::from_ref(&FORMAT).cast(),
                size_of::<Format>() as u32,
            ))?;
            status(AudioUnitSetProperty(
                unit,
                23,
                1,
                0,
                ptr::from_ref(&callback).cast(),
                size_of::<Callback>() as u32,
            ))?;
            status(AudioUnitInitialize(unit))?;
            device.initialised = true;
            Ok(device)
        }
    }

    fn clear(&mut self) -> Result<(), String> {
        // Silence any racing render callback before stopping the AudioUnit so
        // shutdown and mute never leak buffered frames or count as underruns.
        self.ring.silence_for_stop();
        if self.running {
            // SAFETY: Only the owning worker starts and stops this unit.
            status(unsafe { AudioOutputUnitStop(self.unit) })?;
            self.running = false;
        }
        Ok(())
    }

    fn start(&mut self) -> Result<(), String> {
        if !self.running {
            // SAFETY: The unit is initialised and its callback state is live.
            // With an empty unprimed ring, Ring::pull_at emits silence and
            // counts priming_pulls rather than underruns.
            status(unsafe { AudioOutputUnitStart(self.unit) })?;
            self.running = true;
        }
        Ok(())
    }

    fn submit(&mut self, pcm: &[i16]) -> Result<bool, String> {
        if !self.ring.push(pcm) {
            return Ok(false);
        }
        self.start()?;
        Ok(true)
    }
}

#[cfg(target_os = "macos")]
impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.clear();
        // SAFETY: Keep callback state alive through disposal, including
        // partial construction. Never free it under a failed disposal.
        unsafe {
            if self.initialised {
                AudioUnitUninitialize(self.unit);
            }
            if AudioComponentInstanceDispose(self.unit) != 0 {
                let _retained_by_unit = Arc::into_raw(self.ring.clone());
            }
        }
    }
}

// Bluetooth A2DP can take >100 ms to fire its first HAL render callback after
// AudioOutputUnitStart. Allow a 400 ms startup grace, require 250 ms full
// before restarting, and allow up to 3 restarts in 10 seconds before failing.
const STARTUP_GRACE_US: u64 = 400_000;
const STALL_THRESHOLD_US: u64 = 250_000;
const RESTART_WINDOW_US: u64 = 10_000_000;
const MAX_RESTARTS_IN_WINDOW: usize = 3;

#[derive(Default)]
struct OutputProgress {
    started_at: Option<u64>,
    full_since: Option<u64>,
    restarts: [Option<u64>; MAX_RESTARTS_IN_WINDOW],
}

impl OutputProgress {
    fn mark_started(&mut self, now_us: u64) {
        self.started_at = Some(now_us);
        self.full_since = None;
    }

    fn restart(&mut self, accepted: bool, now_us: u64) -> Result<bool, String> {
        if accepted {
            self.full_since = None;
            return Ok(false);
        }
        if self
            .started_at
            .is_some_and(|t| now_us.saturating_sub(t) < STARTUP_GRACE_US)
        {
            self.full_since = None;
            return Ok(false);
        }
        if now_us.saturating_sub(*self.full_since.get_or_insert(now_us)) < STALL_THRESHOLD_US {
            return Ok(false);
        }
        let recent = self
            .restarts
            .iter()
            .filter(|slot| slot.is_some_and(|t| now_us.saturating_sub(t) < RESTART_WINDOW_US))
            .count();
        if recent >= MAX_RESTARTS_IN_WINDOW {
            return Err("AudioUnit repeatedly stopped consuming samples".into());
        }
        if let Some(slot) = self
            .restarts
            .iter_mut()
            .find(|slot| slot.is_none_or(|t| now_us.saturating_sub(t) >= RESTART_WINDOW_US))
        {
            *slot = Some(now_us);
        }
        self.started_at = None;
        self.full_since = None;
        Ok(true)
    }
}

/// Advance playout sequence state for `Output::play`. Sequence gaps reset
/// the Opus decoder state only, keeping `Reserve` protection and its adaptive
/// jitter floor intact through delivery stalls.
#[cfg(any(target_os = "macos", test))]
fn play_transition(
    reserve: &mut reserve::Reserve,
    previous: &mut Option<u64>,
    id: u64,
    has_data: bool,
    running_frames: Option<usize>,
) -> (bool, Option<usize>) {
    let reset_decoder = previous.is_some_and(|last| last.checked_add(1) != Some(id));
    *previous = Some(id);
    if !has_data && reserve.covered_gap() {
        return (reset_decoder, None);
    }
    let frames = if has_data {
        let ready = running_frames.unwrap_or(3 * FRAMES);
        reserve.packet(ready)
    } else {
        FRAMES
    };
    (reset_decoder, Some(frames))
}

/// Decoder and lazy output, confined to one worker thread.
#[cfg(target_os = "macos")]
pub struct Output {
    device: Option<Device>,
    opus: Option<Opus>,
    previous: Option<u64>,
    progress: OutputProgress,
    reserve: reserve::Reserve,
    silenced: Arc<AtomicBool>,
    metrics: Arc<DeviceClockMetrics>,
}

#[cfg(target_os = "macos")]
impl Output {
    /// Check codec availability before asking a peer for sound. Silent
    /// sessions and old peers never cause AudioUnit to open.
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
        let opus = (codec == Codec::Opus).then(Opus::open).transpose()?;
        Ok(Self {
            device: None,
            opus,
            previous: None,
            progress: OutputProgress::default(),
            reserve: reserve::Reserve::default(),
            silenced,
            metrics,
        })
    }

    /// Whether the underlying CoreAudio device handle is currently open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.device.is_some()
    }

    /// Open and start the CoreAudio output unit with an empty unprimed ring
    /// so Bluetooth A2DP hardware negotiation completes before streaming starts.
    /// No-op when the device is already open.
    pub fn warm(&mut self) -> Result<(), String> {
        if self.device.is_some() {
            return Ok(());
        }
        let mut device = Device::open(Arc::clone(&self.silenced), Arc::clone(&self.metrics))?;
        device.start()?;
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
    /// the CoreAudio unit or suspending Bluetooth A2DP.
    pub fn silence_buffer(&mut self) -> Result<(), String> {
        self.previous = None;
        if let Some(dec) = &mut self.opus {
            dec.reset();
        }
        self.reserve.reset();
        if let Some(device) = &self.device {
            device.ring.flush_silence();
        }
        Ok(())
    }

    /// Synchronously discard all queued data and codec history.
    pub fn clear(&mut self) -> Result<(), String> {
        self.previous = None;
        if let Some(dec) = &mut self.opus {
            dec.reset();
        }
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
    pub fn concealment_wait(&self) -> Option<std::time::Duration> {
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
            self.decode(None, FRAMES)?;
        }
        Ok(())
    }

    /// Leave compressed packets in the reorder queue when PCM is full.
    /// Reserve room for the maximum protected `+2` adjusted block (`FRAMES + 2`)
    /// so `Ring::push` never rejects a dequeued tick.
    /// Keep the stall watchdog active even while no writes are attempted.
    pub fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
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
        let (id, data) = match tick {
            Tick::Wait => return Ok(()),
            Tick::Gap(id) => (id, None),
            Tick::Data(id, payload) => (id, Some(payload)),
        };
        let running_frames = self.running_frames();
        let (reset_decoder, frames) = play_transition(
            &mut self.reserve,
            &mut self.previous,
            id,
            data.is_some(),
            running_frames,
        );
        if reset_decoder && let Some(dec) = &mut self.opus {
            dec.reset();
        }
        let Some(frames) = frames else {
            return Ok(());
        };
        self.decode(data, frames)
    }

    fn decode(&mut self, data: Option<Vec<u8>>, frames: usize) -> Result<(), String> {
        let mut pcm = [0; SAMPLES];
        if let Some(dec) = &mut self.opus {
            dec.render(data.as_deref(), &mut pcm);
        } else if let Some(bytes) = data.filter(|data| data.len() == BYTES as usize) {
            for (dst, src) in pcm.iter_mut().zip(bytes.as_chunks::<2>().0) {
                *dst = i16::from_le_bytes(*src);
            }
        }
        // Keep 6 dB of headroom without changing the system output volume.
        pcm.iter_mut().for_each(|v| *v /= 2);
        if self.device.is_none() {
            self.device = Some(Device::open(
                Arc::clone(&self.silenced),
                Arc::clone(&self.metrics),
            )?);
        }
        let mut adjusted = [0; SAMPLES + 4];
        let samples = if frames == FRAMES {
            &pcm[..]
        } else {
            reserve::adjust(&pcm, frames, &mut adjusted);
            &adjusted[..frames * 2]
        };
        let was_running = self.device.as_ref().is_some_and(|d| d.running);
        let accepted = self
            .device
            .as_mut()
            .expect("prepared device")
            .submit(samples)?;
        let now_us = crate::now_monotonic_us();
        if !was_running && self.device.as_ref().is_some_and(|d| d.running) {
            self.progress.mark_started(now_us);
        }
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
#[cfg_attr(not(target_os = "macos"), path = "mac_audio/tests.rs")]
mod tests;

#[cfg(test)]
mod ring_alignment_tests {
    use super::*;

    #[test]
    fn ring_supports_4096_frames_and_1024_frame_bluetooth_callbacks() {
        assert_eq!(CAPACITY, 4096);
        let silenced = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(DeviceClockMetrics::new());
        let ring = Ring::with_controls(silenced, Arc::clone(&metrics));

        // 1024-frame callback waits while fewer than 1024 frames are buffered.
        for _ in 0..4 {
            assert!(ring.push(&[321; SAMPLES]));
        }
        let mut out = [9i16; 1024 * 2];
        ring.pull_at(&mut out, 1_000);
        assert_eq!(out, [0; 1024 * 2]);
        assert_eq!(metrics.snapshot().priming_pulls, 1);
        assert_eq!(metrics.snapshot().underruns, 0);

        // With 6 blocks (1440 frames = 30 ms protected reserve), one 1024-frame
        // callback pulls cleanly and leaves 416 frames (8.67 ms) buffered.
        for _ in 0..2 {
            assert!(ring.push(&[321; SAMPLES]));
        }
        ring.pull_at(&mut out, 6_000);
        assert_eq!(out, [321; 1024 * 2]);
        assert_eq!(ring.occupancy(), (1440 - 1024, 1440 - 1024));
        assert_eq!(metrics.snapshot().underruns, 0);

        // Sustain 1024-frame pulls across multiple 4096-frame wraparounds
        // without underflowing (5 blocks = 1200 frames > 1024 per pull,
        // or 4 blocks when headroom allows).
        for round in 0..8i16 {
            let sample = round + 10;
            let blocks = if ring.occupancy().1 + 4 * FRAMES >= 1024 {
                4
            } else {
                5
            };
            for _ in 0..blocks {
                assert!(ring.push(&[sample; SAMPLES]));
            }
            ring.pull_at(&mut out, 10_000 + round as u64 * 20_000);
            if round == 0 {
                assert_eq!(out[..416 * 2], [321; 416 * 2]);
            }
        }
        assert_eq!(metrics.snapshot().underruns, 0);
    }

    #[test]
    fn running_frames_reports_logical_frames_after_flush_silence() {
        let ring = Ring::new();
        for _ in 0..4 {
            assert!(ring.push(&[444; SAMPLES]));
        }
        let mut out = [0i16; 256];
        ring.pull_at(&mut out, 1_000);
        assert_eq!(ring.running_frames(), Some(4 * FRAMES - 128));

        // After flush_silence completes, running_frames reports None.
        ring.flush_silence();
        assert_eq!(ring.running_frames(), None);

        // Even if a concurrent reader observes primed == true while flush_seq
        // is pending, running_frames returns logical frames (excluding stale PCM).
        ring.primed.store(true, Ordering::Release);
        assert_eq!(ring.running_frames(), Some(0));
        assert!(ring.push(&[555; SAMPLES]));
        assert_eq!(ring.running_frames(), Some(FRAMES));
    }

    #[test]
    fn reserve_target_frames_matches_steady_state_and_protected_blocks() {
        let mut r = reserve::Reserve::default();
        assert_eq!(r.target_frames(), 3 * FRAMES);
        assert_eq!(r.target_blocks(), 3);
        r.observe_arrival_gap_us(15_000);
        assert_eq!(r.target_frames(), 4 * FRAMES);
        assert_eq!(r.target_blocks(), 4);
        r.observe_arrival_gap_us(25_000);
        assert_eq!(r.target_frames(), 5 * FRAMES);
        assert_eq!(r.target_blocks(), 5);
        assert!(r.bridge(FRAMES));
        assert_eq!(r.target_frames(), 6 * FRAMES);
        assert_eq!(r.target_blocks(), 6);
    }

    #[test]
    fn sequence_gap_in_output_play_preserves_reserve_protection_and_floor() {
        let mut r = reserve::Reserve::default();
        r.observe_arrival_gap_us(25_000);
        assert!(r.bridge(FRAMES));
        assert_eq!(r.target_frames(), 6 * FRAMES);
        let mut previous = Some(10);

        // Sequence jump (10 -> 15) resets Opus decoder state but must NOT wipe
        // Reserve's protection or adaptive jitter floor back to 15 ms.
        let (reset_decoder, frames) =
            play_transition(&mut r, &mut previous, 15, true, Some(2 * FRAMES));
        assert!(reset_decoder);
        assert!(frames.is_some());
        assert_eq!(previous, Some(15));
        assert_eq!(r.target_frames(), 6 * FRAMES);
        assert!(r.target_blocks() >= 5);
    }
}
