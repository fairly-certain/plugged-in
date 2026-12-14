//! The Mac default output unit pulls stereo PCM from a bounded ring.
use crate::audio::{Codec, FRAMES, SAMPLES, Tick};
use libloading::Library;
use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

type Decode = unsafe extern "C" fn(*mut c_void, *const u8, i32, *mut i16, i32, i32) -> i32;
type Destroy = unsafe extern "C" fn(*mut c_void);
type Create = unsafe extern "C" fn(i32, i32, *mut i32) -> *mut c_void;
type Reset = unsafe extern "C" fn(*mut c_void, i32, ...) -> i32;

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

impl Drop for Opus {
    fn drop(&mut self) {
        // SAFETY: The worker is the sole owner of this decoder.
        unsafe { (self.destroy)(self.state.as_ptr()) }
    }
}

// AudioToolbox/AudioUnit.h and CoreAudioTypes/AudioStreamBasicDescription.
// All packets are native-endian interleaved stereo PCM on supported Macs.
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

#[repr(C)]
struct Component {
    kind: u32,
    subtype: u32,
    manufacturer: u32,
    flags: u32,
    mask: u32,
}

type Handle = *mut c_void;
#[repr(C)]
struct Buffer {
    channels: u32,
    bytes: u32,
    data: *mut i16,
}

#[repr(C)]
struct BufferList {
    count: u32,
    first: Buffer,
}

#[repr(C)]
struct Callback {
    render: unsafe extern "C" fn(Handle, *mut u32, *const c_void, u32, u32, *mut BufferList) -> i32,
    context: Handle,
}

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
const CAPACITY: usize = 2048;
struct Ring {
    frames: [AtomicU32; CAPACITY],
    head: AtomicUsize,
    tail: AtomicUsize,
    primed: AtomicBool,
}

impl Ring {
    fn new() -> Self {
        Self {
            frames: [const { AtomicU32::new(0) }; CAPACITY],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            primed: AtomicBool::new(false),
        }
    }

    fn push(&self, pcm: &[i16; SAMPLES]) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        if head.wrapping_sub(self.tail.load(Ordering::Acquire)) > CAPACITY - FRAMES {
            return false;
        }
        for (i, &[l, r]) in pcm.as_chunks::<2>().0.iter().enumerate() {
            let frame = l as u16 as u32 | ((r as u32) << 16);
            self.frames[head.wrapping_add(i) % CAPACITY].store(frame, Ordering::Relaxed);
        }
        self.head
            .store(head.wrapping_add(FRAMES), Ordering::Release);
        true
    }

    fn pull(&self, out: &mut [i16]) {
        let tail = self.tail.load(Ordering::Relaxed);
        let ready = self.head.load(Ordering::Acquire).wrapping_sub(tail);
        let wanted = out.len() / 2;
        // Rebuild 20 ms after a shortfall. Larger device pulls need at
        // least one full callback buffered, bounded by the producer limit.
        let threshold = wanted.clamp(4 * FRAMES, CAPACITY - FRAMES);
        if !self.primed.load(Ordering::Relaxed) && ready < threshold {
            out.fill(0);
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
        out[count * 2..].fill(0);
        self.primed.store(count == wanted, Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(count), Ordering::Release);
    }
}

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

const BYTES: u32 = size_of::<[i16; SAMPLES]>() as u32;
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

fn status(code: i32) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("AudioUnit error {code}"))
    }
}

struct Device {
    unit: Handle,
    ring: std::sync::Arc<Ring>,
    initialised: bool,
    running: bool,
}

impl Device {
    fn open() -> Result<Self, String> {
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
                ring: std::sync::Arc::new(Ring::new()),
                initialised: false,
                running: false,
            };
            let callback = Callback {
                render,
                context: std::sync::Arc::as_ptr(&device.ring).cast_mut().cast(),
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
        if self.running {
            // SAFETY: Only the owning worker starts and stops this unit.
            status(unsafe { AudioOutputUnitStop(self.unit) })?;
            self.running = false;
        }
        Ok(())
    }

    fn submit(&mut self, pcm: &[i16; SAMPLES]) -> Result<bool, String> {
        if !self.ring.push(pcm) {
            return Ok(false);
        }
        if !self.running {
            // SAFETY: The unit is initialised and its callback state is live.
            status(unsafe { AudioOutputUnitStart(self.unit) })?;
            self.running = true;
        }
        Ok(true)
    }
}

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
                std::mem::forget(self.ring.clone());
            }
        }
    }
}

// A device that consumes nothing for 100 ms needs a fresh output.
#[derive(Default)]
struct OutputProgress {
    full_since: Option<u64>,
    last_restart: Option<u64>,
}

impl OutputProgress {
    fn restart(&mut self, accepted: bool, now_us: u64) -> Result<bool, String> {
        if accepted {
            self.full_since = None;
            return Ok(false);
        }
        if now_us.saturating_sub(*self.full_since.get_or_insert(now_us)) < 100_000 {
            return Ok(false);
        }
        if self
            .last_restart
            .is_some_and(|t| now_us.saturating_sub(t) < 5_000_000)
        {
            return Err("AudioUnit repeatedly stopped consuming samples".into());
        }
        self.full_since = None;
        self.last_restart = Some(now_us);
        Ok(true)
    }
}

/// Decoder and lazy output, confined to one worker thread.
pub struct Output {
    device: Option<Device>,
    opus: Option<Opus>,
    previous: Option<u64>,
    progress: OutputProgress,
}

impl Output {
    /// Check codec availability before asking a peer for sound. Silent
    /// sessions and old peers never cause AudioUnit to open.
    pub fn open(codec: Codec) -> Result<Self, String> {
        let opus = (codec == Codec::Opus).then(Opus::open).transpose()?;
        Ok(Self {
            device: None,
            opus,
            previous: None,
            progress: OutputProgress::default(),
        })
    }

    /// Synchronously discard all queued data and codec history.
    pub fn clear(&mut self) -> Result<(), String> {
        self.previous = None;
        if let Some(dec) = &mut self.opus {
            dec.reset();
        }
        self.progress = OutputProgress::default();
        if let Some(mut device) = self.device.take() {
            device.clear()?;
        }
        Ok(())
    }

    /// Leave compressed packets in the reorder queue when PCM is full.
    /// Keep the stall watchdog active even while no writes are attempted.
    pub fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
        let frames = self.device.as_ref().map_or(0, |device| {
            let ring = &device.ring;
            ring.head
                .load(Ordering::Relaxed)
                .wrapping_sub(ring.tail.load(Ordering::Acquire))
        });
        if frames > CAPACITY - FRAMES {
            if self.progress.restart(false, crate::now_monotonic_us())? {
                self.device.take();
            }
            return Ok(None);
        }
        Ok(Some(frames))
    }

    pub fn play(&mut self, tick: Tick) -> Result<(), String> {
        let (id, data) = match tick {
            Tick::Wait => return Ok(()),
            Tick::Gap(id) => (id, None),
            Tick::Data(id, payload) => (id, Some(payload)),
        };
        let mut pcm = [0; SAMPLES];
        if let Some(dec) = &mut self.opus {
            if self
                .previous
                .is_some_and(|last| last.checked_add(1) != Some(id))
            {
                dec.reset();
            }
            dec.render(data.as_deref(), &mut pcm);
        } else if let Some(bytes) = data.filter(|data| data.len() == BYTES as usize) {
            for (dst, src) in pcm.iter_mut().zip(bytes.as_chunks::<2>().0) {
                *dst = i16::from_le_bytes(*src);
            }
        }
        self.previous = Some(id);
        // Keep 6 dB of headroom without changing the system output volume.
        pcm.iter_mut().for_each(|v| *v /= 2);
        if self.device.is_none() {
            self.device = Some(Device::open()?);
        }
        let accepted = self
            .device
            .as_mut()
            .expect("prepared device")
            .submit(&pcm)?;
        if self.progress.restart(accepted, crate::now_monotonic_us())? {
            // Discard the stalled queue. Only a subsequent due tick may
            // open output again. No packet replay or change to permission.
            self.device.take();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_pulls_cross_packets_reprime_after_silence_and_preserve_stereo() {
        let ring = Ring::new();
        let a = std::array::from_fn(|i| if i % 2 == 0 { -300 } else { 200 });
        let mut out = [9; 256];
        assert!(ring.push(&a));
        ring.pull(&mut out);
        assert_eq!(out, [0; 256]);
        assert!(ring.push(&[7; SAMPLES]));
        assert!(ring.push(&[7; SAMPLES]));
        assert!(ring.push(&[7; SAMPLES]));
        ring.pull(&mut out);
        assert_eq!(out, a[..256]);
        ring.pull(&mut out);
        assert_eq!(out[..224], a[256..]);
        assert_eq!(out[224..], [7; 32]);
        let mut end = [9; 1472];
        ring.pull(&mut end);
        assert_eq!(end[..1408], [7; 1408]);
        assert_eq!(end[1408..], [0; 64]);
        assert!(ring.push(&a));
        assert!(ring.push(&a));
        assert!(ring.push(&a));
        ring.pull(&mut out);
        assert_eq!(out, [0; 256]);
        assert!(ring.push(&a));
        ring.pull(&mut out);
        assert_eq!(out, a[..256]);
    }

    #[test]
    fn full_ring_never_overwrites_or_replays_on_wrap() {
        let ring = Ring::new();
        for _ in 0..10 {
            for i in 0..CAPACITY / FRAMES {
                assert!(ring.push(&[i as i16; SAMPLES]));
            }
            assert!(!ring.push(&[-1; SAMPLES]));
            for i in 0..CAPACITY / FRAMES {
                let mut out = [0; SAMPLES];
                ring.pull(&mut out);
                assert_eq!(out, [i as i16; SAMPLES]);
            }
        }
    }

    #[test]
    fn short_full_queue_recovers_but_repeated_stalls_fail_closed() {
        let mut p = OutputProgress::default();
        assert!(!p.restart(false, 0).unwrap());
        assert!(!p.restart(false, 99_999).unwrap());
        assert!(!p.restart(true, 100_000).unwrap());
        assert!(!p.restart(false, 105_000).unwrap());
        assert!(p.restart(false, 205_000).unwrap());
        assert!(!p.restart(true, 210_000).unwrap());
        assert!(!p.restart(false, 300_000).unwrap());
        assert!(p.restart(false, 400_000).is_err());
    }

    #[test]
    fn silent_session_never_opens_output() {
        let mut output = Output::open(Codec::PcmS16Le).unwrap();
        output.play(Tick::Wait).unwrap();
        output.clear().unwrap();
        assert!(output.device.is_none());
    }

    #[test]
    fn resolve_only_bundle_relative_frameworks() {
        use std::path::Path;
        assert_eq!(
            bundled_opus(Path::new("/Applications/Test.app/Contents/MacOS/Test")),
            Some("/Applications/Test.app/Contents/Frameworks/libopus.0.dylib".into())
        );
        assert!(bundled_opus(Path::new("/tmp/debug/Test")).is_none());
    }

    #[test]
    fn decoder_handles_loss_and_rejects_bad_duration_off_device() {
        let Ok(mut opus) = Opus::open() else {
            // Optional Homebrew dependency on developer Macs only.
            return;
        };
        let mut pcm = [1; SAMPLES];
        opus.render(None, &mut pcm);
        assert!(pcm.iter().all(|v| *v == 0));
        pcm.fill(1);
        // A 20 ms silence packet does not fit the negotiated 5 ms frame.
        opus.render(Some(&[0xf8, 0xff, 0xfe]), &mut pcm);
        assert!(pcm.iter().all(|v| *v == 0));
    }
}
