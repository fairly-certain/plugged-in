//! Output-only AudioQueue adapter. The decoder worker owns all native handles.
//! The audio callback only returns a preallocated slot to that worker.
use crate::audio::{Codec, FRAMES, SAMPLES, Tick};
use libloading::Library;
use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, Ordering};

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

// AudioToolbox/AudioQueue.h and CoreAudioTypes/AudioStreamBasicDescription.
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
struct Buffer {
    capacity: u32,
    data: *mut i16,
    size: u32,
    user: *mut AtomicBool,
    descriptors_capacity: u32,
    descriptors: *mut c_void,
    descriptors_count: u32,
}

type Queue = *mut c_void;
type Callback = unsafe extern "C" fn(*mut c_void, Queue, *mut Buffer);

#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    fn AudioQueueNewOutput(
        format: *const Format,
        callback: Callback,
        user: *mut c_void,
        runloop: *const c_void,
        mode: *const c_void,
        flags: u32,
        out: *mut Queue,
    ) -> i32;
    fn AudioQueueAllocateBuffer(queue: Queue, bytes: u32, out: *mut *mut Buffer) -> i32;
    fn AudioQueueEnqueueBuffer(
        queue: Queue,
        buffer: *mut Buffer,
        n: u32,
        desc: *const c_void,
    ) -> i32;
    fn AudioQueueStart(queue: Queue, start: *const c_void) -> i32;
    fn AudioQueueStop(queue: Queue, immediate: u8) -> i32;
    fn AudioQueueDispose(queue: Queue, immediate: u8) -> i32;
}

unsafe extern "C" fn returned(_: *mut c_void, _: Queue, buffer: *mut Buffer) {
    // SAFETY: We set user before enqueue. It points into a stable allocation
    // retained until synchronous disposal ends all callbacks.
    unsafe { (*(*buffer).user).store(true, Ordering::Release) }
}

const BYTES: u32 = size_of::<[i16; SAMPLES]>() as u32;
const SLOTS: usize = 4;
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
        Err(format!("AudioQueue error {code}"))
    }
}

struct Device {
    queue: Queue,
    slots: [*mut Buffer; SLOTS],
    available: Box<[AtomicBool; SLOTS]>,
    running: bool,
}

impl Device {
    fn open() -> Result<Self, String> {
        let mut queue = ptr::null_mut();
        // SAFETY: The format is PCM, the callback is static and the system
        // provides its own dispatch thread when the run loop is null.
        status(unsafe {
            AudioQueueNewOutput(
                &FORMAT,
                returned,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                0,
                &mut queue,
            )
        })?;
        let mut output = Self {
            queue,
            slots: [ptr::null_mut(); SLOTS],
            available: Box::new(std::array::from_fn(|_| AtomicBool::new(true))),
            running: false,
        };
        for (buf, ready) in output.slots.iter_mut().zip(output.available.iter()) {
            // SAFETY: On success, the queue owns this writable BYTES buffer.
            // Every callback sees a pointer to the corresponding stable flag.
            unsafe {
                status(AudioQueueAllocateBuffer(queue, BYTES, buf))?;
                (**buf).user = ptr::from_ref(ready).cast_mut();
            }
        }
        Ok(output)
    }

    fn clear(&mut self) -> Result<(), String> {
        if self.running {
            // SAFETY: Called by the owner outside the callback. Immediate
            // stop drains outstanding callbacks and resets the queue.
            status(unsafe { AudioQueueStop(self.queue, 1) })?;
            self.running = false;
        }
        Ok(())
    }

    fn enqueue(&self, pcm: &[i16; SAMPLES]) -> Result<bool, String> {
        let Some(i) = self
            .available
            .iter()
            .position(|f| f.swap(false, Ordering::Acquire))
        else {
            // Never delay media reception or grow the hardware queue.
            return Ok(false);
        };
        let buf = self.slots[i];
        // SAFETY: Only a slot returned by its callback (or never submitted)
        // is writable. The queue allocated exactly one stereo block.
        unsafe {
            ptr::copy_nonoverlapping(pcm.as_ptr(), (*buf).data, SAMPLES);
            (*buf).size = BYTES;
            status(AudioQueueEnqueueBuffer(self.queue, buf, 0, ptr::null()))?;
            Ok(true)
        }
    }

    fn submit(&mut self, pcm: &[i16; SAMPLES]) -> Result<bool, String> {
        if !self.running {
            if !self.enqueue(&[0; SAMPLES])? || !self.enqueue(pcm)? {
                return Err("AudioQueue failed to prime".into());
            }
            // SAFETY: Two buffers have been primed on this live queue.
            status(unsafe { AudioQueueStart(self.queue, ptr::null()) })?;
            self.running = true;
            Ok(true)
        } else {
            self.enqueue(pcm)
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.clear();
        // SAFETY: No queue calls after synchronous disposal. On an OS error
        // preserve the tiny callback context rather than free it prematurely.
        if unsafe { AudioQueueDispose(self.queue, 1) } != 0 {
            Box::leak(std::mem::take(&mut self.available));
        }
    }
}

// Four 5 ms slots can fill briefly. A queue that returns no slots for
// 100 ms needs a fresh device. Never spin reopening a broken output.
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
            return Err("AudioQueue repeatedly stopped returning buffers".into());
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
    /// sessions and old peers never cause AudioQueue to open.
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
