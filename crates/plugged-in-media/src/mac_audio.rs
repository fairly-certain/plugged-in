//! The Mac default output unit pulls stereo PCM from a bounded ring.
use crate::audio::{Codec, DeviceClockMetrics, DeviceClockStats, FRAMES, SAMPLES, Tick};
pub use crate::audio_output::{
    CAPACITY, CubicAsrc, OutputProgress, Reserve, Ring, adjust, play_transition,
};
#[cfg(target_os = "macos")]
use io_fabric_audio::codec::PacketLossConcealer;
use libloading::Library;
use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::sync::{Arc, atomic::AtomicBool};

#[cfg(target_os = "macos")]
type Decode = unsafe extern "C" fn(*mut c_void, *const u8, i32, *mut i16, i32, i32) -> i32;
#[cfg(target_os = "macos")]
type Encode = unsafe extern "C" fn(*mut c_void, *const i16, i32, *mut u8, i32) -> i32;
#[cfg(target_os = "macos")]
type Destroy = unsafe extern "C" fn(*mut c_void);
#[cfg(target_os = "macos")]
type Create = unsafe extern "C" fn(i32, i32, *mut i32) -> *mut c_void;
#[cfg(target_os = "macos")]
type EncoderCreate = unsafe extern "C" fn(i32, i32, i32, *mut i32) -> *mut c_void;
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

/// Single-worker 48 kHz stereo Opus encoder for five-millisecond blocks.
#[cfg(target_os = "macos")]
pub struct OpusEncoder {
    state: NonNull<c_void>,
    encode: Encode,
    destroy: Destroy,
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
fn open_opus_library() -> Result<Library, String> {
    #[cfg(target_arch = "aarch64")]
    const PATH: &str = "/opt/homebrew/opt/opus/lib/libopus.0.dylib";
    #[cfg(not(target_arch = "aarch64"))]
    const PATH: &str = "/usr/local/opt/opus/lib/libopus.0.dylib";
    let bundled = std::env::current_exe()
        .ok()
        .as_deref()
        .and_then(bundled_opus);
    // SAFETY: Prefer the signed bundle's ABI-v0 library. Development
    // builds may use Homebrew. Callers keep the handle alive until after
    // their Opus state is destroyed.
    unsafe {
        bundled
            .and_then(|path| Library::new(path).ok())
            .map_or_else(|| Library::new(PATH), Ok)
            .map_err(|e| format!("Opus unavailable: {e}"))
    }
}

#[cfg(target_os = "macos")]
impl Opus {
    fn open() -> Result<Self, String> {
        let library = open_opus_library()?;
        // SAFETY: Signatures match opus.h, and the handle stays alive until
        // after the decoder is destroyed.
        unsafe {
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

#[cfg(target_os = "macos")]
impl OpusEncoder {
    /// Open a 48 kHz stereo restricted-low-delay Opus encoder at 128 kbps.
    pub fn stereo() -> Result<Self, String> {
        const OPUS_APPLICATION_RESTRICTED_LOWDELAY: i32 = 2051;
        const OPUS_SET_BITRATE_REQUEST: i32 = 4002;
        let library = open_opus_library()?;
        // SAFETY: Signatures match opus.h. The library stays alive until after
        // the encoder state is destroyed in Drop.
        let (create, ctl, encode, destroy) = unsafe {
            let create = *library
                .get::<EncoderCreate>(b"opus_encoder_create")
                .map_err(|e| e.to_string())?;
            let ctl = *library
                .get::<Reset>(b"opus_encoder_ctl")
                .map_err(|e| e.to_string())?;
            let encode = *library
                .get::<Encode>(b"opus_encode")
                .map_err(|e| e.to_string())?;
            let destroy = *library
                .get::<Destroy>(b"opus_encoder_destroy")
                .map_err(|e| e.to_string())?;
            (create, ctl, encode, destroy)
        };
        let mut error = 0;
        // SAFETY: Supported 48 kHz stereo low-delay configuration and valid error output.
        let state = unsafe { create(48_000, 2, OPUS_APPLICATION_RESTRICTED_LOWDELAY, &mut error) };
        let encoder = Self {
            state: NonNull::new(state)
                .ok_or_else(|| format!("Opus encoder creation failed: {error}"))?,
            encode,
            destroy,
            _library: library,
        };
        // SAFETY: Live exclusive encoder and i32 bitrate required by OPUS_SET_BITRATE_REQUEST.
        if unsafe {
            ctl(
                encoder.state.as_ptr(),
                OPUS_SET_BITRATE_REQUEST,
                128_000_i32,
            )
        } != 0
        {
            return Err("Opus bitrate unsupported".into());
        }
        Ok(encoder)
    }

    /// Encode one 5 ms interleaved stereo PCM block into `out`.
    pub fn encode(
        &mut self,
        pcm: &[i16; SAMPLES],
        out: &mut [u8; SAMPLES * 2],
    ) -> Result<usize, String> {
        // SAFETY: Exclusive live encoder, two samples per frame, output length matches
        // the fixed packet buffer capacity, and neither pointer escapes this call.
        let n = unsafe {
            (self.encode)(
                self.state.as_ptr(),
                pcm.as_ptr(),
                FRAMES as i32,
                out.as_mut_ptr(),
                out.len() as i32,
            )
        };
        if n <= 0 || n as usize > out.len() {
            return Err(format!("Opus encode error {n}"));
        }
        Ok(n as usize)
    }
}

#[cfg(target_os = "macos")]
impl Drop for OpusEncoder {
    fn drop(&mut self) {
        // SAFETY: The worker is the sole owner of this encoder.
        unsafe { (self.destroy)(self.state.as_ptr()) }
    }
}

/// Single-worker 48 kHz mono Opus encoder for five-millisecond microphone blocks (32 kbps).
#[cfg(target_os = "macos")]
pub struct MonoOpusEncoder {
    state: NonNull<c_void>,
    encode: Encode,
    destroy: Destroy,
    _library: Library,
}

#[cfg(target_os = "macos")]
impl MonoOpusEncoder {
    /// Open a 48 kHz mono restricted-low-delay Opus encoder at 32 kbps.
    pub fn new() -> Result<Self, String> {
        const OPUS_APPLICATION_RESTRICTED_LOWDELAY: i32 = 2051;
        const OPUS_SET_BITRATE_REQUEST: i32 = 4002;
        let library = open_opus_library()?;
        // SAFETY: Signatures match opus.h. The library stays alive until after
        // the encoder state is destroyed in Drop.
        let (create, ctl, encode, destroy) = unsafe {
            let create = *library
                .get::<EncoderCreate>(b"opus_encoder_create")
                .map_err(|e| e.to_string())?;
            let ctl = *library
                .get::<Reset>(b"opus_encoder_ctl")
                .map_err(|e| e.to_string())?;
            let encode = *library
                .get::<Encode>(b"opus_encode")
                .map_err(|e| e.to_string())?;
            let destroy = *library
                .get::<Destroy>(b"opus_encoder_destroy")
                .map_err(|e| e.to_string())?;
            (create, ctl, encode, destroy)
        };
        let mut error = 0;
        // SAFETY: Supported 48 kHz mono low-delay configuration and valid error output.
        let state = unsafe { create(48_000, 1, OPUS_APPLICATION_RESTRICTED_LOWDELAY, &mut error) };
        let encoder = Self {
            state: NonNull::new(state)
                .ok_or_else(|| format!("Opus mono encoder creation failed: {error}"))?,
            encode,
            destroy,
            _library: library,
        };
        // SAFETY: Live exclusive encoder and i32 bitrate required by OPUS_SET_BITRATE_REQUEST.
        if unsafe { ctl(encoder.state.as_ptr(), OPUS_SET_BITRATE_REQUEST, 32_000_i32) } != 0 {
            return Err("Opus mono bitrate unsupported".into());
        }
        Ok(encoder)
    }

    /// Encode one 5 ms mono PCM block into `out`.
    pub fn encode(
        &mut self,
        pcm: &[i16; crate::audio::MIC_SAMPLES],
        out: &mut [u8; crate::audio::MIC_PCM_BYTES],
    ) -> Result<usize, String> {
        // SAFETY: Exclusive live mono encoder, one sample per frame, output bound matches
        // the fixed packet capacity, and neither pointer escapes this call.
        let n = unsafe {
            (self.encode)(
                self.state.as_ptr(),
                pcm.as_ptr(),
                crate::audio::MIC_FRAMES as i32,
                out.as_mut_ptr(),
                out.len() as i32,
            )
        };
        if n <= 0 || n as usize > out.len() {
            return Err(format!("Opus mono encode error {n}"));
        }
        Ok(n as usize)
    }
}

#[cfg(target_os = "macos")]
impl Drop for MonoOpusEncoder {
    fn drop(&mut self) {
        // SAFETY: The worker is the sole owner of this encoder.
        unsafe { (self.destroy)(self.state.as_ptr()) }
    }
}

/// Single-worker 48 kHz mono Opus decoder for five-millisecond microphone blocks with PLC.
#[cfg(target_os = "macos")]
pub struct MonoOpusDecoder {
    state: NonNull<c_void>,
    decode: Decode,
    destroy: Destroy,
    ctl: Reset,
    _library: Library,
}

#[cfg(target_os = "macos")]
impl MonoOpusDecoder {
    pub fn new() -> Result<Self, String> {
        let library = open_opus_library()?;
        // SAFETY: Signatures match opus.h, and the handle stays alive until
        // after the decoder is destroyed.
        unsafe {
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
            let state = NonNull::new(create(48_000, 1, &mut error))
                .ok_or_else(|| format!("Opus mono decoder creation failed: {error}"))?;
            Ok(Self {
                state,
                decode,
                destroy,
                ctl,
                _library: library,
            })
        }
    }

    pub fn reset(&mut self) {
        // SAFETY: Exclusive live decoder. OPUS_RESET_STATE has no argument.
        unsafe {
            (self.ctl)(self.state.as_ptr(), 4028);
        }
    }

    pub fn decode(
        &mut self,
        packet: &[u8],
        out: &mut [i16; crate::audio::MIC_SAMPLES],
    ) -> Result<(), String> {
        if packet.is_empty() || packet.len() > crate::audio::MIC_PCM_BYTES {
            out.fill(0);
            return Err(format!("Opus mono packet length invalid: {}", packet.len()));
        }
        // SAFETY: Decoder owns one channel. Both slices live for this call,
        // with capacity for MIC_FRAMES samples.
        let n = unsafe {
            (self.decode)(
                self.state.as_ptr(),
                packet.as_ptr(),
                packet.len() as i32,
                out.as_mut_ptr(),
                crate::audio::MIC_FRAMES as i32,
                0,
            )
        };
        if n != crate::audio::MIC_FRAMES as i32 {
            out.fill(0);
            self.reset();
            return Err(format!(
                "Opus mono decode returned {n}, expected {}",
                crate::audio::MIC_FRAMES
            ));
        }
        Ok(())
    }

    pub fn conceal(&mut self, out: &mut [i16; crate::audio::MIC_SAMPLES]) -> Result<(), String> {
        // SAFETY: Decoder owns one channel. Null/zero requests PLC for MIC_FRAMES samples.
        let n = unsafe {
            (self.decode)(
                self.state.as_ptr(),
                ptr::null(),
                0,
                out.as_mut_ptr(),
                crate::audio::MIC_FRAMES as i32,
                0,
            )
        };
        if n != crate::audio::MIC_FRAMES as i32 {
            out.fill(0);
            self.reset();
            return Err(format!(
                "Opus mono conceal returned {n}, expected {}",
                crate::audio::MIC_FRAMES
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
impl Drop for MonoOpusDecoder {
    fn drop(&mut self) {
        // SAFETY: The worker is the sole owner of this decoder.
        unsafe { (self.destroy)(self.state.as_ptr()) }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod mono_opus_tests {
    use super::*;

    #[test]
    fn macos_mono_encoder_decoder_roundtrip_and_plc() {
        let Ok(mut enc) = MonoOpusEncoder::new() else {
            return;
        };
        let mut dec = MonoOpusDecoder::new().expect("mono decoder when encoder opened");
        let mut pcm = [0i16; crate::audio::MIC_SAMPLES];
        for (i, slot) in pcm.iter_mut().enumerate() {
            let t = i as f32 / 48_000.0;
            *slot = ((t * 440.0 * std::f32::consts::TAU).sin() * 12_000.0) as i16;
        }
        let mut pkt = [0u8; crate::audio::MIC_PCM_BYTES];
        let n = enc.encode(&pcm, &mut pkt).unwrap();
        assert!(n > 0 && n <= pkt.len());
        let mut out = [0i16; crate::audio::MIC_SAMPLES];
        dec.decode(&pkt[..n], &mut out).unwrap();
        dec.conceal(&mut out).unwrap();
        assert!(dec.decode(&[], &mut out).is_err());
        assert!(out.iter().all(|&v| v == 0));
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

#[cfg(target_os = "macos")]
const ROUTE_POLL_INTERVAL_US: u64 = 250_000;

#[cfg(target_os = "macos")]
pub struct Output {
    device: Option<Device>,
    opus: Option<Opus>,
    plc: PacketLossConcealer,
    asrc: CubicAsrc,
    last_was_pcm: bool,
    previous: Option<u64>,
    progress: OutputProgress,
    reserve: Reserve,
    silenced: Arc<AtomicBool>,
    metrics: Arc<DeviceClockMetrics>,
    active_output_device: Option<(String, u32)>,
    last_route_check_us: u64,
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
            plc: PacketLossConcealer::new(48_000, 2, FRAMES),
            asrc: CubicAsrc::default(),
            last_was_pcm: false,
            previous: None,
            progress: OutputProgress::default(),
            reserve: Reserve::default(),
            silenced,
            metrics,
            active_output_device: None,
            last_route_check_us: 0,
        })
    }

    fn refresh_hardware_latency(&self, device_name: &str, rate_hz: u32) {
        let fallback_rate = if rate_hz > 0 { rate_hz } else { 48_000 };
        let hw_ms = io_fabric_audio::macos::query_output_latency_ms(device_name, fallback_rate)
            .unwrap_or(0.0);
        self.metrics.record_hardware_output_latency_ms(hw_ms);
    }

    fn open_device_and_record_route(&mut self, start_now: bool) -> Result<(), String> {
        // Snapshot default output BEFORE opening the AudioUnit so any route
        // switch racing Device::open() is detected on the next check.
        let observed_device = io_fabric_audio::macos::query_default_output_device();
        let mut device = Device::open(Arc::clone(&self.silenced), Arc::clone(&self.metrics))?;
        if start_now {
            device.start()?;
        }
        let after_us = crate::now_monotonic_us();
        if start_now {
            self.progress.mark_started(after_us);
        }
        self.active_output_device = observed_device;
        self.last_route_check_us = after_us;
        if let Some((ref name, rate)) = self.active_output_device {
            self.refresh_hardware_latency(name, rate);
        } else {
            self.refresh_hardware_latency("", 48_000);
        }
        self.asrc.reset();
        self.device = Some(device);
        Ok(())
    }

    /// Poll macOS CoreAudio default output route every 250 ms and seamlessly
    /// hot-swap the AudioUnit when the default device or sample rate changes
    /// (for example Bluetooth headset disconnect or HFP <-> A2DP switch)
    /// without consuming a stall-watchdog failure strike.
    ///
    /// Returns `Ok(true)` when the AudioUnit was reopened onto a new route.
    fn check_and_reopen_route_if_needed(&mut self, now_us: u64) -> Result<bool, String> {
        if self.device.is_none()
            || now_us.saturating_sub(self.last_route_check_us) < ROUTE_POLL_INTERVAL_US
        {
            return Ok(false);
        }
        self.last_route_check_us = now_us;
        let current = io_fabric_audio::macos::query_default_output_device();
        if let Some((ref active_name, active_rate)) = self.active_output_device {
            let (cur_name, cur_rate) = match current.as_ref() {
                Some((name, rate)) => (Some(name.as_str()), Some(*rate)),
                None => (None, None),
            };
            if io_fabric_audio::macos::should_reopen_playback(
                false,
                true,
                active_name,
                active_rate,
                cur_name,
                cur_rate,
            ) {
                if let Some(mut old) = self.device.take() {
                    let _ = old.clear();
                }
                self.reserve.reset();
                self.open_device_and_record_route(true)?;
                return Ok(true);
            }
            self.refresh_hardware_latency(active_name, active_rate);
        } else if let Some((name, rate)) = current {
            self.refresh_hardware_latency(&name, rate);
            self.active_output_device = Some((name, rate));
        }
        Ok(false)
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
        self.open_device_and_record_route(true)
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
        self.plc.reset();
        self.asrc.reset();
        self.last_was_pcm = false;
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
        self.plc.reset();
        self.asrc.reset();
        self.last_was_pcm = false;
        self.progress = OutputProgress::default();
        self.reserve.reset();
        self.active_output_device = None;
        self.last_route_check_us = 0;
        self.metrics.record_hardware_output_latency_ms(0.0);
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
            self.decode(None, self.last_was_pcm, FRAMES)?;
        }
        Ok(())
    }

    /// Leave compressed packets in the reorder queue when PCM is full.
    /// Reserve room for the maximum protected `+2` adjusted block (`FRAMES + 2`)
    /// so `Ring::push` never rejects a dequeued tick.
    /// Keep the stall watchdog and CoreAudio default-route hot-swap active even
    /// while no writes are attempted.
    pub fn writable_reserve(&mut self) -> Result<Option<usize>, String> {
        let now_us = crate::now_monotonic_us();
        let _ = self.check_and_reopen_route_if_needed(now_us)?;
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
                self.active_output_device = None;
                self.asrc.reset();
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
            dec.render(data.as_deref(), &mut pcm);
            self.last_was_pcm = false;
        } else if let Some(bytes) = data.filter(|data| data.len() == BYTES as usize) {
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
        let now_us = crate::now_monotonic_us();
        let effective_frames = if self.device.is_none() {
            self.open_device_and_record_route(false)?;
            FRAMES
        } else if self.check_and_reopen_route_if_needed(now_us)? {
            FRAMES
        } else {
            frames
        };
        let mut adjusted = [0; SAMPLES + 4];
        let samples = self.asrc.process(&pcm, effective_frames, &mut adjusted);
        let was_running = self.device.as_ref().is_some_and(|d| d.running);
        let accepted = self
            .device
            .as_mut()
            .expect("prepared device")
            .submit(samples)?;
        let after_us = crate::now_monotonic_us();
        if !was_running && self.device.as_ref().is_some_and(|d| d.running) {
            self.progress.mark_started(after_us);
        }
        if self.progress.restart(accepted, after_us)? {
            // Discard the stalled queue. Only a subsequent due tick may
            // open output again. No packet replay or change to permission.
            self.metrics.record_device_restart();
            if let Some(mut device) = self.device.take() {
                let _ = device.clear();
            }
            self.active_output_device = None;
            self.asrc.reset();
            self.reserve.reset();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
