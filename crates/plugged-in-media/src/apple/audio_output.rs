//! iOS stereo audio playback backed by Apple's built-in `AudioToolbox` frameworks
//! (`AudioConverter` for 48 kHz stereo Opus decoding with zero bundled `libopus`, and
//! `AudioUnit` `kAudioUnitSubType_RemoteIO` for low-latency playback without ever enabling
//! input bus 1 / requesting microphone permission).

use crate::audio::{Codec, DeviceClockMetrics, DeviceClockStats, FRAMES, SAMPLES, Tick};
pub use crate::audio_output::mobile::{
    AudioStreamBasicDescription, DecodeFailureTracker, K_AUDIO_FORMAT_LINEAR_PCM,
    K_AUDIO_FORMAT_OPUS, MAX_CONSECUTIVE_DECODE_FAILURES, MOBILE_BLOCK_BYTES, MOBILE_FRAME_BYTES,
    asbd_opus_48k_stereo, asbd_pcm_s16le_48k_stereo, copy_pcm_s16le_bytes,
    fill_pcm_bytes_from_ring, validate_opus_packet,
};
pub use crate::audio_output::{CAPACITY, OutputProgress, Reserve, Ring, adjust, play_transition};
use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Duration;

// CoreAudio / AudioToolbox constants verified against iPhoneOS SDK headers:
// - `AUComponent.h`: `kAudioUnitType_Output` ('auou'), `kAudioUnitSubType_RemoteIO` ('rioc'),
//   `kAudioUnitManufacturer_Apple` ('appl').
// - `AudioUnitProperties.h`: `kAudioUnitScope_Input` (1), `kAudioUnitScope_Output` (2),
//   `kAudioUnitProperty_StreamFormat` (8), `kAudioUnitProperty_SetRenderCallback` (23),
//   `kAudioOutputUnitProperty_EnableIO` (2003).
const K_AUDIO_UNIT_TYPE_OUTPUT: u32 = u32::from_be_bytes(*b"auou");
const K_AUDIO_UNIT_SUBTYPE_REMOTE_IO: u32 = u32::from_be_bytes(*b"rioc");
const K_AUDIO_UNIT_MANUFACTURER_APPLE: u32 = u32::from_be_bytes(*b"appl");
const K_AUDIO_UNIT_SCOPE_INPUT: u32 = 1;
const K_AUDIO_UNIT_SCOPE_OUTPUT: u32 = 2;
const K_AUDIO_UNIT_PROPERTY_STREAM_FORMAT: u32 = 8;
const K_AUDIO_UNIT_PROPERTY_SET_RENDER_CALLBACK: u32 = 23;
const K_AUDIO_OUTPUT_UNIT_PROPERTY_ENABLE_IO: u32 = 2003;
const PARAM_ERR: i32 = -50;
const OUTPUT_BUS: u32 = 0;
const INPUT_BUS: u32 = 1;

type Handle = *mut c_void;
type AudioConverterRef = *mut c_void;

#[repr(C)]
struct AudioComponentDescription {
    component_type: u32,
    component_sub_type: u32,
    component_manufacturer: u32,
    component_flags: u32,
    component_flags_mask: u32,
}

#[repr(C)]
struct AudioBuffer {
    number_channels: u32,
    data_byte_size: u32,
    data: *mut c_void,
}

#[repr(C)]
struct AudioBufferList {
    number_buffers: u32,
    buffers: [AudioBuffer; 1],
}

#[repr(C)]
struct AURenderCallbackStruct {
    input_proc: unsafe extern "C" fn(
        Handle,
        *mut u32,
        *const c_void,
        u32,
        u32,
        *mut AudioBufferList,
    ) -> i32,
    input_proc_ref_con: Handle,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AudioStreamPacketDescription {
    start_offset: i64,
    variable_frames_in_packet: u32,
    data_byte_size: u32,
}

type AudioConverterComplexInputDataProc = unsafe extern "C" fn(
    AudioConverterRef,
    *mut u32,
    *mut AudioBufferList,
    *mut *mut AudioStreamPacketDescription,
    *mut c_void,
) -> i32;

#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    fn AudioComponentFindNext(previous: Handle, desc: *const AudioComponentDescription) -> Handle;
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

    fn AudioConverterNew(
        in_source_format: *const AudioStreamBasicDescription,
        in_destination_format: *const AudioStreamBasicDescription,
        out_audio_converter: *mut AudioConverterRef,
    ) -> i32;
    fn AudioConverterReset(in_audio_converter: AudioConverterRef) -> i32;
    fn AudioConverterDispose(in_audio_converter: AudioConverterRef) -> i32;
    fn AudioConverterFillComplexBuffer(
        in_audio_converter: AudioConverterRef,
        in_input_data_proc: AudioConverterComplexInputDataProc,
        in_input_data_proc_user_data: *mut c_void,
        io_output_data_packet_size: *mut u32,
        out_output_data: *mut AudioBufferList,
        out_packet_description: *mut AudioStreamPacketDescription,
    ) -> i32;
}

fn status(code: i32, context: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("{context} error {code}"))
    }
}

struct HeldPacket {
    bytes: Vec<u8>,
    desc: AudioStreamPacketDescription,
}

struct OpusFeedCtx<'a> {
    retained_input: &'a mut Option<Box<HeldPacket>>,
    pending_input: &'a mut Option<Box<HeldPacket>>,
    variable_frames_per_packet: bool,
}

unsafe extern "C" fn opus_input_data_proc(
    _converter: AudioConverterRef,
    io_number_data_packets: *mut u32,
    io_data: *mut AudioBufferList,
    out_data_packet_description: *mut *mut AudioStreamPacketDescription,
    in_user_data: *mut c_void,
) -> i32 {
    if io_number_data_packets.is_null() || io_data.is_null() || in_user_data.is_null() {
        return PARAM_ERR;
    }
    // SAFETY: `in_user_data` points to the stack-local `OpusFeedCtx` passed to
    // `AudioConverterFillComplexBuffer` for the duration of this synchronous call.
    let ctx = unsafe { &mut *in_user_data.cast::<OpusFeedCtx<'_>>() };
    let Some(packet) = ctx.pending_input.take() else {
        // Leave `ctx.retained_input` intact until the next packet request or reset/dispose.
        // SAFETY: Output pointers were verified non-null above.
        unsafe {
            *io_number_data_packets = 0;
            (*io_data).number_buffers = 1;
            (*io_data).buffers[0] = AudioBuffer {
                number_channels: 2,
                data_byte_size: 0,
                data: ptr::null_mut(),
            };
        }
        return 0;
    };
    // Retain the previous heap-pinned packet until after the new pointers are written so
    // Apple's `AudioConverterComplexInputDataProc` lifetime contract holds across calls.
    let _previous = ctx.retained_input.replace(packet);
    let held = ctx.retained_input.as_mut().expect("just stored packet");
    held.desc = AudioStreamPacketDescription {
        start_offset: 0,
        variable_frames_in_packet: if ctx.variable_frames_per_packet {
            FRAMES as u32
        } else {
            0
        },
        data_byte_size: held.bytes.len() as u32,
    };
    // SAFETY: `held` lives inside a heap-pinned `Box<HeldPacket>` owned by `OpusDecoder`
    // until the next `opus_input_data_proc` call, `AudioConverterReset`, or `AudioConverterDispose`.
    unsafe {
        *io_number_data_packets = 1;
        (*io_data).number_buffers = 1;
        (*io_data).buffers[0] = AudioBuffer {
            number_channels: 2,
            data_byte_size: held.bytes.len() as u32,
            data: held.bytes.as_mut_ptr().cast(),
        };
        if !out_data_packet_description.is_null() {
            *out_data_packet_description = ptr::from_mut(&mut held.desc);
        }
    }
    0
}

/// 48 kHz stereo Opus decoder backed by Apple `AudioToolbox`'s built-in `AudioConverter`.
/// Initialised lazily on first `warm()` or `decode()` so optional audio startup never blocks video.
struct OpusDecoder {
    converter: Option<NonNull<c_void>>,
    retained_input: Option<Box<HeldPacket>>,
    pending_input: Option<Box<HeldPacket>>,
    variable_frames_per_packet: bool,
    fatal_error: Option<String>,
    failures: DecodeFailureTracker,
}

// SAFETY: `OpusDecoder` is exclusively owned by a single `Output` worker thread and never shared.
unsafe impl Send for OpusDecoder {}

impl OpusDecoder {
    fn new_lazy() -> Self {
        Self {
            converter: None,
            retained_input: None,
            pending_input: None,
            variable_frames_per_packet: false,
            fatal_error: None,
            failures: DecodeFailureTracker::new(MAX_CONSECUTIVE_DECODE_FAILURES),
        }
    }

    fn ensure_open(&mut self) -> Result<NonNull<c_void>, String> {
        if let Some(err) = &self.fatal_error {
            return Err(err.clone());
        }
        if let Some(converter) = self.converter {
            return Ok(converter);
        }
        let pcm_format = asbd_pcm_s16le_48k_stereo();
        // Prefer fixed 5 ms (`FRAMES = 240`) frames per packet since `plugged-in` always sends
        // 5 ms blocks; fall back to variable (`0`) if an iOS build requires TOC-driven frames.
        let mut last_err = 0;
        for frames_per_packet in [FRAMES as u32, 0u32] {
            let opus_format = asbd_opus_48k_stereo(frames_per_packet);
            let mut converter: AudioConverterRef = ptr::null_mut();
            // SAFETY: Both `AudioStreamBasicDescription` structs are fully initialised on the
            // stack and `converter` is a valid out pointer.
            let rc = unsafe { AudioConverterNew(&opus_format, &pcm_format, &mut converter) };
            if rc == 0
                && let Some(nn) = NonNull::new(converter)
            {
                self.converter = Some(nn);
                self.variable_frames_per_packet = frames_per_packet == 0;
                return Ok(nn);
            }
            last_err = rc;
        }
        Err(format!(
            "AudioConverter Opus decoder unavailable ({last_err})"
        ))
    }

    fn dispose_converter(&mut self) -> Result<(), String> {
        let dispose_rc = if let Some(converter) = self.converter.take() {
            // SAFETY: Dispose the live `AudioConverterRef` BEFORE releasing `retained_input`
            // so Apple's callback buffer lifetime contract holds.
            unsafe { AudioConverterDispose(converter.as_ptr()) }
        } else {
            0
        };
        self.pending_input = None;
        if dispose_rc == 0 {
            self.retained_input = None;
            Ok(())
        } else {
            // Dispose failed: leak `retained_input` so any live OS reference cannot dangle into
            // freed memory.
            if let Some(retained) = self.retained_input.take() {
                let _ = Box::leak(retained);
            }
            Err(format!("AudioConverterDispose error {dispose_rc}"))
        }
    }

    fn reset(&mut self) -> Result<(), String> {
        let Some(converter) = self.converter else {
            self.pending_input = None;
            self.retained_input = None;
            return self.fatal_error.clone().map_or(Ok(()), Err);
        };
        // SAFETY: `converter` is live and exclusively owned by this decoder. Reset before
        // dropping `retained_input` so any buffered pointers are released first.
        let rc = unsafe { AudioConverterReset(converter.as_ptr()) };
        if rc == 0 {
            self.retained_input = None;
            self.pending_input = None;
            return Ok(());
        }
        // Reset failed: never clear `retained_input` while keeping the converter alive.
        let err = match self.dispose_converter() {
            Ok(()) => format!("AudioConverterReset error {rc}"),
            Err(dispose_err) => format!("AudioConverterReset error {rc}; {dispose_err}"),
        };
        self.fatal_error = Some(err.clone());
        Err(err)
    }

    fn reset_and_clear_failures(&mut self) -> Result<(), String> {
        let res = self.reset();
        if res.is_ok() {
            self.failures.reset();
        }
        res
    }

    fn decode(&mut self, data: &[u8], pcm: &mut [i16; SAMPLES]) -> Result<(), String> {
        let converter = self.ensure_open()?;
        if !validate_opus_packet(data) {
            pcm.fill(0);
            self.reset()?;
            return self.failures.record_failure("invalid Opus packet");
        }
        self.pending_input = Some(Box::new(HeldPacket {
            bytes: data.to_vec(),
            desc: AudioStreamPacketDescription::default(),
        }));
        let mut ctx = OpusFeedCtx {
            retained_input: &mut self.retained_input,
            pending_input: &mut self.pending_input,
            variable_frames_per_packet: self.variable_frames_per_packet,
        };
        let mut out_bytes = [0u8; MOBILE_BLOCK_BYTES];
        let mut out_list = AudioBufferList {
            number_buffers: 1,
            buffers: [AudioBuffer {
                number_channels: 2,
                data_byte_size: MOBILE_BLOCK_BYTES as u32,
                data: out_bytes.as_mut_ptr().cast(),
            }],
        };
        let mut out_frames = FRAMES as u32;
        // SAFETY: `converter` is live; `ctx`, `out_list`, and `out_bytes` live for the entire
        // synchronous `AudioConverterFillComplexBuffer` call, while the supplied packet bytes and
        // `AudioStreamPacketDescription` remain heap-pinned inside `self.retained_input`.
        let rc = unsafe {
            AudioConverterFillComplexBuffer(
                converter.as_ptr(),
                opus_input_data_proc,
                ptr::from_mut(&mut ctx).cast(),
                &mut out_frames,
                &mut out_list,
                ptr::null_mut(),
            )
        };
        if rc != 0
            || out_frames != FRAMES as u32
            || out_list.buffers[0].data_byte_size as usize != MOBILE_BLOCK_BYTES
            || !copy_pcm_s16le_bytes(&out_bytes, pcm)
        {
            pcm.fill(0);
            let out_bytes_len = out_list.buffers[0].data_byte_size;
            self.reset()?;
            return self.failures.record_failure(&format!(
                "AudioConverterFillComplexBuffer failed (rc={rc}, frames={out_frames}, bytes={out_bytes_len})"
            ));
        }
        self.failures.record_success();
        Ok(())
    }

    /// Conceal one lost 5 ms block safely with silence without failing the output.
    fn decode_loss(&mut self, pcm: &mut [i16; SAMPLES]) {
        pcm.fill(0);
    }
}

impl Drop for OpusDecoder {
    fn drop(&mut self) {
        let _ = self.dispose_converter();
    }
}

struct CallbackState {
    ring: Arc<Ring>,
    device_failed: AtomicBool,
    last_error: AtomicI32,
}

unsafe extern "C" fn render_cb(
    in_ref_con: Handle,
    _io_action_flags: *mut u32,
    _in_time_stamp: *const c_void,
    _in_bus_number: u32,
    in_number_frames: u32,
    io_data: *mut AudioBufferList,
) -> i32 {
    if in_number_frames == 0 {
        return 0;
    }
    if in_ref_con.is_null() {
        return PARAM_ERR;
    }
    // SAFETY: `in_ref_con` is a live `Box<CallbackState>` owned by `Device` until after
    // `AudioOutputUnitStop`, `AudioUnitUninitialize`, and `AudioComponentInstanceDispose` succeed.
    let state = unsafe { &*in_ref_con.cast::<CallbackState>() };
    if io_data.is_null() {
        state.last_error.store(PARAM_ERR, Ordering::Release);
        state.device_failed.store(true, Ordering::Release);
        return PARAM_ERR;
    }
    // SAFETY: RemoteIO passes a valid `AudioBufferList` for the duration of this render callback.
    let list = unsafe { &mut *io_data };
    if list.number_buffers != 1 {
        state.last_error.store(PARAM_ERR, Ordering::Release);
        state.device_failed.store(true, Ordering::Release);
        return PARAM_ERR;
    }
    let buf = &mut list.buffers[0];
    if buf.number_channels != 2
        || buf.data.is_null()
        || in_number_frames > buf.data_byte_size / MOBILE_FRAME_BYTES as u32
    {
        state.last_error.store(PARAM_ERR, Ordering::Release);
        state.device_failed.store(true, Ordering::Release);
        return PARAM_ERR;
    }
    let usable = in_number_frames as usize * MOBILE_FRAME_BYTES;
    // SAFETY: `buf.data` is valid for writes of at least `usable` bytes for this callback;
    // `fill_pcm_bytes_from_ring` uses an initialised stack scratch buffer and never forms
    // `&mut [i16]` over uninitialised or misaligned OS memory.
    unsafe {
        fill_pcm_bytes_from_ring(&state.ring, buf.data, usable);
    }
    0
}

struct Device {
    unit: Handle,
    callback_state: *mut CallbackState,
    ring: Arc<Ring>,
    initialised: bool,
    running: bool,
}

// SAFETY: `Device` is exclusively owned by a single `Output` worker thread. The RemoteIO render
// thread accesses only `Ring` and `CallbackState` atomics until synchronous disposal in `Drop`.
unsafe impl Send for Device {}

impl Device {
    fn open(silenced: Arc<AtomicBool>, metrics: Arc<DeviceClockMetrics>) -> Result<Self, String> {
        let desc = AudioComponentDescription {
            component_type: K_AUDIO_UNIT_TYPE_OUTPUT,
            component_sub_type: K_AUDIO_UNIT_SUBTYPE_REMOTE_IO,
            component_manufacturer: K_AUDIO_UNIT_MANUFACTURER_APPLE,
            component_flags: 0,
            component_flags_mask: 0,
        };
        // SAFETY: Find and instantiate iOS RemoteIO output unit.
        let component = unsafe { AudioComponentFindNext(ptr::null_mut(), &desc) };
        if component.is_null() {
            return Err("RemoteIO AudioUnit unavailable".into());
        }
        let mut unit: Handle = ptr::null_mut();
        status(
            // SAFETY: `component` is non-null and `unit` is a valid out pointer.
            unsafe { AudioComponentInstanceNew(component, &mut unit) },
            "AudioComponentInstanceNew",
        )?;
        if unit.is_null() {
            return Err("AudioComponentInstanceNew returned null".into());
        }

        let ring = Arc::new(Ring::with_controls(silenced, metrics));
        let callback_state = Box::into_raw(Box::new(CallbackState {
            ring: Arc::clone(&ring),
            device_failed: AtomicBool::new(false),
            last_error: AtomicI32::new(0),
        }));

        let mut device = Self {
            unit,
            callback_state,
            ring,
            initialised: false,
            running: false,
        };

        let disable_input: u32 = 0;
        let enable_output: u32 = 1;
        let format = asbd_pcm_s16le_48k_stereo();
        let callback = AURenderCallbackStruct {
            input_proc: render_cb,
            input_proc_ref_con: device.callback_state.cast(),
        };

        // SAFETY: Configure RemoteIO strictly for output-only playback:
        // - Disable input bus 1 so iOS never activates capture or prompts for mic permission.
        // - Enable output bus 0.
        // - Set 48 kHz stereo S16LE format and render callback on output bus 0, input scope.
        // Any early return runs `Drop` which disposes the unit before freeing `callback_state`.
        unsafe {
            status(
                AudioUnitSetProperty(
                    device.unit,
                    K_AUDIO_OUTPUT_UNIT_PROPERTY_ENABLE_IO,
                    K_AUDIO_UNIT_SCOPE_INPUT,
                    INPUT_BUS,
                    ptr::from_ref(&disable_input).cast(),
                    size_of::<u32>() as u32,
                ),
                "AudioUnitSetProperty(disable input)",
            )?;
            status(
                AudioUnitSetProperty(
                    device.unit,
                    K_AUDIO_OUTPUT_UNIT_PROPERTY_ENABLE_IO,
                    K_AUDIO_UNIT_SCOPE_OUTPUT,
                    OUTPUT_BUS,
                    ptr::from_ref(&enable_output).cast(),
                    size_of::<u32>() as u32,
                ),
                "AudioUnitSetProperty(enable output)",
            )?;
            status(
                AudioUnitSetProperty(
                    device.unit,
                    K_AUDIO_UNIT_PROPERTY_STREAM_FORMAT,
                    K_AUDIO_UNIT_SCOPE_INPUT,
                    OUTPUT_BUS,
                    ptr::from_ref(&format).cast(),
                    size_of::<AudioStreamBasicDescription>() as u32,
                ),
                "AudioUnitSetProperty(stream format)",
            )?;
            status(
                AudioUnitSetProperty(
                    device.unit,
                    K_AUDIO_UNIT_PROPERTY_SET_RENDER_CALLBACK,
                    K_AUDIO_UNIT_SCOPE_INPUT,
                    OUTPUT_BUS,
                    ptr::from_ref(&callback).cast(),
                    size_of::<AURenderCallbackStruct>() as u32,
                ),
                "AudioUnitSetProperty(render callback)",
            )?;
            status(AudioUnitInitialize(device.unit), "AudioUnitInitialize")?;
        }
        device.initialised = true;
        Ok(device)
    }

    fn check_healthy(&self) -> Result<(), String> {
        if self.callback_state.is_null() {
            return Err("RemoteIO playback state unavailable".into());
        }
        // SAFETY: `callback_state` stays live until after synchronous disposal in `Drop`.
        let state = unsafe { &*self.callback_state };
        if state.device_failed.load(Ordering::Acquire) {
            let code = state.last_error.load(Ordering::Acquire);
            return Err(format!("RemoteIO render callback failed ({code})"));
        }
        Ok(())
    }

    fn clear(&mut self) -> Result<(), String> {
        // Silence any racing render callback before stopping the AudioUnit so mute and shutdown
        // never emit stale PCM or record spurious underruns.
        self.ring.silence_for_stop();
        if self.running {
            status(
                // SAFETY: Sole owning worker stops this live AudioUnit.
                unsafe { AudioOutputUnitStop(self.unit) },
                "AudioOutputUnitStop",
            )?;
            self.running = false;
        }
        Ok(())
    }

    fn start(&mut self) -> Result<(), String> {
        self.check_healthy()?;
        if !self.running {
            // SAFETY: Unit is initialised with a valid `CallbackState` and output-only config.
            let rc = unsafe { AudioOutputUnitStart(self.unit) };
            if rc != 0 {
                if !self.callback_state.is_null() {
                    // SAFETY: `callback_state` is live until `Drop`.
                    let state = unsafe { &*self.callback_state };
                    state.last_error.store(rc, Ordering::Release);
                    state.device_failed.store(true, Ordering::Release);
                }
                return Err(format!("AudioOutputUnitStart error {rc}"));
            }
            self.running = true;
        }
        Ok(())
    }

    fn submit(&mut self, pcm: &[i16]) -> Result<bool, String> {
        self.check_healthy()?;
        if !self.ring.push(pcm) {
            return Ok(false);
        }
        self.start()?;
        Ok(true)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.clear();
        // SAFETY: Strict teardown order guarantees no render callback can run during or after
        // dropping `callback_state`: stop (in `clear`), uninitialize, dispose, then free.
        // If `AudioComponentInstanceDispose` fails, leak `callback_state` rather than risking UAF.
        unsafe {
            if self.initialised {
                let _ = AudioUnitUninitialize(self.unit);
                self.initialised = false;
            }
            let dispose_rc = if self.unit.is_null() {
                0
            } else {
                AudioComponentInstanceDispose(self.unit)
            };
            self.unit = ptr::null_mut();
            if dispose_rc == 0 && !self.callback_state.is_null() {
                drop(Box::from_raw(self.callback_state));
                self.callback_state = ptr::null_mut();
            }
        }
    }
}

/// iOS stereo viewer audio output pulling decoded PCM through the shared bounded ring.
pub struct Output {
    device: Option<Device>,
    opus: Option<OpusDecoder>,
    previous: Option<u64>,
    progress: OutputProgress,
    reserve: Reserve,
    silenced: Arc<AtomicBool>,
    metrics: Arc<DeviceClockMetrics>,
}

impl Output {
    /// Check codec availability before asking a peer for sound. Silent sessions never open
    /// `AudioUnit` or touch hardware.
    pub fn open(codec: Codec) -> Result<Self, String> {
        Self::open_with_controls(
            codec,
            Arc::new(AtomicBool::new(false)),
            Arc::new(DeviceClockMetrics::new()),
        )
    }

    /// Construct the output handle without allocating OS codec or hardware resources.
    /// Both `AudioConverter` and RemoteIO open lazily on `warm()` or the first due block so
    /// optional audio startup never blocks video.
    pub fn open_with_controls(
        codec: Codec,
        silenced: Arc<AtomicBool>,
        metrics: Arc<DeviceClockMetrics>,
    ) -> Result<Self, String> {
        let _ = crate::now_monotonic_us();
        let opus = (codec == Codec::Opus).then(OpusDecoder::new_lazy);
        Ok(Self {
            device: None,
            opus,
            previous: None,
            progress: OutputProgress::default(),
            reserve: Reserve::default(),
            silenced,
            metrics,
        })
    }

    #[must_use]
    pub fn is_open(&self) -> bool {
        self.device.is_some()
    }

    pub fn warm(&mut self) -> Result<(), String> {
        if let Some(dec) = &mut self.opus {
            dec.ensure_open()?;
        }
        if self.device.is_some() {
            return Ok(());
        }
        let mut device = Device::open(Arc::clone(&self.silenced), Arc::clone(&self.metrics))?;
        device.start()?;
        self.progress.mark_started(crate::now_monotonic_us());
        self.device = Some(device);
        Ok(())
    }

    #[must_use]
    pub fn telemetry(&self) -> DeviceClockStats {
        self.metrics.snapshot()
    }

    #[must_use]
    pub fn target_frames(&self) -> usize {
        self.reserve.target_frames()
    }

    #[must_use]
    pub fn target_blocks(&self) -> usize {
        self.reserve.target_blocks()
    }

    pub fn observe_arrival_gap_us(&mut self, gap_us: u64) {
        self.reserve.observe_arrival_gap_us(gap_us);
    }

    pub fn silence_buffer(&mut self) -> Result<(), String> {
        self.previous = None;
        let reset_res = if let Some(dec) = &mut self.opus {
            dec.reset_and_clear_failures()
        } else {
            Ok(())
        };
        self.reserve.reset();
        if let Some(device) = &self.device {
            device.ring.flush_silence();
        }
        reset_res
    }

    pub fn clear(&mut self) -> Result<(), String> {
        self.previous = None;
        let reset_res = if let Some(dec) = &mut self.opus {
            dec.reset_and_clear_failures()
        } else {
            Ok(())
        };
        self.progress = OutputProgress::default();
        self.reserve.reset();
        if let Some(mut device) = self.device.take() {
            device.clear()?;
        }
        reset_res
    }

    fn running_frames(&self) -> Option<usize> {
        self.device.as_ref()?.ring.running_frames()
    }

    pub fn concealment_wait(&self) -> Option<Duration> {
        self.opus.as_ref()?;
        self.reserve.wake(self.running_frames()?)
    }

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
            dec.reset()?;
        }
        let Some(frames) = frames else {
            return Ok(());
        };
        self.decode(data, frames)
    }

    fn decode(&mut self, data: Option<Vec<u8>>, frames: usize) -> Result<(), String> {
        let mut pcm = [0i16; SAMPLES];
        if let Some(dec) = &mut self.opus {
            match data.as_deref() {
                Some(bytes) => dec.decode(bytes, &mut pcm)?,
                None => dec.decode_loss(&mut pcm),
            }
        } else if let Some(bytes) = data.filter(|d| d.len() == MOBILE_BLOCK_BYTES) {
            let _ = copy_pcm_s16le_bytes(&bytes, &mut pcm);
        }
        // Keep 6 dB of headroom without changing system output volume.
        for sample in &mut pcm {
            *sample /= 2;
        }
        if self.device.is_none() {
            let device = Device::open(Arc::clone(&self.silenced), Arc::clone(&self.metrics))?;
            self.device = Some(device);
        }
        let mut adjusted = [0i16; SAMPLES + 4];
        let samples = if frames == FRAMES {
            &pcm[..]
        } else {
            adjust(&pcm, frames, &mut adjusted);
            &adjusted[..frames * 2]
        };
        let was_running = self.device.as_ref().is_some_and(|d| d.running);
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
        if !was_running && self.device.as_ref().is_some_and(|d| d.running) {
            self.progress.mark_started(now_us);
        }
        if self.progress.restart(accepted, now_us)? {
            self.metrics.record_device_restart();
            if let Some(mut device) = self.device.take() {
                let _ = device.clear();
            }
            self.reserve.reset();
        }
        Ok(())
    }
}
