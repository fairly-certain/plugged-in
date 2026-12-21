//! macOS & iOS viewer microphone capture backed by Apple's `VoiceProcessingIO`
//! `AudioUnit` for hardware AEC, AGC, and noise suppression.
//!
//! Hardware privacy & Apple AEC invariants:
//! - Bus 1 input is enabled for processed microphone capture.
//! - Bus 0 output stays enabled with a silent `AURenderCallback` so Apple hardware AEC
//!   keeps its speaker reference tap active without double-playing.
//! - `kAUVoiceIOProperty_MuteOutput` is intentionally NOT set to `1` (on Apple platforms
//!   that property mutes the processed uplink mic, not Bus 0 speaker output).
//! - On macOS, `AVCaptureDevice.authorizationStatusForMediaType(@"soun")` is checked
//!   before opening VPIO so unauthorised apps fail fast without blocking.
//! - On iOS, [`AppleMonoOpusEncoder`] wraps Apple's built-in `AudioConverter` for 48 kHz
//!   mono Opus encoding with zero bundled `libopus`.

use crate::audio_output::mic_capture_ring::{MicCaptureRing, monotonic_us_to_instant};
use crate::audio_output::mobile::{
    AudioStreamBasicDescription, asbd_pcm_f32_48k_mono, asbd_pcm_s16le_48k_mono,
};
use crate::audio_output::pcm::f32_to_i16;
use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

// CoreAudio / AudioToolbox constants verified against macOS & iPhoneOS SDK headers.
const K_AUDIO_UNIT_TYPE_OUTPUT: u32 = u32::from_be_bytes(*b"auou");
const K_AUDIO_UNIT_SUBTYPE_VOICE_PROCESSING_IO: u32 = u32::from_be_bytes(*b"vpio");
const K_AUDIO_UNIT_MANUFACTURER_APPLE: u32 = u32::from_be_bytes(*b"appl");
const K_AUDIO_UNIT_SCOPE_GLOBAL: u32 = 0;
const K_AUDIO_UNIT_SCOPE_INPUT: u32 = 1;
const K_AUDIO_UNIT_SCOPE_OUTPUT: u32 = 2;
const K_AUDIO_UNIT_PROPERTY_STREAM_FORMAT: u32 = 8;
const K_AUDIO_UNIT_PROPERTY_SET_RENDER_CALLBACK: u32 = 23;
const K_AUDIO_OUTPUT_UNIT_PROPERTY_ENABLE_IO: u32 = 2003;
const K_AUDIO_OUTPUT_UNIT_PROPERTY_SET_INPUT_CALLBACK: u32 = 2005;
const PARAM_ERR: i32 = -50;
const OUTPUT_BUS: u32 = 0;
const INPUT_BUS: u32 = 1;
const MAX_SCRATCH_FRAMES: usize = 4_096;
const POP_BUF_LEN: usize = 1_024;

pub(super) type Handle = *mut c_void;

#[repr(C)]
pub(super) struct AudioComponentDescription {
    pub(super) component_type: u32,
    pub(super) component_sub_type: u32,
    pub(super) component_manufacturer: u32,
    pub(super) component_flags: u32,
    pub(super) component_flags_mask: u32,
}

#[repr(C)]
pub(super) struct AudioBuffer {
    pub(super) number_channels: u32,
    pub(super) data_byte_size: u32,
    pub(super) data: *mut c_void,
}

#[repr(C)]
pub(super) struct AudioBufferList {
    pub(super) number_buffers: u32,
    pub(super) buffers: [AudioBuffer; 1],
}

#[repr(C)]
pub(super) struct AURenderCallbackStruct {
    pub(super) input_proc: unsafe extern "C" fn(
        Handle,
        *mut u32,
        *const c_void,
        u32,
        u32,
        *mut AudioBufferList,
    ) -> i32,
    pub(super) input_proc_ref_con: Handle,
}

#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    pub(super) fn AudioComponentFindNext(
        previous: Handle,
        desc: *const AudioComponentDescription,
    ) -> Handle;
    pub(super) fn AudioComponentInstanceNew(component: Handle, unit: *mut Handle) -> i32;
    pub(super) fn AudioComponentInstanceDispose(unit: Handle) -> i32;
    pub(super) fn AudioUnitSetProperty(
        unit: Handle,
        id: u32,
        scope: u32,
        element: u32,
        data: *const c_void,
        size: u32,
    ) -> i32;
    pub(super) fn AudioUnitInitialize(unit: Handle) -> i32;
    pub(super) fn AudioUnitUninitialize(unit: Handle) -> i32;
    pub(super) fn AudioOutputUnitStart(unit: Handle) -> i32;
    pub(super) fn AudioOutputUnitStop(unit: Handle) -> i32;
    fn AudioUnitRender(
        unit: Handle,
        io_action_flags: *mut u32,
        in_time_stamp: *const c_void,
        in_output_bus_number: u32,
        in_number_frames: u32,
        io_data: *mut AudioBufferList,
    ) -> i32;
}

fn status(code: i32, context: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("{context} error {code}"))
    }
}

/// Gate macOS microphone open on TCC authorization (`AVAuthorizationStatusAuthorized == 3`).
#[cfg(target_os = "macos")]
fn check_macos_mic_permission() -> Result<(), String> {
    use crate::apple::ffi::{CFRelease, CFStringCreateWithCString, kCFStringEncodingUTF8};
    use std::ffi::c_char;

    const AV_AUTHORIZATION_STATUS_AUTHORIZED: isize = 3;

    #[link(name = "AVFoundation", kind = "framework")]
    unsafe extern "C" {}

    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }

    type AuthStatusFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void) -> isize;

    // SAFETY: Query `[AVCaptureDevice authorizationStatusForMediaType:@"soun"]`.
    // The CFStringRef (`"soun"`) is toll-free bridged to `NSString` and released right after.
    let status_code = unsafe {
        let cls = objc_getClass(c"AVCaptureDevice".as_ptr());
        if cls.is_null() {
            return Err("AVCaptureDevice class unavailable".into());
        }
        let sel = sel_registerName(c"authorizationStatusForMediaType:".as_ptr());
        if sel.is_null() {
            return Err("authorizationStatusForMediaType: selector unavailable".into());
        }
        let media_type =
            CFStringCreateWithCString(ptr::null(), c"soun".as_ptr(), kCFStringEncodingUTF8);
        if media_type.is_null() {
            return Err("failed to allocate AVMediaTypeAudio string".into());
        }
        let msg_send: AuthStatusFn = std::mem::transmute(objc_msgSend as *const ());
        let code = msg_send(cls, sel, media_type);
        CFRelease(media_type);
        code
    };

    if status_code != AV_AUTHORIZATION_STATUS_AUTHORIZED {
        return Err("microphone permission not granted".into());
    }
    Ok(())
}

struct InputScratch {
    render_bytes: Vec<u8>,
    pcm_samples: Vec<i16>,
}

struct CallbackState {
    unit: Handle,
    ring: Arc<MicCaptureRing>,
    use_f32: bool,
    device_failed: AtomicBool,
    last_error: AtomicI32,
    // Exclusively accessed by the non-reentrant CoreAudio input callback thread.
    scratch: UnsafeCell<InputScratch>,
}

// SAFETY: `CallbackState::scratch` is touched only inside CoreAudio's single input callback
// thread; all cross-thread state uses atomics or the lock-free `MicCaptureRing`.
unsafe impl Sync for CallbackState {}

/// Silent Bus 0 render callback so Apple hardware AEC keeps its speaker reference tap
/// active without playing anything back.
unsafe extern "C" fn silent_render_cb(
    _in_ref_con: Handle,
    _io_action_flags: *mut u32,
    _in_time_stamp: *const c_void,
    _in_bus_number: u32,
    _in_number_frames: u32,
    io_data: *mut AudioBufferList,
) -> i32 {
    if io_data.is_null() {
        return 0;
    }
    // SAFETY: CoreAudio passes a valid mutable `AudioBufferList` for the callback duration.
    // Zeroing every buffer guarantees silence while preserving AEC reference routing.
    unsafe {
        let count = (*io_data).number_buffers as usize;
        let base = ptr::addr_of_mut!((*io_data).buffers).cast::<AudioBuffer>();
        for i in 0..count {
            let buf = &mut *base.add(i);
            if !buf.data.is_null() && buf.data_byte_size > 0 {
                ptr::write_bytes(buf.data.cast::<u8>(), 0, buf.data_byte_size as usize);
            }
        }
    }
    0
}

unsafe extern "C" fn input_cb(
    in_ref_con: Handle,
    io_action_flags: *mut u32,
    in_time_stamp: *const c_void,
    in_bus_number: u32,
    in_number_frames: u32,
    _io_data: *mut AudioBufferList,
) -> i32 {
    if in_number_frames == 0 {
        return 0;
    }
    if in_ref_con.is_null() {
        return PARAM_ERR;
    }
    // SAFETY: `in_ref_con` is a live `Box<CallbackState>` owned by `AppleMicCapture` until after
    // `AudioOutputUnitStop`, `AudioUnitUninitialize`, and `AudioComponentInstanceDispose` succeed.
    let state = unsafe { &*in_ref_con.cast::<CallbackState>() };
    if state.device_failed.load(Ordering::Acquire) {
        return 0;
    }
    let frames = in_number_frames as usize;
    if frames > MAX_SCRATCH_FRAMES {
        state.last_error.store(PARAM_ERR, Ordering::Release);
        state.device_failed.store(true, Ordering::Release);
        return PARAM_ERR;
    }
    let sample_bytes = if state.use_f32 { 4 } else { 2 };
    let byte_len = frames * sample_bytes;

    // SAFETY: Pre-allocated scratch buffers are accessed solely by this non-reentrant input
    // callback. Zero allocations and zero blocking locks run here.
    let scratch = unsafe { &mut *state.scratch.get() };
    let mut list = AudioBufferList {
        number_buffers: 1,
        buffers: [AudioBuffer {
            number_channels: 1,
            data_byte_size: byte_len as u32,
            data: scratch.render_bytes.as_mut_ptr().cast(),
        }],
    };
    // SAFETY: `state.unit` is live and initialised with matching Bus 1 Output scope format.
    let rc = unsafe {
        AudioUnitRender(
            state.unit,
            io_action_flags,
            in_time_stamp,
            in_bus_number,
            in_number_frames,
            &mut list,
        )
    };
    if rc != 0 {
        state.last_error.store(rc, Ordering::Release);
        state.device_failed.store(true, Ordering::Release);
        return rc;
    }
    let rendered = (list.buffers[0].data_byte_size as usize).min(byte_len);
    if state.use_f32 {
        let count = (rendered / 4).min(frames);
        let src = &scratch.render_bytes[..count * 4];
        for (dst, &chunk) in scratch.pcm_samples[..count]
            .iter_mut()
            .zip(src.as_chunks::<4>().0)
        {
            *dst = f32_to_i16(f32::from_ne_bytes(chunk));
        }
        state
            .ring
            .push(&scratch.pcm_samples[..count], crate::now_monotonic_us());
    } else {
        let count = (rendered / 2).min(frames);
        let src = &scratch.render_bytes[..count * 2];
        for (dst, &chunk) in scratch.pcm_samples[..count]
            .iter_mut()
            .zip(src.as_chunks::<2>().0)
        {
            *dst = i16::from_le_bytes(chunk);
        }
        state
            .ring
            .push(&scratch.pcm_samples[..count], crate::now_monotonic_us());
    }
    0
}

fn try_set_formats(unit: Handle, format: &AudioStreamBasicDescription) -> Result<(), i32> {
    // SAFETY: Configure matching mono 48 kHz format on Bus 1 Output scope (mic capture out)
    // and Bus 0 Input scope (silent AEC reference render callback in).
    unsafe {
        let rc_in = AudioUnitSetProperty(
            unit,
            K_AUDIO_UNIT_PROPERTY_STREAM_FORMAT,
            K_AUDIO_UNIT_SCOPE_OUTPUT,
            INPUT_BUS,
            ptr::from_ref(format).cast(),
            size_of::<AudioStreamBasicDescription>() as u32,
        );
        if rc_in != 0 {
            return Err(rc_in);
        }
        let rc_out = AudioUnitSetProperty(
            unit,
            K_AUDIO_UNIT_PROPERTY_STREAM_FORMAT,
            K_AUDIO_UNIT_SCOPE_INPUT,
            OUTPUT_BUS,
            ptr::from_ref(format).cast(),
            size_of::<AudioStreamBasicDescription>() as u32,
        );
        if rc_out != 0 {
            return Err(rc_out);
        }
    }
    Ok(())
}

/// Live Apple `VoiceProcessingIO` microphone capture handle (48 kHz mono S16LE with
/// hardware AEC, AGC, and noise suppression).
///
/// Dropping this handle immediately stops, uninitializes, and disposes the `AudioUnit`
/// so the macOS/iOS orange microphone indicator turns off immediately.
pub struct AppleMicCapture {
    unit: Handle,
    callback_state: *mut CallbackState,
    ring: Arc<MicCaptureRing>,
    origin_us: u64,
    origin_instant: Instant,
    initialised: bool,
    running: bool,
}

// SAFETY: Exclusively owned by a single capture worker thread. CoreAudio callbacks touch only
// atomics, the lock-free `MicCaptureRing`, and callback-private scratch memory.
unsafe impl Send for AppleMicCapture {}

impl AppleMicCapture {
    /// Open and start hardware-AEC microphone capture via `VoiceProcessingIO`.
    pub fn open() -> Result<Self, String> {
        #[cfg(target_os = "macos")]
        check_macos_mic_permission()?;

        let origin_us = crate::now_monotonic_us();
        let origin_instant = Instant::now();

        let desc = AudioComponentDescription {
            component_type: K_AUDIO_UNIT_TYPE_OUTPUT,
            component_sub_type: K_AUDIO_UNIT_SUBTYPE_VOICE_PROCESSING_IO,
            component_manufacturer: K_AUDIO_UNIT_MANUFACTURER_APPLE,
            component_flags: 0,
            component_flags_mask: 0,
        };
        // SAFETY: Find and instantiate Apple's VoiceProcessingIO AudioUnit.
        let component = unsafe { AudioComponentFindNext(ptr::null_mut(), &desc) };
        if component.is_null() {
            return Err("VoiceProcessingIO AudioUnit unavailable".into());
        }
        let mut unit: Handle = ptr::null_mut();
        status(
            // SAFETY: `component` is non-null and `unit` is a valid out pointer.
            unsafe { AudioComponentInstanceNew(component, &mut unit) },
            "AudioComponentInstanceNew(VPIO)",
        )?;
        if unit.is_null() {
            return Err("AudioComponentInstanceNew(VPIO) returned null".into());
        }

        let ring = Arc::new(MicCaptureRing::new());
        let callback_state = Box::into_raw(Box::new(CallbackState {
            unit,
            ring: Arc::clone(&ring),
            use_f32: false,
            device_failed: AtomicBool::new(false),
            last_error: AtomicI32::new(0),
            scratch: UnsafeCell::new(InputScratch {
                render_bytes: vec![0u8; MAX_SCRATCH_FRAMES * 4],
                pcm_samples: vec![0i16; MAX_SCRATCH_FRAMES],
            }),
        }));

        let mut capture = Self {
            unit,
            callback_state,
            ring,
            origin_us,
            origin_instant,
            initialised: false,
            running: false,
        };

        let enable_io: u32 = 1;
        let s16_fmt = asbd_pcm_s16le_48k_mono();
        let f32_fmt = asbd_pcm_f32_48k_mono();

        // SAFETY: Configure VoiceProcessingIO for hardware AEC microphone capture:
        // - Enable Bus 1 input (processed mic).
        // - Keep Bus 0 output enabled with a silent render callback (speaker reference tap).
        // - Do NOT set `kAUVoiceIOProperty_MuteOutput = 1`.
        // Any early return executes `Drop`, disposing the unit before freeing `callback_state`.
        unsafe {
            status(
                AudioUnitSetProperty(
                    capture.unit,
                    K_AUDIO_OUTPUT_UNIT_PROPERTY_ENABLE_IO,
                    K_AUDIO_UNIT_SCOPE_INPUT,
                    INPUT_BUS,
                    ptr::from_ref(&enable_io).cast(),
                    size_of::<u32>() as u32,
                ),
                "AudioUnitSetProperty(VPIO enable input bus 1)",
            )?;
            status(
                AudioUnitSetProperty(
                    capture.unit,
                    K_AUDIO_OUTPUT_UNIT_PROPERTY_ENABLE_IO,
                    K_AUDIO_UNIT_SCOPE_OUTPUT,
                    OUTPUT_BUS,
                    ptr::from_ref(&enable_io).cast(),
                    size_of::<u32>() as u32,
                ),
                "AudioUnitSetProperty(VPIO enable output bus 0)",
            )?;
            if try_set_formats(capture.unit, &s16_fmt).is_err() {
                try_set_formats(capture.unit, &f32_fmt)
                    .map_err(|rc| format!("VPIO stream format unsupported ({rc})"))?;
                (*capture.callback_state).use_f32 = true;
            }
            let render_cb_cfg = AURenderCallbackStruct {
                input_proc: silent_render_cb,
                input_proc_ref_con: capture.callback_state.cast(),
            };
            status(
                AudioUnitSetProperty(
                    capture.unit,
                    K_AUDIO_UNIT_PROPERTY_SET_RENDER_CALLBACK,
                    K_AUDIO_UNIT_SCOPE_INPUT,
                    OUTPUT_BUS,
                    ptr::from_ref(&render_cb_cfg).cast(),
                    size_of::<AURenderCallbackStruct>() as u32,
                ),
                "AudioUnitSetProperty(VPIO silent render callback)",
            )?;
            let input_cb_cfg = AURenderCallbackStruct {
                input_proc: input_cb,
                input_proc_ref_con: capture.callback_state.cast(),
            };
            status(
                AudioUnitSetProperty(
                    capture.unit,
                    K_AUDIO_OUTPUT_UNIT_PROPERTY_SET_INPUT_CALLBACK,
                    K_AUDIO_UNIT_SCOPE_GLOBAL,
                    OUTPUT_BUS,
                    ptr::from_ref(&input_cb_cfg).cast(),
                    size_of::<AURenderCallbackStruct>() as u32,
                ),
                "AudioUnitSetProperty(VPIO input callback)",
            )?;
            status(
                AudioUnitInitialize(capture.unit),
                "AudioUnitInitialize(VPIO)",
            )?;
            capture.initialised = true;
            status(
                AudioOutputUnitStart(capture.unit),
                "AudioOutputUnitStart(VPIO)",
            )?;
            capture.running = true;
        }
        Ok(capture)
    }

    /// Check whether the VPIO AudioUnit remains healthy.
    pub fn check_healthy(&self) -> Result<(), String> {
        if self.callback_state.is_null() {
            return Err("VoiceProcessingIO state unavailable".into());
        }
        // SAFETY: `callback_state` stays live until after synchronous disposal in `Drop`.
        let state = unsafe { &*self.callback_state };
        if state.device_failed.load(Ordering::Acquire) {
            let code = state.last_error.load(Ordering::Acquire);
            return Err(format!("VoiceProcessingIO failed ({code})"));
        }
        Ok(())
    }

    /// Poll up to `timeout` for the next rendered mono PCM chunk from the lock-free ring.
    pub fn poll_chunk(&mut self, timeout: Duration) -> Result<Option<(Vec<i16>, Instant)>, String> {
        self.check_healthy()?;
        let deadline = Instant::now() + timeout;
        let mut buf = [0i16; POP_BUF_LEN];
        loop {
            let (n, ts_us) = self.ring.pop(&mut buf);
            if n > 0 {
                let now = Instant::now();
                let captured_at =
                    monotonic_us_to_instant(ts_us, self.origin_us, self.origin_instant, now);
                return Ok(Some((buf[..n].to_vec(), captured_at)));
            }
            self.check_healthy()?;
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(1).min(deadline.saturating_duration_since(now)));
        }
    }
}

impl Drop for AppleMicCapture {
    fn drop(&mut self) {
        // SAFETY: Strict teardown order guarantees no CoreAudio callback can run during or after
        // dropping `callback_state`: stop -> uninitialize -> dispose -> free. If
        // `AudioComponentInstanceDispose` fails, leak `callback_state` rather than risking UAF.
        unsafe {
            if self.running && !self.unit.is_null() {
                let _ = AudioOutputUnitStop(self.unit);
                self.running = false;
            }
            if self.initialised && !self.unit.is_null() {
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

#[cfg(target_os = "ios")]
pub use ios_opus::AppleMonoOpusEncoder;
#[cfg(target_os = "ios")]
pub(super) use ios_opus::{
    AudioConverterDispose, AudioConverterFillComplexBuffer, AudioConverterNew, AudioConverterRef,
    AudioConverterReset, AudioStreamPacketDescription,
};

#[cfg(target_os = "ios")]
mod ios_opus {
    use super::{AudioBuffer, AudioBufferList, PARAM_ERR};
    use crate::audio::{MIC_FRAMES, MIC_PCM_BYTES, MIC_SAMPLES};
    use crate::audio_output::mobile::{
        DecodeFailureTracker, asbd_opus_48k_mono, asbd_pcm_s16le_48k_mono,
        opus_toc_frame_samples_48k,
    };
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::ptr::{self, NonNull};
    use std::time::Instant;

    /// Distinct non-zero OSStatus returned when `pending_inputs` is empty so Apple's
    /// `AudioConverter` never treats transient starvation as permanent EOF (`noErr` + 0 packets).
    pub(crate) const K_CONVERTER_INPUT_STARVED: i32 = 0x6973_7472;
    const MAX_PENDING_INPUTS: usize = 4;
    const MAX_PENDING_CAPTURE_TIMES: usize = 16;

    pub(crate) type AudioConverterRef = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(crate) struct AudioStreamPacketDescription {
        pub(crate) start_offset: i64,
        pub(crate) variable_frames_in_packet: u32,
        pub(crate) data_byte_size: u32,
    }

    pub(crate) type AudioConverterComplexInputDataProc = unsafe extern "C" fn(
        AudioConverterRef,
        *mut u32,
        *mut AudioBufferList,
        *mut *mut AudioStreamPacketDescription,
        *mut c_void,
    ) -> i32;

    #[link(name = "AudioToolbox", kind = "framework")]
    unsafe extern "C" {
        pub(crate) fn AudioConverterNew(
            in_source_format: *const crate::audio_output::mobile::AudioStreamBasicDescription,
            in_destination_format: *const crate::audio_output::mobile::AudioStreamBasicDescription,
            out_audio_converter: *mut AudioConverterRef,
        ) -> i32;
        pub(crate) fn AudioConverterReset(in_audio_converter: AudioConverterRef) -> i32;
        pub(crate) fn AudioConverterDispose(in_audio_converter: AudioConverterRef) -> i32;
        pub(crate) fn AudioConverterFillComplexBuffer(
            in_audio_converter: AudioConverterRef,
            in_input_data_proc: AudioConverterComplexInputDataProc,
            in_input_data_proc_user_data: *mut c_void,
            io_output_data_packet_size: *mut u32,
            out_output_data: *mut AudioBufferList,
            out_packet_description: *mut AudioStreamPacketDescription,
        ) -> i32;
    }

    struct HeldPacket {
        bytes: Vec<u8>,
        captured_at: Instant,
    }

    struct PcmFeedCtx<'a> {
        retained_input: &'a mut Option<Box<HeldPacket>>,
        pending_inputs: &'a mut VecDeque<Box<HeldPacket>>,
        pending_capture_times: &'a mut VecDeque<Instant>,
    }

    unsafe extern "C" fn pcm_input_data_proc(
        _converter: AudioConverterRef,
        io_number_data_packets: *mut u32,
        io_data: *mut AudioBufferList,
        out_data_packet_description: *mut *mut AudioStreamPacketDescription,
        in_user_data: *mut c_void,
    ) -> i32 {
        if io_number_data_packets.is_null() || io_data.is_null() || in_user_data.is_null() {
            return PARAM_ERR;
        }
        // SAFETY: `in_user_data` points to the stack-local `PcmFeedCtx` for the duration of this
        // synchronous `AudioConverterFillComplexBuffer` call.
        let ctx = unsafe { &mut *in_user_data.cast::<PcmFeedCtx<'_>>() };
        let Some(packet) = ctx.pending_inputs.pop_front() else {
            // SAFETY: Output pointers were verified non-null above.
            // Return distinct non-zero status so AudioConverter treats empty input as transient
            // starvation rather than permanent EOF (`noErr` with 0 packets).
            unsafe {
                *io_number_data_packets = 0;
                (*io_data).number_buffers = 1;
                (*io_data).buffers[0] = AudioBuffer {
                    number_channels: 1,
                    data_byte_size: 0,
                    data: ptr::null_mut(),
                };
                if !out_data_packet_description.is_null() {
                    *out_data_packet_description = ptr::null_mut();
                }
            }
            return K_CONVERTER_INPUT_STARVED;
        };
        // Retain the previous heap-pinned buffer until after the new pointer is handed to
        // Apple's `AudioConverter`, matching the `apple::audio_output` lifetime contract.
        let captured_at = packet.captured_at;
        let _previous = ctx.retained_input.replace(packet);
        if ctx.pending_capture_times.len() >= MAX_PENDING_CAPTURE_TIMES {
            let _ = ctx.pending_capture_times.pop_front();
        }
        ctx.pending_capture_times.push_back(captured_at);
        let held = ctx.retained_input.as_mut().expect("just stored packet");
        let frames = (held.bytes.len() / 2) as u32;
        // SAFETY: `held` stays heap-pinned inside `AppleMonoOpusEncoder::retained_input` until
        // the next call, `AudioConverterReset`, or `AudioConverterDispose`.
        unsafe {
            *io_number_data_packets = frames;
            (*io_data).number_buffers = 1;
            (*io_data).buffers[0] = AudioBuffer {
                number_channels: 1,
                data_byte_size: held.bytes.len() as u32,
                data: held.bytes.as_mut_ptr().cast(),
            };
            if !out_data_packet_description.is_null() {
                *out_data_packet_description = ptr::null_mut();
            }
        }
        0
    }

    /// 48 kHz mono Opus encoder backed by iOS `AudioToolbox` `AudioConverter`
    /// (zero bundled `libopus`).
    pub struct AppleMonoOpusEncoder {
        converter: Option<NonNull<c_void>>,
        retained_input: Option<Box<HeldPacket>>,
        pending_inputs: VecDeque<Box<HeldPacket>>,
        pending_capture_times: VecDeque<Instant>,
        failures: DecodeFailureTracker,
        fatal_error: Option<String>,
    }

    // SAFETY: Exclusively owned by a single capture worker thread.
    unsafe impl Send for AppleMonoOpusEncoder {}

    impl AppleMonoOpusEncoder {
        /// Open an iOS `AudioConverter` encoding 48 kHz mono S16LE PCM to Opus.
        pub fn new() -> Result<Self, String> {
            let pcm_format = asbd_pcm_s16le_48k_mono();
            let mut last_err = 0;
            for frames_per_packet in [MIC_FRAMES as u32, 0u32] {
                let opus_format = asbd_opus_48k_mono(frames_per_packet);
                let mut converter: AudioConverterRef = ptr::null_mut();
                // SAFETY: Both format structs are fully initialised on the stack.
                let rc = unsafe { AudioConverterNew(&pcm_format, &opus_format, &mut converter) };
                if rc == 0
                    && let Some(nn) = NonNull::new(converter)
                {
                    return Ok(Self {
                        converter: Some(nn),
                        retained_input: None,
                        pending_inputs: VecDeque::with_capacity(MAX_PENDING_INPUTS),
                        pending_capture_times: VecDeque::with_capacity(MAX_PENDING_CAPTURE_TIMES),
                        failures: DecodeFailureTracker::default(),
                        fatal_error: None,
                    });
                }
                last_err = rc;
            }
            Err(format!(
                "AudioConverter mono Opus encoder unavailable ({last_err})"
            ))
        }

        fn dispose_converter(&mut self) -> Result<(), String> {
            let dispose_rc = if let Some(converter) = self.converter.take() {
                // SAFETY: Dispose live `AudioConverterRef` BEFORE freeing `retained_input`.
                unsafe { AudioConverterDispose(converter.as_ptr()) }
            } else {
                0
            };
            self.pending_inputs.clear();
            self.pending_capture_times.clear();
            if dispose_rc == 0 {
                self.retained_input = None;
                Ok(())
            } else {
                // Leak `retained_input` on failed dispose so no OS reference can dangle.
                if let Some(retained) = self.retained_input.take() {
                    let _ = Box::leak(retained);
                }
                Err(format!("AudioConverterDispose error {dispose_rc}"))
            }
        }

        /// Reset converter state cleanly between mute/resume epochs.
        pub fn reset(&mut self) {
            self.failures.reset();
            let Some(converter) = self.converter else {
                self.pending_inputs.clear();
                self.pending_capture_times.clear();
                self.retained_input = None;
                return;
            };
            // SAFETY: Reset converter before releasing retained input buffer.
            let rc = unsafe { AudioConverterReset(converter.as_ptr()) };
            if rc == 0 {
                self.retained_input = None;
                self.pending_inputs.clear();
                self.pending_capture_times.clear();
            } else {
                let err = match self.dispose_converter() {
                    Ok(()) => format!("AudioConverterReset error {rc}"),
                    Err(dispose_err) => format!("AudioConverterReset error {rc}; {dispose_err}"),
                };
                self.fatal_error = Some(err);
            }
        }

        /// Encode one 5 ms 48 kHz mono PCM block captured at `captured_at` into `out`.
        /// Returns `Ok(None)` when `AudioConverter` reports transient input starvation
        /// (bounded by [`DecodeFailureTracker`]) or emits an output without a tracked
        /// input capture timestamp, or `Ok(Some((len, emitted_at)))` for a validated
        /// 240-sample (5 ms) Opus packet carrying its exact FIFO input capture timestamp.
        pub fn encode_block(
            &mut self,
            pcm: &[i16; MIC_SAMPLES],
            captured_at: Instant,
            out: &mut [u8; MIC_PCM_BYTES],
        ) -> Result<Option<(usize, Instant)>, String> {
            if let Some(err) = &self.fatal_error {
                return Err(err.clone());
            }
            let converter = self
                .converter
                .ok_or_else(|| "AudioConverter mono Opus encoder closed".to_owned())?;
            let mut bytes = Vec::with_capacity(MIC_PCM_BYTES);
            for &s in pcm {
                bytes.extend_from_slice(&s.to_le_bytes());
            }
            if self.pending_inputs.len() >= MAX_PENDING_INPUTS {
                let _ = self.pending_inputs.pop_front();
            }
            self.pending_inputs
                .push_back(Box::new(HeldPacket { bytes, captured_at }));
            let mut ctx = PcmFeedCtx {
                retained_input: &mut self.retained_input,
                pending_inputs: &mut self.pending_inputs,
                pending_capture_times: &mut self.pending_capture_times,
            };
            let mut out_list = AudioBufferList {
                number_buffers: 1,
                buffers: [AudioBuffer {
                    number_channels: 1,
                    data_byte_size: out.len() as u32,
                    data: out.as_mut_ptr().cast(),
                }],
            };
            let mut out_packets: u32 = 1;
            let mut out_desc = AudioStreamPacketDescription::default();
            // SAFETY: `converter` is live; `ctx`, `out_list`, `out`, and `out_desc` live for the
            // synchronous call while PCM input stays heap-pinned in `self.retained_input`.
            let rc = unsafe {
                AudioConverterFillComplexBuffer(
                    converter.as_ptr(),
                    pcm_input_data_proc,
                    ptr::from_mut(&mut ctx).cast(),
                    &mut out_packets,
                    &mut out_list,
                    &mut out_desc,
                )
            };
            if rc == K_CONVERTER_INPUT_STARVED && out_packets == 0 {
                self.failures
                    .record_failure("AudioConverter mono Opus encoder starved")?;
                return Ok(None);
            }
            if (rc != 0 && rc != K_CONVERTER_INPUT_STARVED) || out_packets == 0 {
                return Err(format!(
                    "AudioConverter mono Opus encode failed (rc={rc}, packets={out_packets})"
                ));
            }
            let produced = if out_desc.data_byte_size > 0 {
                out_desc.data_byte_size as usize
            } else {
                out_list.buffers[0].data_byte_size as usize
            };
            if produced == 0 || produced > out.len() {
                return Err(format!("AudioConverter invalid Opus size: {produced}"));
            }
            if opus_toc_frame_samples_48k(&out[..produced]) != Some(MIC_SAMPLES) {
                return Err(format!(
                    "AudioConverter Opus packet duration {:?} != {MIC_SAMPLES} samples (5 ms)",
                    opus_toc_frame_samples_48k(&out[..produced])
                ));
            }
            let Some(emitted_at) = self.pending_capture_times.pop_front() else {
                // Discard output when no input capture timestamp matches in FIFO order.
                return Ok(None);
            };
            self.failures.record_success();
            Ok(Some((produced, emitted_at)))
        }

        /// Encode one 5 ms 48 kHz mono PCM block into `out`.
        pub fn encode(
            &mut self,
            pcm: &[i16; MIC_SAMPLES],
            out: &mut [u8; MIC_PCM_BYTES],
        ) -> Result<usize, String> {
            match self.encode_block(pcm, Instant::now(), out)? {
                Some((len, _)) => Ok(len),
                None => Err("AudioConverter mono Opus encoder needs more input".into()),
            }
        }
    }

    impl Drop for AppleMonoOpusEncoder {
        fn drop(&mut self) {
            let _ = self.dispose_converter();
        }
    }
}
