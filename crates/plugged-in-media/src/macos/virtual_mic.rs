//! macOS host virtual microphone feeder targeting the signed `PluggedInAudio.driver`
//! CoreAudio `AudioServerPlugIn` hidden companion output device.
//!
//! Architecture:
//! - Resolves `AudioDeviceID` for [`PLUGGED_IN_MAC_MIC_FEED_UID`] strictly by UID via
//!   `kAudioHardwarePropertyTranslateUIDToDevice`. Fails cleanly if the driver is not
//!   installed and NEVER opens the default speaker output.
//! - Opens an `AudioUnit` (`kAudioUnitSubType_HALOutput`) pinned to `device_id` at
//!   48 kHz mono Float32.
//! - Feeds the hidden output device from the shared lock-free [`VirtualMicRing`] via a
//!   zero-allocation, lock-free `AURenderCallback` writing raw bytes with
//!   `ptr::copy_nonoverlapping` (never constructing `&mut [f32]` over unaligned/uninit
//!   OS pointers).
//! - On `clear()` / `revoke()` / `Drop`, synchronously clears/revokes [`VirtualMicRing`]
//!   AND sets custom property [`K_PLUGGED_IN_PROPERTY_CLEAR_RING`] (`'picl'`) on
//!   `device_id` via `AudioObjectSetPropertyData` (marshalled as `CFPropertyListRef` /
//!   `CFNumberRef` per CoreAudio's `AudioServerPlugIn` XPC rules).

use crate::apple::ffi::{
    CFNumberCreate, CFRelease, CFStringCreateWithBytes, CFStringRef, CFTypeRef,
    kCFNumberSInt32Type, kCFStringEncodingUTF8,
};
use crate::audio_output::mobile::{AudioStreamBasicDescription, asbd_pcm_f32_48k_mono};
pub use crate::audio_output::virtual_mic_ring::{
    VIRTUAL_MIC_DEADMAN_US, VIRTUAL_MIC_RING_CAPACITY, VirtualMicRing,
};
use std::ffi::c_void;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

/// Hidden companion CoreAudio output device UID inside `PluggedInAudio.driver`.
pub const PLUGGED_IN_MAC_MIC_FEED_UID: &str = "dev.fairlycertain.plugged-in.mic.feed";
/// Public CoreAudio input device UID (`"Plugged-In Microphone"`) inside `PluggedInAudio.driver`.
pub const PLUGGED_IN_MAC_MIC_PUBLIC_UID: &str = "dev.fairlycertain.plugged-in.mic.in";
/// Custom settable property (`'picl'`) on the hidden feed device that clears the HAL ring.
pub const K_PLUGGED_IN_PROPERTY_CLEAR_RING: u32 = u32::from_be_bytes(*b"picl");

type AudioObjectID = u32;
type AudioDeviceID = AudioObjectID;
type AudioUnitHandle = *mut c_void;

// CoreAudio / AudioToolbox constants verified against macOS SDK headers.
const K_AUDIO_OBJECT_UNKNOWN: AudioObjectID = 0;
const K_AUDIO_OBJECT_SYSTEM_OBJECT: AudioObjectID = 1;
const K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL: u32 = u32::from_be_bytes(*b"glob");
const K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN: u32 = 0;
const K_AUDIO_HARDWARE_PROPERTY_TRANSLATE_UID_TO_DEVICE: u32 = u32::from_be_bytes(*b"uidd");
const K_AUDIO_DEVICE_PROPERTY_DEVICE_IS_ALIVE: u32 = u32::from_be_bytes(*b"livn");

const K_AUDIO_UNIT_TYPE_OUTPUT: u32 = u32::from_be_bytes(*b"auou");
const K_AUDIO_UNIT_SUBTYPE_HAL_OUTPUT: u32 = u32::from_be_bytes(*b"ahal");
const K_AUDIO_UNIT_MANUFACTURER_APPLE: u32 = u32::from_be_bytes(*b"appl");
const K_AUDIO_UNIT_SCOPE_GLOBAL: u32 = 0;
const K_AUDIO_UNIT_SCOPE_INPUT: u32 = 1;
const K_AUDIO_UNIT_PROPERTY_STREAM_FORMAT: u32 = 8;
const K_AUDIO_UNIT_PROPERTY_SET_RENDER_CALLBACK: u32 = 23;
const K_AUDIO_OUTPUT_UNIT_PROPERTY_CURRENT_DEVICE: u32 = 2000;
const OUTPUT_BUS: u32 = 0;
const FRAME_BYTES_F32: usize = size_of::<f32>();
const SCRATCH_SAMPLES: usize = 512;
const PARAM_ERR: i32 = -50;

#[repr(C)]
struct AudioObjectPropertyAddress {
    selector: u32,
    scope: u32,
    element: u32,
}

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
        AudioUnitHandle,
        *mut u32,
        *const c_void,
        u32,
        u32,
        *mut AudioBufferList,
    ) -> i32,
    input_proc_ref_con: AudioUnitHandle,
}

#[link(name = "CoreAudio", kind = "framework")]
unsafe extern "C" {
    fn AudioObjectGetPropertyData(
        object_id: AudioObjectID,
        address: *const AudioObjectPropertyAddress,
        qualifier_data_size: u32,
        qualifier_data: *const c_void,
        data_size: *mut u32,
        out_data: *mut c_void,
    ) -> i32;
    fn AudioObjectSetPropertyData(
        object_id: AudioObjectID,
        address: *const AudioObjectPropertyAddress,
        qualifier_data_size: u32,
        qualifier_data: *const c_void,
        data_size: u32,
        data: *const c_void,
    ) -> i32;
}

#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    fn AudioComponentFindNext(
        previous: AudioUnitHandle,
        desc: *const AudioComponentDescription,
    ) -> AudioUnitHandle;
    fn AudioComponentInstanceNew(component: AudioUnitHandle, unit: *mut AudioUnitHandle) -> i32;
    fn AudioComponentInstanceDispose(unit: AudioUnitHandle) -> i32;
    fn AudioUnitSetProperty(
        unit: AudioUnitHandle,
        id: u32,
        scope: u32,
        element: u32,
        data: *const c_void,
        size: u32,
    ) -> i32;
    fn AudioUnitInitialize(unit: AudioUnitHandle) -> i32;
    fn AudioUnitUninitialize(unit: AudioUnitHandle) -> i32;
    fn AudioOutputUnitStart(unit: AudioUnitHandle) -> i32;
    fn AudioOutputUnitStop(unit: AudioUnitHandle) -> i32;
}

struct CfOwned(CFTypeRef);

impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `CfOwned` owns a single +1 CoreFoundation retain count.
            unsafe { CFRelease(self.0) };
        }
    }
}

fn status(code: i32, context: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("{context} error {code}"))
    }
}

/// Resolve a CoreAudio `AudioDeviceID` strictly by UID. Never falls back to default output.
fn resolve_device_id_by_uid(uid: &str) -> Result<AudioDeviceID, String> {
    // SAFETY: `uid.as_bytes()` is valid UTF-8 for the duration of the call; `CFOwned` releases it.
    let cf_uid: CFStringRef = unsafe {
        CFStringCreateWithBytes(
            ptr::null(),
            uid.as_ptr(),
            uid.len() as isize,
            kCFStringEncodingUTF8,
            0,
        )
    };
    if cf_uid.is_null() {
        return Err(format!("failed to create CFString for device UID {uid}"));
    }
    let _uid_guard = CfOwned(cf_uid);

    let uid_slot: CFStringRef = cf_uid;
    let mut device_id: AudioDeviceID = K_AUDIO_OBJECT_UNKNOWN;
    let mut data_size = size_of::<AudioDeviceID>() as u32;
    let addr = AudioObjectPropertyAddress {
        selector: K_AUDIO_HARDWARE_PROPERTY_TRANSLATE_UID_TO_DEVICE,
        scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    // SAFETY: Per Apple's CoreAudio contract, `'uidd'` takes a `CFStringRef` pointer
    // in `inQualifierData` and returns `AudioDeviceID` directly in `outData`.
    let rc = unsafe {
        AudioObjectGetPropertyData(
            K_AUDIO_OBJECT_SYSTEM_OBJECT,
            &addr,
            size_of::<CFStringRef>() as u32,
            ptr::from_ref(&uid_slot).cast(),
            &mut data_size,
            ptr::from_mut(&mut device_id).cast(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "PluggedInAudio.driver feed device '{uid}' unavailable (CoreAudio error {rc}); install /Library/Audio/Plug-Ins/HAL/PluggedInAudio.driver"
        ));
    }
    if data_size < size_of::<AudioDeviceID>() as u32 || device_id == K_AUDIO_OBJECT_UNKNOWN {
        return Err(format!(
            "PluggedInAudio.driver feed device '{uid}' is not installed; install /Library/Audio/Plug-Ins/HAL/PluggedInAudio.driver"
        ));
    }
    Ok(device_id)
}

fn check_device_alive(device_id: AudioDeviceID) -> Result<(), String> {
    let mut alive: u32 = 0;
    let mut data_size = size_of::<u32>() as u32;
    let addr = AudioObjectPropertyAddress {
        selector: K_AUDIO_DEVICE_PROPERTY_DEVICE_IS_ALIVE,
        scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    // SAFETY: Valid stack address/output buffer for CoreAudio device liveness check.
    let rc = unsafe {
        AudioObjectGetPropertyData(
            device_id,
            &addr,
            0,
            ptr::null(),
            &mut data_size,
            ptr::from_mut(&mut alive).cast(),
        )
    };
    if rc != 0 || alive == 0 {
        return Err(format!(
            "PluggedInAudio.driver feed device {device_id} is no longer alive (rc={rc}, alive={alive})"
        ));
    }
    Ok(())
}

/// Ask `PluggedInAudio.driver` to synchronously clear its in-plugin ring via `'picl'`.
///
/// Marshalled as a `CFNumberRef` (`CFPropertyListRef`) so `coreaudiod` forwards it across
/// the Seatbelt XPC boundary to `Core-Audio-Driver-Service.helper`.
fn send_clear_ring(device_id: AudioDeviceID) -> Result<(), String> {
    if device_id == K_AUDIO_OBJECT_UNKNOWN {
        return Err("cannot clear HAL ring on unknown AudioDeviceID".into());
    }
    let val: i32 = 1;
    // SAFETY: `val` is a valid stack `i32`; `CfOwned` releases the created `CFNumberRef`.
    let num =
        unsafe { CFNumberCreate(ptr::null(), kCFNumberSInt32Type, ptr::from_ref(&val).cast()) };
    if num.is_null() {
        return Err("failed to allocate CFNumberRef for 'picl' clear property".into());
    }
    let _num_guard = CfOwned(num);
    let plist: CFTypeRef = num;
    let addr = AudioObjectPropertyAddress {
        selector: K_PLUGGED_IN_PROPERTY_CLEAR_RING,
        scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    // SAFETY: Valid `AudioObjectPropertyAddress` and stack `CFTypeRef` for the duration of the call.
    let rc = unsafe {
        AudioObjectSetPropertyData(
            device_id,
            &addr,
            0,
            ptr::null(),
            size_of::<CFTypeRef>() as u32,
            ptr::from_ref(&plist).cast(),
        )
    };
    status(rc, "AudioObjectSetPropertyData('picl')")
}

fn quiesce_for_clear(
    ring: &VirtualMicRing,
    stop_feed: impl FnOnce() -> Result<(), String>,
    clear_hal: impl FnOnce() -> Result<(), String>,
    start_feed: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    // 1. Immediately clear local ring so no future render pull observes queued PCM.
    ring.clear();
    // 2. Quiesce in-flight render callbacks BEFORE sending 'picl'.
    stop_feed()?;
    // 3. Send checked 'picl' clear, then restart feed if previously running.
    let clear_res = clear_hal();
    let start_res = start_feed();
    clear_res?;
    start_res
}

fn teardown_and_clear(
    ring: &VirtualMicRing,
    stop_feed: impl FnOnce() -> Result<(), String>,
    dispose_feed: impl FnOnce() -> i32,
    clear_hal: impl FnOnce() -> Result<(), String>,
) -> (i32, Result<(), String>) {
    // 1. Immediately revoke local ring so no future render pull observes queued PCM.
    ring.revoke();
    // 2. Quiesce the feed BEFORE sending 'picl'. If AudioOutputUnitStop succeeds, clear
    //    immediately then dispose; if stop fails, an in-flight callback may still be running,
    //    so dispose the unit FIRST and send the final 'picl' clear afterwards.
    if stop_feed().is_ok() {
        let clear_res = clear_hal();
        let dispose_rc = dispose_feed();
        (dispose_rc, clear_res)
    } else {
        let dispose_rc = dispose_feed();
        let clear_res = clear_hal();
        (dispose_rc, clear_res)
    }
}

struct CallbackState {
    ring: Arc<VirtualMicRing>,
    device_failed: AtomicBool,
    last_error: AtomicI32,
}

/// Fill an output `AudioBuffer` from `ring` using aligned stack scratch buffers and
/// `ptr::copy_nonoverlapping` so we never form `&mut [f32]` over unaligned/uninit OS memory.
///
/// # Safety
/// `data_ptr` must be non-null and valid for writes of at least `usable` bytes.
unsafe fn fill_mono_f32_buffer(ring: &VirtualMicRing, data_ptr: *mut c_void, usable: usize) {
    let aligned_bytes = usable & !(FRAME_BYTES_F32 - 1);
    let mut dst = data_ptr.cast::<u8>();
    let mut left = aligned_bytes;
    let mut pcm_scratch = [0i16; SCRATCH_SAMPLES];
    let mut f32_scratch = [0.0f32; SCRATCH_SAMPLES];
    let now_us = crate::now_monotonic_us();

    while left >= FRAME_BYTES_F32 {
        let chunk_samples = (left / FRAME_BYTES_F32).min(SCRATCH_SAMPLES);
        let chunk_bytes = chunk_samples * FRAME_BYTES_F32;
        ring.pull_at(&mut pcm_scratch[..chunk_samples], now_us);
        for (out, &sample) in f32_scratch[..chunk_samples]
            .iter_mut()
            .zip(&pcm_scratch[..chunk_samples])
        {
            *out = f32::from(sample) / 32_768.0;
        }
        // SAFETY: `dst` stays within `[data_ptr, data_ptr + aligned_bytes)` and does not
        // overlap stack-local `f32_scratch`.
        unsafe {
            ptr::copy_nonoverlapping(f32_scratch.as_ptr().cast::<u8>(), dst, chunk_bytes);
            dst = dst.add(chunk_bytes);
        }
        left -= chunk_bytes;
    }
}

unsafe extern "C" fn render_cb(
    in_ref_con: AudioUnitHandle,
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
    // SAFETY: `in_ref_con` is a live `Box<CallbackState>` owned by `MacVirtualMic` until after
    // `AudioOutputUnitStop`, `AudioUnitUninitialize`, and `AudioComponentInstanceDispose` succeed.
    let state = unsafe { &*in_ref_con.cast::<CallbackState>() };
    if io_data.is_null() {
        state.last_error.store(PARAM_ERR, Ordering::Release);
        state.device_failed.store(true, Ordering::Release);
        return PARAM_ERR;
    }
    // SAFETY: CoreAudio supplies a valid `AudioBufferList` for the callback duration.
    let list = unsafe { &mut *io_data };
    if list.number_buffers != 1 {
        state.last_error.store(PARAM_ERR, Ordering::Release);
        state.device_failed.store(true, Ordering::Release);
        return PARAM_ERR;
    }
    let buf = &mut list.buffers[0];
    if buf.number_channels != 1
        || buf.data.is_null()
        || in_number_frames > buf.data_byte_size / FRAME_BYTES_F32 as u32
    {
        state.last_error.store(PARAM_ERR, Ordering::Release);
        state.device_failed.store(true, Ordering::Release);
        return PARAM_ERR;
    }
    let usable = in_number_frames as usize * FRAME_BYTES_F32;
    // SAFETY: `buf.data` is valid for writes of at least `usable` bytes for this callback.
    unsafe {
        fill_mono_f32_buffer(&state.ring, buf.data, usable);
    }
    0
}

/// Active macOS virtual microphone feeder backed by `PluggedInAudio.driver`.
///
/// Dropping or calling [`Self::revoke`] immediately revokes the lock-free ring,
/// sends `'picl'` to clear the plugin's internal ring synchronously, and stops/disposes
/// the `HALOutput` `AudioUnit`.
pub struct MacVirtualMic {
    device_id: AudioDeviceID,
    unit: AudioUnitHandle,
    callback_state: *mut CallbackState,
    ring: Arc<VirtualMicRing>,
    initialised: bool,
    running: bool,
}

// SAFETY: Exclusively owned by a single session worker thread. The CoreAudio render callback
// accesses only `VirtualMicRing` and `CallbackState` atomics until synchronous disposal in `Drop`.
unsafe impl Send for MacVirtualMic {}

impl MacVirtualMic {
    /// Open a 48 kHz mono Float32 `HALOutput` `AudioUnit` pinned strictly to the hidden
    /// `PluggedInAudio.driver` feed device (`"dev.fairlycertain.plugged-in.mic.feed"`).
    /// Fails cleanly if `PluggedInAudio.driver` is not installed.
    pub fn open() -> Result<Self, String> {
        let device_id = resolve_device_id_by_uid(PLUGGED_IN_MAC_MIC_FEED_UID)?;
        check_device_alive(device_id)?;

        let desc = AudioComponentDescription {
            component_type: K_AUDIO_UNIT_TYPE_OUTPUT,
            component_sub_type: K_AUDIO_UNIT_SUBTYPE_HAL_OUTPUT,
            component_manufacturer: K_AUDIO_UNIT_MANUFACTURER_APPLE,
            component_flags: 0,
            component_flags_mask: 0,
        };
        // SAFETY: Find and instantiate Apple's HALOutput AudioUnit.
        let component = unsafe { AudioComponentFindNext(ptr::null_mut(), &desc) };
        if component.is_null() {
            return Err("HALOutput AudioUnit unavailable".into());
        }
        let mut unit: AudioUnitHandle = ptr::null_mut();
        status(
            // SAFETY: `component` is non-null and `unit` is a valid out pointer.
            unsafe { AudioComponentInstanceNew(component, &mut unit) },
            "AudioComponentInstanceNew(HALOutput)",
        )?;
        if unit.is_null() {
            return Err("AudioComponentInstanceNew(HALOutput) returned null".into());
        }

        let ring = Arc::new(VirtualMicRing::new());
        let callback_state = Box::into_raw(Box::new(CallbackState {
            ring: Arc::clone(&ring),
            device_failed: AtomicBool::new(false),
            last_error: AtomicI32::new(0),
        }));

        let mut mic = Self {
            device_id,
            unit,
            callback_state,
            ring,
            initialised: false,
            running: false,
        };

        let format = asbd_pcm_f32_48k_mono();
        let callback = AURenderCallbackStruct {
            input_proc: render_cb,
            input_proc_ref_con: mic.callback_state.cast(),
        };

        // SAFETY: Pin HALOutput strictly to `device_id` (hidden feed device), configure 48 kHz
        // mono Float32 format + render callback on output bus 0 input scope, initialise, and start.
        // Any early return runs `Drop`, disposing the unit before freeing `callback_state`.
        unsafe {
            status(
                AudioUnitSetProperty(
                    mic.unit,
                    K_AUDIO_OUTPUT_UNIT_PROPERTY_CURRENT_DEVICE,
                    K_AUDIO_UNIT_SCOPE_GLOBAL,
                    OUTPUT_BUS,
                    ptr::from_ref(&mic.device_id).cast(),
                    size_of::<AudioDeviceID>() as u32,
                ),
                "AudioUnitSetProperty(CurrentDevice)",
            )?;
            status(
                AudioUnitSetProperty(
                    mic.unit,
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
                    mic.unit,
                    K_AUDIO_UNIT_PROPERTY_SET_RENDER_CALLBACK,
                    K_AUDIO_UNIT_SCOPE_INPUT,
                    OUTPUT_BUS,
                    ptr::from_ref(&callback).cast(),
                    size_of::<AURenderCallbackStruct>() as u32,
                ),
                "AudioUnitSetProperty(render callback)",
            )?;
            status(
                AudioUnitInitialize(mic.unit),
                "AudioUnitInitialize(HALOutput)",
            )?;
            mic.initialised = true;
            status(
                AudioOutputUnitStart(mic.unit),
                "AudioOutputUnitStart(HALOutput)",
            )?;
            mic.running = true;
        }
        Ok(mic)
    }

    #[must_use]
    pub fn ring(&self) -> Arc<VirtualMicRing> {
        Arc::clone(&self.ring)
    }

    /// Check whether both the CoreAudio feed device and render callback remain healthy.
    pub fn check_healthy(&self) -> Result<(), String> {
        if self.callback_state.is_null() {
            return Err("HAL virtual mic state unavailable".into());
        }
        // SAFETY: `callback_state` stays live until after synchronous disposal in `Drop`.
        let state = unsafe { &*self.callback_state };
        if state.device_failed.load(Ordering::Acquire) {
            let code = state.last_error.load(Ordering::Acquire);
            return Err(format!("HAL virtual mic render callback failed ({code})"));
        }
        check_device_alive(self.device_id)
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

    /// Quiesce the `HALOutput` feed so no in-flight `AURenderCallback` can repopulate
    /// the ring, clear both local and in-plugin HAL rings via `'picl'`, and restart the
    /// feed if it was running. Latches `device_failed` on any stop, clear, or restart error.
    pub fn clear(&mut self) -> Result<(), String> {
        let unit = self.unit;
        let was_running = self.running;
        let device_id = self.device_id;
        let mut restart_failed = false;
        let result = quiesce_for_clear(
            &self.ring,
            || {
                if was_running && !unit.is_null() {
                    // SAFETY: `unit` is a live running `AudioUnit` owned by `self`.
                    let rc = unsafe { AudioOutputUnitStop(unit) };
                    status(rc, "AudioOutputUnitStop")
                } else {
                    Ok(())
                }
            },
            || send_clear_ring(device_id),
            || {
                if was_running && !unit.is_null() {
                    // SAFETY: `unit` was stopped above and remains initialized.
                    let rc = unsafe { AudioOutputUnitStart(unit) };
                    let res = status(rc, "AudioOutputUnitStart");
                    if res.is_err() {
                        restart_failed = true;
                    }
                    res
                } else {
                    Ok(())
                }
            },
        );
        if restart_failed {
            self.running = false;
        }
        if result.is_err() && !self.callback_state.is_null() {
            // SAFETY: `callback_state` stays live until after synchronous disposal in `revoke`/`Drop`.
            let state = unsafe { &*self.callback_state };
            state.device_failed.store(true, Ordering::Release);
        }
        result
    }

    /// Immediately revoke the ring, quiesce the `HALOutput` `AudioUnit` (deferring the
    /// final `'picl'` clear until after disposal if `AudioOutputUnitStop` fails), and
    /// uninitialize/dispose the `AudioUnit`. Idempotent across `revoke()` + `Drop`.
    pub fn revoke(&mut self) {
        if self.unit.is_null() {
            self.ring.revoke();
            return;
        }
        let unit = self.unit;
        let was_running = self.running;
        let was_initialised = self.initialised;
        let callback_state = self.callback_state;
        let device_id = self.device_id;

        self.running = false;
        self.initialised = false;
        self.unit = ptr::null_mut();

        let (dispose_rc, clear_res) = teardown_and_clear(
            &self.ring,
            || {
                if was_running {
                    // SAFETY: Stop the HALOutput unit before clearing the HAL ring so no
                    // AURenderCallback can flush pre-mute scratch PCM afterwards.
                    let stop_rc = unsafe { AudioOutputUnitStop(unit) };
                    if stop_rc != 0 {
                        eprintln!("[plugged-in] AudioOutputUnitStop failed ({stop_rc})");
                        if !callback_state.is_null() {
                            // SAFETY: `callback_state` stays live until after dispose below.
                            let state = unsafe { &*callback_state };
                            state.last_error.store(stop_rc, Ordering::Release);
                            state.device_failed.store(true, Ordering::Release);
                        }
                        return Err(format!("AudioOutputUnitStop failed ({stop_rc})"));
                    }
                }
                Ok(())
            },
            || {
                // SAFETY: `unit` is owned exclusively by `self` and detached from `self.unit`.
                unsafe {
                    if was_initialised {
                        let _ = AudioUnitUninitialize(unit);
                    }
                    AudioComponentInstanceDispose(unit)
                }
            },
            || send_clear_ring(device_id),
        );
        if let Err(err) = clear_res {
            eprintln!("[plugged-in] HAL virtual mic clear failed during revoke: {err}");
            if !callback_state.is_null() {
                // SAFETY: `callback_state` is still allocated until the block below.
                let state = unsafe { &*callback_state };
                state.device_failed.store(true, Ordering::Release);
            }
        }

        if !callback_state.is_null() {
            if dispose_rc == 0 {
                // SAFETY: Only reclaim `callback_state` once `AudioComponentInstanceDispose`
                // returned 0, guaranteeing no render callback can still reference it. On dispose
                // failure, leave the raw allocation untouched without forming a unique `Box` alias.
                unsafe {
                    drop(Box::from_raw(callback_state));
                }
            }
            self.callback_state = ptr::null_mut();
        }
    }
}

impl Drop for MacVirtualMic {
    fn drop(&mut self) {
        self.revoke();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_plugged_in_audio_hal_driver() {
        assert_eq!(
            PLUGGED_IN_MAC_MIC_FEED_UID,
            "dev.fairlycertain.plugged-in.mic.feed"
        );
        assert_eq!(
            PLUGGED_IN_MAC_MIC_PUBLIC_UID,
            "dev.fairlycertain.plugged-in.mic.in"
        );
        assert_eq!(K_PLUGGED_IN_PROPERTY_CLEAR_RING, 0x7069_636c);
    }

    #[test]
    fn missing_driver_uid_fails_cleanly_without_default_speaker_fallback() {
        let err = resolve_device_id_by_uid("dev.fairlycertain.plugged-in.mic.nonexistent")
            .expect_err("nonexistent UID must fail closed");
        assert!(
            err.contains("PluggedInAudio.driver"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn mac_virtual_mic_open_fails_cleanly_when_driver_not_installed() {
        if resolve_device_id_by_uid(PLUGGED_IN_MAC_MIC_FEED_UID).is_ok() {
            // Driver is installed on this host; skip missing-driver assertion.
            return;
        }
        let err = match MacVirtualMic::open() {
            Ok(_) => panic!("MacVirtualMic::open must fail when PluggedInAudio.driver is absent"),
            Err(e) => e,
        };
        assert!(
            err.contains("PluggedInAudio.driver"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn revoke_quiesces_inflight_render_callback_before_hal_clear() {
        use std::sync::{Barrier, Mutex};
        use std::thread;

        let ring = Arc::new(VirtualMicRing::new());
        assert!(ring.push(&[16_384i16; 240]));

        let hal_ring = Arc::new(Mutex::new(Vec::<f32>::new()));
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let started = Arc::new(Barrier::new(2));
        let allow_flush = Arc::new(Barrier::new(2));

        // Simulate an AURenderCallback that already pulled pre-mute PCM into its local
        // scratch buffer before revoke() runs.
        let cb_ring = Arc::clone(&ring);
        let cb_hal = Arc::clone(&hal_ring);
        let cb_started = Arc::clone(&started);
        let cb_allow = Arc::clone(&allow_flush);
        let cb = thread::spawn(move || {
            let mut scratch = [0.0f32; 240];
            // SAFETY: `scratch` is properly aligned and valid for 240 * 4 bytes.
            unsafe {
                fill_mono_f32_buffer(&cb_ring, scratch.as_mut_ptr().cast(), size_of_val(&scratch));
            }
            assert!(scratch.iter().any(|&s| s != 0.0));
            cb_started.wait();
            cb_allow.wait();
            // Flush pre-mute scratch buffer as the render callback finishes during stop.
            cb_hal.lock().unwrap().extend_from_slice(&scratch);
        });

        started.wait();
        let stop_order = Arc::clone(&order);
        let dispose_order = Arc::clone(&order);
        let clear_order = Arc::clone(&order);
        let clear_hal = Arc::clone(&hal_ring);
        let (dispose_rc, res) = teardown_and_clear(
            &ring,
            || {
                assert!(ring.is_revoked());
                stop_order.lock().unwrap().push("stop");
                allow_flush.wait();
                cb.join().unwrap();
                Ok(())
            },
            || {
                dispose_order.lock().unwrap().push("dispose");
                0
            },
            || {
                clear_order.lock().unwrap().push("clear");
                clear_hal.lock().unwrap().clear();
                Ok(())
            },
        );
        assert_eq!(dispose_rc, 0);
        assert!(res.is_ok());
        assert_eq!(*order.lock().unwrap(), vec!["stop", "clear", "dispose"]);
        assert!(
            hal_ring.lock().unwrap().is_empty(),
            "pre-mute scratch PCM survived final 'picl' clear"
        );

        let mut after = [9.0f32; 240];
        // SAFETY: `after` is valid for 240 * 4 bytes.
        unsafe {
            fill_mono_f32_buffer(&ring, after.as_mut_ptr().cast(), size_of_val(&after));
        }
        assert!(after.iter().all(|&s| s == 0.0));
    }

    #[test]
    fn revoke_defers_hal_clear_until_after_dispose_when_stop_fails() {
        use std::sync::{Barrier, Mutex};
        use std::thread;

        let ring = Arc::new(VirtualMicRing::new());
        assert!(ring.push(&[12_000i16; 240]));

        let hal_ring = Arc::new(Mutex::new(Vec::<f32>::new()));
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let started = Arc::new(Barrier::new(2));
        let allow_flush = Arc::new(Barrier::new(2));

        let cb_ring = Arc::clone(&ring);
        let cb_hal = Arc::clone(&hal_ring);
        let cb_started = Arc::clone(&started);
        let cb_allow = Arc::clone(&allow_flush);
        let cb = thread::spawn(move || {
            let mut scratch = [0.0f32; 240];
            // SAFETY: `scratch` is valid for 240 * 4 bytes.
            unsafe {
                fill_mono_f32_buffer(&cb_ring, scratch.as_mut_ptr().cast(), size_of_val(&scratch));
            }
            cb_started.wait();
            cb_allow.wait();
            cb_hal.lock().unwrap().extend_from_slice(&scratch);
        });

        started.wait();
        let stop_order = Arc::clone(&order);
        let dispose_order = Arc::clone(&order);
        let clear_order = Arc::clone(&order);
        let clear_hal = Arc::clone(&hal_ring);
        let (dispose_rc, res) = teardown_and_clear(
            &ring,
            || {
                stop_order.lock().unwrap().push("stop_err");
                Err("AudioOutputUnitStop failed (-1)".to_owned())
            },
            || {
                dispose_order.lock().unwrap().push("dispose");
                allow_flush.wait();
                cb.join().unwrap();
                0
            },
            || {
                clear_order.lock().unwrap().push("clear");
                clear_hal.lock().unwrap().clear();
                Ok(())
            },
        );
        assert_eq!(dispose_rc, 0);
        assert!(res.is_ok());
        assert_eq!(*order.lock().unwrap(), vec!["stop_err", "dispose", "clear"]);
        assert!(
            hal_ring.lock().unwrap().is_empty(),
            "in-flight callback repopulated HAL ring after failed stop"
        );
    }

    #[test]
    fn clear_quiesces_inflight_render_callback_before_hal_clear_and_restarts() {
        use std::sync::{Barrier, Mutex};
        use std::thread;

        let ring = Arc::new(VirtualMicRing::new());
        assert!(ring.push(&[8_000i16; 240]));

        let hal_ring = Arc::new(Mutex::new(Vec::<f32>::new()));
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let started = Arc::new(Barrier::new(2));
        let allow_flush = Arc::new(Barrier::new(2));

        let cb_ring = Arc::clone(&ring);
        let cb_hal = Arc::clone(&hal_ring);
        let cb_started = Arc::clone(&started);
        let cb_allow = Arc::clone(&allow_flush);
        let cb = thread::spawn(move || {
            let mut scratch = [0.0f32; 240];
            // SAFETY: `scratch` is valid for 240 * 4 bytes.
            unsafe {
                fill_mono_f32_buffer(&cb_ring, scratch.as_mut_ptr().cast(), size_of_val(&scratch));
            }
            cb_started.wait();
            cb_allow.wait();
            cb_hal.lock().unwrap().extend_from_slice(&scratch);
        });

        started.wait();
        let stop_order = Arc::clone(&order);
        let clear_order = Arc::clone(&order);
        let start_order = Arc::clone(&order);
        let clear_hal = Arc::clone(&hal_ring);
        let res = quiesce_for_clear(
            &ring,
            || {
                stop_order.lock().unwrap().push("stop");
                allow_flush.wait();
                cb.join().unwrap();
                Ok(())
            },
            || {
                clear_order.lock().unwrap().push("clear");
                clear_hal.lock().unwrap().clear();
                Ok(())
            },
            || {
                start_order.lock().unwrap().push("start");
                Ok(())
            },
        );
        assert!(res.is_ok());
        assert_eq!(*order.lock().unwrap(), vec!["stop", "clear", "start"]);
        assert!(
            hal_ring.lock().unwrap().is_empty(),
            "in-flight callback repopulated HAL ring during clear()"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_device_id_by_uid_round_trips_real_system_device() {
        const K_AUDIO_HARDWARE_PROPERTY_DEVICES: u32 = u32::from_be_bytes(*b"dev#");
        const K_AUDIO_DEVICE_PROPERTY_DEVICE_UID: u32 = u32::from_be_bytes(*b"uid ");

        #[link(name = "CoreAudio", kind = "framework")]
        unsafe extern "C" {
            fn AudioObjectGetPropertyDataSize(
                object_id: AudioObjectID,
                address: *const AudioObjectPropertyAddress,
                qualifier_data_size: u32,
                qualifier_data: *const c_void,
                out_data_size: *mut u32,
            ) -> i32;
        }
        #[link(name = "CoreFoundation", kind = "framework")]
        unsafe extern "C" {
            fn CFStringGetLength(the_string: CFStringRef) -> isize;
            fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
            fn CFStringGetCString(
                the_string: CFStringRef,
                buffer: *mut std::ffi::c_char,
                buffer_size: isize,
                encoding: u32,
            ) -> u8;
        }

        let devices_addr = AudioObjectPropertyAddress {
            selector: K_AUDIO_HARDWARE_PROPERTY_DEVICES,
            scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
            element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };
        let mut size: u32 = 0;
        // SAFETY: Valid property address and stack out-pointer for system device list size.
        let rc = unsafe {
            AudioObjectGetPropertyDataSize(
                K_AUDIO_OBJECT_SYSTEM_OBJECT,
                &devices_addr,
                0,
                ptr::null(),
                &mut size,
            )
        };
        assert_eq!(rc, 0, "AudioObjectGetPropertyDataSize('dev#') failed");
        let count = size as usize / size_of::<AudioDeviceID>();
        assert!(count > 0, "expected at least one CoreAudio device on macOS");

        let mut devices = vec![0u32; count];
        // SAFETY: `devices` holds `count` elements matching `size` bytes.
        let rc = unsafe {
            AudioObjectGetPropertyData(
                K_AUDIO_OBJECT_SYSTEM_OBJECT,
                &devices_addr,
                0,
                ptr::null(),
                &mut size,
                devices.as_mut_ptr().cast(),
            )
        };
        assert_eq!(rc, 0, "AudioObjectGetPropertyData('dev#') failed");

        let uid_addr = AudioObjectPropertyAddress {
            selector: K_AUDIO_DEVICE_PROPERTY_DEVICE_UID,
            scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
            element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };

        let mut checked = 0usize;
        for dev_id in devices {
            let mut cf_uid: CFStringRef = ptr::null();
            let mut uid_size = size_of::<CFStringRef>() as u32;
            // SAFETY: Valid property address and stack `CFStringRef` out-pointer.
            let rc = unsafe {
                AudioObjectGetPropertyData(
                    dev_id,
                    &uid_addr,
                    0,
                    ptr::null(),
                    &mut uid_size,
                    ptr::from_mut(&mut cf_uid).cast(),
                )
            };
            if rc != 0 || cf_uid.is_null() {
                continue;
            }
            let _guard = CfOwned(cf_uid);
            // SAFETY: `cf_uid` is a non-null `CFStringRef` owned by `_guard`.
            let len = unsafe { CFStringGetLength(cf_uid) };
            // SAFETY: `len` came directly from `CFStringGetLength(cf_uid)`.
            let max_bytes =
                unsafe { CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) } + 1;
            let mut buf = vec![0u8; max_bytes as usize];
            // SAFETY: `buf` is valid for writes of `max_bytes` bytes.
            let ok = unsafe {
                CFStringGetCString(
                    cf_uid,
                    buf.as_mut_ptr().cast(),
                    max_bytes,
                    kCFStringEncodingUTF8,
                )
            };
            assert_ne!(ok, 0, "CFStringGetCString failed for device {dev_id}");
            let uid = std::ffi::CStr::from_bytes_until_nul(&buf)
                .expect("nul-terminated UID")
                .to_str()
                .expect("UTF-8 UID");
            let resolved = resolve_device_id_by_uid(uid)
                .unwrap_or_else(|e| panic!("resolve_device_id_by_uid('{uid}') failed: {e}"));
            assert_eq!(resolved, dev_id, "UID '{uid}' resolved to wrong device");
            checked += 1;
        }
        assert!(
            checked > 0,
            "expected to round-trip at least one device UID"
        );
    }
}
