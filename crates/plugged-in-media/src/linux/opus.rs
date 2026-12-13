//! Runtime system Opus encoder. Video-only sessions never load libopus.
use crate::audio::{FRAMES, SAMPLES};
use libloading::Library;
use std::ffi::c_void;
use std::ptr::NonNull;

type Create = unsafe extern "C" fn(i32, i32, i32, *mut i32) -> *mut c_void;
type Destroy = unsafe extern "C" fn(*mut c_void);
type Control = unsafe extern "C" fn(*mut c_void, i32, ...) -> i32;
type Encode = unsafe extern "C" fn(*mut c_void, *const i16, i32, *mut u8, i32) -> i32;

/// Single-worker 48 kHz stereo encoder for five-millisecond blocks.
pub struct Encoder {
    state: NonNull<c_void>,
    encode: Encode,
    destroy: Destroy,
    _lib: Library,
}

impl Encoder {
    pub fn stereo() -> Result<Self, String> {
        const OPUS_APPLICATION_RESTRICTED_LOWDELAY: i32 = 2051;
        const OPUS_SET_BITRATE_REQUEST: i32 = 4002;
        let error = |e: libloading::Error| e.to_string();
        // SAFETY: Load the system Opus ABI. Pointers use the signatures in opus.h.
        // The encoder owns the library through destruction of its state.
        let (lib, create, control, encode, destroy) = unsafe {
            let lib = Library::new("libopus.so.0").map_err(error)?;
            let create = *lib.get::<Create>(b"opus_encoder_create").map_err(error)?;
            let control = *lib.get::<Control>(b"opus_encoder_ctl").map_err(error)?;
            let encode = *lib.get::<Encode>(b"opus_encode").map_err(error)?;
            let destroy = *lib.get::<Destroy>(b"opus_encoder_destroy").map_err(error)?;
            (lib, create, control, encode, destroy)
        };
        let mut err = 0;
        // SAFETY: Supported rate, channel count and mode, valid error output.
        let state = unsafe { create(48_000, 2, OPUS_APPLICATION_RESTRICTED_LOWDELAY, &mut err) };
        let encoder = Self {
            state: NonNull::new(state).ok_or_else(|| format!("Opus encoder error {err}"))?,
            encode,
            destroy,
            _lib: lib,
        };
        // SAFETY: Live exclusive encoder and i32 bitrate required by this request.
        if unsafe { control(state, OPUS_SET_BITRATE_REQUEST, 128_000_i32) } != 0 {
            return Err("Opus bitrate unsupported".into());
        }
        Ok(encoder)
    }

    pub fn encode(
        &mut self,
        pcm: &[i16; SAMPLES],
        out: &mut [u8; SAMPLES * 2],
    ) -> Result<usize, String> {
        // SAFETY: Exclusive live encoder, two samples per frame, output bound
        // matches the fixed packet capacity, and neither pointer is retained.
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

impl Drop for Encoder {
    fn drop(&mut self) {
        // SAFETY: Sole owner, encoder freed before the library unloads.
        unsafe { (self.destroy)(self.state.as_ptr()) }
    }
}
