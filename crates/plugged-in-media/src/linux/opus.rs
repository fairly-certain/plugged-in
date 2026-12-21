//! Runtime system Opus encoder and decoder. Video-only sessions never load libopus.
use crate::audio::{FRAMES, MIC_FRAMES, MIC_PCM_BYTES, MIC_SAMPLES, SAMPLES};
use libloading::Library;
use std::ffi::c_void;
use std::ptr::{self, NonNull};

type Create = unsafe extern "C" fn(i32, i32, i32, *mut i32) -> *mut c_void;
type DecoderCreate = unsafe extern "C" fn(i32, i32, *mut i32) -> *mut c_void;
type Destroy = unsafe extern "C" fn(*mut c_void);
type Control = unsafe extern "C" fn(*mut c_void, i32, ...) -> i32;
type Encode = unsafe extern "C" fn(*mut c_void, *const i16, i32, *mut u8, i32) -> i32;
type Decode = unsafe extern "C" fn(*mut c_void, *const u8, i32, *mut i16, i32, i32) -> i32;

const OPUS_RESET_STATE: i32 = 4028;

/// Single-worker 48 kHz stereo encoder for five-millisecond blocks.
pub struct Encoder {
    state: NonNull<c_void>,
    encode: Encode,
    destroy: Destroy,
    _lib: Library,
}

impl Encoder {
    fn open(channels: i32, bitrate: i32) -> Result<Self, String> {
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
        let state = unsafe {
            create(
                48_000,
                channels,
                OPUS_APPLICATION_RESTRICTED_LOWDELAY,
                &mut err,
            )
        };
        let encoder = Self {
            state: NonNull::new(state).ok_or_else(|| format!("Opus encoder error {err}"))?,
            encode,
            destroy,
            _lib: lib,
        };
        // SAFETY: Live exclusive encoder and i32 bitrate required by this request.
        if unsafe { control(state, OPUS_SET_BITRATE_REQUEST, bitrate) } != 0 {
            return Err("Opus bitrate unsupported".into());
        }
        Ok(encoder)
    }

    pub fn stereo() -> Result<Self, String> {
        Self::open(2, 128_000_i32)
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

/// Single-worker 48 kHz stereo decoder for five-millisecond blocks.
pub struct Decoder {
    state: NonNull<c_void>,
    decode: Decode,
    ctl: Control,
    destroy: Destroy,
    _lib: Library,
}

impl Decoder {
    fn open(channels: i32) -> Result<Self, String> {
        let error = |e: libloading::Error| e.to_string();
        // SAFETY: Load the system Opus ABI. Pointers use the signatures in opus.h.
        // The decoder owns the library through destruction of its state.
        let (lib, create, decode, ctl, destroy) = unsafe {
            let lib = Library::new("libopus.so.0").map_err(error)?;
            let create = *lib
                .get::<DecoderCreate>(b"opus_decoder_create")
                .map_err(error)?;
            let decode = *lib.get::<Decode>(b"opus_decode").map_err(error)?;
            let ctl = *lib.get::<Control>(b"opus_decoder_ctl").map_err(error)?;
            let destroy = *lib.get::<Destroy>(b"opus_decoder_destroy").map_err(error)?;
            (lib, create, decode, ctl, destroy)
        };
        let mut err = 0;
        // SAFETY: Supported 48 kHz configuration and valid error output pointer.
        let state = unsafe { create(48_000, channels, &mut err) };
        Ok(Self {
            state: NonNull::new(state).ok_or_else(|| format!("Opus decoder error {err}"))?,
            decode,
            ctl,
            destroy,
            _lib: lib,
        })
    }

    pub fn stereo() -> Result<Self, String> {
        Self::open(2)
    }

    pub fn reset(&mut self) {
        // SAFETY: Exclusive live decoder. OPUS_RESET_STATE takes no extra argument.
        unsafe {
            (self.ctl)(self.state.as_ptr(), OPUS_RESET_STATE);
        }
    }

    pub fn decode(&mut self, packet: &[u8], out: &mut [i16; SAMPLES]) -> Result<(), String> {
        if packet.is_empty() || packet.len() > SAMPLES * 2 {
            out.fill(0);
            return Err(format!("Opus packet length invalid: {}", packet.len()));
        }
        // SAFETY: Decoder owns two channels. Both slices remain valid for this call,
        // with capacity for FRAMES samples per channel.
        let n = unsafe {
            (self.decode)(
                self.state.as_ptr(),
                packet.as_ptr(),
                packet.len() as i32,
                out.as_mut_ptr(),
                FRAMES as i32,
                0,
            )
        };
        if n != FRAMES as i32 {
            out.fill(0);
            self.reset();
            return Err(format!("Opus decode returned {n}, expected {FRAMES}"));
        }
        Ok(())
    }

    pub fn conceal(&mut self, out: &mut [i16; SAMPLES]) -> Result<(), String> {
        // SAFETY: Decoder owns two channels. Null/zero requests packet-loss concealment
        // for exactly FRAMES samples per channel into `out`.
        let n = unsafe {
            (self.decode)(
                self.state.as_ptr(),
                ptr::null(),
                0,
                out.as_mut_ptr(),
                FRAMES as i32,
                0,
            )
        };
        if n != FRAMES as i32 {
            out.fill(0);
            self.reset();
            return Err(format!("Opus conceal returned {n}, expected {FRAMES}"));
        }
        Ok(())
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        // SAFETY: Sole owner, decoder freed before the library unloads.
        unsafe { (self.destroy)(self.state.as_ptr()) }
    }
}

/// Single-worker 48 kHz mono Opus encoder for five-millisecond microphone blocks (32 kbps).
pub struct MonoOpusEncoder(Encoder);

impl MonoOpusEncoder {
    pub fn new() -> Result<Self, String> {
        Encoder::open(1, 32_000_i32).map(Self)
    }

    pub fn encode(
        &mut self,
        pcm: &[i16; MIC_SAMPLES],
        out: &mut [u8; MIC_PCM_BYTES],
    ) -> Result<usize, String> {
        // SAFETY: Exclusive live mono encoder, one sample per frame, output bound matches
        // the fixed packet capacity, and neither pointer is retained.
        let n = unsafe {
            (self.0.encode)(
                self.0.state.as_ptr(),
                pcm.as_ptr(),
                MIC_FRAMES as i32,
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

/// Single-worker 48 kHz mono Opus decoder for five-millisecond microphone blocks with PLC.
pub struct MonoOpusDecoder(Decoder);

impl MonoOpusDecoder {
    pub fn new() -> Result<Self, String> {
        Decoder::open(1).map(Self)
    }

    pub fn reset(&mut self) {
        self.0.reset();
    }

    pub fn decode(&mut self, packet: &[u8], out: &mut [i16; MIC_SAMPLES]) -> Result<(), String> {
        if packet.is_empty() || packet.len() > MIC_PCM_BYTES {
            out.fill(0);
            return Err(format!("Opus mono packet length invalid: {}", packet.len()));
        }
        // SAFETY: Decoder owns one channel. Both slices remain valid for this call,
        // with capacity for MIC_FRAMES samples.
        let n = unsafe {
            (self.0.decode)(
                self.0.state.as_ptr(),
                packet.as_ptr(),
                packet.len() as i32,
                out.as_mut_ptr(),
                MIC_FRAMES as i32,
                0,
            )
        };
        if n != MIC_FRAMES as i32 {
            out.fill(0);
            self.reset();
            return Err(format!(
                "Opus mono decode returned {n}, expected {MIC_FRAMES}"
            ));
        }
        Ok(())
    }

    pub fn conceal(&mut self, out: &mut [i16; MIC_SAMPLES]) -> Result<(), String> {
        // SAFETY: Decoder owns one channel. Null/zero requests packet-loss concealment
        // for exactly MIC_FRAMES samples into `out`.
        let n = unsafe {
            (self.0.decode)(
                self.0.state.as_ptr(),
                ptr::null(),
                0,
                out.as_mut_ptr(),
                MIC_FRAMES as i32,
                0,
            )
        };
        if n != MIC_FRAMES as i32 {
            out.fill(0);
            self.reset();
            return Err(format!(
                "Opus mono conceal returned {n}, expected {MIC_FRAMES}"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoder_decoder_roundtrip_conceal_and_reject_invalid_packets() {
        let Ok(mut encoder) = Encoder::stereo() else {
            // Optional system dependency in minimal build environments.
            return;
        };
        let mut decoder = Decoder::stereo().expect("libopus decoder when encoder loaded");

        let mut input = [0i16; SAMPLES];
        for i in 0..FRAMES {
            let t = i as f32 / 48_000.0;
            let sample = ((t * 440.0 * std::f32::consts::TAU).sin() * 12_000.0) as i16;
            input[i * 2] = sample;
            input[i * 2 + 1] = -sample;
        }
        let mut packet = [0u8; SAMPLES * 2];
        let len = encoder.encode(&input, &mut packet).unwrap();
        assert!(len > 0 && len <= packet.len());

        let mut decoded = [0i16; SAMPLES];
        decoder.decode(&packet[..len], &mut decoded).unwrap();

        // Feed one more packet so the decoder carries active state, then conceal one frame.
        decoder.decode(&packet[..len], &mut decoded).unwrap();
        let mut concealed = [1i16; SAMPLES];
        decoder.conceal(&mut concealed).unwrap();

        // Empty packet rejected and output zeroed.
        decoded.fill(1);
        assert!(decoder.decode(&[], &mut decoded).is_err());
        assert!(decoded.iter().all(|&v| v == 0));

        // Oversize packet rejected and output zeroed.
        decoded.fill(1);
        let oversize = [0u8; SAMPLES * 2 + 1];
        assert!(decoder.decode(&oversize, &mut decoded).is_err());
        assert!(decoded.iter().all(|&v| v == 0));

        // A 20 ms silence packet does not fit the negotiated 5 ms frame.
        decoded.fill(1);
        assert!(decoder.decode(&[0xf8, 0xff, 0xfe], &mut decoded).is_err());
        assert!(decoded.iter().all(|&v| v == 0));

        // Concealment on a freshly reset decoder succeeds and yields silence.
        let mut fresh = Decoder::stereo().unwrap();
        concealed.fill(1);
        fresh.conceal(&mut concealed).unwrap();
        assert!(concealed.iter().all(|&v| v == 0));
    }

    #[test]
    fn mono_encoder_decoder_roundtrip_plc_and_rejects_invalid_packets() {
        let Ok(mut encoder) = MonoOpusEncoder::new() else {
            return;
        };
        let mut decoder = MonoOpusDecoder::new().expect("libopus mono decoder when encoder loaded");

        let mut input = [0i16; MIC_SAMPLES];
        for (i, slot) in input.iter_mut().enumerate() {
            let t = i as f32 / 48_000.0;
            *slot = ((t * 440.0 * std::f32::consts::TAU).sin() * 12_000.0) as i16;
        }
        let mut packet = [0u8; MIC_PCM_BYTES];
        let len = encoder.encode(&input, &mut packet).unwrap();
        assert!(len > 0 && len <= packet.len());

        let mut decoded = [0i16; MIC_SAMPLES];
        decoder.decode(&packet[..len], &mut decoded).unwrap();
        decoder.decode(&packet[..len], &mut decoded).unwrap();

        let mut concealed = [1i16; MIC_SAMPLES];
        decoder.conceal(&mut concealed).unwrap();

        decoded.fill(1);
        assert!(decoder.decode(&[], &mut decoded).is_err());
        assert!(decoded.iter().all(|&v| v == 0));

        decoded.fill(1);
        let oversize = [0u8; MIC_PCM_BYTES + 1];
        assert!(decoder.decode(&oversize, &mut decoded).is_err());
        assert!(decoded.iter().all(|&v| v == 0));

        let mut fresh = MonoOpusDecoder::new().unwrap();
        concealed.fill(1);
        fresh.conceal(&mut concealed).unwrap();
        assert!(concealed.iter().all(|&v| v == 0));
    }
}
