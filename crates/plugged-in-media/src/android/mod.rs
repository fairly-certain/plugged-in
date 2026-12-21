//! Clean-room Android hardware HEVC video decoder backed by the official Android NDK
//! `AMediaCodec` (`libmediandk.so`) and `ANativeWindow` (`libandroid.so`) C APIs.

pub mod audio_output;
pub mod avc_encode;
pub mod codec;
pub mod mic_capture;

pub use avc_encode::AndroidAvcEncoder;
pub use codec::{
    ANativeWindow, AndroidHevcDecoder, AndroidSurfaceDecoderFactory, SendNativeWindow,
    prewarm_hevc_decoder_service,
};
