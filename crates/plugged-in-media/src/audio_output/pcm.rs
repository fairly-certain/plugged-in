//! Portable Linear PCM validation and stereo `i16` conversion helpers shared by
//! macOS `ScreenCaptureKit` audio capture and cross-platform unit tests.
//!
//! No `unsafe` code and no OS framework dependencies.

/// Apple CoreAudio `kAudioFormatLinearPCM` (`'lpcm'`).
pub const FORMAT_LINEAR_PCM: u32 = u32::from_be_bytes(*b"lpcm");
/// Apple CoreAudio `kAudioFormatFlagIsFloat`.
pub const FLAG_IS_FLOAT: u32 = 1 << 0;
/// Apple CoreAudio `kAudioFormatFlagIsBigEndian`.
pub const FLAG_IS_BIG_ENDIAN: u32 = 1 << 1;
/// Apple CoreAudio `kAudioFormatFlagIsSignedInteger`.
pub const FLAG_IS_SIGNED_INTEGER: u32 = 1 << 2;
/// Apple CoreAudio `kAudioFormatFlagIsPacked`.
pub const FLAG_IS_PACKED: u32 = 1 << 3;
/// Apple CoreAudio `kAudioFormatFlagIsNonInterleaved`.
pub const FLAG_IS_NON_INTERLEAVED: u32 = 1 << 5;

/// Supported sample representations for conversion to interleaved `i16` stereo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleKind {
    F32,
    I16,
}

/// Validated 48 kHz native-endian Linear PCM format descriptor derived from an
/// `AudioStreamBasicDescription` (1 or 2 channels, float32 or signed int16,
/// interleaved or non-interleaved).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioFormatSpec {
    pub kind: SampleKind,
    pub channels: u32,
    pub interleaved: bool,
}

impl AudioFormatSpec {
    /// Validate `AudioStreamBasicDescription` fields for capture conversion to
    /// 48 kHz interleaved native-endian `i16` stereo.
    #[must_use]
    pub fn from_asbd(
        sample_rate: f64,
        format_id: u32,
        format_flags: u32,
        channels_per_frame: u32,
        bits_per_channel: u32,
        bytes_per_frame: u32,
    ) -> Option<Self> {
        if format_id != FORMAT_LINEAR_PCM {
            return None;
        }
        if !sample_rate.is_finite() || (sample_rate - 48_000.0).abs() > 1.0 {
            return None;
        }
        if (format_flags & FLAG_IS_BIG_ENDIAN) != 0 {
            return None;
        }
        if channels_per_frame != 1 && channels_per_frame != 2 {
            return None;
        }
        let interleaved = (format_flags & FLAG_IS_NON_INTERLEAVED) == 0;
        let is_float = (format_flags & FLAG_IS_FLOAT) != 0;
        let is_signed_int = (format_flags & FLAG_IS_SIGNED_INTEGER) != 0;
        let (kind, sample_bytes) = if is_float && !is_signed_int && bits_per_channel == 32 {
            (SampleKind::F32, 4u32)
        } else if is_signed_int && !is_float && bits_per_channel == 16 {
            (SampleKind::I16, 2u32)
        } else {
            return None;
        };
        let expected_bpf = if interleaved {
            sample_bytes * channels_per_frame
        } else {
            sample_bytes
        };
        if bytes_per_frame != expected_bpf {
            return None;
        }
        Some(Self {
            kind,
            channels: channels_per_frame,
            interleaved,
        })
    }
}

/// Convert a normalized `f32` audio sample to `i16`.
///
/// Non-finite values (`NaN`, `±Inf`) map to `0` so corrupted buffers never inject
/// full-scale DC spikes or clicks. Finite values clamp to `[-1.0, 1.0]` and scale
/// symmetrically by `32767.0`.
#[inline]
#[must_use]
pub fn f32_to_i16(sample: f32) -> i16 {
    if !sample.is_finite() {
        return 0;
    }
    let clamped = sample.clamp(-1.0, 1.0);
    (clamped * 32_767.0).round() as i16
}

/// Convert non-interleaved native-endian `f32` buffers (mono when `right_bytes`
/// is `None`, stereo when `Some`) into interleaved native-endian `i16` stereo bytes.
pub fn convert_f32_non_interleaved_to_i16_stereo(
    left_bytes: &[u8],
    right_bytes: Option<&[u8]>,
    out: &mut Vec<u8>,
) {
    match right_bytes {
        Some(right) => {
            let frames = (left_bytes.len() / 4).min(right.len() / 4);
            out.reserve(frames * 4);
            for (&l_chunk, &r_chunk) in left_bytes
                .as_chunks::<4>()
                .0
                .iter()
                .zip(right.as_chunks::<4>().0.iter())
                .take(frames)
            {
                let l = f32_to_i16(f32::from_ne_bytes(l_chunk));
                let r = f32_to_i16(f32::from_ne_bytes(r_chunk));
                out.extend_from_slice(&l.to_ne_bytes());
                out.extend_from_slice(&r.to_ne_bytes());
            }
        }
        None => {
            let frames = left_bytes.len() / 4;
            out.reserve(frames * 4);
            for &l_chunk in left_bytes.as_chunks::<4>().0 {
                let s = f32_to_i16(f32::from_ne_bytes(l_chunk));
                let bytes = s.to_ne_bytes();
                out.extend_from_slice(&bytes);
                out.extend_from_slice(&bytes);
            }
        }
    }
}

/// Convert interleaved native-endian `f32` samples (1 or 2 channels) into
/// interleaved native-endian `i16` stereo bytes.
pub fn convert_f32_interleaved_to_i16_stereo(bytes: &[u8], channels: u32, out: &mut Vec<u8>) {
    match channels {
        1 => {
            out.reserve((bytes.len() / 4) * 4);
            for &chunk in bytes.as_chunks::<4>().0 {
                let s = f32_to_i16(f32::from_ne_bytes(chunk));
                let encoded = s.to_ne_bytes();
                out.extend_from_slice(&encoded);
                out.extend_from_slice(&encoded);
            }
        }
        2 => {
            out.reserve((bytes.len() / 8) * 4);
            for chunk in bytes.as_chunks::<8>().0 {
                let l = f32_to_i16(f32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                let r = f32_to_i16(f32::from_ne_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]));
                out.extend_from_slice(&l.to_ne_bytes());
                out.extend_from_slice(&r.to_ne_bytes());
            }
        }
        _ => {}
    }
}

/// Convert non-interleaved native-endian `i16` buffers (mono when `right_bytes`
/// is `None`, stereo when `Some`) into interleaved native-endian `i16` stereo bytes.
pub fn convert_i16_non_interleaved_to_i16_stereo(
    left_bytes: &[u8],
    right_bytes: Option<&[u8]>,
    out: &mut Vec<u8>,
) {
    match right_bytes {
        Some(right) => {
            let frames = (left_bytes.len() / 2).min(right.len() / 2);
            out.reserve(frames * 4);
            for (l_chunk, r_chunk) in left_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .zip(right.as_chunks::<2>().0.iter())
                .take(frames)
            {
                out.extend_from_slice(l_chunk);
                out.extend_from_slice(r_chunk);
            }
        }
        None => {
            let frames = left_bytes.len() / 2;
            out.reserve(frames * 4);
            for l_chunk in left_bytes.as_chunks::<2>().0 {
                out.extend_from_slice(l_chunk);
                out.extend_from_slice(l_chunk);
            }
        }
    }
}

/// Convert interleaved native-endian `i16` samples (1 or 2 channels) into
/// interleaved native-endian `i16` stereo bytes.
pub fn convert_i16_interleaved_to_i16_stereo(bytes: &[u8], channels: u32, out: &mut Vec<u8>) {
    match channels {
        1 => {
            out.reserve((bytes.len() / 2) * 4);
            for chunk in bytes.as_chunks::<2>().0 {
                out.extend_from_slice(chunk);
                out.extend_from_slice(chunk);
            }
        }
        2 => {
            let aligned = bytes.len() - (bytes.len() % 4);
            out.extend_from_slice(&bytes[..aligned]);
        }
        _ => {}
    }
}

/// Dispatch buffer slice conversion according to a validated [`AudioFormatSpec`].
/// Returns `false` if `buffers` does not contain the required plane count.
pub fn convert_buffers_to_i16_stereo(
    spec: AudioFormatSpec,
    buffers: &[&[u8]],
    out: &mut Vec<u8>,
) -> bool {
    match (spec.kind, spec.interleaved, spec.channels) {
        (SampleKind::F32, false, 2) => {
            let [left, right] = buffers else {
                return false;
            };
            convert_f32_non_interleaved_to_i16_stereo(left, Some(right), out);
            true
        }
        (SampleKind::F32, false, 1) => {
            let [mono] = buffers else {
                return false;
            };
            convert_f32_non_interleaved_to_i16_stereo(mono, None, out);
            true
        }
        (SampleKind::F32, true, ch @ (1 | 2)) => {
            let [buf] = buffers else {
                return false;
            };
            convert_f32_interleaved_to_i16_stereo(buf, ch, out);
            true
        }
        (SampleKind::I16, false, 2) => {
            let [left, right] = buffers else {
                return false;
            };
            convert_i16_non_interleaved_to_i16_stereo(left, Some(right), out);
            true
        }
        (SampleKind::I16, false, 1) => {
            let [mono] = buffers else {
                return false;
            };
            convert_i16_non_interleaved_to_i16_stereo(mono, None, out);
            true
        }
        (SampleKind::I16, true, ch @ (1 | 2)) => {
            let [buf] = buffers else {
                return false;
            };
            convert_i16_interleaved_to_i16_stereo(buf, ch, out);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_i16s(bytes: &[u8]) -> Vec<i16> {
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| i16::from_ne_bytes(c))
            .collect()
    }

    fn encode_f32s(samples: &[f32]) -> Vec<u8> {
        samples.iter().flat_map(|s| s.to_ne_bytes()).collect()
    }

    fn encode_i16s(samples: &[i16]) -> Vec<u8> {
        samples.iter().flat_map(|s| s.to_ne_bytes()).collect()
    }

    #[test]
    fn f32_to_i16_handles_nan_inf_clamping_and_normal_range() {
        assert_eq!(f32_to_i16(0.0), 0);
        assert_eq!(f32_to_i16(-0.0), 0);
        assert_eq!(f32_to_i16(1.0), 32_767);
        assert_eq!(f32_to_i16(-1.0), -32_767);
        assert_eq!(f32_to_i16(0.5), 16_384);
        assert_eq!(f32_to_i16(-0.5), -16_384);
        assert_eq!(f32_to_i16(2.5), 32_767);
        assert_eq!(f32_to_i16(-1.5), -32_767);
        assert_eq!(f32_to_i16(f32::NAN), 0);
        assert_eq!(f32_to_i16(f32::INFINITY), 0);
        assert_eq!(f32_to_i16(f32::NEG_INFINITY), 0);
    }

    #[test]
    fn from_asbd_accepts_supported_48khz_lpcm_and_rejects_invalid_formats() {
        let f32_ni = FLAG_IS_FLOAT | FLAG_IS_PACKED | FLAG_IS_NON_INTERLEAVED;
        let f32_i = FLAG_IS_FLOAT | FLAG_IS_PACKED;
        let i16_i = FLAG_IS_SIGNED_INTEGER | FLAG_IS_PACKED;
        let i16_ni = FLAG_IS_SIGNED_INTEGER | FLAG_IS_PACKED | FLAG_IS_NON_INTERLEAVED;

        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, f32_ni, 2, 32, 4),
            Some(AudioFormatSpec {
                kind: SampleKind::F32,
                channels: 2,
                interleaved: false,
            })
        );
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, f32_ni, 1, 32, 4),
            Some(AudioFormatSpec {
                kind: SampleKind::F32,
                channels: 1,
                interleaved: false,
            })
        );
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, f32_i, 2, 32, 8),
            Some(AudioFormatSpec {
                kind: SampleKind::F32,
                channels: 2,
                interleaved: true,
            })
        );
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, i16_i, 2, 16, 4),
            Some(AudioFormatSpec {
                kind: SampleKind::I16,
                channels: 2,
                interleaved: true,
            })
        );
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, i16_ni, 2, 16, 2),
            Some(AudioFormatSpec {
                kind: SampleKind::I16,
                channels: 2,
                interleaved: false,
            })
        );

        // Wrong format ID.
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, u32::from_be_bytes(*b"aac "), f32_ni, 2, 32, 4),
            None
        );
        // Wrong sample rate.
        assert_eq!(
            AudioFormatSpec::from_asbd(44_100.0, FORMAT_LINEAR_PCM, f32_ni, 2, 32, 4),
            None
        );
        assert_eq!(
            AudioFormatSpec::from_asbd(f64::NAN, FORMAT_LINEAR_PCM, f32_ni, 2, 32, 4),
            None
        );
        // Big-endian rejected.
        assert_eq!(
            AudioFormatSpec::from_asbd(
                48_000.0,
                FORMAT_LINEAR_PCM,
                f32_ni | FLAG_IS_BIG_ENDIAN,
                2,
                32,
                4
            ),
            None
        );
        // Unsupported channel counts.
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, f32_ni, 0, 32, 4),
            None
        );
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, f32_ni, 6, 32, 4),
            None
        );
        // Bit depth / bytes-per-frame mismatches.
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, f32_ni, 2, 16, 4),
            None
        );
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, f32_i, 2, 32, 4),
            None
        );
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, i16_ni, 2, 16, 4),
            None
        );
        assert_eq!(
            AudioFormatSpec::from_asbd(
                48_000.0,
                FORMAT_LINEAR_PCM,
                FLAG_IS_FLOAT | FLAG_IS_SIGNED_INTEGER,
                2,
                32,
                8
            ),
            None
        );
        // Unsigned int rejected.
        assert_eq!(
            AudioFormatSpec::from_asbd(48_000.0, FORMAT_LINEAR_PCM, FLAG_IS_PACKED, 2, 16, 4),
            None
        );
    }

    #[test]
    fn convert_f32_non_interleaved_stereo_mono_and_mismatched_lengths() {
        let left = encode_f32s(&[1.0, -0.5, f32::NAN, 0.25]);
        let right = encode_f32s(&[-1.0, 0.5, f32::INFINITY]);
        let mut out = Vec::new();
        convert_f32_non_interleaved_to_i16_stereo(&left, Some(&right), &mut out);
        // Truncated to shorter right buffer (3 frames).
        assert_eq!(
            decode_i16s(&out),
            vec![32_767, -32_767, -16_384, 16_384, 0, 0]
        );

        // Mono duplicates left channel to both L and R and ignores trailing partial bytes.
        let mut mono = encode_f32s(&[0.5, -1.0]);
        mono.extend_from_slice(&[0xAA, 0xBB]);
        out.clear();
        convert_f32_non_interleaved_to_i16_stereo(&mono, None, &mut out);
        assert_eq!(decode_i16s(&out), vec![16_384, 16_384, -32_767, -32_767]);
    }

    #[test]
    fn convert_f32_interleaved_stereo_and_mono() {
        let mut stereo = encode_f32s(&[1.0, -1.0, 2.0, -2.0]);
        stereo.extend_from_slice(&[1, 2, 3, 4]); // trailing partial frame ignored
        let mut out = Vec::new();
        convert_f32_interleaved_to_i16_stereo(&stereo, 2, &mut out);
        assert_eq!(decode_i16s(&out), vec![32_767, -32_767, 32_767, -32_767]);

        let mono = encode_f32s(&[0.25, -0.25]);
        out.clear();
        convert_f32_interleaved_to_i16_stereo(&mono, 1, &mut out);
        assert_eq!(decode_i16s(&out), vec![8_192, 8_192, -8_192, -8_192]);
    }

    #[test]
    fn convert_i16_non_interleaved_and_interleaved_stereo_and_mono() {
        let left = encode_i16s(&[100, -200, 300]);
        let right = encode_i16s(&[-100, 200]);
        let mut out = Vec::new();
        convert_i16_non_interleaved_to_i16_stereo(&left, Some(&right), &mut out);
        assert_eq!(decode_i16s(&out), vec![100, -100, -200, 200]);

        let mut mono = encode_i16s(&[500, -600]);
        mono.push(0xFF); // trailing byte ignored
        out.clear();
        convert_i16_non_interleaved_to_i16_stereo(&mono, None, &mut out);
        assert_eq!(decode_i16s(&out), vec![500, 500, -600, -600]);

        let mut interleaved = encode_i16s(&[10, 20, 30, 40]);
        interleaved.extend_from_slice(&[0x11, 0x22]); // partial frame ignored
        out.clear();
        convert_i16_interleaved_to_i16_stereo(&interleaved, 2, &mut out);
        assert_eq!(decode_i16s(&out), vec![10, 20, 30, 40]);

        let mono_i = encode_i16s(&[42, -42]);
        out.clear();
        convert_i16_interleaved_to_i16_stereo(&mono_i, 1, &mut out);
        assert_eq!(decode_i16s(&out), vec![42, 42, -42, -42]);
    }

    #[test]
    fn convert_buffers_dispatch_checks_buffer_count() {
        let f32_ni_stereo = AudioFormatSpec {
            kind: SampleKind::F32,
            channels: 2,
            interleaved: false,
        };
        let f32_ni_mono = AudioFormatSpec {
            kind: SampleKind::F32,
            channels: 1,
            interleaved: false,
        };
        let f32_i_stereo = AudioFormatSpec {
            kind: SampleKind::F32,
            channels: 2,
            interleaved: true,
        };
        let i16_ni_stereo = AudioFormatSpec {
            kind: SampleKind::I16,
            channels: 2,
            interleaved: false,
        };
        let i16_i_mono = AudioFormatSpec {
            kind: SampleKind::I16,
            channels: 1,
            interleaved: true,
        };

        let mut out = Vec::new();
        let l = encode_f32s(&[1.0]);
        let r = encode_f32s(&[-1.0]);
        assert!(!convert_buffers_to_i16_stereo(
            f32_ni_stereo,
            &[&l],
            &mut out
        ));
        assert!(convert_buffers_to_i16_stereo(
            f32_ni_stereo,
            &[&l, &r],
            &mut out
        ));
        assert_eq!(decode_i16s(&out), vec![32_767, -32_767]);

        out.clear();
        assert!(convert_buffers_to_i16_stereo(f32_ni_mono, &[&l], &mut out));
        assert_eq!(decode_i16s(&out), vec![32_767, 32_767]);

        out.clear();
        let inter = encode_f32s(&[0.5, -0.5]);
        assert!(!convert_buffers_to_i16_stereo(
            f32_i_stereo,
            &[&l, &r],
            &mut out
        ));
        assert!(convert_buffers_to_i16_stereo(
            f32_i_stereo,
            &[&inter],
            &mut out
        ));
        assert_eq!(decode_i16s(&out), vec![16_384, -16_384]);

        out.clear();
        let li = encode_i16s(&[12]);
        let ri = encode_i16s(&[-34]);
        assert!(convert_buffers_to_i16_stereo(
            i16_ni_stereo,
            &[&li, &ri],
            &mut out
        ));
        assert_eq!(decode_i16s(&out), vec![12, -34]);

        out.clear();
        assert!(convert_buffers_to_i16_stereo(i16_i_mono, &[&li], &mut out));
        assert_eq!(decode_i16s(&out), vec![12, 12]);
    }
}
