use super::*;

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

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
#[test]
fn encoder_decoder_roundtrip() {
    if open_opus_library().is_err() {
        // Optional Homebrew libopus dependency is not installed on this Mac.
        return;
    }
    let mut encoder = OpusEncoder::stereo().expect("OpusEncoder::stereo when libopus loaded");
    let mut decoder = Opus::open().expect("Opus::open when libopus loaded");
    let mut packet = [0u8; SAMPLES * 2];
    let mut decoded = [0i16; SAMPLES];
    let mut energy = 0f64;
    for block in 0..6usize {
        let mut input = [0i16; SAMPLES];
        for i in 0..FRAMES {
            let sample_idx = block * FRAMES + i;
            let t = sample_idx as f32 / 48_000.0;
            let sample = ((t * 440.0 * std::f32::consts::TAU).sin() * 12_000.0) as i16;
            input[i * 2] = sample;
            input[i * 2 + 1] = -sample;
        }
        let len = encoder.encode(&input, &mut packet).expect("encode block");
        assert!(len > 0 && len <= packet.len());
        decoder.render(Some(&packet[..len]), &mut decoded);
        if block >= 4 {
            energy += decoded
                .iter()
                .map(|&s| f64::from(s) * f64::from(s))
                .sum::<f64>();
        }
    }
    assert!(energy > 0.0, "decoded roundtrip audio must be non-silent");
}
