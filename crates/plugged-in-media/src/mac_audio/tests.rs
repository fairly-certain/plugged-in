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
