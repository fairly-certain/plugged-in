use super::*;

#[test]
fn device_pulls_cross_packets_reprime_after_silence_and_preserve_stereo() {
    let ring = Ring::new();
    let a: [i16; SAMPLES] = std::array::from_fn(|i| if i % 2 == 0 { -300 } else { 200 });
    let mut out = [9; 256];
    assert!(ring.push(&a));
    ring.pull(&mut out);
    assert_eq!(out, [0; 256]);
    assert!(ring.push(&[7; SAMPLES]));
    assert!(ring.push(&[7; SAMPLES]));
    assert!(ring.push(&[7; SAMPLES]));
    ring.pull(&mut out);
    assert_eq!(out, a[..256]);
    ring.pull(&mut out);
    assert_eq!(out[..224], a[256..]);
    assert_eq!(out[224..], [7; 32]);
    let mut end = [9; 1472];
    ring.pull(&mut end);
    assert_eq!(end[..1312], [7; 1312]);
    assert!(end[1312..1408].windows(2).all(|s| s[0] >= s[1]));
    assert_eq!(end[1406..1408], [0; 2]);
    assert_eq!(end[1408..], [0; 64]);
    assert!(ring.push(&a));
    assert!(ring.push(&a));
    assert!(ring.push(&a));
    ring.pull(&mut out);
    assert_eq!(out, [0; 256]);
    assert!(ring.push(&a));
    ring.pull(&mut out);
    assert_eq!(out[..2], [0, 0]);
    assert_eq!(out[48..50], [-150, 100]);
    assert_eq!(out[96..], a[96..256]);
}

#[test]
fn empty_callback_and_one_frame_tail_recover_without_a_click() {
    let ring = Ring::new();
    for _ in 0..4 {
        assert!(ring.push(&[900; SAMPLES]));
    }
    ring.pull(&mut [0; 1918]);
    let mut out = [3; 256];
    ring.pull(&mut out);
    assert_eq!(out, [0; 256]);
    for _ in 0..4 {
        assert!(ring.push(&[900; SAMPLES]));
    }
    ring.pull(&mut out);
    assert_eq!(out[..2], [0; 2]);
    assert_eq!(out[96..], [900; 160]);
    ring.pull(&mut out);
    assert_eq!(out, [900; 256]);
}

#[test]
fn variable_blocks_wrap_without_tearing_stereo() {
    let ring = Ring::new();
    for _ in 0..10 {
        for _ in 0..2 {
            assert!(ring.push(&[1; SAMPLES - 2]));
            assert!(ring.push(&[2; SAMPLES + 2]));
        }
        for _ in 0..2 {
            let mut out = [0; SAMPLES * 2];
            ring.pull(&mut out);
            assert_eq!(out[..SAMPLES - 2], [1; SAMPLES - 2]);
            assert_eq!(out[SAMPLES - 2..], [2; SAMPLES + 2]);
        }
    }
}

#[test]
fn full_ring_never_overwrites_or_replays_on_wrap() {
    let ring = Ring::new();
    for _ in 0..10 {
        for i in 0..CAPACITY / FRAMES {
            assert!(ring.push(&[i as i16; SAMPLES]));
        }
        assert!(!ring.push(&[-1; SAMPLES]));
        for i in 0..CAPACITY / FRAMES {
            let mut out = [0; SAMPLES];
            ring.pull(&mut out);
            assert_eq!(out, [i as i16; SAMPLES]);
        }
    }
}

#[test]
fn short_full_queue_recovers_but_repeated_stalls_fail_closed() {
    let mut p = OutputProgress::default();
    assert!(!p.restart(false, 0).unwrap());
    assert!(!p.restart(false, 99_999).unwrap());
    assert!(!p.restart(true, 100_000).unwrap());
    assert!(!p.restart(false, 105_000).unwrap());
    assert!(p.restart(false, 205_000).unwrap());
    assert!(!p.restart(true, 210_000).unwrap());
    assert!(!p.restart(false, 300_000).unwrap());
    assert!(p.restart(false, 400_000).is_err());
}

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
