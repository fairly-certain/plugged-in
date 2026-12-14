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

#[cfg(target_os = "macos")]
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

#[test]
fn intentional_mute_and_shutdown_silence_ring_without_counting_underruns() {
    let silenced = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(DeviceClockMetrics::new());
    let ring = Ring::with_controls(Arc::clone(&silenced), Arc::clone(&metrics));
    let tone = [600i16; SAMPLES];
    let mut out = [9i16; 256];

    // Initial priming wait is not an underrun.
    assert!(ring.push(&tone));
    ring.pull_at(&mut out, 1_000);
    assert_eq!(out, [0; 256]);
    assert_eq!(metrics.snapshot().priming_pulls, 1);
    assert_eq!(metrics.snapshot().underruns, 0);

    // Prime to 20 ms (4 blocks = 960 frames) and pull cleanly.
    for _ in 0..3 {
        assert!(ring.push(&tone));
    }
    ring.pull_at(&mut out, 6_000);
    assert_eq!(out, [600; 256]);
    assert_eq!(metrics.snapshot().consumed_frames, 128);
    assert_eq!(metrics.snapshot().underruns, 0);

    // Intentional mute immediately zeroes output even with buffered frames
    // and never increments underruns.
    silenced.store(true, Ordering::Release);
    out.fill(77);
    ring.pull_at(&mut out, 11_000);
    assert_eq!(out, [0; 256]);
    ring.pull_at(&mut out, 16_000);
    assert_eq!(out, [0; 256]);
    let snap = metrics.snapshot();
    assert_eq!(snap.silenced_pulls, 2);
    assert_eq!(snap.underruns, 0);
    assert_eq!(snap.underrun_frames, 0);
    assert_eq!(snap.consumed_frames, 128);
    assert_eq!(snap.last_pull_us, 16_000);
    assert_eq!(snap.last_underrun_us, 0);

    // Shutdown (silence_for_stop) keeps emitting silence even if external mute
    // flag is false, and never counts as an underrun.
    silenced.store(false, Ordering::Release);
    ring.silence_for_stop();
    out.fill(88);
    ring.pull_at(&mut out, 21_000);
    assert_eq!(out, [0; 256]);
    let snap = metrics.snapshot();
    assert_eq!(snap.silenced_pulls, 3);
    assert_eq!(snap.underruns, 0);
    assert_eq!(snap.underrun_frames, 0);
}

#[test]
fn device_starvation_counts_once_per_outage_and_separates_priming_and_overflow() {
    let silenced = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(DeviceClockMetrics::new());
    let ring = Ring::with_controls(silenced, Arc::clone(&metrics));
    let tone = [400i16; SAMPLES];

    // Fill ring completely and trigger one overflow write rejection.
    for _ in 0..CAPACITY / FRAMES {
        assert!(ring.push(&tone));
    }
    assert!(!ring.push(&tone));
    assert_eq!(metrics.snapshot().rejected_writes, 1);
    assert_eq!(metrics.snapshot().underruns, 0);

    // Consume all buffered frames cleanly, then hit one partial starvation pull.
    let mut full = [0i16; SAMPLES];
    for i in 0..CAPACITY / FRAMES {
        ring.pull_at(&mut full, 10_000 + i as u64 * 5_000);
    }
    assert_eq!(metrics.snapshot().underruns, 0);
    assert_eq!(
        metrics.snapshot().consumed_frames,
        ((CAPACITY / FRAMES) * FRAMES) as u64
    );

    // Next pull while primed and empty is a real device starvation.
    let mut out = [5i16; 256];
    ring.pull_at(&mut out, 60_000);
    assert_eq!(out, [0; 256]);
    let snap = metrics.snapshot();
    assert_eq!(snap.underruns, 1);
    assert_eq!(snap.underrun_frames, 128);
    assert_eq!(snap.last_underrun_us, 60_000);

    // Subsequent empty callbacks while repriming count as priming_pulls,
    // not repeated underruns for the same outage.
    ring.pull_at(&mut out, 65_000);
    ring.pull_at(&mut out, 70_000);
    let snap = metrics.snapshot();
    assert_eq!(snap.underruns, 1);
    assert_eq!(snap.priming_pulls, 2);
    assert_eq!(snap.last_pull_us, 70_000);
}
