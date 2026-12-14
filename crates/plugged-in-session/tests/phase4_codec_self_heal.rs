//! A07 deterministic codec faults. These probes exercise the recovery boundary,
//! not hardware decode or physical display presentation.
use std::time::{Duration, Instant};

use plugged_in_media::decoder::{CodecHealBudget, RecoveringDecoder, screen_capture_stop};
use plugged_in_media::{
    ColorMatrix, DecodedOutput, EncodedFrame, FrameBacking, MediaError, Nv12Buffer, PixelFormat,
    VideoDecoder, VideoFrame,
};

fn idr(id: u32) -> EncodedFrame {
    EncodedFrame::from_annex_b(
        &[
            0, 0, 1, 0x40, 1, 0, 0, 1, 0x42, 1, 0, 0, 1, 0x44, 1, 0, 0, 1, 0x26, 1, 7,
        ],
        id,
        42,
        43,
        1280,
        720,
    )
    .expect("parse fresh HEVC headers")
}

#[test]
fn sliding_window_expires_each_attempt_independently() {
    let mut budget = CodecHealBudget::default();
    let start = Instant::now();
    let cause = screen_capture_stop(Some(-3805), true);
    let at = |s| start + Duration::from_secs(s);
    budget.reserve(start, &cause).expect("first");
    budget.reserve(at(4), &cause).expect("second");
    let error = budget.reserve(at(9), &cause).expect_err("third");
    assert!(error.contains("2 in 10s") && error.contains("-3805"));
    assert_eq!(budget.generation(), 2);
    budget.reserve(at(10), &cause).expect("first expires");
    assert!(budget.reserve(at(13), &cause).is_err());
    budget.reserve(at(14), &cause).expect("second expires");
}

#[test]
fn picker_stop_denial_and_tcc_loss_never_call_constructor() {
    for (code, granted) in [
        (Some(-3817), true),
        (Some(-3821), true),
        (Some(-3801), true),
        (Some(-3811), false),
        (None, true),
    ] {
        let cause = screen_capture_stop(code, granted);
        let mut budget = CodecHealBudget::default();
        let err = budget
            .recreate::<()>(&cause, || panic!("capture restarted"))
            .expect_err("terminal");
        assert!(err.contains("Screen"));
        assert_eq!(budget.generation(), 0);
    }
}

#[test]
fn encoder_recovery_requires_all_three_parameter_sets() {
    let mut budget = CodecHealBudget::default();
    let dropped = MediaError::FrameDropped("pressure".into());
    assert!(!budget.should_recreate(&dropped));
    let dead = MediaError::Unavailable("invalidated encoder".into());
    assert!(budget.should_recreate_encoder(&dead));
    let fresh = budget.recreate(&dead, || Ok(idr(9))).expect("replacement");
    assert_eq!(budget.generation(), 1);
    assert!(budget.needs_keyframe());
    let mut stale = idr(8);
    stale.param_sets.as_mut().expect("headers").pps.clear();
    assert!(!budget.accepts(&stale));
    assert!(budget.accepts(&fresh));
    budget.accepted();
    assert!(!budget.needs_keyframe());
    assert!(!budget.should_recreate(&dropped));
}

struct BrokenReader;
impl VideoDecoder for BrokenReader {
    fn backend_name(&self) -> &'static str {
        "fault"
    }
    fn submit(&mut self, _: &EncodedFrame, _: u64) -> Result<(), MediaError> {
        Err(MediaError::InvalidBitstream("bad references".into()))
    }
    fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>> {
        Some(Err(MediaError::Unavailable("reader disconnected".into())))
    }
}

// A deterministic stand-in for the hardware codec. The last payload byte
// encodes a luma challenge independent of the frame ID and timestamps.
#[derive(Default)]
struct ProbeDecoder(Option<DecodedOutput>);

impl VideoDecoder for ProbeDecoder {
    fn backend_name(&self) -> &'static str {
        "probe"
    }

    fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError> {
        let matrix = ColorMatrix::Bt709Full;
        let mut pixels = Nv12Buffer::new(frame.width, frame.height, matrix);
        pixels.y_plane[0] = *frame.hvcc_payload.last().expect("challenge");
        self.0 = Some(DecodedOutput::Frame {
            frame: VideoFrame {
                frame_id: frame.frame_id,
                width: frame.width,
                height: frame.height,
                pixel_format: PixelFormat::Nv12,
                matrix,
                is_keyframe: frame.is_keyframe,
                capture_ts_us: frame.capture_ts_us,
                decode_done_us: reasm_done_us + 1,
                backing: FrameBacking::CpuNv12(pixels),
            },
            reasm_done_us,
        });
        Ok(())
    }

    fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>> {
        self.0.take().map(Ok)
    }
}

#[test]
fn closed_reader_replaced_once_and_dependent_frames_fenced() {
    let mut dec =
        RecoveringDecoder::new(
            Box::new(BrokenReader),
            || Ok(Box::<ProbeDecoder>::default()),
        );
    assert!(matches!(dec.poll(), Some(Err(MediaError::Unavailable(_)))));
    assert_eq!(dec.generation(), 1);
    assert!(dec.poll().is_none());
    let mut stale = idr(12);
    stale.is_keyframe = false;
    assert!(matches!(
        dec.submit(&stale, 100),
        Err(MediaError::AwaitingKeyframe)
    ));
    stale.is_keyframe = true;
    stale.param_sets = None;
    assert!(matches!(
        dec.submit(&stale, 101),
        Err(MediaError::AwaitingKeyframe)
    ));
    let mut fresh = idr(13);
    *fresh.hvcc_payload.last_mut().expect("fresh challenge") = 193;
    dec.submit(&fresh, 102).expect("fresh frame submitted");
    let Some(Ok(DecodedOutput::Frame {
        frame,
        reasm_done_us,
    })) = dec.poll()
    else {
        panic!("no fresh decoded output");
    };
    assert_eq!((frame.frame_id, reasm_done_us), (13, 102));
    assert_eq!(
        frame
            .with_nv12_planes(|planes| planes.y_plane[0])
            .expect("probe"),
        193
    );
    assert!(dec.terminal_error().is_none());
}

#[test]
fn repeated_submit_failure_heals_then_repeated_disconnect_is_terminal() {
    let mut dec = RecoveringDecoder::new(Box::new(BrokenReader), || Ok(Box::new(BrokenReader)));
    assert!(dec.submit(&idr(1), 10).is_err());
    assert_eq!(dec.generation(), 0);
    assert!(dec.submit(&idr(2), 11).is_err());
    assert_eq!(dec.generation(), 1);
    assert!(matches!(dec.poll(), Some(Err(_))));
    assert_eq!(dec.generation(), 2);
    assert!(matches!(dec.poll(), Some(Err(_))));
    let error = dec.terminal_error().expect("terminal");
    assert!(error.contains("2 in 10s") && error.contains("reader disconnected"));
    assert!(dec.poll().is_none());
    assert!(dec.submit(&idr(3), 12).is_err());
    assert_eq!(dec.generation(), 2);
}

#[test]
fn failed_constructors_spend_slots_and_preserve_the_cause() {
    let mut dec = RecoveringDecoder::new(Box::new(BrokenReader), || {
        Err(MediaError::Unavailable("GPU offline".into()))
    });
    assert!(matches!(dec.poll(), Some(Err(_))));
    assert!(
        dec.terminal_error()
            .is_some_and(|e| e.contains("GPU offline"))
    );
    assert_eq!(dec.generation(), 2);
}

#[test]
fn rate_control_drops_never_spend_encoder_rebuilds() {
    let mut heal = CodecHealBudget::default();
    let mut rebuilds = 0;
    let encode = || -> Result<EncodedFrame, MediaError> {
        Err(MediaError::FrameDropped("VT rate control".into()))
    };
    for _ in 0..100 {
        let cause = encode().expect_err("rate control");
        if heal.should_recreate_encoder(&cause) {
            heal.recreate(&cause, || {
                rebuilds += 1;
                Ok(())
            })
            .expect("rebuild");
        }
    }
    assert_eq!((heal.generation(), rebuilds), (0, 0));
}

#[test]
fn three_fence_timeouts_leave_decoder_live() {
    struct Stalled;
    impl VideoDecoder for Stalled {
        fn backend_name(&self) -> &'static str {
            "stalled"
        }
        fn submit(&mut self, _: &EncodedFrame, _: u64) -> Result<(), MediaError> {
            Ok(())
        }
        fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>> {
            Some(Err(MediaError::FrameDropped(
                "DMA-BUF fence timed out after 25ms".into(),
            )))
        }
    }
    let mut decoder = RecoveringDecoder::new(Box::new(Stalled), || panic!("unexpected rebuild"));
    for id in 1..=3 {
        let mut frame = idr(id);
        frame.is_keyframe = id == 1;
        decoder.submit(&frame, 0).expect("still accepts deltas");
        assert!(matches!(
            decoder.poll(),
            Some(Err(MediaError::FrameDropped(_)))
        ));
    }
    assert_eq!(decoder.generation(), 0);
    assert!(decoder.terminal_error().is_none());
}

#[test]
fn recovering_factory_is_available_from_media_root() {
    use plugged_in_media::{DecoderFactory, NullDecoderFactory, RecoveringDecoderFactory};
    let factory = RecoveringDecoderFactory(std::sync::Arc::new(NullDecoderFactory));
    let decoder = factory
        .create(320, 240, PixelFormat::Nv12, ColorMatrix::Bt709Full, None)
        .expect("factory");
    assert!(decoder.terminal_error().is_none());
}
