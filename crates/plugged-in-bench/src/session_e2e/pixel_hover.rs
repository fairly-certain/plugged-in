//! Opt-in synthetic hover. Only pixels cross from the host card to the viewer oracle.
use super::*;
use oracles::{HoverHighlightCard, ReactiveFrameStamp, UniqueStimulusStamp};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use plugged_in_platform::{InputInjector, PlatformError, UnsupportedCursorSampler};

    // One coherent snapshot of the last accepted absolute pointer. Ignore keys, release
    // events and stale motion. The synthetic seat never posts anything to the OS.
    #[derive(Clone, Default)]
    struct Pointer(Arc<AtomicU64>);

    impl InputInjector for Pointer {
        fn inject(&mut self, ev: &InputEvent) -> Result<(), PlatformError> {
            if ev.kind == InputKind::MouseAbs
                && let (Ok(id), Ok(x), Ok(y)) = (
                    u32::try_from(ev.seq),
                    u16::try_from(ev.val_a),
                    u16::try_from(ev.val_b),
                )
                && u64::from(id) > self.0.load(Ordering::Relaxed) >> 32
            {
                self.0.store(
                    (ev.seq << 32) | (u64::from(x) << 16) | u64::from(y),
                    Ordering::Release,
                );
            }
            Ok(())
        }

        fn warp_normalized(&mut self, _: f64, _: f64) -> Result<(), PlatformError> {
            Ok(())
        }
    }

    impl Pointer {
        fn render(&self, w: u32, h: u32, frame: u32) -> plugged_in_media::Nv12Buffer {
            let sample = self.0.load(Ordering::Acquire);
            let id = (sample >> 32) as u32;
            let cursor = ReactiveFrameStamp {
                cursor_x_q16: (sample >> 16) as u16,
                cursor_y_q16: sample as u16,
                last_input_seq_low16: id as u16,
            };
            let (x, y) = cursor.to_pixels(w, h);
            let zone = (0..oracles::HOVER_ZONE_COUNT).find(|&zone| {
                let (left, top, right, bottom) = oracles::hover_zone_rect_px(zone, w, h);
                (left..right).contains(&x) && (top..bottom).contains(&y)
            });
            let stamp = UniqueStimulusStamp {
                stimulus_id: if zone.is_some() { id } else { 0 },
                target_zone: zone.unwrap_or_default(),
            };
            HoverHighlightCard::new(w, h)
                .render_nv12(frame, cursor, stamp)
                .0
        }
    }

    pub(crate) async fn run_host(mut host: PinnedHostConfig) -> Result<(), String> {
        let pointer = Pointer::default();
        host.custom_injector = Some(Box::new(pointer.clone()));
        host.cursor_sampler = Some(Arc::new(UnsupportedCursorSampler));
        host.run_synthetic_benchmark(move |w, h, frame| pointer.render(w, h, frame))
            .await
    }

    #[test]
    fn pixels_follow_received_position_even_when_id_suggests_another_zone() {
        let mut pointer = Pointer::default();
        let (x, y) = oracles::hover_zone_center_norm(13);
        pointer
            .inject(&InputEvent::new(
                1,
                0,
                InputKind::MouseAbs,
                0,
                quantize_norm(x),
                quantize_norm(y),
            ))
            .unwrap();
        pointer
            .inject(&InputEvent::new(2, 0, InputKind::KeyDown, 4, 1, 0))
            .unwrap();
        let buf = pointer.render(640, 360, 9);
        let mut rgba = plugged_in_media::nv12_to_rgba_bt709(buf.planes());
        let stamp = observe(&rgba, 640, 360).unwrap();
        assert_eq!((stamp.stimulus_id, stamp.target_zone), (1, 13));
        let visual = score(&rgba, 640, 360, 9).unwrap();
        assert!(visual.barcode_ok && visual.color_bar_max_err <= 4);
        oracles::encode_unique_stimulus_strip(
            &mut rgba,
            640,
            360,
            UniqueStimulusStamp {
                target_zone: 0,
                ..stamp
            },
        )
        .unwrap();
        assert!(observe(&rgba, 640, 360).is_err());
        rgba.fill(0);
        assert!(observe(&rgba, 640, 360).is_err());
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::run_host;

#[cfg(not(target_os = "linux"))]
pub(super) async fn run_host(_: PinnedHostConfig) -> Result<(), String> {
    Err("pixel hover requires Linux".into())
}

pub(super) fn observe(rgba: &[u8], w: u32, h: u32) -> Result<UniqueStimulusStamp, String> {
    let stamp = oracles::decode_unique_stimulus_strip(rgba, w, h)
        .ok_or("missing or corrupt hover strip")?;
    let zone = oracles::locate_highlighted_zone(rgba, w, h);
    if zone != (stamp.stimulus_id != 0).then_some(stamp.target_zone) {
        return Err(format!(
            "hover stamp {stamp:?} disagrees with visible zone {zone:?}"
        ));
    }
    Ok(stamp)
}

// Rebuild the golden from the scheduled centre, independently of the received coordinates.
pub(super) fn score(rgba: &[u8], w: u32, h: u32, frame: u32) -> Result<StaticVisualScore, String> {
    let stamp = observe(rgba, w, h)?;
    let cursor = if stamp.stimulus_id == 0 {
        ReactiveFrameStamp::default()
    } else {
        let (x, y) = oracles::hover_zone_center_norm(stamp.target_zone);
        ReactiveFrameStamp::from_norm(x, y, u64::from(stamp.stimulus_id))
    };
    let reference = HoverHighlightCard::new(w, h).render_rgba(frame, cursor, stamp);
    let mut score = oracles::score_static_visual_quality(&reference, rgba, w, h, frame)?;
    // The reactive card places its bars in the last 32 rows, below the zone grid.
    let bar_width = w / plugged_in_media::COLOR_BARS.len() as u32;
    score.color_bar_max_err = plugged_in_media::COLOR_BARS
        .iter()
        .enumerate()
        .map(|(i, &(_, r, g, b))| {
            let x = i as u32 * bar_width + bar_width / 2;
            let offset = (((h - 16) * w + x) * 4) as usize;
            rgba[offset]
                .abs_diff(r)
                .max(rgba[offset + 1].abs_diff(g))
                .max(rgba[offset + 2].abs_diff(b))
        })
        .max()
        .unwrap_or_default();
    Ok(score)
}

// The viewer emits FrameViewer *after* the decode callback returns. Join by frame identity
// after shutdown, preserving the original viewer timestamps and the re-analysable trace.
#[derive(Default)]
pub(super) struct Evidence(Mutex<std::collections::BTreeMap<u32, UniqueStimulusStamp>>);

impl Evidence {
    pub(super) fn record(&self, frame_id: u32, stamp: UniqueStimulusStamp) {
        if let Ok(mut observations) = self.0.lock() {
            observations.insert(frame_id, stamp);
        }
    }

    pub(super) fn attach(&self, events: &mut [TraceEvent], sent: u64) -> Result<(), String> {
        let observations = self.0.lock().map_err(|_| "hover evidence poisoned")?;
        let mut found_meta = false;
        for ev in events {
            if ev.tags.contains_key("pixel_hover_required") {
                ev.counters.insert("pixel_hover_sent".into(), sent);
                found_meta = true;
            }
            if let TraceEventKind::FrameViewer { frame_id, .. } = ev.event
                && let Some(stamp) = observations.get(&frame_id)
            {
                ev.tags
                    .insert("observed_stimulus_id".into(), stamp.stimulus_id.to_string());
                if stamp.stimulus_id > 0 {
                    ev.tags
                        .insert("observed_zone".into(), stamp.target_zone.to_string());
                }
            }
        }
        if !found_meta {
            return Err("missing pixel hover session metadata".into());
        }
        Ok(())
    }
}

pub(super) fn write_trace(path: &Path, events: &[TraceEvent]) -> Result<(), String> {
    let mut out = std::io::BufWriter::new(fs::File::create(path).map_err(|e| e.to_string())?);
    for ev in events {
        serde_json::to_writer(&mut out, ev).map_err(|e| e.to_string())?;
        writeln!(out).map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())
}
