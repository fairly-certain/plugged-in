//! A metadata-only consumer on a second portal connection to the same source.
//! Never duplicate the video socket: two independent clients cannot share its byte stream.
use std::os::fd::OwnedFd;
use std::sync::Arc;
#[cfg(pipewire_cursor)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use crate::HostCursorSampler;
#[cfg(pipewire_cursor)]
use plugged_in_protocol::HostCursorSample;

#[cfg(pipewire_cursor)]
#[derive(Default)]
struct Latest(Mutex<Option<HostCursorSample>>);

#[cfg(pipewire_cursor)]
impl HostCursorSampler for Latest {
    fn sample(&self, _: Option<u32>) -> Option<HostCursorSample> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub(super) struct Observer {
    pub(super) sampler: Arc<dyn HostCursorSampler>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for Observer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Observer {
    pub(super) fn failed(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    #[cfg(not(pipewire_cursor))]
    pub(super) fn start(_: OwnedFd, _: u32, _: Option<&AtomicBool>) -> Option<Self> {
        None
    }
}

#[cfg(pipewire_cursor)]
mod native {
    use super::*;
    use plugged_in_protocol::{CursorOwner, CursorShape};
    use std::ffi::c_void;
    use std::os::fd::IntoRawFd;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[derive(Default)]
    #[repr(C)]
    struct Sample {
        width: u32,
        height: u32,
        id: u32,
        x: i32,
        y: i32,
        hotspot_x: i32,
        hotspot_y: i32,
        visible: u32,
    }

    impl Sample {
        fn normalised(&self) -> HostCursorSample {
            // SPA coordinates are in the negotiated raw stream's pixel grid.
            // Portal sizes may instead be logical or the encoder may downscale.
            let visible = self.visible != 0
                && self.id != 0
                && (self.x as u32) < self.width
                && (self.y as u32) < self.height;
            // PICR currently transports glyphs, not arbitrary bitmap pixels.
            let shape = if visible {
                CursorShape::Arrow
            } else {
                CursorShape::Hidden
            };
            // Position already identifies the click point. A compositor bitmap
            // hotspot would offset the viewer's differently sized fallback glyph.
            let (hotspot_x, hotspot_y) = shape.default_hotspot_logical();
            HostCursorSample {
                visible,
                norm_x: (self.x as f32 / self.width.max(1) as f32).clamp(0.0, 1.0),
                norm_y: (self.y as f32 / self.height.max(1) as f32).clamp(0.0, 1.0),
                shape,
                shape_id: shape.as_shape_id(),
                hotspot_x,
                hotspot_y,
                backing_scale: 1.0,
                owner: CursorOwner::PicrOverlay,
            }
        }
    }

    unsafe extern "C" {
        fn pi_cursor_open(fd: i32, node: u32) -> *mut c_void;
        fn pi_cursor_read(handle: *mut c_void, sample: *mut Sample) -> i32;
        fn pi_cursor_destroy(handle: *mut c_void);
    }

    impl Observer {
        pub(in crate::linux) fn start(
            fd: OwnedFd,
            node: u32,
            cancel: Option<&AtomicBool>,
        ) -> Option<Self> {
            let latest = Arc::new(Latest::default());
            let mut observer = Self {
                sampler: latest.clone(),
                stop: Arc::new(AtomicBool::new(false)),
                worker: None,
            };
            let stop = observer.stop.clone();
            let (ready, rx) = mpsc::sync_channel(1);
            observer.worker = Some(
                std::thread::Builder::new()
                    .name("plugged-in-cursor".into())
                    .spawn(move || {
                        // SAFETY: transfer a distinct portal socket, consumed even on error.
                        let handle = unsafe { pi_cursor_open(fd.into_raw_fd(), node) };
                        if handle.is_null() {
                            return;
                        }
                        let mut first = true;
                        let mut sample = Sample::default();
                        while !stop.load(Ordering::Acquire) {
                            // SAFETY: single owning thread, live handle, matching repr(C) output.
                            match unsafe { pi_cursor_read(handle, &mut sample) } {
                                0 => continue,
                                1 => {
                                    *latest
                                        .0
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                        Some(sample.normalised());
                                    if first {
                                        first = false;
                                        if ready.send(()).is_err() {
                                            break;
                                        }
                                    }
                                }
                                _ => break,
                            }
                        }
                        // SAFETY: final use of the sole handle on its owning thread.
                        unsafe { pi_cursor_destroy(handle) };
                    })
                    .ok()?,
            );
            // Require a negotiated SPA cursor block before claiming overlay ownership.
            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline && !cancel.is_some_and(|s| s.load(Ordering::Acquire)) {
                match rx.recv_timeout(Duration::from_millis(20)) {
                    Ok(()) => return Some(observer),
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            None
        }
    }

    #[test]
    fn cursor_bitmap_changes_and_truncated_updates() {
        unsafe extern "C" {
            fn pi_cursor_update(sample: *mut Sample, bytes: *const u32, len: u32) -> i32;
        }

        // Native SPA cursor header, bitmap header and a single pixel.
        let mut sample = Sample::default();
        let mut update = |words: &[u32]| {
            // SAFETY: both buffers are live and len is the input's exact byte length.
            let changed =
                unsafe { pi_cursor_update(&mut sample, words.as_ptr(), size_of_val(words) as u32) };
            (changed, sample.visible, sample.x, sample.hotspot_x)
        };
        let mut bitmap = [1, 0, 10, 5, 3, 2, 28, 8, 1, 1, 4, 20, 0];
        assert_eq!(update(&bitmap), (1, 1, 10, 3));
        assert_eq!(update(&[1, 0, 12, 6, 0, 0, 0]), (1, 1, 12, 3));
        assert_eq!(update(&[0; 7]), (0, 1, 12, 3));
        assert_eq!(update(&bitmap[..8]), (0, 1, 12, 3));
        bitmap[11] = u32::MAX;
        assert_eq!(update(&bitmap), (0, 1, 12, 3));
        bitmap[11] = 0;
        assert_eq!(update(&bitmap), (1, 0, 10, 3));
        assert_eq!(update(&[1, 0, 20, 6, 0, 0, 0]), (1, 0, 20, 3));
        bitmap[4] = 6;
        bitmap[11] = 20;
        assert_eq!(update(&bitmap), (1, 1, 10, 6));
    }

    #[test]
    fn cursor_uses_stream_pixels_and_hides_off_screen() {
        let mut sample = Sample {
            width: 3840,
            height: 2160,
            id: 1,
            visible: 1,
            x: 960,
            y: 1080,
            hotspot_x: 3,
            hotspot_y: 4,
        };
        let cursor = sample.normalised();
        assert_eq!((cursor.norm_x, cursor.norm_y), (0.25, 0.5));
        assert_eq!((cursor.hotspot_x, cursor.hotspot_y), (0.0, 0.0));
        assert!(cursor.visible);
        for (x, y) in [(-1, 0), (0, -1), (3840, 0), (0, 2160)] {
            sample.x = x;
            sample.y = y;
            assert!(!sample.normalised().visible);
        }
        sample.y = 0;
        sample.visible = 0;
        assert!(!sample.normalised().visible);
    }
}
