//! 60 Hz wall-clock MP4 recorder for black-box viewer cadence benchmarks (e.g. `rd-bench`).
//!
//! Cloned [`VideoFrame`] handles (`CFRetain` on macOS, `Arc` on Linux DMA-BUF) are handed off
//! in ~100 ns from `on_video_frame` to a background thread that samples the latest presented
//! frame on an exact `1 / fps` wall-clock grid and pipes tightly-packed NV12 planes to `ffmpeg`.
//! Missed or delayed remote frames naturally repeat the last presented frame on the 60 Hz grid,
//! matching a 60 fps screen recording of the viewer without blocking the decode callback.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use plugged_in_media::{ColorMatrix, Nv12PlanesRef, VideoFrame};

#[derive(Debug, Clone)]
pub(super) struct RecorderSummary {
    pub(super) frames_written: u64,
    pub(super) unique_frames: u64,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) path: PathBuf,
}

struct RecorderSlot {
    latest: Option<VideoFrame>,
    stopped: bool,
}

pub(super) struct Mp4Recorder {
    shared: Arc<(Mutex<RecorderSlot>, Condvar)>,
    worker: Mutex<Option<JoinHandle<Result<RecorderSummary, String>>>>,
    result: Mutex<Option<Result<RecorderSummary, String>>>,
}

impl Mp4Recorder {
    pub(super) fn start(path: PathBuf, target_fps: u32) -> Self {
        let fps = target_fps.clamp(30, 120);
        let shared = Arc::new((
            Mutex::new(RecorderSlot {
                latest: None,
                stopped: false,
            }),
            Condvar::new(),
        ));
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("plugged-in-bench-mp4-recorder".into())
            .spawn(move || run_recorder(path, fps, worker_shared))
            .expect("spawn mp4 recorder thread");
        Self {
            shared,
            worker: Mutex::new(Some(worker)),
            result: Mutex::new(None),
        }
    }

    /// Hand off the latest presented frame without blocking the viewer decode thread.
    pub(super) fn submit(&self, frame: VideoFrame) {
        let (lock, cv) = &*self.shared;
        if let Ok(mut slot) = lock.lock() {
            if slot.stopped {
                return;
            }
            slot.latest = Some(frame);
            cv.notify_one();
        }
    }

    /// Stop the 60 Hz sampling loop, close `ffmpeg` stdin, and wait for MP4 finalisation.
    pub(super) fn finish(&self) -> Result<RecorderSummary, String> {
        {
            let (lock, cv) = &*self.shared;
            if let Ok(mut slot) = lock.lock() {
                slot.stopped = true;
                slot.latest = None;
                cv.notify_all();
            }
        }
        let handle = self.worker.lock().ok().and_then(|mut g| g.take());
        if let Some(handle) = handle {
            let outcome = match handle.join() {
                Ok(res) => res,
                Err(_) => Err("mp4 recorder thread panicked".to_owned()),
            };
            if let Ok(mut slot) = self.result.lock() {
                *slot = Some(outcome.clone());
            }
            return outcome;
        }
        self.result
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| Err("mp4 recorder never started".to_owned()))
    }
}

impl Drop for Mp4Recorder {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

fn pack_tight_nv12(planes: Nv12PlanesRef<'_>, dst: &mut Vec<u8>) -> Result<(), String> {
    let w = planes.width as usize;
    let h = planes.height as usize;
    if w == 0 || h == 0 || !w.is_multiple_of(2) || !h.is_multiple_of(2) {
        return Err(format!(
            "invalid NV12 dimensions {}x{}",
            planes.width, planes.height
        ));
    }
    let y_bytes = w * h;
    let uv_rows = h / 2;
    let uv_bytes = w * uv_rows;
    dst.resize(y_bytes + uv_bytes, 0);

    let (y_dst, uv_dst) = dst.split_at_mut(y_bytes);
    if planes.y_stride == w && planes.y_plane.len() >= y_bytes {
        y_dst.copy_from_slice(&planes.y_plane[..y_bytes]);
    } else {
        for row in 0..h {
            let src_off = row * planes.y_stride;
            let dst_off = row * w;
            let end = src_off + w;
            if end > planes.y_plane.len() {
                return Err("NV12 Y plane truncated".to_owned());
            }
            y_dst[dst_off..dst_off + w].copy_from_slice(&planes.y_plane[src_off..end]);
        }
    }

    if planes.uv_stride == w && planes.uv_plane.len() >= uv_bytes {
        uv_dst.copy_from_slice(&planes.uv_plane[..uv_bytes]);
    } else {
        for row in 0..uv_rows {
            let src_off = row * planes.uv_stride;
            let dst_off = row * w;
            let end = src_off + w;
            if end > planes.uv_plane.len() {
                return Err("NV12 UV plane truncated".to_owned());
            }
            uv_dst[dst_off..dst_off + w].copy_from_slice(&planes.uv_plane[src_off..end]);
        }
    }
    Ok(())
}

fn spawn_ffmpeg(
    path: &PathBuf,
    width: u32,
    height: u32,
    fps: u32,
    matrix: ColorMatrix,
) -> Result<Child, String> {
    let range = match matrix {
        ColorMatrix::Bt709Full => "pc",
        ColorMatrix::Bt709Video => "tv",
    };
    let size = format!("{width}x{height}");
    let fps_str = fps.to_string();
    Command::new("ffmpeg")
        .args([
            "-y",
            "-loglevel",
            "error",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "nv12",
            "-s",
            &size,
            "-r",
            &fps_str,
            "-color_range",
            range,
            "-colorspace",
            "bt709",
            "-color_primaries",
            "bt709",
            "-color_trc",
            "bt709",
            "-i",
            "-",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-crf",
            "10",
            "-pix_fmt",
            "yuv420p",
            "-color_range",
            range,
            "-colorspace",
            "bt709",
            "-color_primaries",
            "bt709",
            "-color_trc",
            "bt709",
            "-movflags",
            "+faststart",
        ])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn ffmpeg for --record-mp4: {e}"))
}

fn run_recorder(
    path: PathBuf,
    fps: u32,
    shared: Arc<(Mutex<RecorderSlot>, Condvar)>,
) -> Result<RecorderSummary, String> {
    let (lock, cv) = &*shared;
    // Wait until the first decoded frame arrives (or shutdown).
    let first_frame = {
        let mut guard = lock
            .lock()
            .map_err(|_| "recorder lock poisoned".to_owned())?;
        loop {
            if let Some(frame) = guard.latest.take() {
                break Some(frame);
            }
            if guard.stopped {
                break None;
            }
            guard = cv
                .wait(guard)
                .map_err(|_| "recorder condvar poisoned".to_owned())?;
        }
    };
    let Some(first) = first_frame else {
        return Err("no video frames received for --record-mp4".to_owned());
    };

    let width = first.width;
    let height = first.height;
    let matrix = first.matrix;
    let mut nv12_buf = Vec::with_capacity((width as usize) * (height as usize) * 3 / 2);
    first
        .with_nv12_planes(|p| pack_tight_nv12(p, &mut nv12_buf))
        .map_err(|e| format!("first frame NV12 readback failed: {e}"))??;
    let mut last_frame_id = first.frame_id;
    drop(first);

    let mut child = spawn_ffmpeg(&path, width, height, fps, matrix)?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "ffmpeg stdin unavailable".to_owned())?;

    let period_ns = 1_000_000_000u64 / u64::from(fps);
    let origin = Instant::now();
    let mut tick: u64 = 0;
    let mut frames_written: u64 = 0;
    let mut unique_frames: u64 = 1;
    let mut write_err: Option<String> = None;

    loop {
        if let Err(e) = stdin.write_all(&nv12_buf) {
            write_err = Some(format!("ffmpeg stdin write failed: {e}"));
            break;
        }
        frames_written += 1;
        tick += 1;

        let next_due = origin + Duration::from_nanos(period_ns.saturating_mul(tick));
        let now = Instant::now();
        let wait = next_due.saturating_duration_since(now);

        let (stopped, next_frame) = {
            let mut guard = lock
                .lock()
                .map_err(|_| "recorder lock poisoned".to_owned())?;
            if !wait.is_zero() && !guard.stopped {
                let (g, _) = cv
                    .wait_timeout_while(guard, wait, |s| !s.stopped)
                    .map_err(|_| "recorder condvar poisoned".to_owned())?;
                guard = g;
            }
            (guard.stopped, guard.latest.take())
        };
        if stopped {
            break;
        }
        if let Some(frame) = next_frame {
            if frame.width == width && frame.height == height && frame.frame_id != last_frame_id {
                let pack_res = frame.with_nv12_planes(|p| pack_tight_nv12(p, &mut nv12_buf));
                if let Ok(Ok(())) = pack_res {
                    last_frame_id = frame.frame_id;
                    unique_frames += 1;
                }
            }
            drop(frame);
        }
    }

    let _ = stdin.flush();
    drop(stdin);
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for ffmpeg: {e}"))?;
    if let Some(err) = write_err {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{err} (ffmpeg: {})", stderr.trim()));
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "ffmpeg exited with {}: {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(RecorderSummary {
        frames_written,
        unique_frames,
        width,
        height,
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::PixelFormat;

    #[test]
    fn pack_tight_nv12_strips_row_padding() {
        // 4x4 frame with y_stride=8, uv_stride=8 -> tightly packed 4x4 = 16 + 8 = 24 bytes.
        let mut y = vec![0xAAu8; 8 * 4];
        for r in 0..4 {
            for c in 0..4 {
                y[r * 8 + c] = (r * 10 + c) as u8;
            }
        }
        let mut uv = vec![0xBBu8; 8 * 2];
        for r in 0..2 {
            for c in 0..4 {
                uv[r * 8 + c] = (100 + r * 10 + c) as u8;
            }
        }
        let planes = Nv12PlanesRef {
            width: 4,
            height: 4,
            y_plane: &y,
            y_stride: 8,
            uv_plane: &uv,
            uv_stride: 8,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
        };
        let mut dst = Vec::new();
        pack_tight_nv12(planes, &mut dst).expect("pack");
        assert_eq!(dst.len(), 24);
        assert_eq!(&dst[0..4], &[0, 1, 2, 3]);
        assert_eq!(&dst[12..16], &[30, 31, 32, 33]);
        assert_eq!(&dst[16..20], &[100, 101, 102, 103]);
        assert_eq!(&dst[20..24], &[110, 111, 112, 113]);
    }
}
