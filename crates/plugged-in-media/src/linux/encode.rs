//! Linux hardware-accelerated HEVC encoder backend (AMD/Intel VA-API `vah265enc` on
//! `/dev/dri/renderD128`) using in-process `GstApi` (`dlopen`), supporting both live Wayland
//! `ScreenCast` PipeWire (`pipewiresrc`) and headless NV12 `appsrc` test-card injection.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::linux::gst_ffi::{
    GST_CLOCK_TIME_NONE, GST_FLOW_OK, GST_MAP_READ, GST_STATE_CHANGE_FAILURE, GST_STATE_NULL,
    GST_STATE_PLAYING, GstApi, GstBufferHeader, GstMapInfo,
};
use crate::now_monotonic_us;
use crate::types::{EncodedFrame, EncoderConfig, MediaError, Nv12PlanesRef};

/// Input source for [`LinuxVaapiHevcEncoder`].
pub enum LinuxEncoderSource {
    /// Headless NV12 frames pushed directly into `appsrc` (ideal for SSH barcode/PSNR benchmarks).
    AppSrcNv12,
    /// Live Wayland desktop capture via `ashpd` `ScreenCast` PipeWire fd + stream node ID.
    PipeWire { fd: OwnedFd, node_id: u32 },
}

struct SubmittedEncMeta {
    frame_id: u32,
    capture_ts_us: u64,
}

/// Persistent low-latency Linux VA-API hardware HEVC encoder (`vah265enc`) emitting HVCC
/// [`EncodedFrame`]s ready for `slice_encoded_frame` -> QUIC Media -> macOS `VideoToolbox`.
pub struct LinuxVaapiHevcEncoder {
    api: &'static GstApi,
    pipeline: *mut c_void,
    appsrc: Option<*mut c_void>,
    appsink: *mut c_void,
    stop_flag: Arc<AtomicBool>,
    reader_thread: Option<JoinHandle<()>>,
    rx: mpsc::Receiver<Result<EncodedFrame, MediaError>>,
    pending_fifo: Arc<Mutex<VecDeque<SubmittedEncMeta>>>,
    width: u32,
    height: u32,
    frame_staging: Vec<u8>,
    hw_accelerated: bool,
}

// SAFETY: Pipeline elements are owned exclusively by `LinuxVaapiHevcEncoder` (`&mut self`) while
// the pull thread only pulls samples from `appsink` until `stop_flag` + `STATE_NULL` in `Drop`.
unsafe impl Send for LinuxVaapiHevcEncoder {}

impl LinuxVaapiHevcEncoder {
    pub fn new(cfg: EncoderConfig, source: LinuxEncoderSource) -> Result<Self, MediaError> {
        if cfg.width == 0
            || cfg.height == 0
            || !cfg.width.is_multiple_of(2)
            || !cfg.height.is_multiple_of(2)
        {
            return Err(MediaError::InvalidDimensions {
                width: cfg.width,
                height: cfg.height,
            });
        }
        let render_node = "/dev/dri/renderD128";
        if !Path::new(render_node).exists() {
            return Err(MediaError::Unavailable(format!(
                "{render_node} missing for Linux VA-API HEVC encode"
            )));
        }

        let api = GstApi::get().map_err(MediaError::Unavailable)?;
        let bitrate_kbps = (cfg.target_bitrate_bps / 1_000).clamp(1_000, 120_000);
        let gop = (cfg.fps.max(30) * 2).min(1024);

        let colorimetry = match cfg.matrix {
            crate::types::ColorMatrix::Bt709Full => "1:3:5:1",
            crate::types::ColorMatrix::Bt709Video => "bt709",
        };
        let (desc, has_appsrc, pw_fd_opt) = match source {
            LinuxEncoderSource::AppSrcNv12 => (
                // Convert input BT.709 colorimetry to spec-standard BT.709 video-range via GPU
                // `vapostproc` when input is full-range so `vah265enc` (whose default HEVC VUI
                // signals video range) decodes with exact BT.709 colorimetry on macOS VideoToolbox.
                format!(
                    "appsrc name=src is-live=true format=time do-timestamp=false \
                     caps=video/x-raw,format=NV12,width={},height={},framerate={}/1,colorimetry={} \
                     ! vapostproc \
                     ! video/x-raw,format=NV12,colorimetry=bt709 \
                     ! vah265enc b-frames=0 rate-control=cbr bitrate={} key-int-max={} ref-frames=1 aud=true \
                     ! h265parse config-interval=-1 \
                     ! video/x-h265,stream-format=byte-stream,alignment=au \
                     ! appsink name=sink sync=false drop=false max-buffers=4",
                    cfg.width, cfg.height, cfg.fps, colorimetry, bitrate_kbps, gop
                ),
                true,
                None,
            ),
            LinuxEncoderSource::PipeWire { fd, node_id } => {
                // Keep `fd` owned until `parse_launch` succeeds so setup errors never leak it.
                let raw_fd = fd.as_raw_fd();
                (
                    format!(
                        "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true keepalive-time=1000 \
                         ! vapostproc \
                         ! video/x-raw,format=NV12,width={},height={},colorimetry=bt709 \
                         ! vah265enc b-frames=0 rate-control=cbr bitrate={} key-int-max={} ref-frames=1 aud=true \
                         ! h265parse config-interval=-1 \
                         ! video/x-h265,stream-format=byte-stream,alignment=au \
                         ! appsink name=sink sync=false drop=true max-buffers=2",
                        cfg.width, cfg.height, bitrate_kbps, gop
                    ),
                    false,
                    Some(fd),
                )
            }
        };

        let pipeline = api.parse_launch(&desc).map_err(MediaError::Unavailable)?;
        // Transfer fd ownership to `pipewiresrc` only after pipeline creation succeeded.
        if let Some(fd) = pw_fd_opt {
            let _ = fd.into_raw_fd();
        }
        let appsrc = if has_appsrc {
            // SAFETY: `pipeline` is a live `GstPipeline` just created by `parse_launch`.
            let s = unsafe { api.bin_get_by_name(pipeline, "src") }.map_err(|e| {
                // SAFETY: Unref pipeline on error.
                unsafe { (api.gst_object_unref)(pipeline) };
                MediaError::Unavailable(e)
            })?;
            Some(s)
        } else {
            None
        };
        // SAFETY: `pipeline` is a live `GstPipeline` just created by `parse_launch`.
        let appsink = unsafe { api.bin_get_by_name(pipeline, "sink") }.map_err(|e| {
            // SAFETY: Unref acquired elements on setup error.
            unsafe {
                if let Some(s) = appsrc {
                    (api.gst_object_unref)(s);
                }
                (api.gst_object_unref)(pipeline);
            }
            MediaError::Unavailable(e)
        })?;

        // SAFETY: Transition newly built pipeline to PLAYING and fail cleanly on state error.
        let state_res = unsafe { (api.gst_element_set_state)(pipeline, GST_STATE_PLAYING) };
        if state_res == GST_STATE_CHANGE_FAILURE {
            // SAFETY: Clean up all owned GStreamer handles on failed state change.
            unsafe {
                let _ = (api.gst_element_set_state)(pipeline, GST_STATE_NULL);
                if let Some(s) = appsrc {
                    (api.gst_object_unref)(s);
                }
                (api.gst_object_unref)(appsink);
                (api.gst_object_unref)(pipeline);
            }
            return Err(MediaError::Unavailable(
                "VA-API HEVC encoder pipeline failed to enter PLAYING state".into(),
            ));
        }

        let (tx, rx) = mpsc::channel();
        let pending_fifo = Arc::new(Mutex::new(VecDeque::new()));
        let pending_rx = Arc::clone(&pending_fifo);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_rx = Arc::clone(&stop_flag);
        let width = cfg.width;
        let height = cfg.height;
        let appsink_addr = appsink as usize;

        let reader_thread = thread::Builder::new()
            .name("plugged-in-linux-vaapi-enc".into())
            .spawn(move || {
                let appsink_ptr = appsink_addr as *mut c_void;
                let mut auto_frame_id = 0u32;

                while !stop_rx.load(Ordering::Relaxed) {
                    // SAFETY: `appsink_ptr` remains alive until this thread joins in `Drop`.
                    let sample_raw =
                        unsafe { (api.gst_app_sink_try_pull_sample)(appsink_ptr, 50_000_000) };
                    if sample_raw.is_null() {
                        // SAFETY: Query EOS on live `appsink_ptr`.
                        if unsafe { (api.gst_app_sink_is_eos)(appsink_ptr) } != 0 {
                            break;
                        }
                        continue;
                    }
                    let encode_done_us = now_monotonic_us();

                    // SAFETY: Map the encoded Annex-B AU buffer read-only, parse to HVCC, then unmap+unref.
                    let parsed = unsafe {
                        let buf = (api.gst_sample_get_buffer)(sample_raw);
                        if buf.is_null() {
                            (api.gst_sample_unref)(sample_raw);
                            Err(MediaError::InvalidBitstream("encoder sample had null buffer".into()))
                        } else {
                            let mut map: GstMapInfo = std::mem::zeroed();
                            if (api.gst_buffer_map)(buf, &mut map, GST_MAP_READ) == 0 {
                                (api.gst_sample_unref)(sample_raw);
                                Err(MediaError::InvalidBitstream("gst_buffer_map failed".into()))
                            } else {
                                let slice = if map.data.is_null() || map.size == 0 {
                                    &[]
                                } else {
                                    std::slice::from_raw_parts(map.data, map.size)
                                };
                                let meta = pending_rx
                                    .lock()
                                    .ok()
                                    .and_then(|mut q| q.pop_front())
                                    .unwrap_or_else(|| {
                                        auto_frame_id = auto_frame_id.wrapping_add(1);
                                        SubmittedEncMeta {
                                            frame_id: auto_frame_id,
                                            capture_ts_us: encode_done_us,
                                        }
                                    });
                                let res = EncodedFrame::from_annex_b(
                                    slice,
                                    meta.frame_id,
                                    meta.capture_ts_us,
                                    encode_done_us,
                                    width,
                                    height,
                                );
                                (api.gst_buffer_unmap)(buf, &mut map);
                                (api.gst_sample_unref)(sample_raw);
                                res
                            }
                        }
                    };

                    if tx.send(parsed).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| {
                // SAFETY: Clean up GStreamer elements if spawning the encoder reader thread failed.
                unsafe {
                    let _ = (api.gst_element_set_state)(pipeline, GST_STATE_NULL);
                    if let Some(s) = appsrc {
                        (api.gst_object_unref)(s);
                    }
                    (api.gst_object_unref)(appsink);
                    (api.gst_object_unref)(pipeline);
                }
                MediaError::Unavailable(format!("spawn encoder reader: {e}"))
            })?;

        let frame_bytes = (width as usize * height as usize * 3) / 2;
        Ok(Self {
            api,
            pipeline,
            appsrc,
            appsink,
            stop_flag,
            reader_thread: Some(reader_thread),
            rx,
            pending_fifo,
            width,
            height,
            frame_staging: vec![0u8; frame_bytes],
            hw_accelerated: true,
        })
    }

    pub fn is_hardware_accelerated(&self) -> bool {
        self.hw_accelerated
    }

    /// Request an immediate IDR keyframe with fresh VPS/SPS/PPS headers on the next encoded frame
    /// (works in both `AppSrcNv12` and live `PipeWire` `ScreenCast` modes).
    pub fn force_keyframe(&self) {
        // SAFETY: Creates a GStreamer upstream force-key-unit event (`all_headers = 1`) and
        // sends it upstream through `self.pipeline` into `vah265enc` (works in both AppSrc and PipeWire).
        unsafe {
            let ev = (self.api.gst_video_event_new_upstream_force_key_unit)(
                GST_CLOCK_TIME_NONE,
                1, // all_headers = TRUE (emit VPS/SPS/PPS)
                0,
            );
            if !ev.is_null() {
                let _ = (self.api.gst_element_send_event)(self.pipeline, ev);
            }
        }
    }

    /// Pre-warm the AMD/Intel VA-API HEVC encoder pipeline before live timing starts so cold-start
    /// pipeline preroll & VCN firmware wake (~150 ms) never hits frame #1, then immediately arm
    /// an IDR keyframe for the first real frame.
    pub fn prewarm(&mut self) -> Result<(), MediaError> {
        if self.appsrc.is_none() {
            return Ok(());
        }
        let dummy = crate::types::Nv12Buffer::new(
            self.width,
            self.height,
            crate::types::ColorMatrix::Bt709Full,
        );
        let _ = self.encode_nv12(dummy.planes(), 0, now_monotonic_us())?;
        self.force_keyframe();
        Ok(())
    }

    /// Push one tightly-packed or strided NV12 frame into `appsrc` and wait for the encoded HVCC
    /// [`EncodedFrame`] (for headless Linux → Mac LAN benchmarks).
    pub fn encode_nv12(
        &mut self,
        planes: Nv12PlanesRef<'_>,
        frame_id: u32,
        capture_ts_us: u64,
    ) -> Result<EncodedFrame, MediaError> {
        let Some(appsrc) = self.appsrc else {
            return Err(MediaError::Unavailable(
                "encode_nv12 called on PipeWire-sourced encoder".into(),
            ));
        };
        let w = self.width as usize;
        let h = self.height as usize;
        let y_bytes = w * h;
        let uv_h = h / 2;
        if self.frame_staging.len() != y_bytes + w * uv_h {
            self.frame_staging.resize(y_bytes + w * uv_h, 0);
        }
        if planes.y_stride == w && planes.y_plane.len() >= y_bytes {
            self.frame_staging[..y_bytes].copy_from_slice(&planes.y_plane[..y_bytes]);
        } else {
            for row in 0..h {
                let src = &planes.y_plane[row * planes.y_stride..row * planes.y_stride + w];
                self.frame_staging[row * w..(row + 1) * w].copy_from_slice(src);
            }
        }
        if planes.uv_stride == w && planes.uv_plane.len() >= w * uv_h {
            self.frame_staging[y_bytes..].copy_from_slice(&planes.uv_plane[..w * uv_h]);
        } else {
            for row in 0..uv_h {
                let src = &planes.uv_plane[row * planes.uv_stride..row * planes.uv_stride + w];
                let dst_off = y_bytes + row * w;
                self.frame_staging[dst_off..dst_off + w].copy_from_slice(src);
            }
        }

        let pts = (frame_id as u64).saturating_mul(16_666_667);
        if let Ok(mut q) = self.pending_fifo.lock() {
            q.push_back(SubmittedEncMeta {
                frame_id,
                capture_ts_us,
            });
        }

        // SAFETY: Allocate a `GstBuffer` for this NV12 frame, copy staged bytes, tag PTS, and push.
        let flow = unsafe {
            let gbuf = (self.api.gst_buffer_new_allocate)(
                ptr::null_mut(),
                self.frame_staging.len(),
                ptr::null_mut(),
            );
            if gbuf.is_null() {
                return Err(MediaError::Unavailable("gst_buffer_new_allocate failed".into()));
            }
            let _ = (self.api.gst_buffer_fill)(
                gbuf,
                0,
                self.frame_staging.as_ptr().cast(),
                self.frame_staging.len(),
            );
            let hdr = &mut *gbuf.cast::<GstBufferHeader>();
            hdr.pts = pts;
            hdr.dts = pts;
            (self.api.gst_app_src_push_buffer)(appsrc, gbuf)
        };
        if flow != GST_FLOW_OK {
            return Err(MediaError::InvalidBitstream(format!(
                "encoder gst_app_src_push_buffer failed (flow={flow})"
            )));
        }

        self.rx
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| MediaError::Unavailable("VA-API HEVC encoder timed out".into()))?
    }

    /// Pull the next live-encoded frame (used in `PipeWire` `ScreenCast` mode).
    pub fn recv_timeout(&self, timeout: Duration) -> Option<Result<EncodedFrame, MediaError>> {
        self.rx.recv_timeout(timeout).ok()
    }

    /// Non-blocking poll for the next live-encoded frame.
    pub fn try_recv(&self) -> Option<Result<EncodedFrame, MediaError>> {
        self.rx.try_recv().ok()
    }
}

impl Drop for LinuxVaapiHevcEncoder {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // SAFETY: Signal EOS and transition pipeline to NULL so the pull thread exits promptly.
        unsafe {
            if let Some(appsrc) = self.appsrc {
                let _ = (self.api.gst_app_src_end_of_stream)(appsrc);
            }
            let _ = (self.api.gst_element_set_state)(self.pipeline, GST_STATE_NULL);
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        // SAFETY: Reader thread joined; release our owned element references.
        unsafe {
            if let Some(appsrc) = self.appsrc {
                (self.api.gst_object_unref)(appsrc);
            }
            (self.api.gst_object_unref)(self.appsink);
            (self.api.gst_object_unref)(self.pipeline);
        }
    }
}
