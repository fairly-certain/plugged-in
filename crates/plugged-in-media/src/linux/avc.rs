//! In-process Linux VA-API H.264 / AVC decoder (`vah264dec`) using runtime `dlopen` of
//! OS-installed GStreamer 1.x libraries (zero subprocess forks, zero C `-dev` headers).
//!
//! Supports both zero-copy GPU `DMA-BUF` (`video/x-raw(memory:DMABuf),format=DMA_DRM`) and
//! in-process CPU `NV12` (`video/x-raw,format=NV12`) output modes, dynamic resolution
//! changes on SPS updates, and clean bounded `Drop` teardown.

use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::avc::{AvcAccessUnit, AvcOutputMode, avc_au_to_annex_b, parse_avc_sps_dimensions};
use crate::bounded_native::{TEARDOWN_BUDGET, native_teardown_registry};
use crate::linux::gst_ffi::{
    GST_CLOCK_TIME_NONE, GST_FLOW_OK, GST_MAP_READ, GST_STATE_CHANGE_FAILURE, GST_STATE_NULL,
    GST_STATE_PLAYING, GST_STATE_READY, GstApi, GstBufferHeader, GstMapInfo, OwnedGstSample,
    parse_drm_format_caps, propose_video_meta_allocation,
};
use crate::linux::{
    InProcessPipeline, LinuxDecodedFrame, LinuxDmabufFrame, LinuxDmabufPlane, PipelineTeardown,
    ReaderChannel, ReaderExitGuard, ReaderExitState, SubmittedMeta, activate_and_spawn_pipeline,
    decoder_fence_error, range, stat_fd_dev_ino, unref_gst_objects_bounded,
};
use crate::now_monotonic_us;
use crate::types::{ColorMatrix, FrameBacking, MediaError, Nv12Buffer, PixelFormat, VideoFrame};

const VAAPI_RENDER_NODE: &str = "/dev/dri/renderD128";
const MIN_AVC_DIM: u32 = 16;
const MAX_AVC_WIDTH: u32 = 8192;
const MAX_AVC_HEIGHT: u32 = 4320;
const MAX_AVC_PIXELS: u64 = (MAX_AVC_WIDTH as u64) * (MAX_AVC_HEIGHT as u64);
const CPU_NV12_POOL_SIZE: usize = 4;

/// Validate H.264 dimensions against receiver ceilings and ensure NV12 plane sizes (and the
/// 4-frame CPU pool allocation) cannot overflow.
fn validate_avc_dimensions(width: u32, height: u32) -> Result<usize, MediaError> {
    if width < MIN_AVC_DIM
        || height < MIN_AVC_DIM
        || width > MAX_AVC_WIDTH
        || height > MAX_AVC_HEIGHT
        || !width.is_multiple_of(2)
        || !height.is_multiple_of(2)
    {
        return Err(MediaError::InvalidDimensions { width, height });
    }
    let Some(pixels) = u64::from(width).checked_mul(u64::from(height)) else {
        return Err(MediaError::InvalidDimensions { width, height });
    };
    if pixels > MAX_AVC_PIXELS {
        return Err(MediaError::InvalidDimensions { width, height });
    }
    let w = width as usize;
    let h = height as usize;
    let y_bytes = w.checked_mul(h);
    let uv_bytes = w.checked_mul(h / 2);
    let frame_bytes = y_bytes
        .zip(uv_bytes)
        .and_then(|(y, uv)| y.checked_add(uv))
        .filter(|&n| {
            n.checked_mul(CPU_NV12_POOL_SIZE)
                .is_some_and(|total| total <= isize::MAX as usize)
        });
    frame_bytes.ok_or(MediaError::InvalidDimensions { width, height })
}

/// Memory layout of an NV12 `GstBuffer` (either from `GstVideoMeta` or GStreamer's default
/// 4-byte row-aligned NV12 layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Nv12Layout {
    width: u32,
    height: u32,
    y_offset: usize,
    y_stride: usize,
    uv_offset: usize,
    uv_stride: usize,
}

/// Compute GStreamer's documented default `video/x-raw,format=NV12` layout when `GstVideoMeta`
/// is absent: row strides rounded up to 4-byte alignment, UV offset at `y_stride * height_aligned`.
fn default_gst_nv12_layout(width: u32, height: u32) -> Result<Nv12Layout, MediaError> {
    let _ = validate_avc_dimensions(width, height)?;
    let w = width as usize;
    let h = height as usize;
    let stride = w
        .checked_add(3)
        .map(|v| v & !3)
        .ok_or(MediaError::InvalidDimensions { width, height })?;
    let aligned_h = h
        .checked_add(1)
        .map(|v| v & !1)
        .ok_or(MediaError::InvalidDimensions { width, height })?;
    let uv_offset = stride
        .checked_mul(aligned_h)
        .ok_or(MediaError::InvalidDimensions { width, height })?;
    Ok(Nv12Layout {
        width,
        height,
        y_offset: 0,
        y_stride: stride,
        uv_offset,
        uv_stride: stride,
    })
}

/// Copy Y and interleaved UV planes from a mapped NV12 buffer slice into `dst`, using a single
/// slice copy when tightly packed and row-by-row copy otherwise.
fn copy_nv12_planes_from_slice(
    src: &[u8],
    layout: Nv12Layout,
    dst: &mut Nv12Buffer,
) -> Result<(), MediaError> {
    let _ = validate_avc_dimensions(layout.width, layout.height)?;
    let wu = layout.width as usize;
    let hu = layout.height as usize;
    let uv_rows = hu / 2;
    if layout.y_stride < wu || layout.uv_stride < wu {
        return Err(MediaError::InvalidBitstream(format!(
            "NV12 stride smaller than width ({wu}): y_stride={}, uv_stride={}",
            layout.y_stride, layout.uv_stride
        )));
    }
    let y_end = layout
        .y_offset
        .checked_add(
            layout
                .y_stride
                .checked_mul(hu - 1)
                .and_then(|v| v.checked_add(wu))
                .ok_or_else(|| MediaError::InvalidBitstream("NV12 Y plane overflow".into()))?,
        )
        .ok_or_else(|| MediaError::InvalidBitstream("NV12 Y plane offset overflow".into()))?;
    let uv_end = layout
        .uv_offset
        .checked_add(
            layout
                .uv_stride
                .checked_mul(uv_rows - 1)
                .and_then(|v| v.checked_add(wu))
                .ok_or_else(|| MediaError::InvalidBitstream("NV12 UV plane overflow".into()))?,
        )
        .ok_or_else(|| MediaError::InvalidBitstream("NV12 UV plane offset overflow".into()))?;

    if y_end > src.len() || uv_end > src.len() {
        return Err(MediaError::InvalidBitstream(format!(
            "mapped NV12 buffer too small ({} bytes, need y_end={y_end}, uv_end={uv_end})",
            src.len()
        )));
    }

    let y_plane_bytes = wu * hu;
    let uv_plane_bytes = wu * uv_rows;
    if layout.y_offset == 0
        && layout.y_stride == wu
        && dst.y_stride == wu
        && layout.uv_stride == wu
        && dst.uv_stride == wu
        && layout.uv_offset == y_plane_bytes
    {
        dst.y_plane.copy_from_slice(&src[..y_plane_bytes]);
        dst.uv_plane
            .copy_from_slice(&src[y_plane_bytes..y_plane_bytes + uv_plane_bytes]);
        return Ok(());
    }

    for row in 0..hu {
        let s_off = layout.y_offset + row * layout.y_stride;
        let d_off = row * dst.y_stride;
        dst.y_plane[d_off..d_off + wu].copy_from_slice(&src[s_off..s_off + wu]);
    }
    for row in 0..uv_rows {
        let s_off = layout.uv_offset + row * layout.uv_stride;
        let d_off = row * dst.uv_stride;
        dst.uv_plane[d_off..d_off + wu].copy_from_slice(&src[s_off..s_off + wu]);
    }
    Ok(())
}

/// RAII guard that calls `gst_buffer_unmap` on drop so any early return unmaps cleanly.
struct GstMapGuard<'a> {
    api: &'static GstApi,
    buf: *mut c_void,
    map_info: &'a mut GstMapInfo,
}

impl Drop for GstMapGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: `GstMapGuard` is constructed only after `gst_buffer_map` succeeds on `self.buf`,
        // keeping `self.buf` and `self.map_info` valid until this single unmap.
        unsafe {
            (self.api.gst_buffer_unmap)(self.buf, self.map_info);
        }
    }
}

/// Pre-warm GStreamer `dlopen` + VA-API H.264 decoder plugin (`vah264dec`) once per Linux process.
pub fn prewarm_vaapi_avc_decoder_plugins() {
    static PREWARMED: std::sync::Once = std::sync::Once::new();
    PREWARMED.call_once(|| {
        if !Path::new(VAAPI_RENDER_NODE).exists() {
            return;
        }
        let Ok(api) = GstApi::get() else {
            return;
        };
        if let Ok(pipeline) = api.parse_launch("h264parse ! vah264dec ! fakesink") {
            // SAFETY: `pipeline` is an owned `GstPipeline` from `parse_launch`. Transitioning
            // `NULL -> READY -> NULL` loads `vah264dec` and initializes VA-API off the critical path.
            unsafe {
                let _ = (api.gst_element_set_state)(pipeline, GST_STATE_READY);
                let _ = (api.gst_element_set_state)(pipeline, GST_STATE_NULL);
                (api.gst_object_unref)(pipeline);
            }
        }
    });
}

/// Persistent low-latency in-process Linux VA-API H.264 / AVC decoder (`vah264dec`).
///
/// Never spawns `gst-launch-1.0` or external decoder subprocesses. Returns [`MediaError::Unavailable`]
/// cleanly when `/dev/dri/renderD128`, GStreamer libraries, or `vah264dec` are unavailable.
pub struct LinuxVaapiAvcDecoder {
    in_proc: Option<InProcessPipeline>,
    reader_thread: Option<JoinHandle<()>>,
    rx: Option<ReaderChannel<LinuxDecodedFrame>>,
    pool_tx: Option<mpsc::Sender<Nv12Buffer>>,
    pending_by_pts: Arc<Mutex<HashMap<u64, SubmittedMeta>>>,
    pending_fifo: Arc<Mutex<VecDeque<SubmittedMeta>>>,
    width: u32,
    height: u32,
    matrix: ColorMatrix,
    output_mode: AvcOutputMode,
    annex_b_buf: Vec<u8>,
    zero_copy_dmabuf: bool,
    dmabuf_unavailable: bool,
    dmabuf_emitted_frame: Arc<AtomicBool>,
    dmabuf_failed_async: Arc<AtomicBool>,
    last_bus_error: Arc<Mutex<Option<String>>>,
    on_frame: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl LinuxVaapiAvcDecoder {
    /// Construct a new in-process VA-API H.264 decoder (lazily initializes pipeline on first
    /// keyframe or explicit [`Self::prewarm`]).
    pub fn new(
        width: u32,
        height: u32,
        matrix: ColorMatrix,
        output_mode: AvcOutputMode,
    ) -> Result<Self, MediaError> {
        let _ = validate_avc_dimensions(width, height)?;
        if !Path::new(VAAPI_RENDER_NODE).exists() {
            return Err(MediaError::Unavailable(format!(
                "{VAAPI_RENDER_NODE} missing for VA-API vah264dec"
            )));
        }
        // Fail fast if GStreamer shared libraries cannot be dlopen'd.
        let _ = GstApi::get().map_err(MediaError::Unavailable)?;

        Ok(Self {
            in_proc: None,
            reader_thread: None,
            rx: None,
            pool_tx: None,
            pending_by_pts: Arc::new(Mutex::new(HashMap::new())),
            pending_fifo: Arc::new(Mutex::new(VecDeque::new())),
            width,
            height,
            matrix,
            output_mode,
            annex_b_buf: Vec::with_capacity(128 * 1024),
            zero_copy_dmabuf: false,
            dmabuf_unavailable: false,
            dmabuf_emitted_frame: Arc::new(AtomicBool::new(false)),
            dmabuf_failed_async: Arc::new(AtomicBool::new(false)),
            last_bus_error: Arc::new(Mutex::new(None)),
            on_frame: None,
        })
    }

    /// Short backend identifier (`"vah264dec-dmabuf"` or `"vah264dec-nv12"`).
    #[must_use]
    pub fn backend_name(&self) -> &'static str {
        if self.zero_copy_dmabuf {
            "vah264dec-dmabuf"
        } else {
            "vah264dec-nv12"
        }
    }

    /// Returns `true` when the active pipeline exports zero-copy `DMA-BUF` frames.
    #[must_use]
    pub fn is_zero_copy_dmabuf(&self) -> bool {
        self.zero_copy_dmabuf
    }

    /// Register a wakeup callback invoked on the reader thread when a frame is ready.
    pub fn set_on_frame(&mut self, on_frame: Arc<dyn Fn() + Send + Sync>) {
        self.on_frame = Some(on_frame);
    }

    /// Return a consumed `CpuNv12` buffer back to the ring pool.
    pub fn recycle_frame(&self, frame: VideoFrame) {
        if let FrameBacking::CpuNv12(buf) = frame.backing
            && let Some(ref tx) = self.pool_tx
        {
            let _ = tx.send(buf);
        }
    }

    /// Pre-warm the in-process `vah264dec` GStreamer pipeline before frame #1 arrives.
    pub fn prewarm(&mut self) -> Result<(), MediaError> {
        if self.in_proc.is_none() {
            self.spawn_pipeline()?;
        }
        Ok(())
    }

    fn teardown_pipeline(&mut self) {
        let rx = self.rx.take();
        let reader = self.reader_thread.take();
        self.pool_tx = None;
        self.zero_copy_dmabuf = false;
        self.dmabuf_emitted_frame.store(false, Ordering::Release);
        self.dmabuf_failed_async.store(false, Ordering::Release);
        if let Ok(mut err) = self.last_bus_error.lock() {
            *err = None;
        }
        if let Ok(mut map) = self.pending_by_pts.lock() {
            map.clear();
        }
        if let Ok(mut q) = self.pending_fifo.lock() {
            q.clear();
        }
        if let Some(in_proc) = self.in_proc.take() {
            let mut teardown = PipelineTeardown::new(in_proc, reader);
            if let Some(rx) = rx {
                teardown = teardown.with_pre_stop_drop(rx);
            }
            let _ = teardown.run_bounded("gst-avc-decoder-teardown");
        } else if let Some(rx) = rx {
            let _ = native_teardown_registry().run_bounded(
                "gst-avc-decoder-rx-teardown",
                TEARDOWN_BUDGET,
                move || drop(rx),
            );
        }
    }

    /// If the active DMA-BUF pipeline failed asynchronously during negotiation or mid-session
    /// decode under [`AvcOutputMode::PreferZeroCopy`], permanently mark DMA-BUF unavailable and
    /// tear down the failed pipeline so the next IDR keyframe rebuilds on the in-process
    /// `CpuNv12` pipeline.
    pub(crate) fn try_fallback_to_cpu_nv12(&mut self) -> bool {
        if self.output_mode != AvcOutputMode::PreferZeroCopy || !self.zero_copy_dmabuf {
            return false;
        }
        self.dmabuf_unavailable = true;
        self.teardown_pipeline();
        true
    }

    fn spawn_pipeline(&mut self) -> Result<(), MediaError> {
        match self.output_mode {
            AvcOutputMode::PreferZeroCopy if !self.dmabuf_unavailable => {
                match self.spawn_dmabuf_pipeline() {
                    Ok(()) => Ok(()),
                    Err(dmabuf_err) => {
                        self.dmabuf_unavailable = true;
                        self.spawn_cpu_nv12_pipeline().map_err(|nv12_err| {
                            MediaError::Unavailable(format!(
                                "vah264dec unavailable (dmabuf: {dmabuf_err}; nv12: {nv12_err})"
                            ))
                        })
                    }
                }
            }
            AvcOutputMode::PreferZeroCopy | AvcOutputMode::CpuNv12 => {
                self.spawn_cpu_nv12_pipeline()
            }
        }
    }

    fn spawn_dmabuf_pipeline(&mut self) -> Result<(), MediaError> {
        let api = GstApi::get().map_err(MediaError::Unavailable)?;
        let desc = "appsrc name=src is-live=true format=time do-timestamp=false \
                    caps=video/x-h264,stream-format=byte-stream,alignment=au \
                    ! h264parse \
                    ! vah264dec \
                    ! video/x-raw(memory:DMABuf),format=DMA_DRM \
                    ! appsink name=sink sync=false drop=false max-buffers=4";
        let (pipeline, appsrc, appsink) = build_pipeline_handles(api, desc)?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let in_proc = InProcessPipeline {
            api,
            pipeline,
            appsrc,
            appsink,
            stop_flag,
            send_eos_on_stop: false,
        };

        let pending_by_pts = Arc::clone(&self.pending_by_pts);
        let pending_fifo = Arc::clone(&self.pending_fifo);
        let dmabuf_emitted_frame = Arc::clone(&self.dmabuf_emitted_frame);
        let dmabuf_failed_async = Arc::clone(&self.dmabuf_failed_async);
        let last_bus_error = Arc::clone(&self.last_bus_error);
        dmabuf_emitted_frame.store(false, Ordering::Release);
        dmabuf_failed_async.store(false, Ordering::Release);
        let on_frame = self.on_frame.clone();
        let fallback_w = self.width;
        let fallback_h = self.height;
        let matrix = self.matrix;

        let (in_proc, reader_thread, (rx, exit_state)) = activate_and_spawn_pipeline(
            in_proc,
            |in_proc| {
                // SAFETY: `appsink` is a live `GstAppSink` returned by `gst_bin_get_by_name`.
                // Register `GST_VIDEO_META_API_TYPE` so `vah264dec` negotiates zero-copy DMA-BUF.
                let state_res = unsafe {
                    let cbs = (in_proc.api.gst_app_sink_simple_callbacks_new)();
                    (in_proc
                        .api
                        .gst_app_sink_simple_callbacks_set_propose_allocation)(
                        cbs,
                        propose_video_meta_allocation,
                        ptr::null_mut(),
                        ptr::null_mut(),
                    );
                    (in_proc.api.gst_app_sink_set_simple_callbacks)(in_proc.appsink, cbs);
                    (in_proc.api.gst_element_set_state)(in_proc.pipeline, GST_STATE_PLAYING)
                };
                if state_res == GST_STATE_CHANGE_FAILURE {
                    return Err(MediaError::Unavailable(
                        "vah264dec DMA-BUF pipeline failed to enter PLAYING state".into(),
                    ));
                }
                in_proc.send_eos_on_stop = true;
                Ok(())
            },
            |in_proc| {
                let (tx, rx) = mpsc::channel();
                let exit_state = Arc::new(ReaderExitState::default());
                let exit_state_rx = Arc::clone(&exit_state);
                let stop_rx = Arc::clone(&in_proc.stop_flag);
                let appsink_addr = in_proc.appsink as usize;
                let pipeline_addr = in_proc.pipeline as usize;
                let api = in_proc.api;

                let reader_thread = thread::Builder::new()
                    .name("plugged-in-avc-dmabuf-rx".into())
                    .spawn(move || {
                        let _exit_guard =
                            ReaderExitGuard(Arc::clone(&exit_state_rx), on_frame.clone());
                        let appsink_ptr = appsink_addr as *mut c_void;
                        let pipeline_ptr = pipeline_addr as *mut c_void;
                        let mut cached_caps_ptr: usize = 0;
                        let mut negotiated_matrix = matrix;
                        let mut cached_fourcc: u32 = u32::from_le_bytes(*b"NV12");
                        let mut cached_modifier: u64 = 0;

                        while !stop_rx.load(Ordering::Relaxed) {
                            // SAFETY: `appsink_ptr` remains alive until this thread joins in Drop.
                            let sample_raw = unsafe {
                                (api.gst_app_sink_try_pull_sample)(appsink_ptr, 50_000_000)
                            };
                            if sample_raw.is_null() {
                                // SAFETY: `pipeline_ptr` remains alive until this thread joins in Drop.
                                if let Some(bus_err) = unsafe { api.pop_bus_error(pipeline_ptr) } {
                                    let msg =
                                        format!("vah264dec DMA-BUF pipeline error: {bus_err}");
                                    if let Ok(mut last) = last_bus_error.lock() {
                                        *last = Some(msg.clone());
                                    }
                                    if !dmabuf_emitted_frame.load(Ordering::Acquire) {
                                        dmabuf_failed_async.store(true, Ordering::Release);
                                    }
                                    let _ = tx.send(Err(MediaError::Unavailable(msg)));
                                    if let Some(ref wake) = on_frame {
                                        wake();
                                    }
                                    break;
                                }
                                // SAFETY: Checking EOS on live `appsink_ptr`.
                                if unsafe { (api.gst_app_sink_is_eos)(appsink_ptr) } != 0 {
                                    exit_state_rx.confirm_eos_if_requested();
                                    break;
                                }
                                continue;
                            }
                            // SAFETY: `sample_raw` is an owned `GstSample*` from `try_pull_sample`.
                            let sample = unsafe { OwnedGstSample::from_owned(api, sample_raw) };

                            // SAFETY: `sample_raw` stays alive for the lifetime of `sample`.
                            let extracted = unsafe {
                                let caps = (api.gst_sample_get_caps)(sample_raw);
                                if !caps.is_null() && (caps as usize) != cached_caps_ptr {
                                    negotiated_matrix = matrix;
                                    if let Some(cs) = api.caps_to_string(caps) {
                                        negotiated_matrix = range::negotiated(&cs, matrix);
                                        let (fourcc, modifier) = parse_drm_format_caps(&cs);
                                        cached_fourcc = fourcc;
                                        cached_modifier = modifier;
                                    }
                                    cached_caps_ptr = caps as usize;
                                }
                                extract_dmabuf_from_sample(
                                    api,
                                    sample_raw,
                                    sample,
                                    cached_fourcc,
                                    cached_modifier,
                                    fallback_w,
                                    fallback_h,
                                )
                            };

                            let (pts, dmabuf) = match extracted {
                                Ok(v) => v,
                                Err(e) => {
                                    // SAFETY: `pipeline_ptr` remains alive until this thread joins in Drop.
                                    let bus_suffix = unsafe { api.pop_bus_error(pipeline_ptr) }
                                        .map(|b| format!(" (bus: {b})"))
                                        .unwrap_or_default();
                                    let msg = format!(
                                        "vah264dec DMA-BUF reader stopped: {e}{bus_suffix}"
                                    );
                                    if let Ok(mut last) = last_bus_error.lock() {
                                        *last = Some(msg.clone());
                                    }
                                    if !dmabuf_emitted_frame.load(Ordering::Acquire) {
                                        dmabuf_failed_async.store(true, Ordering::Release);
                                    }
                                    let _ = tx.send(Err(MediaError::Unavailable(msg)));
                                    if let Some(ref wake) = on_frame {
                                        wake();
                                    }
                                    break;
                                }
                            };
                            if let Err(e) = dmabuf.wait_read_ready(25) {
                                if let Ok(mut pending) = pending_by_pts.lock() {
                                    pending.remove(&pts);
                                }
                                let _ = tx.send(Err(decoder_fence_error(e)));
                                if let Some(wake) = &on_frame {
                                    wake();
                                }
                                continue;
                            }
                            dmabuf_emitted_frame.store(true, Ordering::Release);
                            let decode_done_us = now_monotonic_us();
                            let meta = take_pending_meta(
                                &pending_by_pts,
                                &pending_fifo,
                                pts,
                                decode_done_us,
                            );
                            let vf = VideoFrame {
                                frame_id: meta.frame_id,
                                width: dmabuf.width,
                                height: dmabuf.height,
                                pixel_format: PixelFormat::Nv12,
                                matrix: negotiated_matrix,
                                is_keyframe: meta.is_keyframe,
                                capture_ts_us: meta.capture_ts_us,
                                decode_done_us,
                                backing: FrameBacking::LinuxDmabuf(dmabuf),
                            };
                            if tx
                                .send(Ok(LinuxDecodedFrame {
                                    frame: vf,
                                    reasm_done_us: meta.reasm_done_us,
                                }))
                                .is_err()
                            {
                                break;
                            }
                            if let Some(ref wake) = on_frame {
                                wake();
                            }
                        }
                    })
                    .map_err(|e| {
                        MediaError::Unavailable(format!("spawn avc dmabuf reader: {e}"))
                    })?;

                Ok((reader_thread, (rx, exit_state)))
            },
            "gst-avc-dmabuf-init-teardown",
        )?;

        self.in_proc = Some(in_proc);
        self.reader_thread = Some(reader_thread);
        self.rx = Some(ReaderChannel::with_exit_state(
            rx,
            "Linux VA-API H.264 DMA-BUF decoder",
            exit_state,
        ));
        self.zero_copy_dmabuf = true;
        Ok(())
    }

    fn spawn_cpu_nv12_pipeline(&mut self) -> Result<(), MediaError> {
        let _ = validate_avc_dimensions(self.width, self.height)?;
        let api = GstApi::get().map_err(MediaError::Unavailable)?;
        let desc = "appsrc name=src is-live=true format=time do-timestamp=false \
                    caps=video/x-h264,stream-format=byte-stream,alignment=au \
                    ! h264parse \
                    ! vah264dec \
                    ! video/x-raw,format=NV12 \
                    ! appsink name=sink sync=false drop=false max-buffers=4";
        let (pipeline, appsrc, appsink) = build_pipeline_handles(api, desc)?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let in_proc = InProcessPipeline {
            api,
            pipeline,
            appsrc,
            appsink,
            stop_flag,
            send_eos_on_stop: false,
        };

        let (pool_tx, pool_rx) = mpsc::channel::<Nv12Buffer>();
        for _ in 0..CPU_NV12_POOL_SIZE {
            let _ = pool_tx.send(Nv12Buffer::new(self.width, self.height, self.matrix));
        }

        let pending_by_pts = Arc::clone(&self.pending_by_pts);
        let pending_fifo = Arc::clone(&self.pending_fifo);
        let last_bus_error = Arc::clone(&self.last_bus_error);
        let on_frame = self.on_frame.clone();
        let fallback_w = self.width;
        let fallback_h = self.height;
        let matrix = self.matrix;

        let (in_proc, reader_thread, (rx, exit_state)) = activate_and_spawn_pipeline(
            in_proc,
            |in_proc| {
                // SAFETY: `pipeline` is a live `GstPipeline` created by `parse_launch`.
                let state_res = unsafe {
                    (in_proc.api.gst_element_set_state)(in_proc.pipeline, GST_STATE_PLAYING)
                };
                if state_res == GST_STATE_CHANGE_FAILURE {
                    return Err(MediaError::Unavailable(
                        "vah264dec NV12 pipeline failed to enter PLAYING state".into(),
                    ));
                }
                in_proc.send_eos_on_stop = true;
                Ok(())
            },
            |in_proc| {
                let (tx, rx) = mpsc::channel();
                let exit_state = Arc::new(ReaderExitState::default());
                let exit_state_rx = Arc::clone(&exit_state);
                let stop_rx = Arc::clone(&in_proc.stop_flag);
                let appsink_addr = in_proc.appsink as usize;
                let pipeline_addr = in_proc.pipeline as usize;
                let api = in_proc.api;

                let reader_thread = thread::Builder::new()
                    .name("plugged-in-avc-nv12-rx".into())
                    .spawn(move || {
                        let _exit_guard =
                            ReaderExitGuard(Arc::clone(&exit_state_rx), on_frame.clone());
                        let appsink_ptr = appsink_addr as *mut c_void;
                        let pipeline_ptr = pipeline_addr as *mut c_void;
                        let mut cached_caps_ptr: usize = 0;
                        let mut negotiated_matrix = matrix;

                        while !stop_rx.load(Ordering::Relaxed) {
                            // SAFETY: `appsink_ptr` stays alive until this thread joins in Drop.
                            let sample_raw = unsafe {
                                (api.gst_app_sink_try_pull_sample)(appsink_ptr, 50_000_000)
                            };
                            if sample_raw.is_null() {
                                // SAFETY: `pipeline_ptr` remains alive until this thread joins in Drop.
                                if let Some(bus_err) = unsafe { api.pop_bus_error(pipeline_ptr) } {
                                    let msg = format!("vah264dec NV12 pipeline error: {bus_err}");
                                    if let Ok(mut last) = last_bus_error.lock() {
                                        *last = Some(msg.clone());
                                    }
                                    let _ = tx.send(Err(MediaError::Unavailable(msg)));
                                    if let Some(ref wake) = on_frame {
                                        wake();
                                    }
                                    break;
                                }
                                // SAFETY: Checking EOS on live `appsink_ptr`.
                                if unsafe { (api.gst_app_sink_is_eos)(appsink_ptr) } != 0 {
                                    exit_state_rx.confirm_eos_if_requested();
                                    break;
                                }
                                continue;
                            }
                            // SAFETY: `sample_raw` is an owned `GstSample*` from `try_pull_sample`.
                            let sample = unsafe { OwnedGstSample::from_owned(api, sample_raw) };

                            // SAFETY: `sample_raw` stays alive while `sample` is held.
                            let extracted = unsafe {
                                let caps = (api.gst_sample_get_caps)(sample_raw);
                                if !caps.is_null() && (caps as usize) != cached_caps_ptr {
                                    negotiated_matrix = matrix;
                                    if let Some(cs) = api.caps_to_string(caps) {
                                        negotiated_matrix = range::negotiated(&cs, matrix);
                                    }
                                    cached_caps_ptr = caps as usize;
                                }
                                copy_nv12_from_sample(
                                    api,
                                    sample_raw,
                                    fallback_w,
                                    fallback_h,
                                    negotiated_matrix,
                                    &pool_rx,
                                )
                            };
                            drop(sample);

                            let (pts, nv12) = match extracted {
                                Ok(v) => v,
                                Err(e) => {
                                    // SAFETY: `pipeline_ptr` remains alive until this thread joins in Drop.
                                    let bus_suffix = unsafe { api.pop_bus_error(pipeline_ptr) }
                                        .map(|b| format!(" (bus: {b})"))
                                        .unwrap_or_default();
                                    let msg =
                                        format!("vah264dec NV12 reader stopped: {e}{bus_suffix}");
                                    if let Ok(mut last) = last_bus_error.lock() {
                                        *last = Some(msg.clone());
                                    }
                                    let _ = tx.send(Err(MediaError::Unavailable(msg)));
                                    if let Some(ref wake) = on_frame {
                                        wake();
                                    }
                                    break;
                                }
                            };
                            let decode_done_us = now_monotonic_us();
                            let meta = take_pending_meta(
                                &pending_by_pts,
                                &pending_fifo,
                                pts,
                                decode_done_us,
                            );
                            let vf = VideoFrame {
                                frame_id: meta.frame_id,
                                width: nv12.width,
                                height: nv12.height,
                                pixel_format: PixelFormat::Nv12,
                                matrix: negotiated_matrix,
                                is_keyframe: meta.is_keyframe,
                                capture_ts_us: meta.capture_ts_us,
                                decode_done_us,
                                backing: FrameBacking::CpuNv12(nv12),
                            };
                            if tx
                                .send(Ok(LinuxDecodedFrame {
                                    frame: vf,
                                    reasm_done_us: meta.reasm_done_us,
                                }))
                                .is_err()
                            {
                                break;
                            }
                            if let Some(ref wake) = on_frame {
                                wake();
                            }
                        }
                    })
                    .map_err(|e| MediaError::Unavailable(format!("spawn avc nv12 reader: {e}")))?;

                Ok((reader_thread, (rx, exit_state)))
            },
            "gst-avc-nv12-init-teardown",
        )?;

        self.in_proc = Some(in_proc);
        self.reader_thread = Some(reader_thread);
        self.rx = Some(ReaderChannel::with_exit_state(
            rx,
            "Linux VA-API H.264 NV12 decoder",
            exit_state,
        ));
        self.pool_tx = Some(pool_tx);
        self.zero_copy_dmabuf = false;
        Ok(())
    }

    fn reader_failure(&self) -> Option<MediaError> {
        let rx = self.rx.as_ref()?;
        let reader_gone = rx.is_closed()
            || rx.has_reader_exited()
            || self
                .reader_thread
                .as_ref()
                .is_some_and(JoinHandle::is_finished);
        if !reader_gone || rx.is_clean_eos() {
            return None;
        }
        if let Ok(last) = self.last_bus_error.lock()
            && let Some(msg) = last.clone()
        {
            return Some(MediaError::Unavailable(msg));
        }
        if let Some(in_proc) = self.in_proc.as_ref() {
            // SAFETY: `in_proc.pipeline` is a live `GstPipeline` owned by `self`.
            if let Some(bus_err) = unsafe { in_proc.api.pop_bus_error(in_proc.pipeline) } {
                return Some(MediaError::Unavailable(format!(
                    "vah264dec pipeline error: {bus_err}"
                )));
            }
        }
        Some(rx.closed_error())
    }

    /// Submit a parsed H.264 access unit into the in-process `vah264dec` pipeline.
    ///
    /// Automatically handles dynamic resolution changes by rebuilding the pipeline cleanly
    /// whenever an SPS declares dimensions different from the active pipeline, and falls back
    /// from DMA-BUF to in-process `CpuNv12` if DMA-BUF negotiation fails asynchronously.
    pub fn submit_au(
        &mut self,
        au: &AvcAccessUnit,
        frame_id: u32,
        capture_ts_us: u64,
        reasm_done_us: u64,
    ) -> Result<(), MediaError> {
        if !au.has_vcl_slice {
            return Ok(());
        }

        // Dynamic resolution change detection via SPS parsing with strict dimension validation
        // BEFORE tearing down the pipeline or allocating the 4-frame CPU pool.
        if let Some(ps) = &au.param_sets
            && let Some((sps_w, sps_h)) = parse_avc_sps_dimensions(&ps.sps)
        {
            let _ = validate_avc_dimensions(sps_w, sps_h)?;
            if sps_w != self.width || sps_h != self.height {
                self.width = sps_w;
                self.height = sps_h;
                if self.in_proc.is_some() {
                    self.teardown_pipeline();
                }
            }
        }

        // Handle async DMA-BUF failure latched by the reader thread before submitting more data.
        if self.dmabuf_failed_async.load(Ordering::Acquire)
            && self.try_fallback_to_cpu_nv12()
            && !au.is_keyframe
        {
            return Err(MediaError::AwaitingKeyframe);
        }

        if self.in_proc.is_none() {
            if !au.is_keyframe {
                return Err(MediaError::AwaitingKeyframe);
            }
            self.spawn_pipeline()?;
        }
        if let Some(err) = self.reader_failure() {
            if self.try_fallback_to_cpu_nv12() {
                if !au.is_keyframe {
                    return Err(MediaError::AwaitingKeyframe);
                }
                self.spawn_cpu_nv12_pipeline()?;
            } else {
                return Err(err);
            }
        }

        match self.push_au_to_active_pipeline(au, frame_id, capture_ts_us, reasm_done_us) {
            Ok(()) => Ok(()),
            Err(err) => {
                if self.try_fallback_to_cpu_nv12() {
                    if !au.is_keyframe {
                        return Err(MediaError::AwaitingKeyframe);
                    }
                    self.spawn_cpu_nv12_pipeline()?;
                    self.push_au_to_active_pipeline(au, frame_id, capture_ts_us, reasm_done_us)
                } else {
                    Err(err)
                }
            }
        }
    }

    fn push_au_to_active_pipeline(
        &mut self,
        au: &AvcAccessUnit,
        frame_id: u32,
        capture_ts_us: u64,
        reasm_done_us: u64,
    ) -> Result<(), MediaError> {
        // Append trailing AUD (`00 00 00 01 09 F0`) so `h264parse` flushes this AU immediately.
        avc_au_to_annex_b(
            au.param_sets.as_ref(),
            &au.avcc_payload,
            &mut self.annex_b_buf,
            true,
        )?;

        let in_proc = self
            .in_proc
            .as_ref()
            .ok_or_else(|| MediaError::Unavailable("vah264dec pipeline missing".into()))?;
        let pts = (frame_id as u64).saturating_mul(1_000_000);
        if let Ok(mut map) = self.pending_by_pts.lock() {
            if map.len() > 64 {
                map.retain(|&k, _| k + 64_000_000 >= pts);
            }
            map.insert(
                pts,
                SubmittedMeta {
                    frame_id,
                    capture_ts_us,
                    reasm_done_us,
                    is_keyframe: au.is_keyframe,
                },
            );
        }
        // SAFETY: Allocate one GstBuffer holding the full Annex-B AU, tag PTS for matching, and
        // transfer ownership to `gst_app_src_push_buffer`.
        let flow = unsafe {
            let gbuf = (in_proc.api.gst_buffer_new_allocate)(
                ptr::null_mut(),
                self.annex_b_buf.len(),
                ptr::null_mut(),
            );
            if gbuf.is_null() {
                if let Ok(mut map) = self.pending_by_pts.lock() {
                    map.remove(&pts);
                }
                return Err(MediaError::Unavailable(
                    "gst_buffer_new_allocate failed".into(),
                ));
            }
            let _ = (in_proc.api.gst_buffer_fill)(
                gbuf,
                0,
                self.annex_b_buf.as_ptr().cast(),
                self.annex_b_buf.len(),
            );
            let hdr = &mut *gbuf.cast::<GstBufferHeader>();
            hdr.pts = pts;
            hdr.dts = pts;
            (in_proc.api.gst_app_src_push_buffer)(in_proc.appsrc, gbuf)
        };
        if flow != GST_FLOW_OK {
            if let Ok(mut map) = self.pending_by_pts.lock() {
                map.remove(&pts);
            }
            // SAFETY: `in_proc.pipeline` is a live `GstPipeline` owned by `self`.
            let bus_suffix = unsafe { in_proc.api.pop_bus_error(in_proc.pipeline) }
                .map(|b| format!(" (bus: {b})"))
                .unwrap_or_default();
            return Err(MediaError::Unavailable(format!(
                "gst_app_src_push_buffer returned flow={flow}{bus_suffix}"
            )));
        }
        Ok(())
    }

    /// Non-blocking poll for the next decoded frame.
    pub fn try_recv(&self) -> Option<Result<LinuxDecodedFrame, MediaError>> {
        self.rx.as_ref()?.try_recv()
    }

    /// Blocking receive with timeout.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<Result<LinuxDecodedFrame, MediaError>> {
        self.rx.as_ref()?.recv_timeout(timeout)
    }

    /// Send EOS and drain remaining buffered frames up to `timeout`.
    pub fn flush(&mut self, timeout: Duration) -> Vec<VideoFrame> {
        let mut out = Vec::new();
        if self.reader_failure().is_some() {
            return out;
        }
        if let Some(ref in_proc) = self.in_proc {
            if let Some(ref rx) = self.rx {
                rx.request_eos();
            }
            // SAFETY: Signals EOS on the live `appsrc` element.
            let flow = unsafe { (in_proc.api.gst_app_src_end_of_stream)(in_proc.appsrc) };
            if flow != GST_FLOW_OK {
                if let Some(ref rx) = self.rx {
                    rx.fail_eos(format!("gst_app_src_end_of_stream failed (flow={flow})"));
                }
                return out;
            }
        } else {
            return out;
        }
        let deadline = std::time::Instant::now() + timeout;
        while let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) {
            if rem.is_zero() {
                break;
            }
            match self.recv_timeout(rem) {
                Some(Ok(decoded)) => out.push(decoded.frame),
                Some(Err(_)) | None => break,
            }
        }
        out
    }
}

impl Drop for LinuxVaapiAvcDecoder {
    fn drop(&mut self) {
        self.teardown_pipeline();
    }
}

fn build_pipeline_handles(
    api: &'static GstApi,
    desc: &str,
) -> Result<(*mut c_void, *mut c_void, *mut c_void), MediaError> {
    let pipeline = api.parse_launch(desc).map_err(MediaError::Unavailable)?;
    // SAFETY: `pipeline` is a live `GstPipeline` just created by `parse_launch`.
    let appsrc = unsafe { api.bin_get_by_name(pipeline, "src") }.map_err(|e| {
        unref_gst_objects_bounded(
            "linux-avc-decoder-partial-cleanup",
            api,
            vec![pipeline as usize],
            None,
        );
        MediaError::Unavailable(e)
    })?;
    // SAFETY: `pipeline` is a live `GstPipeline` just created by `parse_launch`.
    let appsink = unsafe { api.bin_get_by_name(pipeline, "sink") }.map_err(|e| {
        unref_gst_objects_bounded(
            "linux-avc-decoder-partial-cleanup",
            api,
            vec![appsrc as usize, pipeline as usize],
            None,
        );
        MediaError::Unavailable(e)
    })?;
    Ok((pipeline, appsrc, appsink))
}

fn take_pending_meta(
    pending_by_pts: &Mutex<HashMap<u64, SubmittedMeta>>,
    pending_fifo: &Mutex<VecDeque<SubmittedMeta>>,
    pts: u64,
    decode_done_us: u64,
) -> SubmittedMeta {
    if pts != GST_CLOCK_TIME_NONE
        && let Ok(mut map) = pending_by_pts.lock()
        && let Some(meta) = map.remove(&pts)
    {
        return meta;
    }
    pending_fifo
        .lock()
        .ok()
        .and_then(|mut q| q.pop_front())
        .unwrap_or(SubmittedMeta {
            frame_id: 0,
            capture_ts_us: 0,
            reasm_done_us: decode_done_us,
            is_keyframe: false,
        })
}

/// # Safety
/// `sample_raw` must be a live `GstSample*` kept alive by `sample`.
unsafe fn extract_dmabuf_from_sample(
    api: &'static GstApi,
    sample_raw: *mut c_void,
    sample: Arc<OwnedGstSample>,
    cached_fourcc: u32,
    cached_modifier: u64,
    fallback_w: u32,
    fallback_h: u32,
) -> Result<(u64, LinuxDmabufFrame), MediaError> {
    // SAFETY: Caller guarantees `sample_raw` is valid for the duration of `sample`.
    unsafe {
        let buf = (api.gst_sample_get_buffer)(sample_raw);
        if buf.is_null() {
            return Err(MediaError::InvalidBitstream(
                "appsink sample had null buffer".into(),
            ));
        }
        let pts = (*buf.cast::<GstBufferHeader>()).pts;
        let n_mem = (api.gst_buffer_n_memory)(buf);
        let vmeta_ptr = (api.gst_buffer_get_video_meta)(buf);
        if n_mem == 0 || vmeta_ptr.is_null() {
            return Err(MediaError::InvalidBitstream(format!(
                "DMA-BUF sample missing memory ({n_mem}) or GstVideoMeta"
            )));
        }
        let vmeta = &*vmeta_ptr;
        let fourcc_nv12 = u32::from_le_bytes(*b"NV12");
        if cached_fourcc != fourcc_nv12 || vmeta.n_planes != 2 {
            return Err(MediaError::InvalidBitstream(format!(
                "expected 2-plane NV12 DMA-BUF, got fourcc={cached_fourcc:#x} n_planes={}",
                vmeta.n_planes
            )));
        }
        let mut planes = [LinuxDmabufPlane {
            fd: -1,
            offset: 0,
            stride: 0,
            dev: 0,
            ino: 0,
        }; 2];
        for (p, slot) in planes.iter_mut().enumerate() {
            let mem_idx = if (p as u32) < n_mem { p as u32 } else { 0 };
            let mem = (api.gst_buffer_peek_memory)(buf, mem_idx);
            if mem.is_null() || (api.gst_is_dmabuf_memory)(mem) == 0 {
                return Err(MediaError::InvalidBitstream(
                    "appsink output memory is not DMA-BUF".into(),
                ));
            }
            let fd = (api.gst_dmabuf_memory_get_fd)(mem);
            if fd < 0 || vmeta.stride[p] <= 0 {
                return Err(MediaError::InvalidBitstream(
                    "DMA-BUF plane fd or stride invalid".into(),
                ));
            }
            let mut mem_off: usize = 0;
            let mut mem_max: usize = 0;
            let _ = (api.gst_memory_get_sizes)(mem, &mut mem_off, &mut mem_max);
            let (dev, ino) = stat_fd_dev_ino(fd);
            let plane_off = if mem_idx == 0 {
                vmeta.offset[p] as u64 + mem_off as u64
            } else {
                mem_off as u64
            };
            *slot = LinuxDmabufPlane {
                fd,
                offset: plane_off,
                stride: vmeta.stride[p] as u64,
                dev,
                ino,
            };
        }
        Ok((
            pts,
            LinuxDmabufFrame::from_parts(
                sample,
                if vmeta.width > 0 {
                    vmeta.width
                } else {
                    fallback_w
                },
                if vmeta.height > 0 {
                    vmeta.height
                } else {
                    fallback_h
                },
                cached_fourcc,
                cached_modifier,
                2,
                planes,
            ),
        ))
    }
}

/// # Safety
/// `sample_raw` must be a live `GstSample*` containing an NV12 `GstBuffer`.
unsafe fn copy_nv12_from_sample(
    api: &'static GstApi,
    sample_raw: *mut c_void,
    fallback_w: u32,
    fallback_h: u32,
    matrix: ColorMatrix,
    pool_rx: &mpsc::Receiver<Nv12Buffer>,
) -> Result<(u64, Nv12Buffer), MediaError> {
    // SAFETY: Caller guarantees `sample_raw` is valid for the duration of this call.
    unsafe {
        let buf = (api.gst_sample_get_buffer)(sample_raw);
        if buf.is_null() {
            return Err(MediaError::InvalidBitstream(
                "appsink NV12 sample had null buffer".into(),
            ));
        }
        let pts = (*buf.cast::<GstBufferHeader>()).pts;
        let vmeta_ptr = (api.gst_buffer_get_video_meta)(buf);
        let layout = if !vmeta_ptr.is_null() {
            let vm = &*vmeta_ptr;
            if vm.n_planes < 2 || vm.stride[0] <= 0 || vm.stride[1] <= 0 {
                return Err(MediaError::InvalidBitstream(
                    "NV12 GstVideoMeta invalid plane metadata".into(),
                ));
            }
            Nv12Layout {
                width: vm.width,
                height: vm.height,
                y_offset: vm.offset[0],
                y_stride: vm.stride[0] as usize,
                uv_offset: vm.offset[1],
                uv_stride: vm.stride[1] as usize,
            }
        } else {
            default_gst_nv12_layout(fallback_w, fallback_h)?
        };
        let _ = validate_avc_dimensions(layout.width, layout.height)?;

        let mut map_info = GstMapInfo {
            memory: ptr::null_mut(),
            flags: 0,
            data: ptr::null_mut(),
            size: 0,
            maxsize: 0,
            user_data: [ptr::null_mut(); 4],
            _gst_reserved: [ptr::null_mut(); 4],
        };
        if (api.gst_buffer_map)(buf, &mut map_info, GST_MAP_READ) == 0 {
            return Err(MediaError::Unavailable(
                "gst_buffer_map(READ) failed".into(),
            ));
        }
        let map_guard = GstMapGuard {
            api,
            buf,
            map_info: &mut map_info,
        };
        if map_guard.map_info.data.is_null() {
            return Err(MediaError::Unavailable(
                "gst_buffer_map(READ) returned null data".into(),
            ));
        }
        let src = std::slice::from_raw_parts(map_guard.map_info.data, map_guard.map_info.size);

        let mut nv12 = pool_rx
            .try_recv()
            .ok()
            .filter(|b| b.width == layout.width && b.height == layout.height)
            .unwrap_or_else(|| Nv12Buffer::new(layout.width, layout.height, matrix));
        nv12.matrix = matrix;

        copy_nv12_planes_from_slice(src, layout, &mut nv12)?;
        drop(map_guard);
        Ok((pts, nv12))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::avc::AvcDecoder;
    use std::io::Read;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    const FIXTURE_TIMEOUT: Duration = Duration::from_secs(10);

    /// RAII guard that kills and reaps a test subprocess on early return or panic.
    struct ChildKillGuard(Option<Child>);

    impl ChildKillGuard {
        fn kill_and_wait(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for ChildKillGuard {
        fn drop(&mut self) {
            self.kill_and_wait();
        }
    }

    /// Run a subprocess to completion with a bounded timeout, draining stdout concurrently and
    /// killing/reaping the child if it exceeds `timeout`.
    fn run_command_stdout_bounded(mut cmd: Command, timeout: Duration) -> Option<Vec<u8>> {
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut stdout = child.stdout.take()?;
        let (out_tx, out_rx) = mpsc::sync_channel::<Vec<u8>>(1);
        let reader = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            let _ = out_tx.send(buf);
        });
        let mut guard = ChildKillGuard(Some(child));
        let deadline = Instant::now() + timeout;
        let status = loop {
            match guard.0.as_mut()?.try_wait() {
                Ok(Some(st)) => {
                    guard.0.take();
                    break Some(st);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        guard.kill_and_wait();
                        break None;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    guard.kill_and_wait();
                    break None;
                }
            }
        };
        let out = if status.is_some_and(|st| st.success()) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match out_rx.recv_timeout(remaining) {
                Ok(buf) => {
                    let _ = reader.join();
                    buf
                }
                Err(_) => {
                    // Detach reader if a descendant inherited stdout past the deadline.
                    drop(reader);
                    return None;
                }
            }
        } else {
            // Do not block on pipe drain after killing a timed-out or failed process in case a
            // grandchild process inherited the stdout descriptor.
            drop(reader);
            return None;
        };
        if !out.is_empty() { Some(out) } else { None }
    }

    /// Generate a short real H.264 Annex-B byte stream (one IDR + P-frames) using GStreamer CLI
    /// inside the test ONLY to exercise our in-process `vah264dec` decoder against real video.
    fn generate_h264_annex_b_fixture(width: u32, height: u32, num_frames: u32) -> Option<Vec<u8>> {
        let pipe = format!(
            "videotestsrc num-buffers={num_frames} pattern=smpte ! \
             video/x-raw,format=NV12,width={width},height={height},framerate=60/1 ! \
             vah264enc b-frames=0 key-int-max=30 aud=false ! \
             video/x-h264,stream-format=byte-stream,alignment=au ! fdsink fd=1"
        );
        let args: Vec<&str> = pipe.split_whitespace().collect();
        let mut cmd = Command::new("gst-launch-1.0");
        cmd.arg("-q").args(&args);
        run_command_stdout_bounded(cmd, FIXTURE_TIMEOUT)
    }

    #[test]
    fn validate_avc_dimensions_rejects_extreme_and_odd_sizes() {
        assert!(matches!(
            validate_avc_dimensions(0, 0),
            Err(MediaError::InvalidDimensions { .. })
        ));
        assert!(matches!(
            validate_avc_dimensions(14, 16),
            Err(MediaError::InvalidDimensions { .. })
        ));
        assert!(matches!(
            validate_avc_dimensions(641, 360),
            Err(MediaError::InvalidDimensions { .. })
        ));
        assert!(matches!(
            validate_avc_dimensions(8194, 4320),
            Err(MediaError::InvalidDimensions { .. })
        ));
        assert!(matches!(
            validate_avc_dimensions(8192, 4322),
            Err(MediaError::InvalidDimensions { .. })
        ));
        assert!(matches!(
            validate_avc_dimensions(16384, 16384),
            Err(MediaError::InvalidDimensions { .. })
        ));
        assert!(matches!(
            validate_avc_dimensions(u32::MAX - 1, 2),
            Err(MediaError::InvalidDimensions { .. })
        ));

        // Valid boundaries.
        assert!(validate_avc_dimensions(16, 16).is_ok());
        assert!(validate_avc_dimensions(642, 360).is_ok());
        assert!(validate_avc_dimensions(1920, 1080).is_ok());
        assert!(validate_avc_dimensions(8192, 4320).is_ok());

        // Extreme SPS NALU decoded via parse_avc_sps_dimensions must fail validation.
        fn write_bits(bits: &mut Vec<u8>, val: u32, n: usize) {
            for i in (0..n).rev() {
                bits.push(((val >> i) & 1) as u8);
            }
        }
        fn write_ue(bits: &mut Vec<u8>, val: u32) {
            let code = val + 1;
            let len = 32 - code.leading_zeros() as usize;
            for _ in 0..(len - 1) {
                bits.push(0);
            }
            write_bits(bits, code, len);
        }
        let mut bits = Vec::new();
        write_bits(&mut bits, 66, 8);
        write_bits(&mut bits, 0xC0, 8);
        write_bits(&mut bits, 52, 8);
        write_ue(&mut bits, 0);
        write_ue(&mut bits, 0);
        write_ue(&mut bits, 2);
        write_ue(&mut bits, 1);
        write_bits(&mut bits, 0, 1);
        write_ue(&mut bits, 1023); // 1024 * 16 = 16384 px wide
        write_ue(&mut bits, 511); // 512 * 16 = 8192 px high
        write_bits(&mut bits, 1, 1);
        write_bits(&mut bits, 1, 1);
        write_bits(&mut bits, 0, 1);
        write_bits(&mut bits, 0, 1);
        let mut sps = vec![0x67];
        for chunk in bits.chunks(8) {
            let mut b = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                b |= bit << (7 - i);
            }
            sps.push(b);
        }
        let (w, h) = parse_avc_sps_dimensions(&sps).expect("parse extreme SPS");
        assert_eq!((w, h), (16384, 8192));
        assert!(matches!(
            validate_avc_dimensions(w, h),
            Err(MediaError::InvalidDimensions { .. })
        ));
    }

    #[test]
    fn nv12_copy_handles_non_4_aligned_default_stride_and_video_meta_offsets() {
        // 642x360: GStreamer default NV12 rounds row stride up to 644 (4-byte aligned).
        let layout = default_gst_nv12_layout(642, 360).expect("default 642x360 layout");
        assert_eq!(layout.y_stride, 644);
        assert_eq!(layout.uv_stride, 644);
        assert_eq!(layout.y_offset, 0);
        assert_eq!(layout.uv_offset, 644 * 360);

        let mut src = vec![0xAAu8; layout.uv_offset + layout.uv_stride * 180];
        for row in 0..360usize {
            let row_start = layout.y_offset + row * layout.y_stride;
            for col in 0..642usize {
                src[row_start + col] = ((row + col) % 251) as u8;
            }
        }
        for row in 0..180usize {
            let row_start = layout.uv_offset + row * layout.uv_stride;
            for col in 0..642usize {
                src[row_start + col] = ((row * 3 + col) % 239) as u8;
            }
        }

        let mut dst = Nv12Buffer::new(642, 360, ColorMatrix::Bt709Full);
        copy_nv12_planes_from_slice(&src, layout, &mut dst).expect("copy padded 642x360 NV12");
        for row in 0..360usize {
            let dst_row = &dst.y_plane[row * dst.y_stride..row * dst.y_stride + 642];
            assert!(
                dst_row
                    .iter()
                    .enumerate()
                    .all(|(col, &v)| v == ((row + col) % 251) as u8)
            );
        }
        for row in 0..180usize {
            let dst_row = &dst.uv_plane[row * dst.uv_stride..row * dst.uv_stride + 642];
            assert!(
                dst_row
                    .iter()
                    .enumerate()
                    .all(|(col, &v)| v == ((row * 3 + col) % 239) as u8)
            );
        }

        // Custom GstVideoMeta layout with extra plane gap and distinct Y/UV strides.
        let custom = Nv12Layout {
            width: 32,
            height: 16,
            y_offset: 64,
            y_stride: 48,
            uv_offset: 64 + 48 * 20,
            uv_stride: 64,
        };
        let mut custom_src = vec![0xEEu8; custom.uv_offset + custom.uv_stride * 8];
        for row in 0..16usize {
            custom_src[custom.y_offset + row * custom.y_stride
                ..custom.y_offset + row * custom.y_stride + 32]
                .fill(row as u8);
        }
        for row in 0..8usize {
            custom_src[custom.uv_offset + row * custom.uv_stride
                ..custom.uv_offset + row * custom.uv_stride + 32]
                .fill((100 + row) as u8);
        }
        let mut custom_dst = Nv12Buffer::new(32, 16, ColorMatrix::Bt709Full);
        copy_nv12_planes_from_slice(&custom_src, custom, &mut custom_dst)
            .expect("copy custom GstVideoMeta NV12");
        for row in 0..16usize {
            assert!(
                custom_dst.y_plane[row * 32..(row + 1) * 32]
                    .iter()
                    .all(|&v| v == row as u8)
            );
        }
        for row in 0..8usize {
            assert!(
                custom_dst.uv_plane[row * 32..(row + 1) * 32]
                    .iter()
                    .all(|&v| v == (100 + row) as u8)
            );
        }

        // Truncated buffer (1 byte short of the last active UV byte) rejected cleanly.
        let exact_uv_end = layout.uv_offset + layout.uv_stride * 179 + 642;
        assert!(matches!(
            copy_nv12_planes_from_slice(&src[..exact_uv_end - 1], layout, &mut dst),
            Err(MediaError::InvalidBitstream(_))
        ));

        // Tightly packed fast path (640x360).
        let tight = Nv12Layout {
            width: 640,
            height: 360,
            y_offset: 0,
            y_stride: 640,
            uv_offset: 640 * 360,
            uv_stride: 640,
        };
        let tight_src: Vec<u8> = (0..(640 * 360 + 640 * 180))
            .map(|i| (i % 256) as u8)
            .collect();
        let mut tight_dst = Nv12Buffer::new(640, 360, ColorMatrix::Bt709Full);
        copy_nv12_planes_from_slice(&tight_src, tight, &mut tight_dst)
            .expect("copy tight 640x360 NV12");
        assert_eq!(tight_dst.y_plane, &tight_src[..640 * 360]);
        assert_eq!(tight_dst.uv_plane, &tight_src[640 * 360..]);
    }

    #[test]
    fn run_command_stdout_bounded_enforces_timeout() {
        let mut ok_cmd = Command::new("sh");
        ok_cmd.args(["-c", "printf ok"]);
        assert_eq!(
            run_command_stdout_bounded(ok_cmd, Duration::from_secs(2)),
            Some(b"ok".to_vec())
        );

        let mut slow_cmd = Command::new("sh");
        slow_cmd.args(["-c", "sleep 5; printf late"]);
        let start = Instant::now();
        assert_eq!(
            run_command_stdout_bounded(slow_cmd, Duration::from_millis(80)),
            None
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    fn split_annex_b_access_units(stream: &[u8]) -> Vec<Vec<u8>> {
        // Split at each SPS (7) or new slice (1 or 5) after a prior slice so each item is 1 AU.
        let mut nalus: Vec<&[u8]> = Vec::new();
        let mut i = 0usize;
        let find_sc = |data: &[u8], mut pos: usize| -> Option<(usize, usize)> {
            while pos + 3 <= data.len() {
                if data[pos] == 0 && data[pos + 1] == 0 {
                    if pos + 3 < data.len() && data[pos + 2] == 0 && data[pos + 3] == 1 {
                        return Some((pos, 4));
                    }
                    if data[pos + 2] == 1 {
                        return Some((pos, 3));
                    }
                }
                pos += 1;
            }
            None
        };
        while let Some((sc, sc_len)) = find_sc(stream, i) {
            let start = sc + sc_len;
            let end = find_sc(stream, start)
                .map(|(p, _)| p)
                .unwrap_or(stream.len());
            if start < end {
                nalus.push(&stream[sc..end]);
            }
            i = end;
        }

        let mut aus = Vec::new();
        let mut cur = Vec::new();
        let mut cur_has_vcl = false;
        for nalu in nalus {
            let sc_len = if nalu.starts_with(&[0, 0, 0, 1]) {
                4
            } else {
                3
            };
            let nt = nalu[sc_len] & 0x1F;
            if cur_has_vcl && matches!(nt, 1..=9) {
                aus.push(std::mem::take(&mut cur));
                cur_has_vcl = false;
            }
            if (1..=5).contains(&nt) {
                cur_has_vcl = true;
            }
            cur.extend_from_slice(nalu);
        }
        if !cur.is_empty() && cur_has_vcl {
            aus.push(cur);
        }
        aus
    }

    #[test]
    fn vah264dec_live_decode_dmabuf_and_nv12_with_dynamic_res_change() {
        if !Path::new(VAAPI_RENDER_NODE).exists() {
            eprintln!("skipping vah264dec live test: {VAAPI_RENDER_NODE} absent");
            return;
        }
        let Some(stream_640) = generate_h264_annex_b_fixture(640, 360, 12) else {
            eprintln!("skipping vah264dec live test: unable to generate H.264 fixture");
            return;
        };
        let Some(stream_1280) = generate_h264_annex_b_fixture(1280, 720, 6) else {
            eprintln!("skipping vah264dec live test: unable to generate 720p H.264 fixture");
            return;
        };
        let aus_640 = split_annex_b_access_units(&stream_640);
        let aus_1280 = split_annex_b_access_units(&stream_1280);
        assert!(
            aus_640.len() >= 10,
            "expected >=10 AUs, got {}",
            aus_640.len()
        );
        assert!(
            aus_1280.len() >= 5,
            "expected >=5 720p AUs, got {}",
            aus_1280.len()
        );

        for mode in [AvcOutputMode::PreferZeroCopy, AvcOutputMode::CpuNv12] {
            let mut dec = AvcDecoder::with_output_mode(640, 360, ColorMatrix::Bt709Full, mode)
                .expect("create AvcDecoder");
            let mut latencies_us = Vec::new();
            let mut decoded_640 = 0usize;
            for au in &aus_640 {
                let t0 = Instant::now();
                if let Some(frame) = dec.decode_access_unit(au).expect("decode 640x360 AU") {
                    latencies_us.push(t0.elapsed().as_micros() as u64);
                    assert_eq!((frame.width, frame.height), (640, 360));
                    if mode == AvcOutputMode::CpuNv12 {
                        assert!(matches!(frame.backing, FrameBacking::CpuNv12(_)));
                        frame
                            .with_nv12_planes(|p| {
                                assert_eq!(p.width, 640);
                                assert_eq!(p.height, 360);
                                assert!(!p.y_plane.is_empty());
                                assert!(!p.uv_plane.is_empty());
                            })
                            .expect("read CPU NV12 planes");
                    } else {
                        assert!(
                            matches!(
                                frame.backing,
                                FrameBacking::LinuxDmabuf(_) | FrameBacking::CpuNv12(_)
                            ),
                            "unexpected backing"
                        );
                    }
                    decoded_640 += 1;
                }
            }
            assert!(
                decoded_640 >= 8,
                "mode={mode:?} backend={} decoded only {decoded_640}/{} 640x360 frames",
                dec.backend_name(),
                aus_640.len()
            );

            // Dynamic resolution change: 640x360 -> 1280x720 mid-stream!
            let mut decoded_1280 = 0usize;
            for au in &aus_1280 {
                if let Some(frame) = dec.decode_access_unit(au).expect("decode 1280x720 AU") {
                    assert_eq!((frame.width, frame.height), (1280, 720));
                    decoded_1280 += 1;
                }
            }
            assert!(
                decoded_1280 >= 4,
                "mode={mode:?} backend={} decoded only {decoded_1280}/{} 1280x720 frames after res change",
                dec.backend_name(),
                aus_1280.len()
            );

            latencies_us.sort_unstable();
            let med = latencies_us[latencies_us.len() / 2];
            let p95 = latencies_us[(latencies_us.len() * 95) / 100];
            eprintln!(
                "vah264dec mode={mode:?} backend={} 640x360_decoded={decoded_640} 1280x720_decoded={decoded_1280} med={med}us p95={p95}us",
                dec.backend_name()
            );
        }
    }
}
