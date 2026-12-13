//! Linux hardware-accelerated HEVC decoder & encoder backend (AMD/Intel VA-API on
//! `/dev/dri/renderD128` with zero-copy `DMA-BUF` export and in-process `GstApi`).
//!
//! Runtime `dlopen` of OS-installed GStreamer 1.x libraries keeps `plugged-in-media`
//! strictly `Apache-2.0 OR MIT` with zero C `-dev` headers at compile time while
//! eliminating subprocess forks, UDP loopback AU splitting, 1 MB pipe readback, and
//! 3.11 MB/frame CPU copies.

pub mod encode;
pub mod gst_ffi;
pub mod opus;
mod range;

pub use encode::{LinuxEncoderSource, LinuxVaapiHevcEncoder, prewarm_vaapi_encoder_plugins};

/// Pre-warm GStreamer `dlopen` + VA-API HEVC decoder plugin (`vah265dec`) once per Linux process.
pub fn prewarm_vaapi_decoder_plugins() {
    static PREWARMED: std::sync::Once = std::sync::Once::new();
    PREWARMED.call_once(|| {
        if !Path::new("/dev/dri/renderD128").exists() {
            return;
        }
        let Ok(api) = GstApi::get() else {
            return;
        };
        if let Ok(pipeline) = api.parse_launch("h265parse ! vah265dec ! fakesink") {
            // SAFETY: `pipeline` is an owned `GstPipeline` from `parse_launch`. Transitioning
            // `NULL -> READY -> NULL` opens `/dev/dri/renderD128` and executes `vaInitialize()`
            // asynchronously off the TTFF critical path before releasing the pipeline.
            unsafe {
                let _ = (api.gst_element_set_state)(pipeline, GST_STATE_READY);
                let _ = (api.gst_element_set_state)(pipeline, GST_STATE_NULL);
                (api.gst_object_unref)(pipeline);
            }
        }
    });
}

use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::io::Read;
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::linux::gst_ffi::{
    GST_CLOCK_TIME_NONE, GST_FLOW_OK, GST_STATE_CHANGE_FAILURE, GST_STATE_NULL, GST_STATE_PLAYING,
    GST_STATE_READY, GstApi, GstBufferHeader, OwnedGstSample, parse_drm_format_caps,
    propose_video_meta_allocation, wait_dmabuf_read_ready,
};
use crate::now_monotonic_us;
use crate::types::{
    ColorMatrix, EncodedFrame, FrameBacking, MediaError, Nv12Buffer, PixelFormat, VideoFrame,
};

/// Single plane descriptor of a Linux GPU-resident `DMA-BUF` surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinuxDmabufPlane {
    pub fd: i32,
    pub offset: u64,
    pub stride: u64,
    pub dev: u64,
    pub ino: u64,
}

/// Zero-copy Linux VA-API `DMA-BUF` frame backed by a pinned `GstSample`.
///
/// Cloning is O(1) (`Arc` refcount) and keeps the underlying VA-API surface alive until every
/// Vulkan GPU submission referencing it has finished.
#[derive(Clone)]
pub struct LinuxDmabufFrame {
    sample: Arc<OwnedGstSample>,
    pub width: u32,
    pub height: u32,
    pub drm_fourcc: u32,
    pub drm_modifier: u64,
    pub num_planes: usize,
    pub planes: [LinuxDmabufPlane; 2],
}

impl LinuxDmabufFrame {
    /// Wait for Linux kernel implicit write fences (`DMA_BUF_IOCTL_EXPORT_SYNC_FILE` + `poll`)
    /// on all unique backing DMA-BUF objects before Vulkan reads from them.
    pub fn wait_read_ready(&self, timeout_ms: i32) -> Result<(), MediaError> {
        if self.num_planes == 0 {
            return Err(MediaError::InvalidBitstream("DMA-BUF has 0 planes".into()));
        }
        let fd0 = self.planes[0].fd;
        if fd0 < 0 {
            return Err(MediaError::InvalidBitstream("DMA-BUF plane 0 fd invalid".into()));
        }
        wait_dmabuf_read_ready(fd0, timeout_ms).map_err(MediaError::Unavailable)?;
        if self.num_planes > 1 {
            let fd1 = self.planes[1].fd;
            if fd1 < 0 {
                return Err(MediaError::InvalidBitstream("DMA-BUF plane 1 fd invalid".into()));
            }
            if fd1 != fd0 {
                wait_dmabuf_read_ready(fd1, timeout_ms).map_err(MediaError::Unavailable)?;
            }
        }
        Ok(())
    }

    /// Returns `true` when all planes share a single backing DMA-BUF object (non-disjoint).
    pub fn is_single_bo(&self) -> bool {
        self.num_planes <= 1
            || (self.planes[0].dev == self.planes[1].dev && self.planes[0].ino == self.planes[1].ino)
    }

    /// Duplicate a plane's DMA-BUF fd with `FD_CLOEXEC` for Vulkan `VkImportMemoryFdInfoKHR`.
    pub fn dup_plane_fd(&self, plane_idx: usize) -> Option<OwnedFd> {
        let plane = self.planes.get(plane_idx)?;
        if plane.fd < 0 {
            return None;
        }
        // SAFETY: `plane.fd` is owned by `self.sample` for the lifetime of `&self`.
        let duped = unsafe { libc::fcntl(plane.fd, libc::F_DUPFD_CLOEXEC, 0) };
        if duped < 0 {
            return None;
        }
        // SAFETY: `duped` is a newly created valid fd returned by `fcntl(F_DUPFD_CLOEXEC)`.
        Some(unsafe { OwnedFd::from_raw_fd(duped) })
    }

    /// Inspect backing `OwnedGstSample` pointer identity (diagnostic/testing only).
    pub fn sample_ptr(&self) -> *mut c_void {
        self.sample.raw()
    }
}

fn stat_fd_dev_ino(fd: i32) -> (u64, u64) {
    if fd < 0 {
        return (0, 0);
    }
    // SAFETY: `libc::stat` is a plain-old-data C struct where all-zeroes is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat` writes into our valid stack `libc::stat` for live `fd`.
    if unsafe { libc::fstat(fd, &mut st) } == 0 {
        (st.st_dev as u64, st.st_ino as u64)
    } else {
        (0, 0)
    }
}

struct SubmittedMeta {
    frame_id: u32,
    capture_ts_us: u64,
    reasm_done_us: u64,
    is_keyframe: bool,
}

/// Decoded Linux VA-API frame along with receiver-side timing metadata.
pub struct LinuxDecodedFrame {
    pub frame: VideoFrame,
    pub reasm_done_us: u64,
}

/// Decoder transport / memory backend selection for Linux VA-API A/B benchmarking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LinuxDecoderMode {
    /// Zero-copy in-process `appsrc -> h265parse -> vah265dec -> DMABuf -> appsink` (default).
    #[default]
    DmabufZeroCopy,
    /// Legacy subprocess `gst-launch-1.0 udpsrc -> vah265dec -> fdsink` over 1 MB pipe (A/B baseline).
    CpuPipe,
    /// Subprocess Vulkan Video (`vulkanh265dec`) experimental baseline.
    VulkanSubprocess,
}

struct InProcessPipeline {
    api: &'static GstApi,
    pipeline: *mut c_void,
    appsrc: *mut c_void,
    appsink: *mut c_void,
    stop_flag: Arc<AtomicBool>,
}

// SAFETY: GStreamer pipeline/element handles are accessed under exclusive `&mut self` on the
// owning decoder thread; `appsink` pull thread only pulls samples until `stop_flag` + `STATE_NULL`.
unsafe impl Send for InProcessPipeline {}

/// Persistent low-latency Linux VA-API hardware HEVC decoder outputting zero-copy `DMA-BUF`
/// [`VideoFrame`]s (with automatic or opt-in CPU-pipe fallback).
pub struct LinuxVaapiHevcDecoder {
    in_proc: Option<InProcessPipeline>,
    child: Option<Child>,
    udp_tx: Option<UdpSocket>,
    udp_dst: Option<std::net::SocketAddr>,
    reader_thread: Option<JoinHandle<()>>,
    rx: Option<mpsc::Receiver<Result<LinuxDecodedFrame, MediaError>>>,
    pool_tx: Option<mpsc::Sender<Nv12Buffer>>,
    pending_by_pts: Arc<Mutex<HashMap<u64, SubmittedMeta>>>,
    pending_fifo: Arc<Mutex<VecDeque<SubmittedMeta>>>,
    width: u32,
    height: u32,
    matrix: ColorMatrix,
    annex_b_buf: Vec<u8>,
    hw_accelerated: bool,
    zero_copy_dmabuf: bool,
    mode: LinuxDecoderMode,
    on_frame: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl LinuxVaapiHevcDecoder {
    pub fn new(width: u32, height: u32, matrix: ColorMatrix) -> Result<Self, MediaError> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(MediaError::InvalidDimensions { width, height });
        }
        Ok(Self {
            in_proc: None,
            child: None,
            udp_tx: None,
            udp_dst: None,
            reader_thread: None,
            rx: None,
            pool_tx: None,
            pending_by_pts: Arc::new(Mutex::new(HashMap::new())),
            pending_fifo: Arc::new(Mutex::new(VecDeque::new())),
            width,
            height,
            matrix,
            annex_b_buf: Vec::with_capacity(128 * 1024),
            hw_accelerated: false,
            zero_copy_dmabuf: false,
            mode: LinuxDecoderMode::DmabufZeroCopy,
            on_frame: None,
        })
    }

    /// Return a consumed CPU [`VideoFrame`]'s `Nv12Buffer` back into the pre-faulted ring pool.
    /// Zero-copy `LinuxDmabuf` frames automatically return their surface to VA-API on `Drop`.
    pub fn recycle_frame(&self, frame: VideoFrame) {
        if let FrameBacking::CpuNv12(buf) = frame.backing
            && let Some(ref tx) = self.pool_tx
        {
            let _ = tx.send(buf);
        }
    }

    /// Select explicit Linux decoder mode (`DmabufZeroCopy`, `CpuPipe`, or `VulkanSubprocess`).
    pub fn with_mode(mut self, mode: LinuxDecoderMode) -> Self {
        self.mode = mode;
        self
    }

    /// Select Vulkan Video (`vulkanh265dec`) instead of VA-API (`vah265dec`).
    pub fn with_vulkan(mut self, use_vulkan: bool) -> Self {
        if use_vulkan {
            self.mode = LinuxDecoderMode::VulkanSubprocess;
        }
        self
    }

    /// Register a zero-latency wakeup callback invoked on the reader thread the microsecond
    /// each decoded frame is ready.
    pub fn with_on_frame(mut self, on_frame: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.on_frame = Some(on_frame);
        self
    }

    /// Update the readiness callback (effective on subsequent pipeline spawn / reset).
    pub fn set_on_frame(&mut self, on_frame: Arc<dyn Fn() + Send + Sync>) {
        self.on_frame = Some(on_frame);
    }

    pub fn is_hardware_accelerated(&self) -> bool {
        self.hw_accelerated
    }

    pub fn is_zero_copy_dmabuf(&self) -> bool {
        self.zero_copy_dmabuf
    }

    fn is_started(&self) -> bool {
        self.in_proc.is_some() || self.child.is_some()
    }

    fn spawn_dmabuf_pipeline(&mut self) -> Result<(), MediaError> {
        let render_node = "/dev/dri/renderD128";
        if !Path::new(render_node).exists() {
            return Err(MediaError::Unavailable(format!(
                "{render_node} missing for VA-API DMA-BUF"
            )));
        }
        let api = GstApi::get().map_err(MediaError::Unavailable)?;

        let desc = "appsrc name=src is-live=true format=time do-timestamp=false \
                    caps=video/x-h265,stream-format=byte-stream,alignment=au \
                    ! h265parse \
                    ! vah265dec \
                    ! video/x-raw(memory:DMABuf),format=DMA_DRM \
                    ! appsink name=sink sync=false drop=false max-buffers=4";
        let pipeline = api.parse_launch(desc).map_err(MediaError::Unavailable)?;
        // SAFETY: `pipeline` is a live `GstPipeline` just created by `parse_launch`.
        let appsrc = unsafe { api.bin_get_by_name(pipeline, "src") }.map_err(|e| {
            // SAFETY: Unref newly created pipeline on setup error.
            unsafe { (api.gst_object_unref)(pipeline) };
            MediaError::Unavailable(e)
        })?;
        // SAFETY: `pipeline` is a live `GstPipeline` just created by `parse_launch`.
        let appsink = unsafe { api.bin_get_by_name(pipeline, "sink") }.map_err(|e| {
                // SAFETY: Unref acquired elements on setup error.
                unsafe {
                    (api.gst_object_unref)(appsrc);
                    (api.gst_object_unref)(pipeline);
                }
                MediaError::Unavailable(e)
            })?;

        // Advertise `GST_VIDEO_META_API_TYPE` in `appsink`'s allocation query so `vah265dec`
        // negotiates zero-copy `memory:DMABuf` (`DMA_DRM`) directly with zero `hwdownload`!
        // SAFETY: `appsink` is a live `GstAppSink` returned by `gst_bin_get_by_name`.
        let state_res = unsafe {
            let cbs = (api.gst_app_sink_simple_callbacks_new)();
            (api.gst_app_sink_simple_callbacks_set_propose_allocation)(
                cbs,
                propose_video_meta_allocation,
                ptr::null_mut(),
                ptr::null_mut(),
            );
            (api.gst_app_sink_set_simple_callbacks)(appsink, cbs);
            (api.gst_element_set_state)(pipeline, GST_STATE_PLAYING)
        };
        if state_res == GST_STATE_CHANGE_FAILURE {
            // SAFETY: Clean up all owned GStreamer handles if transitioning to PLAYING failed.
            unsafe {
                let _ = (api.gst_element_set_state)(pipeline, GST_STATE_NULL);
                (api.gst_object_unref)(appsrc);
                (api.gst_object_unref)(appsink);
                (api.gst_object_unref)(pipeline);
            }
            return Err(MediaError::Unavailable(
                "DMA-BUF GStreamer pipeline failed to enter PLAYING state".into(),
            ));
        }

        let (tx, rx) = mpsc::channel();
        let pending_by_pts = Arc::clone(&self.pending_by_pts);
        let pending_fifo = Arc::clone(&self.pending_fifo);
        let on_frame = self.on_frame.clone();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_rx = Arc::clone(&stop_flag);
        let fallback_w = self.width;
        let fallback_h = self.height;
        let matrix = self.matrix;
        let appsink_addr = appsink as usize;

        let reader_thread = thread::Builder::new()
            .name("plugged-in-linux-dmabuf-rx".into())
            .spawn(move || {
                let appsink_ptr = appsink_addr as *mut c_void;
                let mut cached_caps_ptr: usize = 0;
                let mut negotiated_matrix = matrix;
                let mut cached_fourcc: u32 = u32::from_le_bytes(*b"NV12");
                let mut cached_modifier: u64 = 0;

                while !stop_rx.load(Ordering::Relaxed) {
                    // Pull next decoded DMA-BUF sample with a 50 ms timeout so Drop/EOS exits fast.
                    // SAFETY: `appsink_ptr` stays alive until this thread joins in `Drop`.
                    let sample_raw =
                        unsafe { (api.gst_app_sink_try_pull_sample)(appsink_ptr, 50_000_000) };
                    if sample_raw.is_null() {
                        // SAFETY: Checking EOS on live `appsink_ptr`.
                        if unsafe { (api.gst_app_sink_is_eos)(appsink_ptr) } != 0 {
                            break;
                        }
                        continue;
                    }
                    // SAFETY: `sample_raw` is a newly pulled owned `GstSample*`.
                    let sample = unsafe { OwnedGstSample::from_owned(api, sample_raw) };

                    // SAFETY: `sample_raw` is pinned by `sample`; inspect caps, buffer, video meta,
                    // and DMA-BUF memory fds.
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

                        let buf = (api.gst_sample_get_buffer)(sample_raw);
                        if buf.is_null() {
                            Err(MediaError::InvalidBitstream("appsink sample had null buffer".into()))
                        } else {
                            let pts = (*buf.cast::<GstBufferHeader>()).pts;
                            let n_mem = (api.gst_buffer_n_memory)(buf);
                            let vmeta_ptr = (api.gst_buffer_get_video_meta)(buf);
                            if n_mem == 0 || vmeta_ptr.is_null() {
                                Err(MediaError::InvalidBitstream(format!(
                                    "DMA-BUF sample missing memory ({n_mem}) or GstVideoMeta"
                                )))
                            } else {
                                let vmeta = &*vmeta_ptr;
                                let fourcc_nv12 = u32::from_le_bytes(*b"NV12");
                                if cached_fourcc != fourcc_nv12 || vmeta.n_planes != 2 {
                                    Err(MediaError::InvalidBitstream(format!(
                                        "expected 2-plane NV12 DMA-BUF, got fourcc={cached_fourcc:#x} n_planes={}",
                                        vmeta.n_planes
                                    )))
                                } else {
                                    let n_planes = 2usize;
                                    let mut planes = [LinuxDmabufPlane {
                                        fd: -1,
                                        offset: 0,
                                        stride: 0,
                                        dev: 0,
                                        ino: 0,
                                    }; 2];
                                    let mut valid = true;
                                    for (p, slot) in planes.iter_mut().enumerate().take(n_planes) {
                                        let mem_idx = if (p as u32) < n_mem { p as u32 } else { 0 };
                                        let mem = (api.gst_buffer_peek_memory)(buf, mem_idx);
                                        if mem.is_null() || (api.gst_is_dmabuf_memory)(mem) == 0 {
                                            valid = false;
                                            break;
                                        }
                                        let fd = (api.gst_dmabuf_memory_get_fd)(mem);
                                        if fd < 0 || vmeta.stride[p] <= 0 {
                                            valid = false;
                                            break;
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
                                    if !valid {
                                        Err(MediaError::InvalidBitstream(
                                            "appsink output memory is not a valid 2-plane DMA-BUF".into(),
                                        ))
                                    } else {
                                        Ok((
                                            pts,
                                            LinuxDmabufFrame {
                                                sample,
                                                width: if vmeta.width > 0 { vmeta.width } else { fallback_w },
                                                height: if vmeta.height > 0 { vmeta.height } else { fallback_h },
                                                drm_fourcc: cached_fourcc,
                                                drm_modifier: cached_modifier,
                                                num_planes: n_planes,
                                                planes,
                                            },
                                        ))
                                    }
                                }
                            }
                        }
                    };

                    let (pts, dmabuf) = match extracted {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    };
                    // Wait for AMD/Intel VCN hardware decode write fence on the dedicated decoder
                    // thread with checked error/timeout handling so Vulkan never samples unwritten surfaces.
                    if let Err(e) = dmabuf.wait_read_ready(25) {
                        let _ = tx.send(Err(e));
                        continue;
                    }
                    let decode_done_us = now_monotonic_us();

                    let meta = if pts != GST_CLOCK_TIME_NONE {
                        pending_by_pts
                            .lock()
                            .ok()
                            .and_then(|mut m| m.remove(&pts))
                    } else {
                        None
                    }
                    .or_else(|| pending_fifo.lock().ok().and_then(|mut q| q.pop_front()))
                    .unwrap_or(SubmittedMeta {
                        frame_id: 0,
                        capture_ts_us: 0,
                        reasm_done_us: decode_done_us,
                        is_keyframe: false,
                    });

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
                // SAFETY: Clean up GStreamer elements if spawning the pull thread failed.
                unsafe {
                    let _ = (api.gst_element_set_state)(pipeline, GST_STATE_NULL);
                    (api.gst_object_unref)(appsrc);
                    (api.gst_object_unref)(appsink);
                    (api.gst_object_unref)(pipeline);
                }
                MediaError::Unavailable(format!("spawn dmabuf reader: {e}"))
            })?;

        self.in_proc = Some(InProcessPipeline {
            api,
            pipeline,
            appsrc,
            appsink,
            stop_flag,
        });
        self.reader_thread = Some(reader_thread);
        self.rx = Some(rx);
        self.hw_accelerated = true;
        self.zero_copy_dmabuf = true;
        Ok(())
    }

    fn spawn_subprocess_pipeline(&mut self) -> Result<(), MediaError> {
        let render_node = "/dev/dri/renderD128";
        let use_vaapi = Path::new(render_node).exists();
        let use_vulkan = self.mode == LinuxDecoderMode::VulkanSubprocess;

        let probe_sock = UdpSocket::bind("127.0.0.1:0")
            .map_err(|e| MediaError::Unavailable(format!("bind local UDP probe: {e}")))?;
        let port = probe_sock
            .local_addr()
            .map_err(|e| MediaError::Unavailable(format!("local_addr: {e}")))?
            .port();
        drop(probe_sock);

        let udp_tx = UdpSocket::bind("127.0.0.1:0")
            .map_err(|e| MediaError::Unavailable(format!("bind UDP tx: {e}")))?;
        let udp_dst: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        let port_arg = format!("port={port}");
        let mut cmd = Command::new("gst-launch-1.0");
        if use_vulkan {
            cmd.args([
                "-q",
                "udpsrc",
                "address=127.0.0.1",
                &port_arg,
                "buffer-size=1048576",
                "caps=video/x-h265,stream-format=byte-stream,alignment=au",
                "!",
                "h265parse",
                "!",
                "vulkanh265dec",
                "!",
                "vulkandownload",
                "!",
                "video/x-raw,format=NV12",
                "!",
                "fdsink",
                "sync=false",
            ]);
        } else {
            cmd.args([
                "-q",
                "udpsrc",
                "address=127.0.0.1",
                &port_arg,
                "buffer-size=1048576",
                "caps=video/x-h265,stream-format=byte-stream,alignment=au",
                "!",
                "h265parse",
                "!",
                if use_vaapi { "vah265dec" } else { "avdec_h265" },
                "!",
                "video/x-raw,format=NV12",
                "!",
                "fdsink",
                "sync=false",
            ]);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        let mut child = cmd.spawn().map_err(|e| {
            MediaError::Unavailable(format!("spawn gst-launch-1.0 vah265dec pipeline: {e}"))
        })?;
        thread::sleep(Duration::from_millis(40));

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| MediaError::Unavailable("missing decoder stdout".into()))?;

        // SAFETY: `stdout.as_raw_fd()` is a live pipe fd owned by `stdout`.
        unsafe {
            let _ = libc::fcntl(stdout.as_raw_fd(), libc::F_SETPIPE_SZ, 1024 * 1024);
        }

        let (pool_tx, pool_rx) = mpsc::channel::<Nv12Buffer>();
        for _ in 0..4 {
            let _ = pool_tx.send(Nv12Buffer::new(self.width, self.height, self.matrix));
        }

        let (tx, rx) = mpsc::channel();
        let pending_fifo = Arc::clone(&self.pending_fifo);
        let on_frame = self.on_frame.clone();
        let width = self.width;
        let height = self.height;
        let matrix = self.matrix;

        let reader_thread = thread::Builder::new()
            .name("plugged-in-linux-vaapi-rx".into())
            .spawn(move || {
                loop {
                    let mut nv12 = pool_rx
                        .try_recv()
                        .unwrap_or_else(|_| Nv12Buffer::new(width, height, matrix));
                    if let Err(e) = stdout
                        .read_exact(&mut nv12.y_plane)
                        .and_then(|_| stdout.read_exact(&mut nv12.uv_plane))
                    {
                        if e.kind() != std::io::ErrorKind::UnexpectedEof {
                            let _ = tx.send(Err(MediaError::InvalidBitstream(format!(
                                "VA-API stdout read: {e}"
                            ))));
                        }
                        break;
                    }
                    let decode_done_us = now_monotonic_us();
                    let meta = pending_fifo
                        .lock()
                        .ok()
                        .and_then(|mut q| q.pop_front())
                        .unwrap_or(SubmittedMeta {
                            frame_id: 0,
                            capture_ts_us: 0,
                            reasm_done_us: decode_done_us,
                            is_keyframe: false,
                        });
                    let vf = VideoFrame {
                        frame_id: meta.frame_id,
                        width,
                        height,
                        pixel_format: PixelFormat::Nv12,
                        matrix,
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
            .map_err(|e| MediaError::Unavailable(format!("spawn decoder reader: {e}")))?;

        self.child = Some(child);
        self.udp_tx = Some(udp_tx);
        self.udp_dst = Some(udp_dst);
        self.reader_thread = Some(reader_thread);
        self.rx = Some(rx);
        self.pool_tx = Some(pool_tx);
        self.hw_accelerated = use_vaapi;
        self.zero_copy_dmabuf = false;
        Ok(())
    }

    fn spawn_pipeline(&mut self) -> Result<(), MediaError> {
        match self.mode {
            LinuxDecoderMode::DmabufZeroCopy => match self.spawn_dmabuf_pipeline() {
                Ok(()) => Ok(()),
                Err(e) => {
                    eprintln!(
                        "  [warn] in-process DMA-BUF decoder unavailable ({e}); falling back to CPU pipe"
                    );
                    self.spawn_subprocess_pipeline()
                }
            },
            LinuxDecoderMode::CpuPipe | LinuxDecoderMode::VulkanSubprocess => {
                self.spawn_subprocess_pipeline()
            }
        }
    }

    /// Pre-warm the VA-API pipeline before frame #1 arrives so cold-start latency is minimal.
    pub fn prewarm(&mut self) -> Result<(), MediaError> {
        if !self.is_started() {
            self.spawn_pipeline()?;
        }
        Ok(())
    }

    /// Submit one [`EncodedFrame`] into the VA-API hardware decoder (non-blocking, 1 AU per buffer).
    pub fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError> {
        if !self.is_started() {
            if !frame.is_keyframe {
                return Err(MediaError::AwaitingKeyframe);
            }
            self.spawn_pipeline()?;
        }

        frame.to_annex_b_streaming(&mut self.annex_b_buf, true, false)?;

        if let Some(ref in_proc) = self.in_proc {
            let pts = (frame.frame_id as u64).saturating_mul(1_000_000);
            if let Ok(mut map) = self.pending_by_pts.lock() {
                if map.len() > 64 {
                    map.retain(|&k, _| k + 64_000_000 >= pts);
                }
                map.insert(
                    pts,
                    SubmittedMeta {
                        frame_id: frame.frame_id,
                        capture_ts_us: frame.capture_ts_us,
                        reasm_done_us,
                        is_keyframe: frame.is_keyframe,
                    },
                );
            }
            // SAFETY: Allocate one GstBuffer holding the complete Access Unit (never split at 60 KB),
            // tag its `pts` for exact frame matching, and transfer ownership to `gst_app_src_push_buffer`.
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
                    return Err(MediaError::Unavailable("gst_buffer_new_allocate failed".into()));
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
                return Err(MediaError::InvalidBitstream(format!(
                    "gst_app_src_push_buffer returned flow={flow}"
                )));
            }
            return Ok(());
        }

        if let Ok(mut q) = self.pending_fifo.lock() {
            q.push_back(SubmittedMeta {
                frame_id: frame.frame_id,
                capture_ts_us: frame.capture_ts_us,
                reasm_done_us,
                is_keyframe: frame.is_keyframe,
            });
        }
        let sock = self
            .udp_tx
            .as_ref()
            .ok_or_else(|| MediaError::Unavailable("decoder UDP socket closed".into()))?;
        let dst = self
            .udp_dst
            .ok_or_else(|| MediaError::Unavailable("decoder UDP addr missing".into()))?;
        for chunk in self.annex_b_buf.chunks(60_000) {
            sock.send_to(chunk, dst)
                .map_err(|e| MediaError::InvalidBitstream(format!("UDP send HEVC AU: {e}")))?;
        }
        Ok(())
    }

    /// Signal EOF to flush any final buffered frame out of the decoder pipeline.
    pub fn finish_input(&mut self) {
        if let Some(ref in_proc) = self.in_proc {
            // SAFETY: Signals EOS on the live `appsrc` element.
            unsafe {
                let _ = (in_proc.api.gst_app_src_end_of_stream)(in_proc.appsrc);
            }
        }
        self.udp_tx.take();
    }

    /// Non-blocking poll for the next decoded frame.
    pub fn try_recv(&self) -> Option<Result<LinuxDecodedFrame, MediaError>> {
        self.rx.as_ref()?.try_recv().ok()
    }

    /// Blocking receive with timeout for draining the final frames at stream end.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<Result<LinuxDecodedFrame, MediaError>> {
        self.rx.as_ref()?.recv_timeout(timeout).ok()
    }
}

impl Drop for LinuxVaapiHevcDecoder {
    fn drop(&mut self) {
        if let Some(in_proc) = self.in_proc.take() {
            in_proc.stop_flag.store(true, Ordering::SeqCst);
            // SAFETY: Send EOS and transition pipeline to NULL so the pull thread wakes up immediately.
            unsafe {
                let _ = (in_proc.api.gst_app_src_end_of_stream)(in_proc.appsrc);
                let _ = (in_proc.api.gst_element_set_state)(in_proc.pipeline, GST_STATE_NULL);
            }
            if let Some(handle) = self.reader_thread.take() {
                let _ = handle.join();
            }
            // SAFETY: Reader thread has exited; release our refs to `appsrc`, `appsink`, `pipeline`.
            unsafe {
                (in_proc.api.gst_object_unref)(in_proc.appsrc);
                (in_proc.api.gst_object_unref)(in_proc.appsink);
                (in_proc.api.gst_object_unref)(in_proc.pipeline);
            }
            return;
        }
        self.udp_tx.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}
