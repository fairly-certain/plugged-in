//! Linux hardware-accelerated HEVC decoder & encoder backend (AMD/Intel VA-API on
//! `/dev/dri/renderD128` with zero-copy `DMA-BUF` export and in-process `GstApi`).
//!
//! Runtime `dlopen` of OS-installed GStreamer 1.x libraries keeps `plugged-in-media`
//! strictly `Apache-2.0 OR MIT` with zero C `-dev` headers at compile time while
//! eliminating subprocess forks, UDP loopback AU splitting, 1 MB pipe readback, and
//! 3.11 MB/frame CPU copies.

pub mod audio_output;
pub mod avc;
pub mod avc_encode;
pub mod encode;
pub mod gst_ffi;
pub mod mic_capture;
pub mod opus;
mod range;
pub mod va_gdr;
pub mod virtual_cam;
pub mod virtual_mic;

pub use avc::{LinuxVaapiAvcDecoder, prewarm_vaapi_avc_decoder_plugins};
pub use avc_encode::{LinuxAvcBackend, LinuxAvcEncoder};
pub use encode::{
    EncodedFrameKind, LinuxEncodedOutput, LinuxEncoderSource, LinuxVaapiHevcEncoder,
    prewarm_vaapi_encoder_plugins,
};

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

use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::io::Read;
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::bounded_native::{
    TEARDOWN_BUDGET, TeardownOutcome, TeardownRegistry, native_teardown_registry,
};
use crate::linux::gst_ffi::{
    DRM_FORMAT_NV12, DRM_FORMAT_P010, GST_CLOCK_TIME_NONE, GST_FLOW_OK, GST_STATE_CHANGE_FAILURE,
    GST_STATE_NULL, GST_STATE_PLAYING, GST_STATE_READY, GstApi, GstBufferHeader, OwnedGstSample,
    parse_drm_format_caps, propose_video_meta_allocation, wait_dmabuf_read_ready,
};
use crate::now_monotonic_us;
use crate::types::{
    ColorMatrix, EncodedFrame, FrameBacking, MediaError, Nv12Buffer, PixelFormat, VideoFrame,
};

/// Unref partially constructed GStreamer objects and release any paired PipeWire FD inside the
/// global bounded teardown registry so early setup failures never block the caller inline.
pub(super) fn unref_gst_objects_bounded(
    worker_name: &'static str,
    api: &'static GstApi,
    objs: Vec<usize>,
    pw_fd: Option<OwnedFd>,
) {
    let _ = native_teardown_registry().run_bounded(worker_name, TEARDOWN_BUDGET, move || {
        for ptr in objs {
            if ptr != 0 {
                // SAFETY: Each pointer is an owned GStreamer object acquired during setup.
                unsafe { (api.gst_object_unref)(ptr as *mut c_void) };
            }
        }
        drop(pw_fd);
    });
}

enum SubprocessFrameRead {
    Frame,
    CleanBoundaryEof,
    Truncated(std::io::Error),
    Io(std::io::Error),
}

/// Read one complete NV12 frame from a raw byte stream, distinguishing an exact 0-byte EOF at a
/// frame boundary from a mid-frame truncation (which is always a stream/decoder error).
fn read_nv12_frame_from_reader(
    reader: &mut impl Read,
    y_plane: &mut [u8],
    uv_plane: &mut [u8],
) -> SubprocessFrameRead {
    if y_plane.is_empty() && uv_plane.is_empty() {
        return SubprocessFrameRead::Frame;
    }
    let first_target = if !y_plane.is_empty() {
        &mut *y_plane
    } else {
        &mut *uv_plane
    };
    let first_read = loop {
        match reader.read(first_target) {
            Ok(n) => break Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => break Err(e),
        }
    };
    let n = match first_read {
        Ok(0) => return SubprocessFrameRead::CleanBoundaryEof,
        Ok(n) => n,
        Err(e) => return SubprocessFrameRead::Io(e),
    };
    let tail_res = if !y_plane.is_empty() {
        reader
            .read_exact(&mut y_plane[n..])
            .and_then(|()| reader.read_exact(uv_plane))
    } else {
        reader.read_exact(&mut uv_plane[n..])
    };
    match tail_res {
        Ok(()) => SubprocessFrameRead::Frame,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            SubprocessFrameRead::Truncated(e)
        }
        Err(e) => SubprocessFrameRead::Io(e),
    }
}

/// Shared exit state between a decoder reader thread and its [`ReaderChannel`].
///
/// A channel disconnect is treated as a clean end-of-stream ONLY when end-of-input was requested
/// (with a successful EOS submission) AND the reader thread explicitly confirmed intentional EOS
/// before exiting. Any other exit — dying before `finish_input`, a failed EOS submission, or
/// dying during drain without observing EOS — surfaces as a terminal error.
#[derive(Default)]
pub(crate) struct ReaderExitState {
    eos_requested: AtomicBool,
    eos_failed: AtomicBool,
    clean_eos: AtomicBool,
    exited: AtomicBool,
    eos_error: Mutex<Option<String>>,
}

impl ReaderExitState {
    pub(crate) fn request_eos(&self) {
        self.eos_requested.store(true, Ordering::Release);
    }

    pub(crate) fn fail_eos(&self, msg: String) {
        *self
            .eos_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(msg);
        self.clean_eos.store(false, Ordering::Release);
        self.eos_requested.store(false, Ordering::Release);
        self.eos_failed.store(true, Ordering::Release);
    }

    pub(crate) fn confirm_eos_if_requested(&self) -> bool {
        if self.eos_requested.load(Ordering::Acquire) && !self.eos_failed.load(Ordering::Acquire) {
            self.clean_eos.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }

    pub(crate) fn mark_exited(&self) {
        self.exited.store(true, Ordering::Release);
    }

    pub(crate) fn is_clean_eos(&self) -> bool {
        self.clean_eos.load(Ordering::Acquire) && !self.eos_failed.load(Ordering::Acquire)
    }

    pub(crate) fn is_eos_failed(&self) -> bool {
        self.eos_failed.load(Ordering::Acquire)
    }

    pub(crate) fn has_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    pub(crate) fn take_eos_error(&self) -> Option<String> {
        self.eos_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

pub(super) struct ReaderExitGuard(
    pub(super) Arc<ReaderExitState>,
    pub(super) Option<Arc<dyn Fn() + Send + Sync>>,
);

impl Drop for ReaderExitGuard {
    fn drop(&mut self) {
        self.0.mark_exited();
        // May run before the last sender drops. Empty polls check the exit latch.
        if let Some(wake) = &self.1 {
            // A user callback must not cause a second panic during unwinding.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| wake()));
        }
    }
}

/// Receiving end of a reader thread's output channel that tells an idle reader from a dead one.
///
/// `Empty` / `Timeout` mean the reader is alive with nothing ready yet. `Disconnected` means the
/// reader thread exited. Unless end-of-input succeeded AND the reader explicitly confirmed
/// intentional EOS, the first disconnect is reported as an explicit [`MediaError`] instead of
/// `None`, and [`Self::is_closed`] stays latched so later submits fail too. The error is returned
/// once so a caller draining in a `while let Some(..)` loop terminates.
pub(crate) struct ReaderChannel<T> {
    rx: mpsc::Receiver<Result<T, MediaError>>,
    what: &'static str,
    exit: Arc<ReaderExitState>,
    closed: AtomicBool,
}

impl<T> ReaderChannel<T> {
    pub(crate) fn with_exit_state(
        rx: mpsc::Receiver<Result<T, MediaError>>,
        what: &'static str,
        exit: Arc<ReaderExitState>,
    ) -> Self {
        Self {
            rx,
            what,
            exit,
            closed: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn new(rx: mpsc::Receiver<Result<T, MediaError>>, what: &'static str) -> Self {
        Self::with_exit_state(rx, what, Arc::new(ReaderExitState::default()))
    }

    /// Record that input ended on purpose, so the reader confirming EOS is a clean end.
    pub(crate) fn request_eos(&self) {
        self.exit.request_eos();
    }

    /// Record that EOS submission failed, preventing clean EOF and surfacing a terminal error.
    pub(crate) fn fail_eos(&self, msg: String) {
        self.exit.fail_eos(msg);
    }

    pub(crate) fn is_clean_eos(&self) -> bool {
        self.exit.is_clean_eos()
    }

    pub(crate) fn has_reader_exited(&self) -> bool {
        self.exit.has_exited()
    }

    /// `true` once a poll has observed the reader thread's exit (or a failed EOS submission).
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn closed_error(&self) -> MediaError {
        MediaError::Unavailable(format!(
            "{} reader thread exited; decoder output channel closed",
            self.what
        ))
    }

    /// Non-blocking poll. `None` means idle (or a confirmed clean end after EOS).
    pub(crate) fn try_recv(&self) -> Option<Result<T, MediaError>> {
        match self.rx.try_recv() {
            Ok(item) => Some(item),
            Err(mpsc::TryRecvError::Empty) => self.on_pending_eos_error(),
            Err(mpsc::TryRecvError::Disconnected) => self.on_disconnected(),
        }
    }

    /// Blocking poll bounded by `timeout`. `None` means nothing arrived in time (or clean EOS).
    pub(crate) fn recv_timeout(&self, timeout: Duration) -> Option<Result<T, MediaError>> {
        match self.rx.recv_timeout(timeout) {
            Ok(item) => Some(item),
            Err(mpsc::RecvTimeoutError::Timeout) => self.on_pending_eos_error(),
            Err(mpsc::RecvTimeoutError::Disconnected) => self.on_disconnected(),
        }
    }

    fn on_pending_eos_error(&self) -> Option<Result<T, MediaError>> {
        if self.exit.has_exited() {
            // A final result may have raced the first Empty/Timeout. After the
            // acquire on exited, the reader cannot publish another result.
            return match self.rx.try_recv() {
                Ok(item) => Some(item),
                Err(_) => self.on_disconnected(),
            };
        }
        if !self.exit.is_eos_failed() {
            return None;
        }
        let first = !self.closed.swap(true, Ordering::AcqRel);
        if !first {
            return None;
        }
        let msg = self
            .exit
            .take_eos_error()
            .unwrap_or_else(|| format!("{} EOS submission failed", self.what));
        Some(Err(MediaError::Unavailable(msg)))
    }

    fn on_disconnected(&self) -> Option<Result<T, MediaError>> {
        let first = !self.closed.swap(true, Ordering::AcqRel);
        if !first {
            return None;
        }
        if self.exit.is_clean_eos() {
            return None;
        }
        if let Some(msg) = self.exit.take_eos_error() {
            return Some(Err(MediaError::Unavailable(msg)));
        }
        Some(Err(self.closed_error()))
    }
}

/// A native media pipeline whose teardown can block inside a driver.
pub(crate) trait OwnedPipeline: Send + 'static {
    /// Stop data flow: signal EOS (if active) and move the pipeline to `STATE_NULL`. May wedge.
    fn stop(&mut self);
    /// Release native references and anything that must outlive the pipeline (for example the
    /// PipeWire portal fd). Runs only after [`Self::stop`] returned and the reader joined.
    fn release(self);
}

/// Strictly ordered, deadline-bounded teardown of one GStreamer pipeline (`F-13`).
///
/// Order: drop any queued native samples (`pre_stop_drop`), [`OwnedPipeline::stop`] (`STATE_NULL`),
/// join the reader thread, then [`OwnedPipeline::release`]. [`Self::run_bounded`] runs all steps on
/// a helper thread and waits at most [`TEARDOWN_BUDGET`]. A wedged step is abandoned together with
/// everything it owns, so queued samples, the reader's element pointers, and the PipeWire fd are
/// never freed underneath a live native call, and the worker is listed by
/// [`crate::bounded_native::abandoned_native_workers`] with its age until it returns.
pub(crate) struct PipelineTeardown<P> {
    pipeline: P,
    reader: Option<JoinHandle<()>>,
    pre_stop_drop: Option<Box<dyn Any + Send>>,
}

impl<P: OwnedPipeline> PipelineTeardown<P> {
    pub(crate) fn new(pipeline: P, reader: Option<JoinHandle<()>>) -> Self {
        Self {
            pipeline,
            reader,
            pre_stop_drop: None,
        }
    }

    /// Attach a value (such as a decoder output channel holding buffered `OwnedGstSample` DMA-BUF
    /// frames) to be dropped FIRST inside the bounded teardown closure, right before `STATE_NULL`.
    pub(crate) fn with_pre_stop_drop<T: Send + 'static>(mut self, value: T) -> Self {
        self.pre_stop_drop = Some(Box::new(value));
        self
    }

    fn run(mut self) {
        drop(self.pre_stop_drop.take());
        let mut pipeline = self.pipeline;
        pipeline.stop();
        if let Some(reader) = self.reader {
            let _ = reader.join();
        }
        pipeline.release();
    }

    /// Run the teardown against the process-wide native teardown registry.
    pub(crate) fn run_bounded(self, name: &'static str) -> TeardownOutcome {
        self.run_bounded_on(native_teardown_registry(), name, TEARDOWN_BUDGET)
    }

    pub(crate) fn run_bounded_on(
        self,
        registry: &'static TeardownRegistry,
        name: &'static str,
        budget: Duration,
    ) -> TeardownOutcome {
        registry.run_bounded(name, budget, move || self.run())
    }
}

/// Activate a constructed native pipeline and spawn its reader thread, routing any activation or
/// reader-spawn failure through [`PipelineTeardown`] so `STATE_NULL`, unref, and PipeWire fd
/// release are always strictly ordered and deadline-bounded.
pub(crate) fn activate_and_spawn_pipeline<P, A, S, R>(
    pipeline: P,
    activate: A,
    spawn_reader: S,
    teardown_name: &'static str,
) -> Result<(P, JoinHandle<()>, R), MediaError>
where
    P: OwnedPipeline,
    A: FnOnce(&mut P) -> Result<(), MediaError>,
    S: FnOnce(&P) -> Result<(JoinHandle<()>, R), MediaError>,
{
    activate_and_spawn_pipeline_on(
        pipeline,
        activate,
        spawn_reader,
        native_teardown_registry(),
        teardown_name,
        TEARDOWN_BUDGET,
    )
}

pub(crate) fn activate_and_spawn_pipeline_on<P, A, S, R>(
    mut pipeline: P,
    activate: A,
    spawn_reader: S,
    registry: &'static TeardownRegistry,
    teardown_name: &'static str,
    budget: Duration,
) -> Result<(P, JoinHandle<()>, R), MediaError>
where
    P: OwnedPipeline,
    A: FnOnce(&mut P) -> Result<(), MediaError>,
    S: FnOnce(&P) -> Result<(JoinHandle<()>, R), MediaError>,
{
    if let Err(err) = activate(&mut pipeline) {
        let _ =
            PipelineTeardown::new(pipeline, None).run_bounded_on(registry, teardown_name, budget);
        return Err(err);
    }
    match spawn_reader(&pipeline) {
        Ok((reader, extra)) => Ok((pipeline, reader, extra)),
        Err(err) => {
            let _ = PipelineTeardown::new(pipeline, None).run_bounded_on(
                registry,
                teardown_name,
                budget,
            );
            Err(err)
        }
    }
}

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
    pub(super) fn from_parts(
        sample: Arc<OwnedGstSample>,
        width: u32,
        height: u32,
        drm_fourcc: u32,
        drm_modifier: u64,
        num_planes: usize,
        planes: [LinuxDmabufPlane; 2],
    ) -> Self {
        Self {
            sample,
            width,
            height,
            drm_fourcc,
            drm_modifier,
            num_planes,
            planes,
        }
    }

    /// Wait for Linux kernel implicit write fences (`DMA_BUF_IOCTL_EXPORT_SYNC_FILE` + `poll`)
    /// on all unique backing DMA-BUF objects before Vulkan reads from them.
    pub fn wait_read_ready(&self, timeout_ms: i32) -> Result<(), MediaError> {
        if self.num_planes == 0 {
            return Err(MediaError::InvalidBitstream("DMA-BUF has 0 planes".into()));
        }
        let fd0 = self.planes[0].fd;
        if fd0 < 0 {
            return Err(MediaError::InvalidBitstream(
                "DMA-BUF plane 0 fd invalid".into(),
            ));
        }
        wait_dmabuf_read_ready(fd0, timeout_ms).map_err(MediaError::Unavailable)?;
        if self.num_planes > 1 {
            let fd1 = self.planes[1].fd;
            if fd1 < 0 {
                return Err(MediaError::InvalidBitstream(
                    "DMA-BUF plane 1 fd invalid".into(),
                ));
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
            || (self.planes[0].dev == self.planes[1].dev
                && self.planes[0].ino == self.planes[1].ino)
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

pub(super) fn stat_fd_dev_ino(fd: i32) -> (u64, u64) {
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

pub(super) struct SubmittedMeta {
    pub(super) frame_id: u32,
    pub(super) capture_ts_us: u64,
    pub(super) reasm_done_us: u64,
    pub(super) is_keyframe: bool,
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

pub(super) struct InProcessPipeline {
    pub(super) api: &'static GstApi,
    pub(super) pipeline: *mut c_void,
    pub(super) appsrc: *mut c_void,
    pub(super) appsink: *mut c_void,
    pub(super) stop_flag: Arc<AtomicBool>,
    pub(super) send_eos_on_stop: bool,
}

// SAFETY: GStreamer pipeline/element handles are accessed under exclusive `&mut self` on the
// owning decoder thread; `appsink` pull thread only pulls samples until `stop_flag` + `STATE_NULL`.
unsafe impl Send for InProcessPipeline {}

impl OwnedPipeline for InProcessPipeline {
    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // SAFETY: Send EOS (when activated) and transition the live pipeline to NULL so the pull
        // thread wakes up.
        unsafe {
            if self.send_eos_on_stop {
                let _ = (self.api.gst_app_src_end_of_stream)(self.appsrc);
            }
            let _ = (self.api.gst_element_set_state)(self.pipeline, GST_STATE_NULL);
        }
    }

    fn release(self) {
        // SAFETY: `stop` returned and the reader thread has exited; release our refs to `appsrc`,
        // `appsink`, and `pipeline` exactly once.
        unsafe {
            (self.api.gst_object_unref)(self.appsrc);
            (self.api.gst_object_unref)(self.appsink);
            (self.api.gst_object_unref)(self.pipeline);
        }
    }
}

/// Legacy `gst-launch-1.0` decoder subprocess and its UDP feed.
struct SubprocessPipeline {
    child: Child,
    udp_tx: Option<UdpSocket>,
}

impl OwnedPipeline for SubprocessPipeline {
    fn stop(&mut self) {
        self.udp_tx.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn release(self) {}
}

/// Persistent low-latency Linux VA-API hardware HEVC decoder outputting zero-copy `DMA-BUF`
/// [`VideoFrame`]s (with automatic or opt-in CPU-pipe fallback).
pub struct LinuxVaapiHevcDecoder {
    in_proc: Option<InProcessPipeline>,
    child: Option<Child>,
    udp_tx: Option<UdpSocket>,
    udp_dst: Option<std::net::SocketAddr>,
    reader_thread: Option<JoinHandle<()>>,
    rx: Option<ReaderChannel<LinuxDecodedFrame>>,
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
            unref_gst_objects_bounded(
                "linux-decoder-partial-cleanup",
                api,
                vec![pipeline as usize],
                None,
            );
            MediaError::Unavailable(e)
        })?;
        // SAFETY: `pipeline` is a live `GstPipeline` just created by `parse_launch`.
        let appsink = unsafe { api.bin_get_by_name(pipeline, "sink") }.map_err(|e| {
            unref_gst_objects_bounded(
                "linux-decoder-partial-cleanup",
                api,
                vec![appsrc as usize, pipeline as usize],
                None,
            );
            MediaError::Unavailable(e)
        })?;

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
        let on_frame = self.on_frame.clone();
        let fallback_w = self.width;
        let fallback_h = self.height;
        let matrix = self.matrix;

        let (in_proc, reader_thread, (rx, exit_state)) = activate_and_spawn_pipeline(
            in_proc,
            |in_proc| {
                // Advertise `GST_VIDEO_META_API_TYPE` in `appsink`'s allocation query so `vah265dec`
                // negotiates zero-copy `memory:DMABuf` (`DMA_DRM`) directly with zero `hwdownload`!
                // SAFETY: `appsink` is a live `GstAppSink` returned by `gst_bin_get_by_name`.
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
                        "DMA-BUF GStreamer pipeline failed to enter PLAYING state".into(),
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
                let api = in_proc.api;

                let reader_thread = thread::Builder::new()
                    .name("plugged-in-linux-dmabuf-rx".into())
                    .spawn(move || {
                        let _exit_guard = ReaderExitGuard(Arc::clone(&exit_state_rx), on_frame.clone());
                        let appsink_ptr = appsink_addr as *mut c_void;
                        let mut cached_caps_ptr: usize = 0;
                        let mut negotiated_matrix = matrix;
                        let mut cached_fourcc: u32 = u32::from_le_bytes(*b"NV12");
                        let mut cached_modifier: u64 = 0;

                        while !stop_rx.load(Ordering::Relaxed) {
                            // Pull next decoded DMA-BUF sample with a 50 ms timeout so Drop/EOS exits fast.
                            // SAFETY: `appsink_ptr` stays alive until this thread joins in `Drop`.
                            let sample_raw = unsafe {
                                (api.gst_app_sink_try_pull_sample)(appsink_ptr, 50_000_000)
                            };
                            if sample_raw.is_null() {
                                // SAFETY: Checking EOS on live `appsink_ptr`.
                                if unsafe { (api.gst_app_sink_is_eos)(appsink_ptr) } != 0 {
                                    exit_state_rx.confirm_eos_if_requested();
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
                                    Err(MediaError::InvalidBitstream(
                                        "appsink sample had null buffer".into(),
                                    ))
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
                                        let decoded_fmt = match cached_fourcc {
                                            DRM_FORMAT_NV12 => Some(PixelFormat::Nv12),
                                            DRM_FORMAT_P010 => Some(PixelFormat::P010),
                                            _ => None,
                                        };
                                        if decoded_fmt.is_none() || vmeta.n_planes != 2 {
                                            Err(MediaError::InvalidBitstream(format!(
                                                "expected 2-plane NV12/P010 DMA-BUF, got fourcc={cached_fourcc:#x} n_planes={}",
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
                                                    "appsink output memory is not a valid 2-plane DMA-BUF"
                                                        .into(),
                                                ))
                                            } else {
                                                Ok((
                                                    pts,
                                                    LinuxDmabufFrame {
                                                        sample,
                                                        width: if vmeta.width > 0 {
                                                            vmeta.width
                                                        } else {
                                                            fallback_w
                                                        },
                                                        height: if vmeta.height > 0 {
                                                            vmeta.height
                                                        } else {
                                                            fallback_h
                                                        },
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
                                    let _ = tx.send(Err(MediaError::Unavailable(format!(
                                        "DMA-BUF reader stopped: {e}"
                                    ))));
                                    break;
                                }
                            };
                            // Wait for AMD/Intel VCN hardware decode write fence on the dedicated decoder
                            // thread with checked error/timeout handling so Vulkan never samples unwritten surfaces.
                            if let Err(e) = dmabuf.wait_read_ready(25) {
                                if let Ok(mut pending) = pending_by_pts.lock() {
                                    pending.remove(&pts);
                                }
                                let e = decoder_fence_error(e);
                                let _ = tx.send(Err(e));
                                if let Some(wake) = &on_frame {
                                    wake();
                                }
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

                            let decoded_pixel_format = match dmabuf.drm_fourcc {
                                DRM_FORMAT_P010 => PixelFormat::P010,
                                _ => PixelFormat::Nv12,
                            };
                            let vf = VideoFrame {
                                frame_id: meta.frame_id,
                                width: dmabuf.width,
                                height: dmabuf.height,
                                pixel_format: decoded_pixel_format,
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
                    .map_err(|e| MediaError::Unavailable(format!("spawn dmabuf reader: {e}")))?;

                Ok((reader_thread, (rx, exit_state)))
            },
            "gst-decoder-init-teardown",
        )?;

        self.in_proc = Some(in_proc);
        self.reader_thread = Some(reader_thread);
        self.rx = Some(ReaderChannel::with_exit_state(
            rx,
            "Linux VA-API DMA-BUF decoder",
            exit_state,
        ));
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
        let exit_state = Arc::new(ReaderExitState::default());
        let exit_state_rx = Arc::clone(&exit_state);
        let pending_fifo = Arc::clone(&self.pending_fifo);
        let on_frame = self.on_frame.clone();
        let width = self.width;
        let height = self.height;
        let matrix = self.matrix;

        let reader_thread = match thread::Builder::new()
            .name("plugged-in-linux-vaapi-rx".into())
            .spawn(move || {
                let _exit_guard = ReaderExitGuard(Arc::clone(&exit_state_rx), on_frame.clone());
                loop {
                    let mut nv12 = pool_rx
                        .try_recv()
                        .unwrap_or_else(|_| Nv12Buffer::new(width, height, matrix));
                    match read_nv12_frame_from_reader(
                        &mut stdout,
                        &mut nv12.y_plane,
                        &mut nv12.uv_plane,
                    ) {
                        SubprocessFrameRead::Frame => {}
                        SubprocessFrameRead::CleanBoundaryEof => {
                            exit_state_rx.confirm_eos_if_requested();
                            break;
                        }
                        SubprocessFrameRead::Truncated(e) => {
                            let _ = tx.send(Err(MediaError::Unavailable(format!(
                                "VA-API stdout truncated frame: {e}"
                            ))));
                            break;
                        }
                        SubprocessFrameRead::Io(e) => {
                            let _ = tx.send(Err(MediaError::Unavailable(format!(
                                "VA-API stdout read: {e}"
                            ))));
                            break;
                        }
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
            }) {
            Ok(handle) => handle,
            Err(e) => {
                let subprocess = SubprocessPipeline {
                    child,
                    udp_tx: Some(udp_tx),
                };
                let _ = PipelineTeardown::new(subprocess, None)
                    .run_bounded("gst-decoder-subprocess-init-teardown");
                return Err(MediaError::Unavailable(format!(
                    "spawn decoder reader: {e}"
                )));
            }
        };

        self.child = Some(child);
        self.udp_tx = Some(udp_tx);
        self.udp_dst = Some(udp_dst);
        self.reader_thread = Some(reader_thread);
        self.rx = Some(ReaderChannel::with_exit_state(
            rx,
            "Linux gst-launch decoder",
            exit_state,
        ));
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
        if let Some(err) = self.reader_failure() {
            return Err(err);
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
                return Err(MediaError::Unavailable(format!(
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
                .map_err(|e| MediaError::Unavailable(format!("UDP send HEVC AU: {e}")))?;
        }
        Ok(())
    }

    /// `Some` once the reader thread has exited without a confirmed clean EOS. Feeding a
    /// pipeline nobody reads would freeze the stream silently, so submits fail instead.
    fn reader_failure(&self) -> Option<MediaError> {
        let rx = self.rx.as_ref()?;
        let reader_gone = rx.is_closed()
            || rx.has_reader_exited()
            || self
                .reader_thread
                .as_ref()
                .is_some_and(JoinHandle::is_finished);
        (reader_gone && !rx.is_clean_eos()).then(|| rx.closed_error())
    }

    /// Signal EOF to flush any final buffered frame out of the decoder pipeline.
    ///
    /// Never conceals an already-dead reader or a failed EOS submission: clean EOF is only
    /// permitted when EOS submission succeeds AND the reader thread explicitly observes EOS.
    pub fn finish_input(&mut self) {
        if self.reader_failure().is_some() {
            return;
        }
        if let Some(ref in_proc) = self.in_proc {
            // Mark EOS requested BEFORE pushing EOS into appsrc so the reader cannot observe
            // `gst_app_sink_is_eos != 0` ahead of `request_eos()`. Revoke and record an error if
            // `gst_app_src_end_of_stream` rejects the EOS.
            if let Some(ref rx) = self.rx {
                rx.request_eos();
            }
            // SAFETY: Signals EOS on the live `appsrc` element.
            let flow = unsafe { (in_proc.api.gst_app_src_end_of_stream)(in_proc.appsrc) };
            if flow != GST_FLOW_OK
                && let Some(ref rx) = self.rx
            {
                rx.fail_eos(format!("gst_app_src_end_of_stream failed (flow={flow})"));
            }
            return;
        }
        // Closing the local UDP sender does NOT signal EOS to `gst-launch-1.0 udpsrc`;
        // do not mark EOS requested on the subprocess path so an unexpected subprocess crash
        // or stdout close is never misclassified as clean EOS.
        self.udp_tx.take();
    }

    /// Non-blocking poll for the next decoded frame.
    ///
    /// `None` means the decoder is idle (or reached confirmed clean EOS). If the reader thread
    /// died unexpectedly or EOS submission failed, this returns one explicit `Err` (and later
    /// submits fail) rather than reporting an idle decoder forever.
    pub fn try_recv(&self) -> Option<Result<LinuxDecodedFrame, MediaError>> {
        self.rx.as_ref()?.try_recv()
    }

    /// Blocking receive with timeout for draining the final frames at stream end.
    ///
    /// Yields `None` on disconnect only after [`Self::finish_input`] succeeded AND the reader
    /// explicitly confirmed EOS.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<Result<LinuxDecodedFrame, MediaError>> {
        self.rx.as_ref()?.recv_timeout(timeout)
    }
}

impl Drop for LinuxVaapiHevcDecoder {
    fn drop(&mut self) {
        let rx = self.rx.take();
        let reader = self.reader_thread.take();
        // Queued `OwnedGstSample` DMA-BUF frames inside `rx`, `STATE_NULL`, and the reader join
        // can all wedge in the VA-API driver. Drop `rx` FIRST inside the bounded teardown worker
        // right before `STATE_NULL` so samples still release before `STATE_NULL` while every
        // blocking native call stays inside the teardown deadline and fault registry.
        if let Some(in_proc) = self.in_proc.take() {
            let mut teardown = PipelineTeardown::new(in_proc, reader);
            if let Some(rx) = rx {
                teardown = teardown.with_pre_stop_drop(rx);
            }
            let _ = teardown.run_bounded("gst-decoder-teardown");
            return;
        }
        if let Some(child) = self.child.take() {
            let subprocess = SubprocessPipeline {
                child,
                udp_tx: self.udp_tx.take(),
            };
            let mut teardown = PipelineTeardown::new(subprocess, reader);
            if let Some(rx) = rx {
                teardown = teardown.with_pre_stop_drop(rx);
            }
            let _ = teardown.run_bounded("gst-decoder-subprocess-teardown");
            return;
        }
        if let Some(rx) = rx {
            let _ = native_teardown_registry().run_bounded(
                "gst-decoder-rx-teardown",
                TEARDOWN_BUDGET,
                move || drop(rx),
            );
        }
    }
}

// gst_ffi returns strings. Preserve hard sync-file errors for recovery.
pub(super) fn decoder_fence_error(error: MediaError) -> MediaError {
    match error {
        MediaError::Unavailable(msg) if msg.starts_with("DMA-BUF fence timed out after ") => {
            MediaError::FrameDropped(msg)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    type Events = Arc<Mutex<Vec<&'static str>>>;

    fn push(events: &Events, event: &'static str) {
        events.lock().unwrap().push(event);
    }

    fn snapshot(events: &Events) -> Vec<&'static str> {
        events.lock().unwrap().clone()
    }

    #[test]
    fn only_fence_timeouts_are_transient() {
        let classify = |reason: &str| decoder_fence_error(MediaError::Unavailable(reason.into()));
        assert!(matches!(
            classify("DMA-BUF fence timed out after 25ms"),
            MediaError::FrameDropped(_)
        ));
        assert!(matches!(
            classify("sync_file poll failed: bad fd"),
            MediaError::Unavailable(_)
        ));
    }

    #[test]
    fn exit_wakes_idle_viewer_before_sender_is_dropped() {
        let (_tx, rx) = mpsc::channel::<Result<u8, MediaError>>();
        let exit = Arc::new(ReaderExitState::default());
        let channel = ReaderChannel::with_exit_state(rx, "decoder", Arc::clone(&exit));
        let (wake, ready) = mpsc::channel();
        drop(ReaderExitGuard(
            exit,
            Some(Arc::new(move || wake.send(()).expect("wake"))),
        ));
        ready.try_recv().expect("reader exit wake");
        assert!(matches!(
            channel.try_recv(),
            Some(Err(MediaError::Unavailable(_)))
        ));
        assert!(channel.try_recv().is_none());
    }

    #[test]
    fn decoder_channel_tells_idle_from_a_dead_reader() {
        let (tx, rx) = mpsc::channel::<Result<u32, MediaError>>();
        let channel = ReaderChannel::new(rx, "test decoder");

        // Idle: the reader is alive with nothing decoded yet.
        assert!(channel.try_recv().is_none());
        assert!(channel.recv_timeout(Duration::from_millis(5)).is_none());
        assert!(!channel.is_closed());

        // Frames buffered before the reader died still drain in order.
        tx.send(Ok(7)).unwrap();
        drop(tx);
        assert!(matches!(channel.try_recv(), Some(Ok(7))));

        // The reader thread died without EOS: an explicit error, not an idle `None`.
        match channel.try_recv() {
            Some(Err(MediaError::Unavailable(msg))) => {
                assert!(msg.contains("reader thread exited"), "{msg}");
            }
            Some(Err(other)) => panic!("unexpected decoder error: {other}"),
            Some(Ok(frame)) => panic!("dead reader produced frame {frame}"),
            None => panic!("dead reader reported as idle"),
        }
        assert!(channel.is_closed());
        // Reported once, so `while let Some(..)` drains terminate; the latch stays set.
        assert!(channel.try_recv().is_none());
        assert!(channel.recv_timeout(Duration::from_millis(5)).is_none());
        assert!(channel.is_closed());
    }

    #[test]
    fn decoder_channel_blocking_poll_reports_a_dead_reader() {
        let (tx, rx) = mpsc::channel::<Result<u32, MediaError>>();
        let channel = ReaderChannel::new(rx, "test decoder");
        let reader = thread::spawn(move || drop(tx));
        reader.join().unwrap();
        assert!(matches!(
            channel.recv_timeout(Duration::from_secs(5)),
            Some(Err(MediaError::Unavailable(_)))
        ));
        assert!(channel.is_closed());
    }

    #[test]
    fn decoder_channel_close_after_confirmed_eos_is_a_clean_end() {
        let (tx, rx) = mpsc::channel::<Result<u32, MediaError>>();
        let exit = Arc::new(ReaderExitState::default());
        let channel = ReaderChannel::with_exit_state(rx, "test decoder", Arc::clone(&exit));
        channel.request_eos();
        tx.send(Ok(1)).unwrap();
        assert!(exit.confirm_eos_if_requested());
        drop(tx);
        assert!(matches!(
            channel.recv_timeout(Duration::from_secs(5)),
            Some(Ok(1))
        ));
        assert!(channel.recv_timeout(Duration::from_secs(5)).is_none());
        assert!(channel.try_recv().is_none());
        assert!(channel.is_closed());
        assert!(channel.is_clean_eos());
    }

    #[test]
    fn decoder_channel_death_before_finish_input_reports_error_on_both_receive_paths() {
        // Path A: non-blocking `try_recv` after sender died before `finish_input`.
        let (tx_a, rx_a) = mpsc::channel::<Result<u32, MediaError>>();
        let exit_a = Arc::new(ReaderExitState::default());
        let ch_a = ReaderChannel::with_exit_state(rx_a, "test decoder", Arc::clone(&exit_a));
        drop(tx_a);
        exit_a.mark_exited();
        // Even if `request_eos` is called afterwards, reader never confirmed EOS.
        ch_a.request_eos();
        assert!(matches!(
            ch_a.try_recv(),
            Some(Err(MediaError::Unavailable(_)))
        ));
        assert!(ch_a.try_recv().is_none());
        assert!(ch_a.is_closed());
        assert!(!ch_a.is_clean_eos());

        // Path B: blocking `recv_timeout` after sender died before `finish_input`.
        let (tx_b, rx_b) = mpsc::channel::<Result<u32, MediaError>>();
        let exit_b = Arc::new(ReaderExitState::default());
        let ch_b = ReaderChannel::with_exit_state(rx_b, "test decoder", Arc::clone(&exit_b));
        drop(tx_b);
        exit_b.mark_exited();
        ch_b.request_eos();
        assert!(matches!(
            ch_b.recv_timeout(Duration::from_secs(5)),
            Some(Err(MediaError::Unavailable(_)))
        ));
        assert!(ch_b.recv_timeout(Duration::from_millis(5)).is_none());
        assert!(ch_b.is_closed());
        assert!(!ch_b.is_clean_eos());
    }

    #[test]
    fn decoder_channel_unexpected_death_during_drain_and_failed_eos_report_error() {
        // Unexpected death during drain (EOS requested, reader dies without confirming EOS).
        let (tx_a, rx_a) = mpsc::channel::<Result<u32, MediaError>>();
        let exit_a = Arc::new(ReaderExitState::default());
        let ch_a = ReaderChannel::with_exit_state(rx_a, "test decoder", Arc::clone(&exit_a));
        ch_a.request_eos();
        tx_a.send(Ok(42)).unwrap();
        drop(tx_a);
        assert!(matches!(ch_a.try_recv(), Some(Ok(42))));
        assert!(matches!(
            ch_a.try_recv(),
            Some(Err(MediaError::Unavailable(_)))
        ));
        assert!(ch_a.try_recv().is_none());

        let (tx_b, rx_b) = mpsc::channel::<Result<u32, MediaError>>();
        let exit_b = Arc::new(ReaderExitState::default());
        let ch_b = ReaderChannel::with_exit_state(rx_b, "test decoder", Arc::clone(&exit_b));
        ch_b.request_eos();
        drop(tx_b);
        assert!(matches!(
            ch_b.recv_timeout(Duration::from_secs(5)),
            Some(Err(MediaError::Unavailable(_)))
        ));
        assert!(ch_b.recv_timeout(Duration::from_millis(5)).is_none());

        // Failed EOS submission (`gst_app_src_end_of_stream != GST_FLOW_OK`) surfaces error.
        let (_tx_c, rx_c) = mpsc::channel::<Result<u32, MediaError>>();
        let exit_c = Arc::new(ReaderExitState::default());
        let ch_c = ReaderChannel::with_exit_state(rx_c, "test decoder", Arc::clone(&exit_c));
        ch_c.request_eos();
        ch_c.fail_eos("gst_app_src_end_of_stream failed (flow=-2)".into());
        assert!(!exit_c.confirm_eos_if_requested());
        match ch_c.recv_timeout(Duration::from_millis(5)) {
            Some(Err(MediaError::Unavailable(msg))) => {
                assert!(msg.contains("gst_app_src_end_of_stream failed"), "{msg}");
            }
            other => panic!("expected EOS failure error, got {other:?}"),
        }
        assert!(ch_c.try_recv().is_none());
    }

    /// Stand-in for the PipeWire portal fd: records when it is closed.
    struct FdProbe(Events);

    impl Drop for FdProbe {
        fn drop(&mut self) {
            push(&self.0, "pipewire-fd-closed");
        }
    }

    /// Fake pipeline whose `STATE_NULL` can be wedged until the test releases it.
    struct FakePipeline {
        events: Events,
        wedge: Option<mpsc::Receiver<()>>,
        stopped: Arc<AtomicBool>,
        fd: Option<FdProbe>,
    }

    impl OwnedPipeline for FakePipeline {
        fn stop(&mut self) {
            push(&self.events, "set-state-null:begin");
            if let Some(wedge) = self.wedge.take() {
                let _ = wedge.recv();
            }
            push(&self.events, "set-state-null:end");
            // `STATE_NULL` wakes the reader, which then exits.
            self.stopped.store(true, Ordering::SeqCst);
        }

        fn release(mut self) {
            push(&self.events, "unref");
            drop(self.fd.take());
        }
    }

    fn fake_pipeline(
        wedge: Option<mpsc::Receiver<()>>,
    ) -> (FakePipeline, Option<JoinHandle<()>>, Events) {
        let events: Events = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let reader_stopped = Arc::clone(&stopped);
        let reader_events = Arc::clone(&events);
        let reader = thread::spawn(move || {
            while !reader_stopped.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(1));
            }
            push(&reader_events, "reader-exit");
        });
        let pipeline = FakePipeline {
            events: Arc::clone(&events),
            wedge,
            stopped,
            fd: Some(FdProbe(Arc::clone(&events))),
        };
        (pipeline, Some(reader), events)
    }

    const ORDERED: [&str; 5] = [
        "set-state-null:begin",
        "set-state-null:end",
        "reader-exit",
        "unref",
        "pipewire-fd-closed",
    ];

    #[test]
    fn healthy_pipeline_teardown_completes_in_order_with_zero_abandoned_workers() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();
        let (pipeline, reader, events) = fake_pipeline(None);
        let outcome = PipelineTeardown::new(pipeline, reader).run_bounded_on(
            &REGISTRY,
            "test-gst-healthy",
            Duration::from_secs(5),
        );
        assert_eq!(outcome, TeardownOutcome::Completed);
        assert_eq!(snapshot(&events), ORDERED);
        assert_eq!(REGISTRY.abandoned_count(), 0);
        assert_eq!(REGISTRY.abandoned_total(), 0);
        assert!(REGISTRY.abandoned().is_empty());
    }

    #[test]
    fn wedged_state_null_returns_within_bound_and_keeps_pipewire_fd_open() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();
        let budget = Duration::from_millis(50);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (pipeline, reader, events) = fake_pipeline(Some(release_rx));

        let t0 = Instant::now();
        let outcome = PipelineTeardown::new(pipeline, reader).run_bounded_on(
            &REGISTRY,
            "test-gst-wedged",
            budget,
        );
        let elapsed = t0.elapsed();
        assert_eq!(outcome, TeardownOutcome::Abandoned);
        assert!(elapsed >= budget, "returned before its budget: {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "bounded teardown overran: {elapsed:?}"
        );

        // The abandoned worker is a queryable fault with its age.
        let faults = REGISTRY.abandoned();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].name, "test-gst-wedged");
        assert!(faults[0].age > Duration::ZERO);
        assert!(faults[0].age >= budget);
        assert_eq!(REGISTRY.abandoned_count(), 1);

        // Hard contract #2: while `STATE_NULL` is wedged, nothing is unreffed and the PipeWire fd
        // stays open with the pipeline that may still use it.
        assert_eq!(snapshot(&events), ["set-state-null:begin"]);

        // When the native call returns, the rest of the teardown runs in order and the fault clears.
        release_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while (REGISTRY.abandoned_count() != 0 || snapshot(&events).len() < ORDERED.len())
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(snapshot(&events), ORDERED);
        assert_eq!(REGISTRY.abandoned_count(), 0);
        assert_eq!(REGISTRY.abandoned_total(), 1);
    }

    struct BlockingSampleProbe {
        events: Events,
        gate: Option<mpsc::Receiver<()>>,
    }

    impl Drop for BlockingSampleProbe {
        fn drop(&mut self) {
            push(&self.events, "sample-drop:begin");
            if let Some(gate) = self.gate.take() {
                let _ = gate.recv();
            }
            push(&self.events, "sample-drop:end");
        }
    }

    #[test]
    fn wedged_queued_sample_drop_is_bounded_and_drops_before_state_null() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();
        let budget = Duration::from_millis(50);
        let (sample_gate_tx, sample_gate_rx) = mpsc::channel::<()>();
        let (pipeline, reader, events) = fake_pipeline(None);

        let (tx, rx) = mpsc::channel::<Result<BlockingSampleProbe, MediaError>>();
        tx.send(Ok(BlockingSampleProbe {
            events: Arc::clone(&events),
            gate: Some(sample_gate_rx),
        }))
        .unwrap();
        drop(tx);
        let channel = ReaderChannel::new(rx, "test dmabuf sample");

        let t0 = Instant::now();
        let outcome = PipelineTeardown::new(pipeline, reader)
            .with_pre_stop_drop(channel)
            .run_bounded_on(&REGISTRY, "test-gst-wedged-sample-drop", budget);
        let elapsed = t0.elapsed();

        assert_eq!(outcome, TeardownOutcome::Abandoned);
        assert!(elapsed >= budget, "returned before its budget: {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "bounded teardown overran: {elapsed:?}"
        );
        let faults = REGISTRY.abandoned();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].name, "test-gst-wedged-sample-drop");
        assert!(faults[0].age >= budget);
        // While sample drop is wedged, `STATE_NULL` must not have started yet.
        assert_eq!(snapshot(&events), ["sample-drop:begin"]);

        // Release the wedged sample drop; samples must finish dropping before `STATE_NULL`.
        sample_gate_tx.send(()).unwrap();
        let expected = [
            "sample-drop:begin",
            "sample-drop:end",
            "set-state-null:begin",
            "set-state-null:end",
            "reader-exit",
            "unref",
            "pipewire-fd-closed",
        ];
        let deadline = Instant::now() + Duration::from_secs(5);
        while (REGISTRY.abandoned_count() != 0 || snapshot(&events).len() < expected.len())
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(snapshot(&events), expected);
        assert_eq!(REGISTRY.abandoned_count(), 0);
        assert_eq!(REGISTRY.abandoned_total(), 1);
    }

    const NO_READER_ORDERED: [&str; 4] = [
        "set-state-null:begin",
        "set-state-null:end",
        "unref",
        "pipewire-fd-closed",
    ];

    fn fake_unstarted_pipeline(wedge: Option<mpsc::Receiver<()>>) -> (FakePipeline, Events) {
        let events: Events = Arc::new(Mutex::new(Vec::new()));
        let pipeline = FakePipeline {
            events: Arc::clone(&events),
            wedge,
            stopped: Arc::new(AtomicBool::new(false)),
            fd: Some(FdProbe(Arc::clone(&events))),
        };
        (pipeline, events)
    }

    #[test]
    fn activation_failure_uses_bounded_teardown_and_preserves_pipewire_fd_order() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();
        let budget = Duration::from_millis(50);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (pipeline, events) = fake_unstarted_pipeline(Some(release_rx));

        let t0 = Instant::now();
        let res: Result<(FakePipeline, JoinHandle<()>, ()), MediaError> =
            activate_and_spawn_pipeline_on(
                pipeline,
                |_p| Err(MediaError::Unavailable("PLAYING transition failed".into())),
                |_p| panic!("reader must not be spawned after activation failure"),
                &REGISTRY,
                "test-gst-activation-fail",
                budget,
            );
        let elapsed = t0.elapsed();

        assert!(matches!(res, Err(MediaError::Unavailable(_))));
        assert!(elapsed >= budget, "returned before its budget: {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "bounded teardown overran: {elapsed:?}"
        );
        let faults = REGISTRY.abandoned();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].name, "test-gst-activation-fail");
        assert!(faults[0].age >= budget);
        assert_eq!(snapshot(&events), ["set-state-null:begin"]);

        release_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while (REGISTRY.abandoned_count() != 0 || snapshot(&events).len() < NO_READER_ORDERED.len())
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(snapshot(&events), NO_READER_ORDERED);
        assert_eq!(REGISTRY.abandoned_count(), 0);
        assert_eq!(REGISTRY.abandoned_total(), 1);
    }

    #[test]
    fn reader_spawn_failure_uses_bounded_teardown_and_preserves_pipewire_fd_order() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();
        let budget = Duration::from_millis(50);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (pipeline, events) = fake_unstarted_pipeline(Some(release_rx));

        let t0 = Instant::now();
        let res: Result<(FakePipeline, JoinHandle<()>, ()), MediaError> =
            activate_and_spawn_pipeline_on(
                pipeline,
                |_p| Ok(()),
                |_p| Err(MediaError::Unavailable("spawn reader failed".into())),
                &REGISTRY,
                "test-gst-spawn-fail",
                budget,
            );
        let elapsed = t0.elapsed();

        assert!(matches!(res, Err(MediaError::Unavailable(_))));
        assert!(elapsed >= budget, "returned before its budget: {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "bounded teardown overran: {elapsed:?}"
        );
        let faults = REGISTRY.abandoned();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].name, "test-gst-spawn-fail");
        assert!(faults[0].age >= budget);
        assert_eq!(snapshot(&events), ["set-state-null:begin"]);

        release_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while (REGISTRY.abandoned_count() != 0 || snapshot(&events).len() < NO_READER_ORDERED.len())
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(snapshot(&events), NO_READER_ORDERED);
        assert_eq!(REGISTRY.abandoned_count(), 0);
        assert_eq!(REGISTRY.abandoned_total(), 1);
    }

    #[test]
    fn subprocess_frame_reader_distinguishes_boundary_eof_from_truncated_frame() {
        let mut y = [0u8; 4];
        let mut uv = [0u8; 2];

        // Complete frame followed by clean 0-byte boundary EOF.
        let mut cursor = std::io::Cursor::new(vec![1u8, 2, 3, 4, 5, 6]);
        assert!(matches!(
            read_nv12_frame_from_reader(&mut cursor, &mut y, &mut uv),
            SubprocessFrameRead::Frame
        ));
        assert_eq!(y, [1, 2, 3, 4]);
        assert_eq!(uv, [5, 6]);
        assert!(matches!(
            read_nv12_frame_from_reader(&mut cursor, &mut y, &mut uv),
            SubprocessFrameRead::CleanBoundaryEof
        ));

        // Mid-Y truncation is reported as Truncated, NEVER CleanBoundaryEof.
        let mut mid_y = std::io::Cursor::new(vec![9u8, 8]);
        assert!(matches!(
            read_nv12_frame_from_reader(&mut mid_y, &mut y, &mut uv),
            SubprocessFrameRead::Truncated(_)
        ));

        // Mid-UV truncation is reported as Truncated, NEVER CleanBoundaryEof.
        let mut mid_uv = std::io::Cursor::new(vec![1u8, 2, 3, 4, 5]);
        assert!(matches!(
            read_nv12_frame_from_reader(&mut mid_uv, &mut y, &mut uv),
            SubprocessFrameRead::Truncated(_)
        ));
    }
}
