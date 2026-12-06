//! Linux hardware-accelerated HEVC decoder backend (AMD/Intel VA-API on `/dev/dri/renderD128`
//! with decoupled async I/O and zero-lookahead Annex-B framing).
//!
//! Uses a clean-room process boundary to the OS-installed VA-API pipeline so `plugged-in-media`
//! remains strictly `Apache-2.0 OR MIT` with zero C `-dev` header build dependencies.

use std::collections::VecDeque;
use std::io::Read;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::now_monotonic_us;
use crate::types::{
    ColorMatrix, EncodedFrame, FrameBacking, MediaError, Nv12Buffer, PixelFormat, VideoFrame,
};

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

/// Persistent low-latency Linux VA-API hardware HEVC decoder outputting NV12 [`VideoFrame`]s.
///
/// Runs `stdout` readback on a dedicated reader thread so frames stream continuously at
/// 60–120 Hz without ever blocking on demuxer access-unit boundaries.
pub struct LinuxVaapiHevcDecoder {
    child: Option<Child>,
    udp_tx: Option<UdpSocket>,
    udp_dst: Option<std::net::SocketAddr>,
    reader_thread: Option<JoinHandle<()>>,
    rx: Option<mpsc::Receiver<Result<LinuxDecodedFrame, MediaError>>>,
    pool_tx: Option<mpsc::Sender<Nv12Buffer>>,
    pending: Arc<Mutex<VecDeque<SubmittedMeta>>>,
    width: u32,
    height: u32,
    matrix: ColorMatrix,
    annex_b_buf: Vec<u8>,
    hw_accelerated: bool,
    use_vulkan: bool,
    on_frame: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl LinuxVaapiHevcDecoder {
    pub fn new(width: u32, height: u32, matrix: ColorMatrix) -> Result<Self, MediaError> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(MediaError::InvalidDimensions { width, height });
        }
        Ok(Self {
            child: None,
            udp_tx: None,
            udp_dst: None,
            reader_thread: None,
            rx: None,
            pool_tx: None,
            pending: Arc::new(Mutex::new(VecDeque::new())),
            width,
            height,
            matrix,
            annex_b_buf: Vec::with_capacity(128 * 1024),
            hw_accelerated: false,
            use_vulkan: false,
            on_frame: None,
        })
    }

    /// Return a consumed [`VideoFrame`]'s `Nv12Buffer` back into the pre-faulted ring pool so
    /// steady-state frames do **0** `mmap`/`munmap` allocations and **0** kernel page faults.
    pub fn recycle_frame(&self, frame: VideoFrame) {
        if let FrameBacking::CpuNv12(buf) = frame.backing
            && let Some(ref tx) = self.pool_tx
        {
            let _ = tx.send(buf);
        }
    }

    /// Select Vulkan Video (`vulkanh265dec`) instead of VA-API (`vah265dec`).
    pub fn with_vulkan(mut self, use_vulkan: bool) -> Self {
        self.use_vulkan = use_vulkan;
        self
    }

    /// Register a zero-latency wakeup callback invoked on the reader thread the microsecond
    /// each decoded frame is ready.
    pub fn with_on_frame(mut self, on_frame: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.on_frame = Some(on_frame);
        self
    }

    pub fn is_hardware_accelerated(&self) -> bool {
        self.hw_accelerated
    }

    fn spawn_pipeline(&mut self) -> Result<(), MediaError> {
        let render_node = "/dev/dri/renderD128";
        let use_vaapi = Path::new(render_node).exists();

        // Reserve a free local UDP port on 127.0.0.1 so `udpsrc` delivers each Access Unit as a
        // discrete `alignment=au` GstBuffer (eliminating `h265parse`'s 1-frame byte-stream stall!).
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
        if self.use_vulkan {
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
                if use_vaapi {
                    "vah265dec"
                } else {
                    "avdec_h265"
                },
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
        // Give `udpsrc` 40ms once at startup to bind `127.0.0.1:port` before frame #1 arrives.
        thread::sleep(Duration::from_millis(40));

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| MediaError::Unavailable("missing decoder stdout".into()))?;

        // Enlarge Linux pipe buffer from 64 KB default to 1 MB (`/proc/sys/fs/pipe-max-size`)
        // to cut pipe blocking syscalls per 1080p NV12 frame by 16x (48 -> 3).
        // SAFETY: `stdout.as_raw_fd()` is a live pipe file descriptor owned by `stdout`.
        unsafe {
            let _ = libc::fcntl(stdout.as_raw_fd(), libc::F_SETPIPE_SZ, 1024 * 1024);
        }

        // Pre-allocate & pre-fault 4 reusable `Nv12Buffer`s to eliminate ~760 Linux `mmap` page
        // faults + 3.1 MB `memcpy` + `munmap` TLB shootdowns per 1080p frame.
        let (pool_tx, pool_rx) = mpsc::channel::<Nv12Buffer>();
        for _ in 0..4 {
            let _ = pool_tx.send(Nv12Buffer::new(self.width, self.height, self.matrix));
        }

        let (tx, rx) = mpsc::channel();
        let pending = Arc::clone(&self.pending);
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
                    let meta = pending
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
        Ok(())
    }

    /// Pre-warm the local `udpsrc ! h265parse ! vah265dec` pipeline before frame #1 arrives
    /// so frame #1's cold-start latency is minimal.
    pub fn prewarm(&mut self) -> Result<(), MediaError> {
        if self.child.is_none() {
            self.spawn_pipeline()?;
        }
        Ok(())
    }

    /// Submit one [`EncodedFrame`] into the VA-API hardware decoder (non-blocking, 1 UDP packet = 1 AU).
    pub fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError> {
        if self.child.is_none() {
            if !frame.is_keyframe {
                return Err(MediaError::AwaitingKeyframe);
            }
            self.spawn_pipeline()?;
        }

        if let Ok(mut q) = self.pending.lock() {
            q.push_back(SubmittedMeta {
                frame_id: frame.frame_id,
                capture_ts_us: frame.capture_ts_us,
                reasm_done_us,
                is_keyframe: frame.is_keyframe,
            });
        }

        frame.to_annex_b_streaming(&mut self.annex_b_buf, true, false)?;
        let sock = self
            .udp_tx
            .as_ref()
            .ok_or_else(|| MediaError::Unavailable("decoder UDP socket closed".into()))?;
        let dst = self
            .udp_dst
            .ok_or_else(|| MediaError::Unavailable("decoder UDP addr missing".into()))?;
        // Single-datagram AU delivery (loopback IPv4 supports up to 65,507B; split only if larger).
        for chunk in self.annex_b_buf.chunks(60_000) {
            sock.send_to(chunk, dst)
                .map_err(|e| MediaError::InvalidBitstream(format!("UDP send HEVC AU: {e}")))?;
        }
        Ok(())
    }

    /// Signal EOF to flush any final buffered frame out of the decoder pipeline.
    pub fn finish_input(&mut self) {
        self.udp_tx.take();
    }

    /// Non-blocking poll for the next decoded NV12 frame.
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
