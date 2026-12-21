//! Pluggable hardware/software video decoder seam (`VideoDecoder` + `DecoderFactory`).
//!
//! Unifies synchronous decoders (macOS `VideoToolbox`, headless [`NullVideoDecoder`]) and
//! asynchronous pipeline decoders (Linux VA-API `DMA-BUF`, Android `AMediaCodec`, iOS
//! `AVSampleBufferDisplayLayer`) behind a single object-safe interface so `plugged-in-session`
//! runs one platform-agnostic receiver loop across macOS, Linux, Android, and iPadOS.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::now_monotonic_us;
use crate::types::{ColorMatrix, EncodedFrame, MediaError, PixelFormat, VideoFrame};

/// ScreenCaptureKit SCStreamErrorCode. Only known interruptions permit
/// restarting capture. A missing reason must never override a picker stop.
pub fn screen_capture_stop(code: Option<isize>, authorised: bool) -> MediaError {
    if !authorised {
        return MediaError::PermissionDenied(format!(
            "Screen Recording TCC access withdrawn (SCK {code:?})"
        ));
    }
    let reason = match code {
        Some(-3801) => "user declined Screen Recording",
        Some(-3803) => "missing screen capture entitlement",
        Some(-3817) => "user stopped sharing",
        Some(-3821) => "system stopped sharing",
        Some(-3802 | -3804 | -3805 | -3811 | -3813 | -3814 | -3815) => {
            return MediaError::Unavailable(format!("ScreenCaptureKit interrupted (SCK {code:?})"));
        }
        _ => "sharing stopped without a recoverable reason",
    };
    MediaError::PermissionDenied(format!("ScreenCaptureKit: {reason} (SCK {code:?})"))
}

/// Session-local sliding window. A failed constructor also spends its slot.
#[derive(Default, Debug)]
pub struct CodecHealBudget {
    attempts: [Option<Instant>; 2],
    generation: u64,
    awaiting_idr: bool,
    consecutive_invalid: u8,
}

impl CodecHealBudget {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn needs_keyframe(&self) -> bool {
        self.awaiting_idr
    }

    /// Rate control can drop any number of frames without breaking a session.
    pub fn should_recreate_encoder(&self, cause: &MediaError) -> bool {
        matches!(
            cause,
            MediaError::Unavailable(_) | MediaError::OsStatus { .. }
        )
    }

    /// Require repeated corrupt input before retiring a live decoder.
    pub fn should_recreate(&mut self, cause: &MediaError) -> bool {
        if matches!(cause, MediaError::InvalidBitstream(_)) {
            self.consecutive_invalid = self.consecutive_invalid.saturating_add(1);
            return self.consecutive_invalid >= 2;
        }
        !matches!(
            cause,
            MediaError::AwaitingKeyframe | MediaError::FrameDropped(_)
        )
    }

    pub fn reserve(&mut self, now: Instant, cause: &MediaError) -> Result<(), String> {
        if matches!(
            cause,
            MediaError::PermissionDenied(_) | MediaError::InvalidDimensions { .. }
        ) {
            return Err(cause.to_string());
        }
        if self.attempts[0]
            .is_some_and(|oldest| now.saturating_duration_since(oldest) < Duration::from_secs(10))
        {
            return Err(format!(
                "codec recreation budget exhausted (2 in 10s): {cause}"
            ));
        }
        self.attempts = [self.attempts[1], Some(now)];
        self.generation = self.generation.saturating_add(1);
        self.awaiting_idr = true;
        self.consecutive_invalid = 0;
        Ok(())
    }

    /// Spend before construction, including failed attempts. A single outage
    /// stays bounded even if slow constructors outlast the sliding window.
    pub fn recreate<T>(
        &mut self,
        cause: &MediaError,
        mut build: impl FnMut() -> Result<T, MediaError>,
    ) -> Result<T, String> {
        self.reserve(Instant::now(), cause)?;
        match build() {
            Ok(fresh) => Ok(fresh),
            Err(error) => {
                self.reserve(Instant::now(), &error)?;
                build()
                    .map_err(|last| format!("codec recreation failed twice after {cause}: {last}"))
            }
        }
    }

    /// Do not let a dependent frame or an incomplete header open a new generation.
    pub fn accepts(&self, frame: &EncodedFrame) -> bool {
        !self.awaiting_idr
            || (frame.is_keyframe
                && frame
                    .param_sets
                    .as_ref()
                    .is_some_and(|sets| !sets.is_empty()))
    }

    pub fn accepted(&mut self) {
        self.awaiting_idr = false;
        self.consecutive_invalid = 0;
    }
}

/// Decoded output emitted by a [`VideoDecoder`].
#[derive(Debug)]
pub enum DecodedOutput {
    /// Decoded into an accessible frame buffer (`IOSurface`, `DMA-BUF`, or CPU NV12).
    Frame {
        frame: VideoFrame,
        reasm_done_us: u64,
    },
    /// Decoded directly onto an opaque hardware platform surface (e.g., Android `AMediaCodec` ->
    /// `ANativeWindow` or iOS `AVSampleBufferDisplayLayer`).
    RenderedToSurface {
        frame_id: u32,
        width: u32,
        height: u32,
        decode_done_us: u64,
        reasm_done_us: u64,
    },
    /// Headless discard sink (e.g., [`NullVideoDecoder`]) that did not perform hardware decode
    /// or GPU presentation — explicitly distinguished so `zero_copy` gates never pass vacuously.
    Discarded {
        frame_id: u32,
        width: u32,
        height: u32,
        decode_done_us: u64,
        reasm_done_us: u64,
    },
}

/// Platform-agnostic video decoder trait supporting both synchronous and asynchronous backends.
pub trait VideoDecoder: Send {
    /// Short backend identifier for telemetry (`"videotoolbox"`, `"vaapi-dmabuf"`, `"null"`, etc.).
    fn backend_name(&self) -> &'static str;

    /// Submit one reassembled [`EncodedFrame`] along with its receiver reassembly completion
    /// timestamp (`reasm_done_us` in the local monotonic clock domain).
    fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError>;

    /// Non-blocking poll for the next decoded output or asynchronous decode error.
    fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>>;

    /// Latched failure after bounded recovery. No further submissions can succeed.
    fn terminal_error(&self) -> Option<&str> {
        None
    }

    /// Return a consumed [`VideoFrame`] back into the decoder's buffer pool if applicable.
    fn recycle(&mut self, _frame: VideoFrame) {}

    /// Reset internal decoder state (e.g., after resolution change or keyframe recovery).
    fn reset(&mut self) {}

    /// Register a callback invoked when an asynchronous decoder has output ready to [`Self::poll`].
    fn on_frame_ready_notify(&mut self, _cb: Arc<dyn Fn() + Send + Sync>) {}
}

/// Factory constructing [`VideoDecoder`] instances for a negotiated stream configuration.
pub trait DecoderFactory: Send + Sync + 'static {
    fn create(
        &self,
        width: u32,
        height: u32,
        pixel_format: PixelFormat,
        matrix: ColorMatrix,
        notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Box<dyn VideoDecoder>, MediaError>;
}

type RebuildDecoder = dyn FnMut() -> Result<Box<dyn VideoDecoder>, MediaError> + Send;

/// Retains the factory recipe, never a previous generation's frames or parameter sets.
pub struct RecoveringDecoder {
    inner: Option<Box<dyn VideoDecoder>>,
    rebuild: Box<RebuildDecoder>,
    budget: CodecHealBudget,
    terminal: Option<String>,
    notify: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl RecoveringDecoder {
    pub fn new(
        inner: Box<dyn VideoDecoder>,
        rebuild: impl FnMut() -> Result<Box<dyn VideoDecoder>, MediaError> + Send + 'static,
    ) -> Self {
        Self {
            inner: Some(inner),
            rebuild: Box::new(rebuild),
            budget: CodecHealBudget::default(),
            terminal: None,
            notify: None,
        }
    }

    pub fn generation(&self) -> u64 {
        self.budget.generation()
    }

    fn fail(&mut self, cause: MediaError) -> MediaError {
        if !self.budget.should_recreate(&cause) {
            if !matches!(cause, MediaError::FrameDropped(_)) {
                self.budget.awaiting_idr = true;
            }
            return cause;
        }
        drop(self.inner.take());
        match self.budget.recreate(&cause, &mut self.rebuild) {
            Ok(mut fresh) => {
                if let Some(cb) = &self.notify {
                    fresh.on_frame_ready_notify(Arc::clone(cb));
                }
                self.inner = Some(fresh);
                cause
            }
            Err(message) => {
                self.terminal = Some(message.clone());
                MediaError::Unavailable(message)
            }
        }
    }
}

impl VideoDecoder for RecoveringDecoder {
    fn backend_name(&self) -> &'static str {
        self.inner.as_ref().map_or("failed", |d| d.backend_name())
    }

    fn terminal_error(&self) -> Option<&str> {
        self.terminal.as_deref()
    }

    fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError> {
        let Some(inner) = &mut self.inner else {
            return Err(MediaError::Unavailable(
                self.terminal.clone().unwrap_or_default(),
            ));
        };
        if !self.budget.accepts(frame) {
            return Err(MediaError::AwaitingKeyframe);
        }
        match inner.submit(frame, reasm_done_us) {
            Ok(()) => {
                self.budget.awaiting_idr = false;
                Ok(())
            }
            Err(e) => Err(self.fail(e)),
        }
    }

    fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>> {
        match self.inner.as_mut()?.poll()? {
            Ok(output) => {
                self.budget.consecutive_invalid = 0;
                Some(Ok(output))
            }
            Err(e) => Some(Err(self.fail(e))),
        }
    }

    fn recycle(&mut self, frame: VideoFrame) {
        if let Some(inner) = &mut self.inner {
            inner.recycle(frame);
        }
    }

    fn reset(&mut self) {
        if self.inner.is_some() {
            let _ = self.fail(MediaError::Unavailable("decoder reset requested".into()));
        }
    }

    fn on_frame_ready_notify(&mut self, cb: Arc<dyn Fn() + Send + Sync>) {
        if let Some(inner) = &mut self.inner {
            inner.on_frame_ready_notify(Arc::clone(&cb));
        }
        self.notify = Some(cb);
    }
}

/// Headless discard decoder that immediately emits [`DecodedOutput::RenderedToSurface`].
///
/// Ideal for Android M0 CLI transport benchmarks, headless CI, and non-GUI session probes.
pub struct NullVideoDecoder {
    pending: VecDeque<DecodedOutput>,
    notify: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl NullVideoDecoder {
    #[must_use]
    pub fn new(notify: Option<Arc<dyn Fn() + Send + Sync>>) -> Self {
        Self {
            pending: VecDeque::new(),
            notify,
        }
    }
}

impl Default for NullVideoDecoder {
    fn default() -> Self {
        Self::new(None)
    }
}

impl VideoDecoder for NullVideoDecoder {
    fn backend_name(&self) -> &'static str {
        "null"
    }

    fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError> {
        let decode_done_us = now_monotonic_us();
        self.pending.push_back(DecodedOutput::Discarded {
            frame_id: frame.frame_id,
            width: frame.width,
            height: frame.height,
            decode_done_us,
            reasm_done_us,
        });
        if let Some(ref cb) = self.notify {
            cb();
        }
        Ok(())
    }

    fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>> {
        self.pending.pop_front().map(Ok)
    }

    fn reset(&mut self) {
        self.pending.clear();
    }

    fn on_frame_ready_notify(&mut self, cb: Arc<dyn Fn() + Send + Sync>) {
        self.notify = Some(cb);
    }
}

/// [`DecoderFactory`] producing [`NullVideoDecoder`] instances.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullDecoderFactory;

impl DecoderFactory for NullDecoderFactory {
    fn create(
        &self,
        _width: u32,
        _height: u32,
        _pixel_format: PixelFormat,
        _matrix: ColorMatrix,
        notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Box<dyn VideoDecoder>, MediaError> {
        Ok(Box::new(NullVideoDecoder::new(notify)))
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", test))]
struct PrewarmEntry<T> {
    value: T,
    pixel_format: PixelFormat,
    matrix: ColorMatrix,
}

#[cfg(any(target_os = "macos", target_os = "ios", test))]
pub(crate) struct PrewarmGuard<'a> {
    in_flight: &'a std::sync::atomic::AtomicBool,
}

#[cfg(any(target_os = "macos", target_os = "ios", test))]
impl Drop for PrewarmGuard<'_> {
    fn drop(&mut self) {
        self.in_flight
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Single-use slot handing a prewarmed hardware decoder to the next live session.
///
/// Guards against duplicate concurrent prewarm work while allowing re-arming after the slot is
/// consumed (e.g., on disconnect/reconnect).
#[cfg(any(target_os = "macos", target_os = "ios", test))]
pub(crate) struct PrewarmSlot<T> {
    slot: std::sync::Mutex<Option<PrewarmEntry<T>>>,
    in_flight: std::sync::atomic::AtomicBool,
}

#[cfg(any(target_os = "macos", target_os = "ios", test))]
impl<T> PrewarmSlot<T> {
    pub(crate) const fn new() -> Self {
        Self {
            slot: std::sync::Mutex::new(None),
            in_flight: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn lock_slot(&self) -> std::sync::MutexGuard<'_, Option<PrewarmEntry<T>>> {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Claim permission to run a prewarm job. Returns `None` if a decoder is already stashed or
    /// another prewarm job is already running.
    pub(crate) fn begin_prewarm(&self) -> Option<PrewarmGuard<'_>> {
        if self.lock_slot().is_some() {
            return None;
        }
        self.in_flight
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .ok()?;
        let guard = PrewarmGuard {
            in_flight: &self.in_flight,
        };
        if self.lock_slot().is_some() {
            return None;
        }
        Some(guard)
    }

    /// Stash `value` if the slot is currently empty.
    pub(crate) fn store_if_empty(&self, value: T, pixel_format: PixelFormat, matrix: ColorMatrix) {
        let mut slot = self.lock_slot();
        if slot.is_none() {
            *slot = Some(PrewarmEntry {
                value,
                pixel_format,
                matrix,
            });
        }
    }

    /// Take the stashed value if it matches `(pixel_format, matrix)`. Leaves a mismatched entry
    /// intact for a matching consumer.
    pub(crate) fn take_matching(
        &self,
        pixel_format: PixelFormat,
        matrix: ColorMatrix,
    ) -> Option<T> {
        let mut slot = self.lock_slot();
        if slot
            .as_ref()
            .is_some_and(|e| e.pixel_format == pixel_format && e.matrix == matrix)
        {
            slot.take().map(|e| e.value)
        } else {
            None
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
struct AppleVideoDecoderAdapter {
    inner: crate::apple::MacHevcDecoder,
    pixel_format: PixelFormat,
    matrix: ColorMatrix,
    pending: VecDeque<DecodedOutput>,
    notify: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
impl AppleVideoDecoderAdapter {
    fn new(
        pixel_format: PixelFormat,
        matrix: ColorMatrix,
        notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let inner = crate::apple::codec::take_prewarmed_hevc_decoder(pixel_format, matrix)
            .unwrap_or_else(|| crate::apple::MacHevcDecoder::with_format(pixel_format, matrix));
        Self {
            inner,
            pixel_format,
            matrix,
            pending: VecDeque::new(),
            notify,
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
impl VideoDecoder for AppleVideoDecoderAdapter {
    fn backend_name(&self) -> &'static str {
        "videotoolbox"
    }

    fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError> {
        let vf = self.inner.decode(frame)?;
        self.pending.push_back(DecodedOutput::Frame {
            frame: vf,
            reasm_done_us,
        });
        if let Some(ref cb) = self.notify {
            cb();
        }
        Ok(())
    }

    fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>> {
        self.pending.pop_front().map(Ok)
    }

    fn reset(&mut self) {
        self.inner = crate::apple::MacHevcDecoder::with_format(self.pixel_format, self.matrix);
        self.pending.clear();
    }

    fn on_frame_ready_notify(&mut self, cb: Arc<dyn Fn() + Send + Sync>) {
        self.notify = Some(cb);
    }
}

#[cfg(target_os = "linux")]
struct LinuxVaapiDecoderAdapter {
    inner: crate::linux::LinuxVaapiHevcDecoder,
}

#[cfg(target_os = "linux")]
impl LinuxVaapiDecoderAdapter {
    fn new(
        width: u32,
        height: u32,
        matrix: ColorMatrix,
        notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, MediaError> {
        let mut dec = crate::linux::LinuxVaapiHevcDecoder::new(width, height, matrix)?;
        if let Some(cb) = notify {
            dec = dec.with_on_frame(cb);
        }
        dec.prewarm()?;
        Ok(Self { inner: dec })
    }
}

#[cfg(target_os = "linux")]
impl VideoDecoder for LinuxVaapiDecoderAdapter {
    fn backend_name(&self) -> &'static str {
        if self.inner.is_zero_copy_dmabuf() {
            "vaapi-dmabuf"
        } else if self.inner.is_hardware_accelerated() {
            "vaapi-cpu"
        } else {
            "gstreamer-sw"
        }
    }

    fn submit(&mut self, frame: &EncodedFrame, reasm_done_us: u64) -> Result<(), MediaError> {
        self.inner.submit(frame, reasm_done_us)
    }

    fn poll(&mut self) -> Option<Result<DecodedOutput, MediaError>> {
        self.inner.try_recv().map(|res| {
            res.map(|decoded| DecodedOutput::Frame {
                frame: decoded.frame,
                reasm_done_us: decoded.reasm_done_us,
            })
        })
    }

    fn recycle(&mut self, frame: VideoFrame) {
        self.inner.recycle_frame(frame);
    }

    fn on_frame_ready_notify(&mut self, cb: Arc<dyn Fn() + Send + Sync>) {
        self.inner.set_on_frame(cb);
    }
}

/// Wrap an injected decoder factory once, at session setup. The native
/// factory already provides the same recovery boundary.
pub struct RecoveringDecoderFactory(pub Arc<dyn DecoderFactory>);

impl DecoderFactory for RecoveringDecoderFactory {
    fn create(
        &self,
        width: u32,
        height: u32,
        pixel_format: PixelFormat,
        matrix: ColorMatrix,
        notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Box<dyn VideoDecoder>, MediaError> {
        let factory = Arc::clone(&self.0);
        let create = move || factory.create(width, height, pixel_format, matrix, notify.clone());
        Ok(Box::new(RecoveringDecoder::new(create()?, create)))
    }
}

/// Platform-native [`DecoderFactory`]:
/// - macOS / iPadOS / iOS: hardware `VideoToolbox` (`IOSurface` zero-copy)
/// - Linux: hardware `VA-API` (`DMA-BUF` zero-copy with CPU-pipe fallback)
/// - Other targets (Android M0 fallback): [`NullVideoDecoder`]
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeDecoderFactory;

impl DecoderFactory for NativeDecoderFactory {
    fn create(
        &self,
        width: u32,
        height: u32,
        pixel_format: PixelFormat,
        matrix: ColorMatrix,
        notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Box<dyn VideoDecoder>, MediaError> {
        let create = move || {
            PlatformDecoderFactory.create(width, height, pixel_format, matrix, notify.clone())
        };
        Ok(Box::new(RecoveringDecoder::new(create()?, create)))
    }
}

struct PlatformDecoderFactory;

impl DecoderFactory for PlatformDecoderFactory {
    fn create(
        &self,
        width: u32,
        height: u32,
        pixel_format: PixelFormat,
        matrix: ColorMatrix,
        notify: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Box<dyn VideoDecoder>, MediaError> {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            let _ = (width, height);
            Ok(Box::new(AppleVideoDecoderAdapter::new(
                pixel_format,
                matrix,
                notify,
            )))
        }

        #[cfg(target_os = "linux")]
        {
            let _ = pixel_format;
            Ok(Box::new(LinuxVaapiDecoderAdapter::new(
                width, height, matrix, notify,
            )?))
        }

        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux")))]
        {
            let _ = (width, height, pixel_format, matrix);
            Ok(Box::new(NullVideoDecoder::new(notify)))
        }
    }
}

/// Trigger one-shot asynchronous warmup of platform hardware decoder services (Apple
/// `VTDecoderXPCService`, Linux GStreamer `vah265dec` plugin) so cold-start latency overlaps with
/// QUIC handshake and remote encoder startup rather than stalling Frame #1 TTFF.
pub fn prewarm_platform_decoder_async() {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        if let Some(guard) = crate::apple::codec::begin_hevc_decoder_prewarm() {
            let _ = std::thread::Builder::new()
                .name("plugged-in-vt-prewarm".into())
                .spawn(move || {
                    let _guard = guard;
                    crate::apple::elevate_media_thread_qos();
                    crate::apple::codec::populate_prewarmed_hevc_decoder();
                });
        }
    }
    #[cfg(target_os = "linux")]
    {
        static SPAWNED: std::sync::Once = std::sync::Once::new();
        SPAWNED.call_once(|| {
            let _ = std::thread::Builder::new()
                .name("plugged-in-va-dec-prewarm".into())
                .spawn(crate::linux::prewarm_vaapi_decoder_plugins);
        });
    }
    #[cfg(target_os = "android")]
    {
        static SPAWNED: std::sync::Once = std::sync::Once::new();
        SPAWNED.call_once(|| {
            let _ = std::thread::Builder::new()
                .name("plugged-in-mc-dec-prewarm".into())
                .spawn(crate::android::prewarm_hevc_decoder_service);
        });
    }
}

/// Trigger one-shot asynchronous warmup of platform hardware encoder services (macOS
/// `VTEncoderXPCService` 64×64 IDR prewarm; Linux GStreamer `vapostproc`/`vah265enc` VA display
/// registry in `NULL` state) so cold-start latency overlaps with QUIC handshake and rendezvous
/// rather than stalling Frame #1 TTFF.
pub fn prewarm_platform_encoder_async() {
    #[cfg(target_os = "macos")]
    {
        static SPAWNED: std::sync::Once = std::sync::Once::new();
        SPAWNED.call_once(|| {
            let _ = std::thread::Builder::new()
                .name("pi-vt-enc-prewarm".into())
                .spawn(|| {
                    crate::apple::elevate_media_thread_qos();
                    crate::macos::codec::prewarm_hevc_encoder_service();
                });
        });
    }
    #[cfg(target_os = "linux")]
    {
        static SPAWNED: std::sync::Once = std::sync::Once::new();
        SPAWNED.call_once(|| {
            let _ = std::thread::Builder::new()
                .name("plugged-in-va-enc-prewarm".into())
                .spawn(crate::linux::prewarm_vaapi_encoder_plugins);
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::types::VideoCodec;

    #[test]
    fn null_decoder_factory_emits_rendered_to_surface_and_notifies() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_cb = Arc::clone(&wakes);
        let mut dec = NullDecoderFactory
            .create(
                1920,
                1080,
                PixelFormat::Nv12,
                ColorMatrix::Bt709Full,
                Some(Arc::new(move || {
                    wakes_cb.fetch_add(1, Ordering::SeqCst);
                })),
            )
            .expect("create null decoder");
        assert_eq!(dec.backend_name(), "null");

        let ef = EncodedFrame {
            frame_id: 7,
            capture_seq: 10,
            capture_ts_us: 1_000,
            source_pts_us: 900,
            encode_done_us: 1_200,
            last_injected_input_seq: 42,
            send_ts_us: 0,
            first_slice_rx_us: 0,
            fec_recovered: false,
            width: 1920,
            height: 1080,
            codec: VideoCodec::Hevc,
            is_keyframe: true,
            param_sets: None,
            hvcc_payload: vec![1, 2, 3, 4],
        };
        dec.submit(&ef, 2_000).expect("submit to null decoder");
        assert_eq!(wakes.load(Ordering::SeqCst), 1);

        let out = dec.poll().expect("frame ready").expect("ok");
        match out {
            DecodedOutput::Discarded {
                frame_id,
                width,
                height,
                reasm_done_us,
                ..
            } => {
                assert_eq!(frame_id, 7);
                assert_eq!(width, 1920);
                assert_eq!(height, 1080);
                assert_eq!(reasm_done_us, 2_000);
            }
            DecodedOutput::Frame { .. } | DecodedOutput::RenderedToSurface { .. } => {
                panic!("expected Discarded from NullVideoDecoder")
            }
        }
        assert!(dec.poll().is_none());
    }

    #[test]
    fn prewarm_slot_single_use_format_matching_and_rearm_guard() {
        let slot: PrewarmSlot<u32> = PrewarmSlot::new();

        // Empty slot allows exactly one in-flight prewarm at a time.
        let guard = slot
            .begin_prewarm()
            .expect("first prewarm on empty slot succeeds");
        assert!(
            slot.begin_prewarm().is_none(),
            "concurrent prewarm must be suppressed while in flight"
        );
        drop(guard);

        // Dropping the guard without populating (e.g., failed decode/panic) allows retry.
        let guard = slot
            .begin_prewarm()
            .expect("re-arm succeeds after aborted prewarm");
        slot.store_if_empty(42, PixelFormat::Nv12, ColorMatrix::Bt709Full);
        // Existing value is never overwritten.
        slot.store_if_empty(99, PixelFormat::Nv12, ColorMatrix::Bt709Full);
        drop(guard);

        // Populated slot suppresses further prewarms until consumed.
        assert!(slot.begin_prewarm().is_none());

        // Mismatched format/matrix must return None without discarding the stashed decoder.
        assert_eq!(
            slot.take_matching(PixelFormat::P422_10, ColorMatrix::Bt709Full),
            None
        );
        assert_eq!(
            slot.take_matching(PixelFormat::Nv12, ColorMatrix::Bt709Video),
            None
        );

        // Matching take returns the stashed decoder once and empties the slot.
        assert_eq!(
            slot.take_matching(PixelFormat::Nv12, ColorMatrix::Bt709Full),
            Some(42)
        );
        assert_eq!(
            slot.take_matching(PixelFormat::Nv12, ColorMatrix::Bt709Full),
            None
        );

        // Consuming the slot re-arms prewarming for the next reconnect.
        let guard = slot
            .begin_prewarm()
            .expect("re-arm succeeds after slot consumption");
        slot.store_if_empty(77, PixelFormat::Nv12, ColorMatrix::Bt709Full);
        drop(guard);
        assert_eq!(
            slot.take_matching(PixelFormat::Nv12, ColorMatrix::Bt709Full),
            Some(77)
        );
    }
}
