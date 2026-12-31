//! `plugged-in-wgpu` — opt-in zero-copy `VideoFrame` → `wgpu::Texture` NV12→RGB renderer
//! kept outside `plugged-in-core` so host apps with pinned `wgpu-hal` (like Rune)
//! never hit Cargo diamond conflicts.
//!
//! Includes [`HeadlessVideoRenderer`] for windowless GPU verification & PNG artifact
//! capture on macOS (Metal zero-copy `IOSurface`) and Linux (Vulkan).

#[cfg(any(target_os = "macos", test))]
mod iosurface_cache;
#[cfg(target_os = "linux")]
mod linux_dmabuf;
#[cfg(target_os = "macos")]
mod macos_iosurface;
mod tile_overlay;

pub use tile_overlay::{MAX_STATIC_TILE_RECTS, StaticTilePatch};

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use plugged_in_media::FrameBacking;
use plugged_in_media::bounded_native::{
    TEARDOWN_BUDGET, TeardownOutcome, TeardownRegistry, native_teardown_registry,
};
use plugged_in_media::{
    ColorMatrix, MediaError, Nv12PlanesRef, PixelFormat, VideoFrame, now_monotonic_us,
};
use thiserror::Error;

/// Maximum wait for one GPU submission (render, readback, or retirement drain) to complete.
pub const GPU_WAIT_BUDGET: Duration = Duration::from_millis(1_000);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

const NV12_WGSL: &str = r#"
struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) idx: u32) -> VsOut {
    // Fullscreen triangle covering [-1, 1] NDC with top-left UV origin.
    let x = f32((idx << 1u) & 2u);
    let y = f32(idx & 2u);
    var out: VsOut;
    out.pos = vec4<f32>(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    out.uv = vec2<f32>(x, y);
    return out;
}

@group(0) @binding(0) var y_tex: texture_2d<f32>;
@group(0) @binding(1) var uv_tex: texture_2d<f32>;
@group(0) @binding(2) var tex_sampler: sampler;
@group(0) @binding(3) var<uniform> color_params: vec4<f32>; // x: y_offset, y: y_scale, z: uv_offset, w: uv_scale

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let y_raw = textureSample(y_tex, tex_sampler, in.uv).r;
    let uv_raw = textureSample(uv_tex, tex_sampler, in.uv).rg;

    let y = clamp((y_raw - color_params.x) * color_params.y, 0.0, 1.0);
    let u = (uv_raw.r - color_params.z) * color_params.w;
    let v = (uv_raw.g - color_params.z) * color_params.w;

    let r = clamp(y + 1.5748 * v, 0.0, 1.0);
    let g = clamp(y - 0.1873 * u - 0.4681 * v, 0.0, 1.0);
    let b = clamp(y + 1.8556 * u, 0.0, 1.0);
    return vec4<f32>(r, g, b, 1.0);
}
"#;

/// Exact `(y_offset, y_scale, uv_offset, uv_scale)` BT.709 color-range conversion parameters
/// for both 8-bit (`Nv12`, `P444_8`) and 10-bit MSB-aligned (`P010`, `P422_10`) textures.
#[must_use]
pub const fn color_params_for(pixel_format: PixelFormat, matrix: ColorMatrix) -> [f32; 4] {
    match (pixel_format, matrix) {
        (PixelFormat::Nv12 | PixelFormat::P444_8, ColorMatrix::Bt709Full) => {
            [0.0, 1.0, 128.0 / 255.0, 1.0]
        }
        (PixelFormat::Nv12 | PixelFormat::P444_8, ColorMatrix::Bt709Video) => {
            [16.0 / 255.0, 255.0 / 219.0, 128.0 / 255.0, 255.0 / 224.0]
        }
        (PixelFormat::P010 | PixelFormat::P422_10, ColorMatrix::Bt709Full) => {
            [0.0, 65535.0 / 65472.0, 32768.0 / 65535.0, 65535.0 / 65472.0]
        }
        (PixelFormat::P010 | PixelFormat::P422_10, ColorMatrix::Bt709Video) => [
            4096.0 / 65535.0,
            65535.0 / 56064.0,
            32768.0 / 65535.0,
            65535.0 / 57344.0,
        ],
    }
}

#[derive(Debug, Error)]
pub enum WgpuMediaError {
    #[error("no suitable GPU adapter found for headless wgpu rendering")]
    NoAdapter,
    #[error("failed to request wgpu device: {0}")]
    RequestDevice(String),
    #[error("media error: {0}")]
    Media(#[from] MediaError),
    #[error("GPU buffer map failed: {0}")]
    BufferMap(String),
    #[error("GPU did not finish {stage} within {waited_ms} ms")]
    GpuTimeout { stage: &'static str, waited_ms: u64 },
    #[error("GPU device lost: {0}")]
    DeviceLost(String),
    #[error("GPU error: {0}")]
    Gpu(String),
    #[error("headless video renderer was retired")]
    Retired,
}

/// Device health shared with the `wgpu` device-lost and uncaptured-error callbacks.
#[derive(Default)]
struct GpuHealth {
    lost: AtomicBool,
    retiring: AtomicBool,
    errors: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl GpuHealth {
    fn record_error(&self, message: String) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(message);
        self.errors.fetch_add(1, Ordering::AcqRel);
    }

    fn mark_lost(&self, message: String) {
        self.record_error(message);
        self.lost.store(true, Ordering::Release);
    }

    /// Device-lost hook. Loss during [`HeadlessVideoRenderer::retire`] is expected, not a fault.
    fn on_device_lost(&self, reason: wgpu::DeviceLostReason, message: &str) {
        if self.retiring.load(Ordering::Acquire) {
            self.lost.store(true, Ordering::Release);
            return;
        }
        eprintln!("  [fault] wgpu device lost ({reason:?}): {message}");
        self.mark_lost(format!("device lost ({reason:?}): {message}"));
    }

    /// Uncaptured-error hook. Replaces the default panic so the next call returns an error.
    fn on_uncaptured_error(&self, error: &wgpu::Error) {
        eprintln!("  [warn] wgpu uncaptured error: {error}");
        self.record_error(error.to_string());
    }

    fn is_lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }

    fn error_count(&self) -> u64 {
        self.errors.load(Ordering::Acquire)
    }

    fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The newest error message if any error was recorded after `before` was sampled.
    fn error_since(&self, before: u64) -> Option<String> {
        (self.error_count() > before).then(|| {
            self.last_error()
                .unwrap_or_else(|| "unknown GPU error".into())
        })
    }

    /// Check for device loss or any uncaptured GPU error recorded after `last_observed`.
    ///
    /// Advances `last_observed` ONLY when reporting an error so errors arriving between
    /// operations are never lost.
    fn check_unobserved(&self, last_observed: &mut u64) -> Result<(), WgpuMediaError> {
        if self.is_lost() {
            *last_observed = self.error_count();
            return Err(self.lost_error());
        }
        let current = self.error_count();
        if current > *last_observed {
            let message = self
                .error_since(*last_observed)
                .unwrap_or_else(|| "unknown GPU error".into());
            *last_observed = current;
            return Err(WgpuMediaError::Gpu(message));
        }
        Ok(())
    }

    fn lost_error(&self) -> WgpuMediaError {
        WgpuMediaError::DeviceLost(self.last_error().unwrap_or_else(|| "device lost".into()))
    }
}

/// Route `device` loss and uncaptured errors into `health`.
fn install_device_hooks(device: &wgpu::Device, health: &Arc<GpuHealth>) {
    let lost = Arc::clone(health);
    device.set_device_lost_callback(move |reason, message| lost.on_device_lost(reason, &message));
    let errors = Arc::clone(health);
    device.on_uncaptured_error(Arc::new(move |error: wgpu::Error| {
        errors.on_uncaptured_error(&error);
    }));
}

/// Wait at most [`GPU_WAIT_BUDGET`] for `submission` (or all submitted work).
///
/// `wgpu` panics when a poll hits a lost device. That panic is contained here and reported as
/// [`WgpuMediaError::DeviceLost`] so a lost GPU cannot unwind through shutdown.
fn wait_for_gpu(
    device: &wgpu::Device,
    health: &GpuHealth,
    submission: Option<wgpu::SubmissionIndex>,
    stage: &'static str,
) -> Result<(), WgpuMediaError> {
    if health.is_lost() {
        return Err(health.lost_error());
    }
    let started = Instant::now();
    let polled = catch_unwind(AssertUnwindSafe(|| {
        device.poll(wgpu::PollType::Wait {
            submission_index: submission,
            timeout: Some(GPU_WAIT_BUDGET),
        })
    }));
    match polled {
        Ok(Ok(_)) => {}
        Ok(Err(wgpu::PollError::Timeout)) => {
            return Err(WgpuMediaError::GpuTimeout {
                stage,
                waited_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            });
        }
        Ok(Err(e)) => return Err(WgpuMediaError::Gpu(format!("{stage} poll failed: {e}"))),
        Err(_) => health.mark_lost(format!("wgpu panicked while polling during {stage}")),
    }
    if health.is_lost() {
        return Err(health.lost_error());
    }
    Ok(())
}

/// Reusable `wgpu` NV12 (Y=`R8Unorm`, UV=`Rg8Unorm`) → RGB render pipeline.
///
/// Embeddable directly into any `wgpu` host (Rune, `somewhere-desktop`, `plugged-in-desktop`)
/// or driven headlessly via [`HeadlessVideoRenderer`].
pub struct Nv12Renderer {
    pipeline: wgpu::RenderPipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    uniform_buf: wgpu::Buffer,
    last_color_key: Option<(PixelFormat, ColorMatrix)>,
    /// Geometry and format of the CPU-writable upload textures (`y_tex`, `uv_tex`, `bind_group`).
    /// Never overwritten by zero-copy `IOSurface` or `DMA-BUF` imports.
    cpu_dims: (u32, u32, PixelFormat),
    /// Dimensions of the currently bound frame (CPU or zero-copy) used to validate tile patches.
    active_frame_dims: (u32, u32),
    /// Active primary frame identity used to fence delayed static tile patches.
    active_frame_id: Option<u32>,
    active_stream_gen: u32,
    /// Independent monotonic high-water mark preserved across frame bindings/uploads so binding a
    /// delayed frame before calling [`Self::set_active_frame_identity`] cannot bypass regression
    /// checks. Reset only by [`Self::reset_active_frame_identity`] and [`Self::mark_retired`].
    max_seen_stream_gen: u32,
    max_seen_frame_id: Option<u32>,
    tile_overlay: tile_overlay::StaticTileOverlay,
    y_tex: Option<wgpu::Texture>,
    uv_tex: Option<wgpu::Texture>,
    bind_group: Option<wgpu::BindGroup>,
    #[cfg(target_os = "linux")]
    dmabuf_cache: linux_dmabuf::DmabufImportCache,
    #[cfg(target_os = "linux")]
    active_dmabuf_bg: Option<wgpu::BindGroup>,
    #[cfg(target_os = "macos")]
    active_iosurface_bg: Option<wgpu::BindGroup>,
    #[cfg(target_os = "macos")]
    active_uncached_iosurface: Option<(wgpu::Texture, wgpu::Texture, wgpu::BindGroup)>,
    #[cfg(target_os = "macos")]
    iosurface_cache: macos_iosurface::IosurfaceImportCache,
    retired: bool,
    #[cfg(target_os = "macos")]
    retained_pb: Option<plugged_in_media::macos::MacPixelBuffer>,
    #[cfg(target_os = "linux")]
    retained_dmabuf: Option<plugged_in_media::linux::LinuxDmabufFrame>,
}

impl Nv12Renderer {
    pub fn new(device: &wgpu::Device, target_format: wgpu::TextureFormat) -> Self {
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("plugged-in-nv12-shader"),
            source: wgpu::ShaderSource::Wgsl(NV12_WGSL.into()),
        });

        let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("plugged-in-nv12-bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
            ],
        });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("plugged-in-nv12-layout"),
            bind_group_layouts: &[Some(&bind_group_layout)],
            immediate_size: 0,
        });

        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("plugged-in-nv12-pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: target_format,
                    blend: None,
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("plugged-in-nv12-sampler"),
            mag_filter: wgpu::FilterMode::Nearest,
            min_filter: wgpu::FilterMode::Nearest,
            ..Default::default()
        });

        let uniform_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("plugged-in-nv12-uniform"),
            size: 16,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let tile_overlay = tile_overlay::StaticTileOverlay::new(device, target_format);

        Self {
            pipeline,
            bind_group_layout,
            sampler,
            uniform_buf,
            last_color_key: None,
            cpu_dims: (0, 0, PixelFormat::Nv12),
            active_frame_dims: (0, 0),
            active_frame_id: None,
            active_stream_gen: 0,
            max_seen_stream_gen: 0,
            max_seen_frame_id: None,
            tile_overlay,
            y_tex: None,
            uv_tex: None,
            bind_group: None,
            #[cfg(target_os = "linux")]
            dmabuf_cache: linux_dmabuf::DmabufImportCache::default(),
            #[cfg(target_os = "linux")]
            active_dmabuf_bg: None,
            #[cfg(target_os = "macos")]
            active_iosurface_bg: None,
            #[cfg(target_os = "macos")]
            active_uncached_iosurface: None,
            #[cfg(target_os = "macos")]
            iosurface_cache: macos_iosurface::IosurfaceImportCache::default(),
            retired: false,
            #[cfg(target_os = "macos")]
            retained_pb: None,
            #[cfg(target_os = "linux")]
            retained_dmabuf: None,
        }
    }

    /// Mark this renderer retired after a terminal GPU fault (timeout or device loss).
    ///
    /// A retired renderer rejects all subsequent [`Self::bind_frame`] calls and ignores
    /// [`Self::release_retained_frame`], keeping any GPU-pinned backing surface alive until the
    /// renderer and all `wgpu` handles drop.
    pub fn mark_retired(&mut self) {
        self.retired = true;
        self.active_frame_id = None;
        self.active_stream_gen = 0;
        self.max_seen_stream_gen = 0;
        self.max_seen_frame_id = None;
    }

    /// `true` once [`Self::mark_retired`] has been called.
    pub fn is_retired(&self) -> bool {
        self.retired
    }

    fn on_new_frame_bound(&mut self, width: u32, height: u32) {
        self.tile_overlay.reset_for_new_frame();
        self.active_frame_dims = (width, height);
        // Clear `active_frame_id` until `set_active_frame_identity` validates the new frame
        // against `(max_seen_stream_gen, max_seen_frame_id)`.
        self.active_frame_id = None;
        self.tile_overlay.retain_for_dims(width, height);
    }

    fn validate_frame_identity(&self, frame_id: u32, stream_gen: u32) -> Result<(), MediaError> {
        if self.max_seen_stream_gen != 0 && stream_gen < self.max_seen_stream_gen {
            return Err(MediaError::Unavailable(format!(
                "regressive stream_gen {stream_gen}; high-water stream_gen is {}",
                self.max_seen_stream_gen
            )));
        }
        if stream_gen == self.max_seen_stream_gen
            && let Some(max_f) = self.max_seen_frame_id
            && frame_id < max_f
        {
            return Err(MediaError::Unavailable(format!(
                "regressive frame_id {frame_id} in stream_gen {stream_gen}; high-water frame_id is {max_f}"
            )));
        }
        Ok(())
    }

    /// Set the active `(frame_id, stream_gen)` fence used by [`Self::apply_static_tile_patch_fenced`].
    ///
    /// Validates against the independent monotonic `(max_seen_stream_gen, max_seen_frame_id)`
    /// watermark so binding a delayed frame cannot bypass regression checks. Call
    /// [`Self::reset_active_frame_identity`] to explicitly clear the fence and watermark back to
    /// `(None, 0)`.
    pub fn set_active_frame_identity(&mut self, frame_id: u32, stream_gen: u32) {
        if self.retired || self.validate_frame_identity(frame_id, stream_gen).is_err() {
            return;
        }
        // R48 M9: Advancing to a different `(frame_id, stream_gen)` must invalidate any static
        // tiles drawn for the previous frame identity so stale tiles never bleed onto the new frame.
        if self.active_frame_id != Some(frame_id) || self.active_stream_gen != stream_gen {
            self.tile_overlay.clear();
        }
        self.active_frame_id = Some(frame_id);
        self.active_stream_gen = stream_gen;
        self.max_seen_stream_gen = stream_gen;
        self.max_seen_frame_id = Some(frame_id);
    }

    /// Explicitly reset the active `(frame_id, stream_gen)` fence and monotonic watermark back to
    /// `(None, 0)`, clearing any previously applied static tile overlays so stale tiles never
    /// survive across identity resets (R47 M7).
    pub fn reset_active_frame_identity(&mut self) {
        self.active_frame_id = None;
        self.active_stream_gen = 0;
        self.max_seen_stream_gen = 0;
        self.max_seen_frame_id = None;
        self.tile_overlay.clear();
    }

    /// Current `(frame_id, stream_gen)` fence, if a frame identity has been bound.
    pub fn active_frame_identity(&self) -> Option<(u32, u32)> {
        self.active_frame_id
            .map(|frame_id| (frame_id, self.active_stream_gen))
    }

    /// `true` when evicted or cleared static tiles require re-rendering the base NV12 frame before
    /// compositing surviving quads.
    pub fn needs_base_redraw(&self) -> bool {
        self.tile_overlay.needs_base_redraw()
    }

    /// Clear `needs_base_redraw` after encoding and completing a full base + overlay pass.
    pub fn mark_base_redrawn(&mut self) {
        self.tile_overlay.mark_base_redrawn();
    }

    /// `true` when the currently bound base texture is still validly retained and safe to
    /// re-sample in a full base redraw pass.
    pub fn can_redraw_base(&self) -> bool {
        #[cfg(target_os = "macos")]
        if self.active_iosurface_bg.is_some() || self.active_uncached_iosurface.is_some() {
            return self.retained_pb.is_some();
        }
        #[cfg(target_os = "linux")]
        if self.active_dmabuf_bg.is_some() {
            return self.retained_dmabuf.is_some();
        }
        self.bind_group.is_some()
    }

    /// Upload a lossless RGBA8 dirty sub-rectangle patch to the lazily allocated overlay texture
    /// and schedule it for single-pass compositing on top of the currently bound frame.
    pub fn apply_static_tile_patch(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        patch: StaticTilePatch<'_>,
    ) -> Result<(), MediaError> {
        if self.retired {
            return Err(MediaError::Unavailable(
                "NV12 renderer was retired after a terminal GPU fault; refusing static tile patch"
                    .into(),
            ));
        }
        let (frame_width, frame_height) = self.active_frame_dims;
        self.tile_overlay
            .apply_patch(device, queue, frame_width, frame_height, patch)
    }

    /// Frame- and stream-generation-fenced variant of [`Self::apply_static_tile_patch`] that
    /// rejects delayed patches belonging to an older frame or mismatched stream generation.
    pub fn apply_static_tile_patch_fenced(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        frame_id: u32,
        stream_gen: u32,
        patch: StaticTilePatch<'_>,
    ) -> Result<(), MediaError> {
        if self.retired {
            return Err(MediaError::Unavailable(
                "NV12 renderer was retired after a terminal GPU fault; refusing static tile patch"
                    .into(),
            ));
        }
        let Some(active_frame_id) = self.active_frame_id else {
            return Err(MediaError::Unavailable(
                "cannot apply fenced static tile patch before active frame identity is set".into(),
            ));
        };
        if frame_id != active_frame_id {
            return Err(MediaError::Unavailable(format!(
                "stale static tile patch for frame {frame_id}; active frame is {active_frame_id}"
            )));
        }
        if stream_gen != self.active_stream_gen {
            return Err(MediaError::Unavailable(format!(
                "stale static tile patch for stream_gen {stream_gen}; active stream_gen is {}",
                self.active_stream_gen
            )));
        }
        let (frame_width, frame_height) = self.active_frame_dims;
        self.tile_overlay
            .apply_patch(device, queue, frame_width, frame_height, patch)
    }

    /// Clear active static tile quads while keeping the overlay texture allocated for reuse.
    /// Marks `needs_base_redraw` when any tile was active so evicted/cleared pixels revert cleanly
    /// to the underlying NV12 base.
    pub fn clear_static_tile_overlay(&mut self) {
        self.tile_overlay.clear();
    }

    /// `true` while one or more lossless RGB static tile quads are active on the current frame.
    pub fn has_static_tile_overlay(&self) -> bool {
        self.tile_overlay.has_active_tiles()
    }

    /// Release cached zero-copy surface imports once the GPU is idle during teardown.
    fn clear_surface_caches(&mut self) {
        #[cfg(target_os = "macos")]
        {
            self.active_iosurface_bg = None;
            self.active_uncached_iosurface = None;
            self.iosurface_cache.clear();
        }
    }

    fn write_color_params(
        &mut self,
        queue: &wgpu::Queue,
        pixel_format: PixelFormat,
        matrix: ColorMatrix,
    ) {
        if self.last_color_key == Some((pixel_format, matrix)) {
            return;
        }
        let params = color_params_for(pixel_format, matrix);
        let mut param_bytes = [0u8; 16];
        for (i, v) in params.iter().enumerate() {
            param_bytes[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
        }
        queue.write_buffer(&self.uniform_buf, 0, &param_bytes);
        self.last_color_key = Some((pixel_format, matrix));
    }

    fn make_bind_group_from_views(
        &self,
        device: &wgpu::Device,
        y_view: &wgpu::TextureView,
        uv_view: &wgpu::TextureView,
    ) -> wgpu::BindGroup {
        device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("plugged-in-nv12-bg"),
            layout: &self.bind_group_layout,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::TextureView(y_view),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(uv_view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(&self.sampler),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: self.uniform_buf.as_entire_binding(),
                },
            ],
        })
    }

    fn make_bind_group(
        &self,
        device: &wgpu::Device,
        y_tex: &wgpu::Texture,
        uv_tex: &wgpu::Texture,
    ) -> wgpu::BindGroup {
        let y_view = y_tex.create_view(&wgpu::TextureViewDescriptor::default());
        let uv_view = uv_tex.create_view(&wgpu::TextureViewDescriptor::default());
        self.make_bind_group_from_views(device, &y_view, &uv_view)
    }

    fn ensure_textures(
        &mut self,
        device: &wgpu::Device,
        width: u32,
        height: u32,
        pixel_format: PixelFormat,
    ) {
        if self.cpu_dims == (width, height, pixel_format) && self.bind_group.is_some() {
            return;
        }
        #[cfg(target_os = "macos")]
        {
            self.active_iosurface_bg = None;
            self.active_uncached_iosurface = None;
            self.iosurface_cache.clear();
        }
        let uv_width = width / pixel_format.chroma_width_div();
        let uv_height = height / pixel_format.chroma_height_div();
        let (y_fmt, uv_fmt) = match pixel_format {
            PixelFormat::Nv12 | PixelFormat::P444_8 => {
                (wgpu::TextureFormat::R8Unorm, wgpu::TextureFormat::Rg8Unorm)
            }
            PixelFormat::P422_10 | PixelFormat::P010 => (
                wgpu::TextureFormat::R16Unorm,
                wgpu::TextureFormat::Rg16Unorm,
            ),
        };
        let y_tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("plugged-in-nv12-y"),
            size: wgpu::Extent3d {
                width,
                height,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: y_fmt,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });

        let uv_tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("plugged-in-nv12-uv"),
            size: wgpu::Extent3d {
                width: uv_width,
                height: uv_height,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: uv_fmt,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });

        let bind_group = self.make_bind_group(device, &y_tex, &uv_tex);

        self.cpu_dims = (width, height, pixel_format);
        self.y_tex = Some(y_tex);
        self.uv_tex = Some(uv_tex);
        self.bind_group = Some(bind_group);
    }

    /// Bind a [`VideoFrame`] for rendering, preferring zero-copy `IOSurface` → `MTLTexture`
    /// import on macOS and falling back to `queue.write_texture` for CPU-backed frames.
    /// Returns `Ok(true)` when zero-copy GPU import was used.
    pub fn bind_frame(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        frame: &VideoFrame,
    ) -> Result<bool, MediaError> {
        if self.retired {
            return Err(MediaError::Unavailable(
                "NV12 renderer was retired after a terminal GPU fault; refusing to replace retained frame backing"
                    .into(),
            ));
        }
        self.write_color_params(queue, frame.pixel_format, frame.matrix);

        #[cfg(target_os = "macos")]
        if let FrameBacking::MacPixelBuffer(pb) = &frame.backing
            && pb.has_iosurface()
        {
            let bgl = &self.bind_group_layout;
            let sampler = &self.sampler;
            let uniform_buf = &self.uniform_buf;
            match self.iosurface_cache.get_or_import(
                device,
                pb.iosurface_ptr(),
                frame.width,
                frame.height,
                frame.pixel_format,
                |y_tex, uv_tex| {
                    let y_view = y_tex.create_view(&wgpu::TextureViewDescriptor::default());
                    let uv_view = uv_tex.create_view(&wgpu::TextureViewDescriptor::default());
                    device.create_bind_group(&wgpu::BindGroupDescriptor {
                        label: Some("plugged-in-iosurface-nv12-bg"),
                        layout: bgl,
                        entries: &[
                            wgpu::BindGroupEntry {
                                binding: 0,
                                resource: wgpu::BindingResource::TextureView(&y_view),
                            },
                            wgpu::BindGroupEntry {
                                binding: 1,
                                resource: wgpu::BindingResource::TextureView(&uv_view),
                            },
                            wgpu::BindGroupEntry {
                                binding: 2,
                                resource: wgpu::BindingResource::Sampler(sampler),
                            },
                            wgpu::BindGroupEntry {
                                binding: 3,
                                resource: uniform_buf.as_entire_binding(),
                            },
                        ],
                    })
                },
            ) {
                macos_iosurface::IosurfaceImport::Cached(bg, _cache_hit) => {
                    let bg = bg.clone();
                    self.active_iosurface_bg = Some(bg);
                    self.active_uncached_iosurface = None;
                    self.retained_pb = Some(pb.clone());
                    self.on_new_frame_bound(frame.width, frame.height);
                    return Ok(true);
                }
                macos_iosurface::IosurfaceImport::Uncacheable => {
                    // Fall back to uncached import when `IOSurfaceRef::id() == 0` without
                    // replacing the CPU-writable `y_tex`/`uv_tex`/`bind_group` slot.
                    if let Some((y_tex, uv_tex)) = macos_iosurface::import_iosurface_biplanar(
                        device,
                        pb.iosurface_ptr(),
                        frame.width,
                        frame.height,
                        frame.pixel_format,
                    ) {
                        let bg = self.make_bind_group(device, &y_tex, &uv_tex);
                        self.active_iosurface_bg = None;
                        self.active_uncached_iosurface = Some((y_tex, uv_tex, bg));
                        self.retained_pb = Some(pb.clone());
                        self.on_new_frame_bound(frame.width, frame.height);
                        return Ok(true);
                    }
                }
                macos_iosurface::IosurfaceImport::Failed => {}
            }
        }

        #[cfg(target_os = "macos")]
        {
            self.active_iosurface_bg = None;
            self.active_uncached_iosurface = None;
            self.retained_pb = None;
        }

        #[cfg(target_os = "linux")]
        if let FrameBacking::LinuxDmabuf(dmabuf) = &frame.backing {
            let bgl = &self.bind_group_layout;
            let sampler = &self.sampler;
            let uniform_buf = &self.uniform_buf;
            let (bg, _cache_hit) = self
                .dmabuf_cache
                .get_or_import(device, dmabuf, |y_view, uv_view| {
                    device.create_bind_group(&wgpu::BindGroupDescriptor {
                        label: Some("plugged-in-dmabuf-nv12-bg"),
                        layout: bgl,
                        entries: &[
                            wgpu::BindGroupEntry {
                                binding: 0,
                                resource: wgpu::BindingResource::TextureView(y_view),
                            },
                            wgpu::BindGroupEntry {
                                binding: 1,
                                resource: wgpu::BindingResource::TextureView(uv_view),
                            },
                            wgpu::BindGroupEntry {
                                binding: 2,
                                resource: wgpu::BindingResource::Sampler(sampler),
                            },
                            wgpu::BindGroupEntry {
                                binding: 3,
                                resource: uniform_buf.as_entire_binding(),
                            },
                        ],
                    })
                })
                .map_err(MediaError::Unavailable)?;
            let bg = bg.clone();
            self.active_dmabuf_bg = Some(bg);
            self.retained_dmabuf = Some(dmabuf.clone());
            self.on_new_frame_bound(frame.width, frame.height);
            return Ok(true);
        }

        #[cfg(target_os = "linux")]
        {
            self.active_dmabuf_bg = None;
            self.retained_dmabuf = None;
        }

        frame.with_nv12_planes(|planes| {
            // `VideoFrame.matrix` is authoritative: the backing buffer's own `matrix` may
            // disagree (e.g. a reused `Nv12Buffer` whose metadata was not updated), and the
            // caller's frame metadata must win without cloning the planes.
            self.upload_nv12_with_matrix(device, queue, planes, frame.matrix);
        })?;
        Ok(false)
    }

    /// Upload biplanar Y & UV planes directly into GPU textures (preserving arbitrary row stride),
    /// using the planes' own `matrix` for colour conversion.
    pub fn upload_nv12(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        planes: Nv12PlanesRef<'_>,
    ) {
        self.upload_nv12_with_matrix(device, queue, planes, planes.matrix);
    }

    /// Upload biplanar Y & UV planes directly into GPU textures using an explicit
    /// [`ColorMatrix`] (authoritative frame metadata) for colour conversion.
    pub fn upload_nv12_with_matrix(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        planes: Nv12PlanesRef<'_>,
        matrix: ColorMatrix,
    ) {
        #[cfg(target_os = "macos")]
        {
            self.active_iosurface_bg = None;
            self.active_uncached_iosurface = None;
            self.retained_pb = None;
        }
        #[cfg(target_os = "linux")]
        {
            self.active_dmabuf_bg = None;
            self.retained_dmabuf = None;
        }
        self.on_new_frame_bound(planes.width, planes.height);
        self.ensure_textures(device, planes.width, planes.height, planes.pixel_format);
        self.write_color_params(queue, planes.pixel_format, matrix);
        let uv_width = planes.width / planes.pixel_format.chroma_width_div();
        let uv_height = planes.height / planes.pixel_format.chroma_height_div();

        let y_tex = self.y_tex.as_ref().expect("allocated");
        queue.write_texture(
            y_tex.as_image_copy(),
            planes.y_plane,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(planes.y_stride as u32),
                rows_per_image: Some(planes.height),
            },
            wgpu::Extent3d {
                width: planes.width,
                height: planes.height,
                depth_or_array_layers: 1,
            },
        );

        let uv_tex = self.uv_tex.as_ref().expect("allocated");
        queue.write_texture(
            uv_tex.as_image_copy(),
            planes.uv_plane,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(planes.uv_stride as u32),
                rows_per_image: Some(uv_height),
            },
            wgpu::Extent3d {
                width: uv_width,
                height: uv_height,
                depth_or_array_layers: 1,
            },
        );
    }

    /// Release any GPU-pinned backing frame (`IOSurface` / `DMA-BUF`) after GPU submission completes
    /// so upstream hardware decoder buffer pools never starve.
    pub fn release_retained_frame(&mut self) {
        if self.retired {
            return;
        }
        #[cfg(target_os = "macos")]
        {
            self.retained_pb = None;
        }
        #[cfg(target_os = "linux")]
        {
            self.retained_dmabuf = None;
        }
    }

    /// Encode the NV12 → RGB fullscreen render pass into `target_view`.
    pub fn encode_pass(&self, encoder: &mut wgpu::CommandEncoder, target_view: &wgpu::TextureView) {
        #[cfg(target_os = "linux")]
        let bg_opt = self.active_dmabuf_bg.as_ref().or(self.bind_group.as_ref());
        #[cfg(target_os = "macos")]
        let bg_opt = self
            .active_iosurface_bg
            .as_ref()
            .or_else(|| self.active_uncached_iosurface.as_ref().map(|(_, _, bg)| bg))
            .or(self.bind_group.as_ref());
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let bg_opt = self.bind_group.as_ref();

        let Some(bg) = bg_opt else {
            return;
        };
        let mut rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
            label: Some("plugged-in-nv12-pass"),
            color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                view: target_view,
                depth_slice: None,
                resolve_target: None,
                ops: wgpu::Operations {
                    load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                    store: wgpu::StoreOp::Store,
                },
            })],
            depth_stencil_attachment: None,
            timestamp_writes: None,
            occlusion_query_set: None,
            multiview_mask: None,
        });
        rpass.set_pipeline(&self.pipeline);
        rpass.set_bind_group(0, bg, &[]);
        rpass.draw(0..3, 0..1);
        self.tile_overlay.encode_into_pass(&mut rpass);
    }

    /// Encode only the active lossless static RGB tile quads onto `target_view` using
    /// `LoadOp::Load`, preserving the already-rendered NV12 base pixels without re-sampling
    /// any previously released zero-copy `IOSurface` or `DMA-BUF` backing surface.
    pub fn encode_tile_overlay_pass(
        &self,
        encoder: &mut wgpu::CommandEncoder,
        target_view: &wgpu::TextureView,
    ) {
        if !self.tile_overlay.has_active_tiles() {
            return;
        }
        let mut rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
            label: Some("plugged-in-tile-overlay-pass"),
            color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                view: target_view,
                depth_slice: None,
                resolve_target: None,
                ops: wgpu::Operations {
                    load: wgpu::LoadOp::Load,
                    store: wgpu::StoreOp::Store,
                },
            })],
            depth_stencil_attachment: None,
            timestamp_writes: None,
            occlusion_query_set: None,
            multiview_mask: None,
        });
        self.tile_overlay.encode_into_pass(&mut rpass);
    }
}

/// GPU import + render completion timing for a single frame.
#[derive(Clone, Copy, Debug)]
pub struct GpuRenderTiming {
    pub upload_and_submit_us: u64,
    pub gpu_done_us: u64,
    pub present_ts_us: u64,
    pub used_zero_copy: bool,
}

/// Device, queue, and every GPU resource of one [`HeadlessVideoRenderer`].
///
/// Kept together so [`HeadlessVideoRenderer::retire`] can hand all of it to a bounded teardown
/// worker: dropping a `wgpu::Queue` waits for the GPU to go idle with no deadline.
struct GpuState {
    target_view: Option<wgpu::TextureView>,
    target_tex: Option<wgpu::Texture>,
    readback_buf: Option<wgpu::Buffer>,
    device: wgpu::Device,
    queue: wgpu::Queue,
    // Dropped last so every `wgpu` handle (and its `Device::drop` idle wait) finishes before any
    // retained `IOSurface` or `DMA-BUF` backing frame is released.
    nv12: Nv12Renderer,
    target_dims: (u32, u32),
    padded_bytes_per_row: u32,
}

impl GpuState {
    fn ensure_target(&mut self, width: u32, height: u32, target_format: wgpu::TextureFormat) {
        if self.target_dims == (width, height) && self.target_tex.is_some() {
            return;
        }
        let target_tex = self.device.create_texture(&wgpu::TextureDescriptor {
            label: Some("plugged-in-headless-target"),
            size: wgpu::Extent3d {
                width,
                height,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: target_format,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let target_view = target_tex.create_view(&wgpu::TextureViewDescriptor::default());

        let unpadded = width * 4;
        let align = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
        let padded = unpadded.div_ceil(align) * align;

        let readback_buf = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("plugged-in-headless-readback"),
            size: (padded as u64) * (height as u64),
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });

        self.target_dims = (width, height);
        self.target_tex = Some(target_tex);
        self.target_view = Some(target_view);
        self.readback_buf = Some(readback_buf);
        self.padded_bytes_per_row = padded;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalState {
    Active,
    Retired,
    DeviceLost,
}

enum RetireStatus {
    Active,
    Completed,
    Abandoned { finished: Arc<AtomicBool> },
}

struct MarkFinished(Arc<AtomicBool>);

impl Drop for MarkFinished {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct RendererSlot<S> {
    gpu: Option<S>,
    terminal: TerminalState,
    retire_status: RetireStatus,
    last_observed_error_count: u64,
}

fn is_terminal_gpu_error(err: &WgpuMediaError) -> bool {
    matches!(
        err,
        WgpuMediaError::GpuTimeout { .. } | WgpuMediaError::DeviceLost(_)
    )
}

/// Lifecycle, error-count tracking, and terminal bounded retirement shared by
/// [`HeadlessVideoRenderer`] and deterministic unit tests.
struct RendererCore<S> {
    state: Mutex<RendererSlot<S>>,
    health: Arc<GpuHealth>,
}

impl<S: Send + 'static> RendererCore<S> {
    fn new(
        gpu: S,
        health: Arc<GpuHealth>,
        registry: &'static TeardownRegistry,
        teardown_budget: Duration,
    ) -> Result<Self, WgpuMediaError> {
        let mut last_observed = 0u64;
        if let Err(err) = health.check_unobserved(&mut last_observed) {
            health.retiring.store(true, Ordering::Release);
            let _ =
                registry.run_bounded("wgpu-renderer-init-cleanup", teardown_budget, move || {
                    drop(gpu);
                });
            return Err(err);
        }
        Ok(Self {
            state: Mutex::new(RendererSlot {
                gpu: Some(gpu),
                terminal: TerminalState::Active,
                retire_status: RetireStatus::Active,
                last_observed_error_count: last_observed,
            }),
            health,
        })
    }

    fn is_retired(&self) -> bool {
        lock(&self.state).gpu.is_none()
    }

    fn run_retire_for_taken<D>(
        &self,
        gpu: S,
        finished: Arc<AtomicBool>,
        registry: &'static TeardownRegistry,
        budget: Duration,
        teardown: D,
    ) -> TeardownOutcome
    where
        D: FnOnce(S, Arc<GpuHealth>) + Send + 'static,
    {
        self.health.retiring.store(true, Ordering::Release);
        let health = Arc::clone(&self.health);
        let worker_finished = Arc::clone(&finished);
        let outcome = registry.run_bounded("wgpu-renderer-retire", budget, move || {
            let _done = MarkFinished(worker_finished);
            teardown(gpu, health);
        });
        let mut slot = lock(&self.state);
        slot.retire_status = match outcome {
            TeardownOutcome::Completed => RetireStatus::Completed,
            TeardownOutcome::Abandoned => RetireStatus::Abandoned { finished },
        };
        outcome
    }

    fn retire_on<D>(
        &self,
        registry: &'static TeardownRegistry,
        budget: Duration,
        teardown: D,
    ) -> TeardownOutcome
    where
        D: FnOnce(S, Arc<GpuHealth>) + Send + 'static,
    {
        let taken = {
            let mut slot = lock(&self.state);
            match slot.gpu.take() {
                Some(gpu) => {
                    if slot.terminal == TerminalState::Active {
                        slot.terminal = TerminalState::Retired;
                    }
                    let finished = Arc::new(AtomicBool::new(false));
                    slot.retire_status = RetireStatus::Abandoned {
                        finished: Arc::clone(&finished),
                    };
                    Some((gpu, finished))
                }
                None => {
                    return match &slot.retire_status {
                        RetireStatus::Active | RetireStatus::Completed => {
                            TeardownOutcome::Completed
                        }
                        RetireStatus::Abandoned { finished } => {
                            if finished.load(Ordering::Acquire) {
                                slot.retire_status = RetireStatus::Completed;
                                TeardownOutcome::Completed
                            } else {
                                TeardownOutcome::Abandoned
                            }
                        }
                    };
                }
            }
        };
        if let Some((gpu, finished)) = taken {
            self.run_retire_for_taken(gpu, finished, registry, budget, teardown)
        } else {
            TeardownOutcome::Completed
        }
    }

    fn with_gpu_on<T, F, M, D>(
        &self,
        registry: &'static TeardownRegistry,
        teardown_budget: Duration,
        op: F,
        on_terminal: M,
        teardown: D,
    ) -> Result<T, WgpuMediaError>
    where
        F: FnOnce(&mut S, &GpuHealth, &mut u64) -> Result<T, WgpuMediaError>,
        M: FnOnce(&mut S),
        D: FnOnce(S, Arc<GpuHealth>) + Send + 'static,
    {
        let (result, retired_gpu) = {
            let mut slot = lock(&self.state);
            let RendererSlot {
                gpu,
                terminal,
                retire_status,
                last_observed_error_count,
            } = &mut *slot;
            let Some(gpu_ref) = gpu.as_mut() else {
                return Err(match *terminal {
                    TerminalState::DeviceLost => self.health.lost_error(),
                    TerminalState::Active | TerminalState::Retired => WgpuMediaError::Retired,
                });
            };
            let res = op(gpu_ref, &self.health, last_observed_error_count);
            let retired_gpu = match &res {
                Err(err) if is_terminal_gpu_error(err) => {
                    on_terminal(gpu_ref);
                    *terminal =
                        if matches!(err, WgpuMediaError::DeviceLost(_)) || self.health.is_lost() {
                            TerminalState::DeviceLost
                        } else {
                            TerminalState::Retired
                        };
                    let finished = Arc::new(AtomicBool::new(false));
                    *retire_status = RetireStatus::Abandoned {
                        finished: Arc::clone(&finished),
                    };
                    gpu.take().map(|taken| (taken, finished))
                }
                _ => None,
            };
            (res, retired_gpu)
        };
        if let Some((gpu, finished)) = retired_gpu {
            let _ = self.run_retire_for_taken(gpu, finished, registry, teardown_budget, teardown);
        }
        result
    }
}

fn clear_caches_if_idle(lost: bool, wait_result: Result<(), WgpuMediaError>, clear: impl FnOnce()) {
    if !lost && wait_result.is_ok() {
        clear();
    }
}

fn retire_gpu_state(mut gpu: GpuState, health: Arc<GpuHealth>) {
    let lost = health.is_lost();
    let wait_result = if lost {
        Err(health.lost_error())
    } else {
        wait_for_gpu(&gpu.device, &health, None, "retire")
    };
    clear_caches_if_idle(lost, wait_result, || gpu.nv12.clear_surface_caches());
    // Releases textures, device, queue (whose drop waits for GPU idle), and finally any retained
    // `IOSurface` / `DMA-BUF` backing frame on this worker only.
    drop(gpu);
}

/// Windowless GPU `wgpu` renderer for headless video verification, oracle checks, and PNG dumps.
///
/// Every GPU wait is bounded by [`GPU_WAIT_BUDGET`], device loss and uncaptured `wgpu` errors are
/// recorded instead of panicking ([`Self::is_device_lost`], [`Self::last_device_error`]), and
/// [`Self::retire`] (also run on `Drop`) releases the device within [`TEARDOWN_BUDGET`] even when
/// the GPU is wedged.
pub struct HeadlessVideoRenderer {
    core: RendererCore<GpuState>,
    adapter_name: String,
    backend_name: String,
    target_format: wgpu::TextureFormat,
}

impl HeadlessVideoRenderer {
    /// Initialize a headless GPU device (Metal on macOS, Vulkan on Linux) with no window,
    /// rendering into `Rgba8Unorm`.
    pub async fn new() -> Result<Self, WgpuMediaError> {
        Self::new_with_format(wgpu::TextureFormat::Rgba8Unorm).await
    }

    /// Initialize a headless GPU device rendering directly into `Bgra8Unorm` so callers targeting
    /// BGRA8 surfaces (e.g. Rune `NativeSurface`) skip the per-frame CPU RGBA→BGRA pixel swap.
    pub async fn new_bgra() -> Result<Self, WgpuMediaError> {
        Self::new_with_format(wgpu::TextureFormat::Bgra8Unorm).await
    }

    /// Initialize a headless GPU device targeting an explicit 4-byte packed color format
    /// (e.g. `Rgba8Unorm` for oracle verification or `Bgra8Unorm` for direct Rune BGRA upload
    /// without a CPU RGBA↔BGRA channel swap).
    pub async fn new_with_format(
        target_format: wgpu::TextureFormat,
    ) -> Result<Self, WgpuMediaError> {
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle());
        let adapter = instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::HighPerformance,
                compatible_surface: None,
                force_fallback_adapter: false,
                ..Default::default()
            })
            .await
            .map_err(|_| WgpuMediaError::NoAdapter)?;

        let info = adapter.get_info();
        let mut required_features = wgpu::Features::empty();
        for optional_feat in [
            wgpu::Features::TEXTURE_FORMAT_16BIT_NORM,
            wgpu::Features::TEXTURE_FORMAT_NV12,
            wgpu::Features::TEXTURE_FORMAT_P010,
            wgpu::Features::VULKAN_EXTERNAL_MEMORY_DMA_BUF,
        ] {
            if adapter.features().contains(optional_feat) {
                required_features |= optional_feat;
            }
        }
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor {
                label: Some("plugged-in-headless-video"),
                required_features,
                ..Default::default()
            })
            .await
            .map_err(|e| WgpuMediaError::RequestDevice(e.to_string()))?;

        let health = Arc::new(GpuHealth::default());
        install_device_hooks(&device, &health);

        let nv12 = Nv12Renderer::new(&device, target_format);
        // Fail construction if device loss or an uncaptured validation error fired during
        // `Nv12Renderer::new`, retiring the partially initialized device boundedly.
        let core = RendererCore::new(
            GpuState {
                device,
                queue,
                nv12,
                target_dims: (0, 0),
                target_tex: None,
                target_view: None,
                readback_buf: None,
                padded_bytes_per_row: 0,
            },
            health,
            native_teardown_registry(),
            TEARDOWN_BUDGET,
        )?;

        Ok(Self {
            core,
            adapter_name: info.name,
            backend_name: format!("{:?}", info.backend),
            target_format,
        })
    }

    pub fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    pub fn backend_name(&self) -> &str {
        &self.backend_name
    }

    pub fn target_format(&self) -> wgpu::TextureFormat {
        self.target_format
    }

    /// `true` once `wgpu` reported the device lost (driver reset, GPU hang, removal). A lost
    /// renderer never recovers: retire it and create a new one.
    pub fn is_device_lost(&self) -> bool {
        self.core.health.is_lost()
    }

    /// The most recent device-lost reason or uncaptured `wgpu` error, if any.
    pub fn last_device_error(&self) -> Option<String> {
        self.core.health.last_error()
    }

    /// `true` after [`Self::retire`] or after a terminal GPU timeout / device loss retires the
    /// renderer. A retired renderer rejects every call with [`WgpuMediaError::Retired`] (or
    /// [`WgpuMediaError::DeviceLost`]).
    pub fn is_retired(&self) -> bool {
        self.core.is_retired()
    }

    /// Retire the renderer: stop accepting frames, give in-flight GPU work up to
    /// [`GPU_WAIT_BUDGET`] to finish, then release the device, queue, and every texture.
    ///
    /// All of that runs on a bounded teardown worker. If the GPU is wedged past
    /// [`TEARDOWN_BUDGET`] the worker is abandoned with the device it owns, this returns
    /// [`TeardownOutcome::Abandoned`], and the worker is listed by
    /// [`plugged_in_media::abandoned_native_workers`] until it returns. Repeated calls continue
    /// reporting [`TeardownOutcome::Abandoned`] while the first teardown is still abandoned, and
    /// return [`TeardownOutcome::Completed`] once it has actually finished. Also runs on `Drop`.
    pub fn retire(&mut self) -> TeardownOutcome {
        self.core.retire_on(
            native_teardown_registry(),
            TEARDOWN_BUDGET,
            retire_gpu_state,
        )
    }

    /// Bind (zero-copy `IOSurface` on macOS) and render a [`VideoFrame`] through the WGSL
    /// NV12→RGB pipeline, waiting (at most [`GPU_WAIT_BUDGET`]) for GPU completion so
    /// `gpu_done_us` measures true GPU latency.
    ///
    /// A [`WgpuMediaError::GpuTimeout`] or [`WgpuMediaError::DeviceLost`] is terminal for this
    /// renderer: the intact `GpuState` (including the currently retained `IOSurface` / `DMA-BUF`
    /// backing frame) is immediately transferred into bounded retirement and every subsequent call
    /// is rejected so the GPU never samples a recycled or overwritten decoder surface.
    pub fn render_frame(&mut self, frame: &VideoFrame) -> Result<GpuRenderTiming, WgpuMediaError> {
        let target_format = self.target_format;
        self.core.with_gpu_on(
            native_teardown_registry(),
            TEARDOWN_BUDGET,
            |gpu, health, last_err| {
                health.check_unobserved(last_err)?;
                let t0 = now_monotonic_us();
                gpu.ensure_target(frame.width, frame.height, target_format);

                let used_zero_copy = gpu.nv12.bind_frame(&gpu.device, &gpu.queue, frame)?;

                let mut encoder =
                    gpu.device
                        .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                            label: Some("plugged-in-headless-encoder"),
                        });
                let view = gpu.target_view.as_ref().expect("target allocated");
                gpu.nv12.encode_pass(&mut encoder, view);
                let sub_idx = gpu.queue.submit(Some(encoder.finish()));
                let t_sub = now_monotonic_us();

                wait_for_gpu(&gpu.device, health, Some(sub_idx), "render")?;
                let t_done = now_monotonic_us();
                gpu.nv12.mark_base_redrawn();
                gpu.nv12.release_retained_frame();
                health.check_unobserved(last_err)?;

                Ok(GpuRenderTiming {
                    upload_and_submit_us: t_sub.saturating_sub(t0),
                    gpu_done_us: t_done.saturating_sub(t0),
                    present_ts_us: t_done,
                    used_zero_copy,
                })
            },
            |gpu| gpu.nv12.mark_retired(),
            retire_gpu_state,
        )
    }

    /// Set the active `(frame_id, stream_gen)` fence used by
    /// [`Self::apply_static_tile_patch_fenced`]. Rejects regressive `stream_gen` updates once a
    /// non-zero generation is active and regressive `frame_id` updates within the same
    /// `stream_gen`; call [`Self::reset_active_frame_identity`] to reset to `(None, 0)`.
    pub fn set_active_frame_identity(
        &mut self,
        frame_id: u32,
        stream_gen: u32,
    ) -> Result<(), WgpuMediaError> {
        self.core.with_gpu_on(
            native_teardown_registry(),
            TEARDOWN_BUDGET,
            |gpu, health, last_err| {
                health.check_unobserved(last_err)?;
                gpu.nv12
                    .validate_frame_identity(frame_id, stream_gen)
                    .map_err(WgpuMediaError::Media)?;
                gpu.nv12.set_active_frame_identity(frame_id, stream_gen);
                Ok(())
            },
            |gpu| gpu.nv12.mark_retired(),
            retire_gpu_state,
        )
    }

    /// Explicitly reset the active `(frame_id, stream_gen)` fence back to `(None, 0)`.
    pub fn reset_active_frame_identity(&mut self) -> Result<(), WgpuMediaError> {
        self.core.with_gpu_on(
            native_teardown_registry(),
            TEARDOWN_BUDGET,
            |gpu, health, last_err| {
                health.check_unobserved(last_err)?;
                gpu.nv12.reset_active_frame_identity();
                Ok(())
            },
            |gpu| gpu.nv12.mark_retired(),
            retire_gpu_state,
        )
    }

    /// Upload a lossless RGBA8 dirty tile patch onto the currently bound frame without
    /// invalidating previously applied patches. Call [`Self::render_static_tile_overlay`] to
    /// re-composite the retained NV12 frame plus active tiles in a single render pass.
    pub fn apply_static_tile_patch(
        &mut self,
        patch: StaticTilePatch<'_>,
    ) -> Result<(), WgpuMediaError> {
        self.core.with_gpu_on(
            native_teardown_registry(),
            TEARDOWN_BUDGET,
            |gpu, health, last_err| {
                health.check_unobserved(last_err)?;
                gpu.nv12
                    .apply_static_tile_patch(&gpu.device, &gpu.queue, patch)?;
                health.check_unobserved(last_err)?;
                Ok(())
            },
            |gpu| gpu.nv12.mark_retired(),
            retire_gpu_state,
        )
    }

    /// Upload a frame- and stream-generation-fenced lossless RGBA8 dirty tile patch onto the
    /// currently bound frame. Delayed patches for an older frame or wrong stream generation fail.
    pub fn apply_static_tile_patch_fenced(
        &mut self,
        frame_id: u32,
        stream_gen: u32,
        patch: StaticTilePatch<'_>,
    ) -> Result<(), WgpuMediaError> {
        self.core.with_gpu_on(
            native_teardown_registry(),
            TEARDOWN_BUDGET,
            |gpu, health, last_err| {
                health.check_unobserved(last_err)?;
                gpu.nv12.apply_static_tile_patch_fenced(
                    &gpu.device,
                    &gpu.queue,
                    frame_id,
                    stream_gen,
                    patch,
                )?;
                health.check_unobserved(last_err)?;
                Ok(())
            },
            |gpu| gpu.nv12.mark_retired(),
            retire_gpu_state,
        )
    }

    /// Clear active static tile quads while keeping the overlay texture allocated for reuse.
    /// Marks the base for full redraw on the next [`Self::render_static_tile_overlay`] call.
    pub fn clear_static_tile_overlay(&mut self) {
        if let Some(gpu) = lock(&self.core.state).gpu.as_mut() {
            gpu.nv12.clear_static_tile_overlay();
        }
    }

    /// Re-encode the active static tile overlay pass. When an eviction or clear invalidated
    /// previously composited target pixels, re-renders the clean base NV12 frame plus surviving
    /// active tiles in one pass (failing closed if a zero-copy backing surface was already
    /// released).
    pub fn render_static_tile_overlay(&mut self) -> Result<GpuRenderTiming, WgpuMediaError> {
        self.core.with_gpu_on(
            native_teardown_registry(),
            TEARDOWN_BUDGET,
            |gpu, health, last_err| {
                health.check_unobserved(last_err)?;
                let Some(view) = gpu.target_view.as_ref() else {
                    return Err(WgpuMediaError::Media(MediaError::Unavailable(
                        "cannot render static tile overlay before any frame was rendered".into(),
                    )));
                };
                let needs_base_redraw = gpu.nv12.needs_base_redraw();
                if needs_base_redraw && !gpu.nv12.can_redraw_base() {
                    return Err(WgpuMediaError::Media(MediaError::Unavailable(
                        "cannot redraw base frame after zero-copy surface release; bind a new frame before evicting or clearing tiles"
                            .into(),
                    )));
                }
                let t0 = now_monotonic_us();
                let mut encoder =
                    gpu.device
                        .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                            label: Some("plugged-in-headless-tile-overlay-encoder"),
                        });
                if needs_base_redraw {
                    gpu.nv12.encode_pass(&mut encoder, view);
                } else {
                    // Composite only the dirty static RGB tile quads onto the already-rendered
                    // offscreen target (`LoadOp::Load`) so we never re-sample a released zero-copy
                    // `IOSurface` or `DMA-BUF` after `render_frame` dropped `retained_pb`/`dmabuf`.
                    gpu.nv12.encode_tile_overlay_pass(&mut encoder, view);
                }
                let sub_idx = gpu.queue.submit(Some(encoder.finish()));
                let t_sub = now_monotonic_us();

                wait_for_gpu(&gpu.device, health, Some(sub_idx), "tile-overlay")?;
                let t_done = now_monotonic_us();
                if needs_base_redraw {
                    gpu.nv12.mark_base_redrawn();
                }
                health.check_unobserved(last_err)?;

                Ok(GpuRenderTiming {
                    upload_and_submit_us: t_sub.saturating_sub(t0),
                    gpu_done_us: t_done.saturating_sub(t0),
                    present_ts_us: t_done,
                    used_zero_copy: false,
                })
            },
            |gpu| gpu.nv12.mark_retired(),
            retire_gpu_state,
        )
    }

    /// `true` while one or more lossless RGB static tile quads are active on the current frame.
    pub fn has_static_tile_overlay(&self) -> bool {
        lock(&self.core.state)
            .gpu
            .as_ref()
            .is_some_and(|gpu| gpu.nv12.has_static_tile_overlay())
    }

    /// Read the most recently rendered offscreen frame back to CPU in the renderer's native
    /// `target_format` (packed 4 bytes/pixel, e.g. `Rgba8Unorm` or `Bgra8Unorm`).
    ///
    /// The copy and the buffer map are each bounded by [`GPU_WAIT_BUDGET`]. A timeout or device
    /// loss is terminal and transfers the intact `GpuState` into bounded retirement.
    pub fn readback_bytes(&self) -> Result<Vec<u8>, WgpuMediaError> {
        self.core.with_gpu_on(
            native_teardown_registry(),
            TEARDOWN_BUDGET,
            |gpu, health, last_err| {
                health.check_unobserved(last_err)?;
                let (width, height) = gpu.target_dims;
                let (Some(tex), Some(buf)) = (gpu.target_tex.as_ref(), gpu.readback_buf.as_ref())
                else {
                    return Err(WgpuMediaError::BufferMap(
                        "readback requested before any frame was rendered".into(),
                    ));
                };

                let mut encoder =
                    gpu.device
                        .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                            label: Some("plugged-in-headless-readback-copy"),
                        });
                encoder.copy_texture_to_buffer(
                    tex.as_image_copy(),
                    wgpu::TexelCopyBufferInfo {
                        buffer: buf,
                        layout: wgpu::TexelCopyBufferLayout {
                            offset: 0,
                            bytes_per_row: Some(gpu.padded_bytes_per_row),
                            rows_per_image: Some(height),
                        },
                    },
                    wgpu::Extent3d {
                        width,
                        height,
                        depth_or_array_layers: 1,
                    },
                );
                let sub_idx = gpu.queue.submit(Some(encoder.finish()));

                let slice = buf.slice(..);
                let (tx, rx) = mpsc::channel();
                slice.map_async(wgpu::MapMode::Read, move |res| {
                    let _ = tx.send(res);
                });
                let mapped =
                    wait_for_gpu(&gpu.device, health, Some(sub_idx), "readback").and_then(|()| {
                        // Native `wgpu` runs map callbacks inside the poll above, so this returns
                        // at once in practice; the timeout only guards against a callback that
                        // never fires.
                        rx.recv_timeout(GPU_WAIT_BUDGET)
                            .map_err(|e| match e {
                                mpsc::RecvTimeoutError::Timeout => WgpuMediaError::GpuTimeout {
                                    stage: "readback-map",
                                    waited_ms: u64::try_from(GPU_WAIT_BUDGET.as_millis())
                                        .unwrap_or(u64::MAX),
                                },
                                mpsc::RecvTimeoutError::Disconnected => {
                                    WgpuMediaError::BufferMap(format!("map callback: {e}"))
                                }
                            })?
                            .map_err(|e| WgpuMediaError::BufferMap(format!("{e:?}")))
                    });
                if let Err(e) = mapped {
                    if !is_terminal_gpu_error(&e) && !health.is_lost() {
                        // Abort the pending map (or undo a late one) so the next readback can map
                        // again on a still-healthy device.
                        let _ = catch_unwind(AssertUnwindSafe(|| buf.unmap()));
                    }
                    return Err(e);
                }
                if let Err(e) = health.check_unobserved(last_err) {
                    if !is_terminal_gpu_error(&e) && !health.is_lost() {
                        let _ = catch_unwind(AssertUnwindSafe(|| buf.unmap()));
                    }
                    return Err(e);
                }

                let mapped = slice
                    .get_mapped_range()
                    .map_err(|e| WgpuMediaError::BufferMap(format!("{e:?}")))?;
                let row_bytes = (width * 4) as usize;
                let stride = gpu.padded_bytes_per_row as usize;
                let mut pixels = vec![0u8; row_bytes * height as usize];
                for row in 0..height as usize {
                    let src_start = row * stride;
                    let dst_start = row * row_bytes;
                    pixels[dst_start..dst_start + row_bytes]
                        .copy_from_slice(&mapped[src_start..src_start + row_bytes]);
                }
                drop(mapped);
                buf.unmap();
                Ok(pixels)
            },
            |gpu| gpu.nv12.mark_retired(),
            retire_gpu_state,
        )
    }

    /// Read the most recently rendered offscreen `Rgba8Unorm` frame back to CPU RGBA8 bytes
    /// (for barcode verification, PSNR/SSIM oracle checks, and PNG visual dumps).
    pub fn readback_rgba(&self) -> Result<Vec<u8>, WgpuMediaError> {
        self.readback_bytes()
    }
}

impl Drop for HeadlessVideoRenderer {
    fn drop(&mut self) {
        let _ = self.retire();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugged_in_media::{
        FrameBacking, PixelFormat, generate_test_card, generate_test_card_with_format,
        verify_rendered_rgba,
    };

    #[test]
    fn headless_wgpu_nv12_shader_matches_bt709_oracle() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        let (nv12, ref_rgba) = generate_test_card(640, 360, 0x1357);
        let frame = VideoFrame {
            frame_id: 0x1357,
            width: 640,
            height: 360,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(nv12),
        };

        let timing = renderer.render_frame(&frame).expect("render NV12 on GPU");
        let rendered_rgba = renderer.readback_rgba().expect("readback RGBA");
        let report = verify_rendered_rgba(&ref_rgba, &rendered_rgba, 640, 360, 0x1357);
        assert!(report.barcode_ok, "GPU barcode mismatch: {report:?}");
        assert!(
            report.psnr_db > 36.0,
            "GPU shader PSNR too low: {:.2} dB (timing={timing:?})",
            report.psnr_db
        );
        assert!(
            report.max_colorbar_err <= 4,
            "GPU shader color bar err too high: {}",
            report.max_colorbar_err
        );
        assert!(!renderer.is_device_lost());
        assert_eq!(renderer.last_device_error(), None);
        assert_eq!(renderer.retire(), TeardownOutcome::Completed);
        assert!(renderer.is_retired());
        assert_eq!(renderer.retire(), TeardownOutcome::Completed);
        assert!(matches!(
            renderer.readback_rgba(),
            Err(WgpuMediaError::Retired)
        ));
        assert!(matches!(
            renderer.render_frame(&frame),
            Err(WgpuMediaError::Retired)
        ));
    }

    #[test]
    fn headless_wgpu_p422_10bit_shader_matches_bt709_oracle() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        let (yuv, ref_rgba) =
            generate_test_card_with_format(640, 360, 0x2468, PixelFormat::P422_10);
        let frame = VideoFrame {
            frame_id: 0x2468,
            width: 640,
            height: 360,
            pixel_format: PixelFormat::P422_10,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(yuv),
        };

        let timing = renderer
            .render_frame(&frame)
            .expect("render P422_10 on GPU");
        let rendered_rgba = renderer.readback_rgba().expect("readback RGBA");
        let report = verify_rendered_rgba(&ref_rgba, &rendered_rgba, 640, 360, 0x2468);
        assert!(
            report.barcode_ok,
            "GPU P422_10 barcode mismatch: {report:?}"
        );
        assert!(
            report.psnr_db > 39.0,
            "GPU P422_10 PSNR should beat 4:2:0: {:.2} dB (timing={timing:?})",
            report.psnr_db
        );
        assert!(
            report.max_colorbar_err <= 4,
            "GPU P422_10 color bar err too high: {}",
            report.max_colorbar_err
        );
    }

    #[test]
    fn headless_wgpu_p444_8_full_chroma_renders_with_high_psnr() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        let (yuv, ref_rgba) = generate_test_card_with_format(640, 360, 0x4448, PixelFormat::P444_8);
        let frame = VideoFrame {
            frame_id: 0x4448,
            width: 640,
            height: 360,
            pixel_format: PixelFormat::P444_8,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(yuv),
        };

        let timing = renderer.render_frame(&frame).expect("render P444_8 on GPU");
        let rendered_rgba = renderer.readback_rgba().expect("readback RGBA");
        let report = verify_rendered_rgba(&ref_rgba, &rendered_rgba, 640, 360, 0x4448);
        assert!(report.barcode_ok, "GPU P444_8 barcode mismatch: {report:?}");
        assert!(
            report.psnr_db > 45.0,
            "GPU P444_8 full-chroma PSNR should exceed 45 dB: {:.2} dB (timing={timing:?})",
            report.psnr_db
        );
        assert!(
            report.max_colorbar_err <= 3,
            "GPU P444_8 color bar err too high: {}",
            report.max_colorbar_err
        );
    }

    #[test]
    fn headless_wgpu_p010_10bit_shader_matches_bt709_oracle() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        let (yuv, ref_rgba) = generate_test_card_with_format(640, 360, 0x1010, PixelFormat::P010);
        let frame = VideoFrame {
            frame_id: 0x1010,
            width: 640,
            height: 360,
            pixel_format: PixelFormat::P010,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(yuv),
        };

        let timing = renderer.render_frame(&frame).expect("render P010 on GPU");
        let rendered_rgba = renderer.readback_rgba().expect("readback RGBA");
        let report = verify_rendered_rgba(&ref_rgba, &rendered_rgba, 640, 360, 0x1010);
        assert!(report.barcode_ok, "GPU P010 barcode mismatch: {report:?}");
        assert!(
            report.psnr_db > 36.0,
            "GPU P010 PSNR too low: {:.2} dB (timing={timing:?})",
            report.psnr_db
        );
        assert!(
            report.max_colorbar_err <= 4,
            "GPU P010 color bar err too high: {}",
            report.max_colorbar_err
        );
    }

    #[test]
    fn headless_wgpu_bgra8_target_matches_bt709_oracle_without_cpu_swap() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new_with_format(
                wgpu::TextureFormat::Bgra8Unorm,
            ))
            .expect("init headless wgpu BGRA8 renderer");
        assert_eq!(renderer.target_format(), wgpu::TextureFormat::Bgra8Unorm);

        let (nv12, ref_rgba) = generate_test_card(640, 360, 0x3579);
        let frame = VideoFrame {
            frame_id: 0x3579,
            width: 640,
            height: 360,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(nv12),
        };

        let timing = renderer.render_frame(&frame).expect("render NV12 to BGRA8");
        let mut bgra = renderer.readback_bytes().expect("readback BGRA8");
        for px in bgra.as_chunks_mut::<4>().0 {
            px.swap(0, 2);
        }
        let report = verify_rendered_rgba(&ref_rgba, &bgra, 640, 360, 0x3579);
        assert!(report.barcode_ok, "GPU BGRA8 barcode mismatch: {report:?}");
        assert!(
            report.psnr_db > 36.0,
            "GPU BGRA8 PSNR too low: {:.2} dB (timing={timing:?})",
            report.psnr_db
        );
        assert!(
            report.max_colorbar_err <= 4,
            "GPU BGRA8 color bar err too high: {}",
            report.max_colorbar_err
        );
    }

    #[test]
    fn gpu_health_records_device_lost_and_uncaptured_errors() {
        let health = GpuHealth::default();
        assert!(!health.is_lost());
        assert_eq!(health.last_error(), None);
        assert_eq!(health.error_since(0), None);

        let before = health.error_count();
        health.on_uncaptured_error(&wgpu::Error::Internal {
            source: Box::new(std::io::Error::other("driver fault")),
            description: "driver fault".into(),
        });
        assert!(!health.is_lost());
        assert!(
            health
                .error_since(before)
                .is_some_and(|msg| msg.contains("driver fault"))
        );

        health.on_device_lost(wgpu::DeviceLostReason::Unknown, "gpu reset");
        assert!(health.is_lost());
        assert!(
            health
                .last_error()
                .is_some_and(|msg| msg.contains("gpu reset"))
        );
        assert!(matches!(health.lost_error(), WgpuMediaError::DeviceLost(_)));
    }

    #[test]
    fn gpu_health_retiring_loss_is_not_recorded_as_fault() {
        let health = GpuHealth::default();
        health.retiring.store(true, Ordering::Release);
        health.on_device_lost(wgpu::DeviceLostReason::Destroyed, "retiring");
        assert!(health.is_lost());
        assert_eq!(health.error_count(), 0);
        assert_eq!(health.last_error(), None);
    }

    struct BackingProbe {
        dropped: Arc<AtomicBool>,
    }

    impl Drop for BackingProbe {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    struct FakeGpuState {
        retired: bool,
        retained_backing: Option<Arc<BackingProbe>>,
        teardown_gate: Option<mpsc::Receiver<()>>,
    }

    impl FakeGpuState {
        fn bind(&mut self, backing: Arc<BackingProbe>) -> Result<(), WgpuMediaError> {
            if self.retired {
                return Err(WgpuMediaError::Retired);
            }
            self.retained_backing = Some(backing);
            Ok(())
        }
    }

    #[test]
    fn gpu_timeout_retires_renderer_retains_frame_a_backing_and_rejects_frame_b() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();
        let budget = Duration::from_millis(50);
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let backing_a_dropped = Arc::new(AtomicBool::new(false));
        let backing_a = Arc::new(BackingProbe {
            dropped: Arc::clone(&backing_a_dropped),
        });
        let backing_b_dropped = Arc::new(AtomicBool::new(false));
        let backing_b = Arc::new(BackingProbe {
            dropped: Arc::clone(&backing_b_dropped),
        });

        let health = Arc::new(GpuHealth::default());
        let core = RendererCore::new(
            FakeGpuState {
                retired: false,
                retained_backing: None,
                teardown_gate: Some(gate_rx),
            },
            health,
            &REGISTRY,
            budget,
        )
        .expect("clean init");

        // Frame A binds its backing surface and then hits a GPU submission timeout.
        let backing_a_for_render = Arc::clone(&backing_a);
        let res_a: Result<(), WgpuMediaError> = core.with_gpu_on(
            &REGISTRY,
            budget,
            move |gpu, _health, _last_err| {
                gpu.bind(backing_a_for_render)?;
                Err(WgpuMediaError::GpuTimeout {
                    stage: "render",
                    waited_ms: 1_000,
                })
            },
            |gpu| gpu.retired = true,
            |mut gpu, _health| {
                assert!(
                    gpu.retained_backing.is_some(),
                    "timed-out frame A backing must transfer intact into bounded retirement"
                );
                if let Some(gate) = gpu.teardown_gate.take() {
                    let _ = gate.recv();
                }
                drop(gpu);
            },
        );
        drop(backing_a);

        assert!(matches!(
            res_a,
            Err(WgpuMediaError::GpuTimeout {
                stage: "render",
                ..
            })
        ));
        assert!(core.is_retired());
        assert!(
            !backing_a_dropped.load(Ordering::SeqCst),
            "frame A backing must remain retained inside bounded retirement while GPU is wedged"
        );
        assert_eq!(REGISTRY.abandoned_count(), 1);

        // Subsequent attempt with frame B must be rejected with `Retired` and never overwrite
        // or drop frame A's backing.
        let backing_b_for_render = Arc::clone(&backing_b);
        let res_b: Result<(), WgpuMediaError> = core.with_gpu_on(
            &REGISTRY,
            budget,
            move |gpu, _health, _last_err| gpu.bind(backing_b_for_render),
            |gpu| gpu.retired = true,
            |gpu, _health| drop(gpu),
        );
        assert!(matches!(res_b, Err(WgpuMediaError::Retired)));
        assert!(
            !backing_a_dropped.load(Ordering::SeqCst),
            "frame A backing must still be retained after rejecting frame B"
        );
        drop(backing_b);
        assert!(backing_b_dropped.load(Ordering::SeqCst));

        // Repeated `retire()` while the first teardown is still abandoned must honestly report
        // `Abandoned`, not `Completed`.
        assert_eq!(
            core.retire_on(&REGISTRY, budget, |gpu, _health| drop(gpu)),
            TeardownOutcome::Abandoned
        );

        // Once the wedged GPU teardown finishes, frame A's backing releases, the abandoned fault
        // clears, and subsequent `retire()` reports `Completed`.
        gate_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while (!backing_a_dropped.load(Ordering::SeqCst) || REGISTRY.abandoned_count() != 0)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(backing_a_dropped.load(Ordering::SeqCst));
        assert_eq!(REGISTRY.abandoned_count(), 0);
        assert_eq!(
            core.retire_on(&REGISTRY, budget, |gpu, _health| drop(gpu)),
            TeardownOutcome::Completed
        );
    }

    #[test]
    fn init_fails_when_uncaptured_error_fires_during_construction() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let health = Arc::new(GpuHealth::default());
        health.on_uncaptured_error(&wgpu::Error::Validation {
            source: Box::new(std::io::Error::other("bad shader")),
            description: "bad shader".into(),
        });

        let err = RendererCore::new(
            BackingProbe {
                dropped: Arc::clone(&dropped),
            },
            health,
            &REGISTRY,
            Duration::from_secs(5),
        )
        .err()
        .expect("init must fail when uncaptured validation error fired");
        assert!(
            matches!(err, WgpuMediaError::Gpu(ref msg) if msg.contains("bad shader")),
            "unexpected init error: {err:?}"
        );
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn uncaptured_error_between_operations_is_surfaced_on_next_operation() {
        static REGISTRY: TeardownRegistry = TeardownRegistry::new();
        let budget = Duration::from_secs(5);
        let health = Arc::new(GpuHealth::default());
        let core = RendererCore::new(
            FakeGpuState {
                retired: false,
                retained_backing: None,
                teardown_gate: None,
            },
            Arc::clone(&health),
            &REGISTRY,
            budget,
        )
        .expect("clean init");

        // Operation 1 succeeds cleanly.
        let op1: Result<(), WgpuMediaError> = core.with_gpu_on(
            &REGISTRY,
            budget,
            |_gpu, health, last_err| health.check_unobserved(last_err),
            |gpu| gpu.retired = true,
            |gpu, _health| drop(gpu),
        );
        assert!(op1.is_ok());

        // Inject an uncaptured error BETWEEN operations; no callback fires during operation 2.
        health.on_uncaptured_error(&wgpu::Error::Internal {
            source: Box::new(std::io::Error::other("async shader fault")),
            description: "async shader fault".into(),
        });

        let op2: Result<(), WgpuMediaError> = core.with_gpu_on(
            &REGISTRY,
            budget,
            |_gpu, health, last_err| health.check_unobserved(last_err),
            |gpu| gpu.retired = true,
            |gpu, _health| drop(gpu),
        );
        assert!(
            matches!(op2, Err(WgpuMediaError::Gpu(ref msg)) if msg.contains("async shader fault")),
            "error between operations must surface on next check: {op2:?}"
        );

        // Once consumed, the next clean operation succeeds until another error arrives.
        let op3: Result<(), WgpuMediaError> = core.with_gpu_on(
            &REGISTRY,
            budget,
            |_gpu, health, last_err| health.check_unobserved(last_err),
            |gpu| gpu.retired = true,
            |gpu, _health| drop(gpu),
        );
        assert!(op3.is_ok());

        // Device loss arriving between operations is terminal and retires the renderer.
        health.on_device_lost(wgpu::DeviceLostReason::Unknown, "driver hang");
        let op4: Result<(), WgpuMediaError> = core.with_gpu_on(
            &REGISTRY,
            budget,
            |_gpu, health, last_err| health.check_unobserved(last_err),
            |gpu| gpu.retired = true,
            |gpu, _health| drop(gpu),
        );
        assert!(matches!(
            op4,
            Err(WgpuMediaError::DeviceLost(ref msg)) if msg.contains("driver hang")
        ));
        assert!(core.is_retired());
        let op5: Result<(), WgpuMediaError> = core.with_gpu_on(
            &REGISTRY,
            budget,
            |_gpu, health, last_err| health.check_unobserved(last_err),
            |gpu| gpu.retired = true,
            |gpu, _health| drop(gpu),
        );
        assert!(matches!(op5, Err(WgpuMediaError::DeviceLost(_))));
    }

    #[test]
    fn retire_only_clears_surface_caches_when_wait_for_gpu_succeeds() {
        let mut cleared = false;
        clear_caches_if_idle(true, Ok(()), || cleared = true);
        assert!(!cleared, "lost device must not clear surface caches early");

        clear_caches_if_idle(
            false,
            Err(WgpuMediaError::GpuTimeout {
                stage: "retire",
                waited_ms: 1_000,
            }),
            || cleared = true,
        );
        assert!(
            !cleared,
            "timed-out wait_for_gpu must not clear surface caches early"
        );

        clear_caches_if_idle(
            false,
            Err(WgpuMediaError::DeviceLost("hang".into())),
            || cleared = true,
        );
        assert!(
            !cleared,
            "device loss during wait_for_gpu must not clear surface caches early"
        );

        clear_caches_if_idle(false, Ok(()), || cleared = true);
        assert!(cleared, "idle Ok(()) wait must clear surface caches");
    }

    #[test]
    fn cpu_upload_textures_recreate_after_mixed_backing_size_transitions() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        let (nv12_720, _) = generate_test_card(1280, 720, 0x720);
        let frame_720 = VideoFrame {
            frame_id: 0x720,
            width: 1280,
            height: 720,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(nv12_720),
        };
        assert!(!renderer.render_frame(&frame_720).unwrap().used_zero_copy);

        // Simulate an imported 1080p zero-copy frame binding (must NOT alter `cpu_dims` or replace
        // CPU upload textures `y_tex`/`uv_tex`/`bind_group`).
        let (cpu_dims_before, y_size_before, y_usage_before) = renderer
            .core
            .with_gpu_on(
                native_teardown_registry(),
                TEARDOWN_BUDGET,
                |gpu, _health, _last_err| {
                    let y = gpu.nv12.y_tex.as_ref().expect("720p y_tex allocated");
                    let dims = gpu.nv12.cpu_dims;
                    let size = (y.size().width, y.size().height);
                    let usage = y.usage();
                    #[cfg(target_os = "macos")]
                    {
                        let tex_y = gpu.device.create_texture(&wgpu::TextureDescriptor {
                            label: Some("sim-iosurface-y"),
                            size: wgpu::Extent3d {
                                width: 1920,
                                height: 1080,
                                depth_or_array_layers: 1,
                            },
                            mip_level_count: 1,
                            sample_count: 1,
                            dimension: wgpu::TextureDimension::D2,
                            format: wgpu::TextureFormat::R8Unorm,
                            usage: wgpu::TextureUsages::TEXTURE_BINDING,
                            view_formats: &[],
                        });
                        let tex_uv = gpu.device.create_texture(&wgpu::TextureDescriptor {
                            label: Some("sim-iosurface-uv"),
                            size: wgpu::Extent3d {
                                width: 960,
                                height: 540,
                                depth_or_array_layers: 1,
                            },
                            mip_level_count: 1,
                            sample_count: 1,
                            dimension: wgpu::TextureDimension::D2,
                            format: wgpu::TextureFormat::Rg8Unorm,
                            usage: wgpu::TextureUsages::TEXTURE_BINDING,
                            view_formats: &[],
                        });
                        let bg = gpu.nv12.make_bind_group(&gpu.device, &tex_y, &tex_uv);
                        gpu.nv12.active_uncached_iosurface = Some((tex_y, tex_uv, bg));
                    }
                    #[cfg(target_os = "linux")]
                    {
                        let tex_y = gpu.device.create_texture(&wgpu::TextureDescriptor {
                            label: Some("sim-dmabuf-y"),
                            size: wgpu::Extent3d {
                                width: 1920,
                                height: 1080,
                                depth_or_array_layers: 1,
                            },
                            mip_level_count: 1,
                            sample_count: 1,
                            dimension: wgpu::TextureDimension::D2,
                            format: wgpu::TextureFormat::R8Unorm,
                            usage: wgpu::TextureUsages::TEXTURE_BINDING,
                            view_formats: &[],
                        });
                        let tex_uv = gpu.device.create_texture(&wgpu::TextureDescriptor {
                            label: Some("sim-dmabuf-uv"),
                            size: wgpu::Extent3d {
                                width: 960,
                                height: 540,
                                depth_or_array_layers: 1,
                            },
                            mip_level_count: 1,
                            sample_count: 1,
                            dimension: wgpu::TextureDimension::D2,
                            format: wgpu::TextureFormat::Rg8Unorm,
                            usage: wgpu::TextureUsages::TEXTURE_BINDING,
                            view_formats: &[],
                        });
                        gpu.nv12.active_dmabuf_bg =
                            Some(gpu.nv12.make_bind_group(&gpu.device, &tex_y, &tex_uv));
                    }
                    Ok((dims, size, usage))
                },
                |gpu| gpu.nv12.mark_retired(),
                retire_gpu_state,
            )
            .unwrap();
        assert_eq!(cpu_dims_before, (1280, 720, PixelFormat::Nv12));
        assert_eq!(y_size_before, (1280, 720));
        assert!(y_usage_before.contains(wgpu::TextureUsages::COPY_DST));

        // Transitioning to a 1080p CPU frame MUST recreate CPU textures at 1920x1080 with COPY_DST.
        let (nv12_1080, _) = generate_test_card(1920, 1080, 0x1080);
        let frame_1080 = VideoFrame {
            frame_id: 0x1080,
            width: 1920,
            height: 1080,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(nv12_1080),
        };
        assert!(!renderer.render_frame(&frame_1080).unwrap().used_zero_copy);
        assert_eq!(renderer.last_device_error(), None);

        let (cpu_dims_after, y_size_after, y_usage_after) = renderer
            .core
            .with_gpu_on(
                native_teardown_registry(),
                TEARDOWN_BUDGET,
                |gpu, _health, _last_err| {
                    let y = gpu.nv12.y_tex.as_ref().expect("1080p y_tex allocated");
                    Ok((
                        gpu.nv12.cpu_dims,
                        (y.size().width, y.size().height),
                        y.usage(),
                    ))
                },
                |gpu| gpu.nv12.mark_retired(),
                retire_gpu_state,
            )
            .unwrap();
        assert_eq!(cpu_dims_after, (1920, 1080, PixelFormat::Nv12));
        assert_eq!(y_size_after, (1920, 1080));
        assert!(y_usage_after.contains(wgpu::TextureUsages::COPY_DST));
        assert_eq!(renderer.last_device_error(), None);
    }

    #[test]
    fn p010_video_and_full_range_endpoints_and_neutral_grey_on_gpu() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        let make_solid_p010 = |y_10bit: u16, u_10bit: u16, v_10bit: u16, matrix: ColorMatrix| {
            let mut buf =
                plugged_in_media::Nv12Buffer::with_format(16, 16, PixelFormat::P010, matrix);
            for px in buf.y_plane.as_chunks_mut::<2>().0 {
                *px = (y_10bit << 6).to_ne_bytes();
            }
            for px in buf.uv_plane.as_chunks_mut::<4>().0 {
                px[0..2].copy_from_slice(&(u_10bit << 6).to_ne_bytes());
                px[2..4].copy_from_slice(&(v_10bit << 6).to_ne_bytes());
            }
            VideoFrame {
                frame_id: 1,
                width: 16,
                height: 16,
                pixel_format: PixelFormat::P010,
                matrix,
                is_keyframe: true,
                capture_ts_us: 0,
                decode_done_us: 0,
                backing: FrameBacking::CpuNv12(buf),
            }
        };

        // 10-bit video range: black (Y=64) -> 0, white (Y=940) -> 255, neutral grey (Y=502, UV=512) -> R==G==B.
        let vid_black = make_solid_p010(64, 512, 512, ColorMatrix::Bt709Video);
        renderer
            .render_frame(&vid_black)
            .expect("render P010 video black");
        let rgba = renderer.readback_rgba().expect("readback P010 video black");
        assert!(
            rgba[0] <= 1 && rgba[1] <= 1 && rgba[2] <= 1,
            "video black got {:?}",
            &rgba[..4]
        );

        let vid_white = make_solid_p010(940, 512, 512, ColorMatrix::Bt709Video);
        renderer
            .render_frame(&vid_white)
            .expect("render P010 video white");
        let rgba = renderer.readback_rgba().expect("readback P010 video white");
        assert!(
            rgba[0] >= 254 && rgba[1] >= 254 && rgba[2] >= 254,
            "video white got {:?}",
            &rgba[..4]
        );

        let vid_grey = make_solid_p010(502, 512, 512, ColorMatrix::Bt709Video);
        renderer
            .render_frame(&vid_grey)
            .expect("render P010 video grey");
        let rgba = renderer.readback_rgba().expect("readback P010 video grey");
        assert_eq!(rgba[0], rgba[1], "video grey R!=G: {:?}", &rgba[..4]);
        assert_eq!(rgba[1], rgba[2], "video grey G!=B: {:?}", &rgba[..4]);
        assert!(
            (126..=129).contains(&rgba[0]),
            "video grey level out of range: {:?}",
            &rgba[..4]
        );

        // 10-bit full range: black (Y=0) -> 0, white (Y=1023) -> 255, neutral grey (Y=512, UV=512) -> R==G==B.
        let full_black = make_solid_p010(0, 512, 512, ColorMatrix::Bt709Full);
        renderer
            .render_frame(&full_black)
            .expect("render P010 full black");
        let rgba = renderer.readback_rgba().expect("readback P010 full black");
        assert!(
            rgba[0] <= 1 && rgba[1] <= 1 && rgba[2] <= 1,
            "full black got {:?}",
            &rgba[..4]
        );

        let full_white = make_solid_p010(1023, 512, 512, ColorMatrix::Bt709Full);
        renderer
            .render_frame(&full_white)
            .expect("render P010 full white");
        let rgba = renderer.readback_rgba().expect("readback P010 full white");
        assert!(
            rgba[0] >= 254 && rgba[1] >= 254 && rgba[2] >= 254,
            "full white got {:?}",
            &rgba[..4]
        );

        let full_grey = make_solid_p010(512, 512, 512, ColorMatrix::Bt709Full);
        renderer
            .render_frame(&full_grey)
            .expect("render P010 full grey");
        let rgba = renderer.readback_rgba().expect("readback P010 full grey");
        assert_eq!(rgba[0], rgba[1], "full grey R!=G: {:?}", &rgba[..4]);
        assert_eq!(rgba[1], rgba[2], "full grey G!=B: {:?}", &rgba[..4]);
        assert!(
            (126..=129).contains(&rgba[0]),
            "full grey level out of range: {:?}",
            &rgba[..4]
        );
    }

    #[test]
    fn frame_matrix_overrides_nv12_buffer_matrix_without_cloning() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        // Build a solid NV12 buffer whose metadata claims full range, with Y = 16.
        // Under Bt709Full, Y=16 maps to ~16; under Bt709Video, Y=16 maps to 0 (video black).
        let mut buf = plugged_in_media::Nv12Buffer::new(16, 16, ColorMatrix::Bt709Full);
        buf.y_plane.fill(16);
        buf.uv_plane.fill(128);
        let frame = VideoFrame {
            frame_id: 1,
            width: 16,
            height: 16,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Video,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(buf),
        };

        let timing = renderer.render_frame(&frame).expect("render NV12 on GPU");
        assert!(!timing.used_zero_copy);
        let rgba = renderer.readback_rgba().expect("readback NV12 frame");
        assert!(
            rgba[0] <= 1 && rgba[1] <= 1 && rgba[2] <= 1,
            "VideoFrame.matrix Bt709Video must make Y=16 black, got {:?}",
            &rgba[..4]
        );

        // Direct uniform key check: frame.matrix (Bt709Video) must be the active colour key,
        // not the Nv12Buffer's stale Bt709Full matrix.
        let key = renderer
            .core
            .with_gpu_on(
                native_teardown_registry(),
                TEARDOWN_BUDGET,
                |gpu, _health, _last_err| Ok(gpu.nv12.last_color_key),
                |gpu| gpu.nv12.mark_retired(),
                retire_gpu_state,
            )
            .expect("inspect color key");
        assert_eq!(
            key,
            Some((PixelFormat::Nv12, ColorMatrix::Bt709Video)),
            "bind_frame must honour VideoFrame.matrix over Nv12Buffer.matrix"
        );
    }

    #[test]
    fn set_active_frame_identity_rejects_regressive_stream_gen() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        let (nv12, _) = generate_test_card(320, 240, 10);
        let frame = VideoFrame {
            frame_id: 10,
            width: 320,
            height: 240,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(nv12),
        };
        renderer.render_frame(&frame).expect("render frame 10");

        renderer
            .set_active_frame_identity(10, 5)
            .expect("initial stream_gen 5");
        assert!(renderer.set_active_frame_identity(10, 4).is_err());
        assert!(renderer.set_active_frame_identity(99, 4).is_err());
        assert!(renderer.set_active_frame_identity(10, 0).is_err());

        // Direct `Nv12Renderer::set_active_frame_identity` must also refuse to regress.
        let direct_identity = renderer
            .core
            .with_gpu_on(
                native_teardown_registry(),
                TEARDOWN_BUDGET,
                |gpu, _health, _last_err| {
                    gpu.nv12.set_active_frame_identity(10, 4);
                    gpu.nv12.set_active_frame_identity(99, 4);
                    gpu.nv12.set_active_frame_identity(10, 0);
                    Ok(gpu.nv12.active_frame_identity())
                },
                |gpu| gpu.nv12.mark_retired(),
                retire_gpu_state,
            )
            .expect("inspect nv12 identity");
        assert_eq!(direct_identity, Some((10, 5)));

        let patch_bytes = [255u8, 0, 0, 255].repeat(4 * 4);
        let patch = StaticTilePatch {
            x: 0,
            y: 0,
            width: 4,
            height: 4,
            rgba: &patch_bytes,
        };
        assert!(
            renderer
                .apply_static_tile_patch_fenced(10, 4, patch)
                .is_err(),
            "delayed tile for regressive stream_gen 4 must be rejected"
        );
        assert!(
            renderer
                .apply_static_tile_patch_fenced(10, 0, patch)
                .is_err(),
            "delayed tile for stream_gen 0 must be rejected"
        );
        assert!(
            renderer
                .apply_static_tile_patch_fenced(10, 5, patch)
                .is_ok(),
            "matching (frame_id=10, stream_gen=5) tile must be accepted"
        );

        // Explicit reset clears the fence so a new session can restart at stream_gen 1.
        renderer
            .reset_active_frame_identity()
            .expect("explicit reset");
        let after_reset = renderer
            .core
            .with_gpu_on(
                native_teardown_registry(),
                TEARDOWN_BUDGET,
                |gpu, _health, _last_err| {
                    Ok((gpu.nv12.active_frame_identity(), gpu.nv12.active_stream_gen))
                },
                |gpu| gpu.nv12.mark_retired(),
                retire_gpu_state,
            )
            .expect("inspect reset identity");
        assert_eq!(after_reset, (None, 0));

        renderer
            .set_active_frame_identity(10, 1)
            .expect("restart stream_gen at 1 after explicit reset");
        let after_restart_and_retire = renderer
            .core
            .with_gpu_on(
                native_teardown_registry(),
                TEARDOWN_BUDGET,
                |gpu, _health, _last_err| {
                    let restarted = gpu.nv12.active_frame_identity();
                    gpu.nv12.mark_retired();
                    let retired = (gpu.nv12.active_frame_identity(), gpu.nv12.active_stream_gen);
                    Ok((restarted, retired))
                },
                |gpu| gpu.nv12.mark_retired(),
                retire_gpu_state,
            )
            .expect("inspect retire identity");
        assert_eq!(after_restart_and_retire, (Some((10, 1)), (None, 0)));
    }

    #[test]
    fn set_active_frame_identity_rejects_regressive_frame_id_in_same_stream_gen_gpu_readback() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        let mut nv12 = plugged_in_media::Nv12Buffer::with_format(
            64,
            64,
            PixelFormat::Nv12,
            ColorMatrix::Bt709Full,
        );
        nv12.y_plane.fill(32);
        nv12.uv_plane.fill(128);
        let frame = VideoFrame {
            frame_id: 10,
            width: 64,
            height: 64,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(nv12),
        };
        renderer.render_frame(&frame).expect("render frame 10");
        let baseline = renderer.readback_rgba().expect("baseline readback");

        renderer
            .set_active_frame_identity(10, 5)
            .expect("bind (10, 5)");
        assert!(matches!(
            renderer.set_active_frame_identity(9, 5),
            Err(WgpuMediaError::Media(MediaError::Unavailable(_)))
        ));

        // Direct `Nv12Renderer::set_active_frame_identity` must also ignore regressive frame_id.
        let direct_identity = renderer
            .core
            .with_gpu_on(
                native_teardown_registry(),
                TEARDOWN_BUDGET,
                |gpu, _health, _last_err| {
                    gpu.nv12.set_active_frame_identity(9, 5);
                    Ok(gpu.nv12.active_frame_identity())
                },
                |gpu| gpu.nv12.mark_retired(),
                retire_gpu_state,
            )
            .expect("inspect nv12 identity");
        assert_eq!(direct_identity, Some((10, 5)));

        let red_bytes = [255u8, 0, 0, 255].repeat(8 * 8);
        let red_patch = StaticTilePatch {
            x: 0,
            y: 0,
            width: 8,
            height: 8,
            rgba: &red_bytes,
        };
        assert!(matches!(
            renderer.apply_static_tile_patch_fenced(9, 5, red_patch),
            Err(WgpuMediaError::Media(MediaError::Unavailable(_)))
        ));

        renderer
            .render_static_tile_overlay()
            .expect("overlay pass after rejection");
        let after = renderer.readback_rgba().expect("post-rejection readback");
        assert_eq!(after, baseline);
        assert!(
            after
                .as_chunks::<4>()
                .0
                .iter()
                .all(|px| !(px[0] > 200 && px[1] < 40 && px[2] < 40)),
            "rejected red patch must not draw any red pixel"
        );
    }

    #[test]
    fn delayed_frame_bind_cannot_bypass_monotonic_frame_identity_fence_gpu_readback() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        let make_frame = |frame_id: u32, y_fill: u8| {
            let mut nv12 = plugged_in_media::Nv12Buffer::with_format(
                64,
                64,
                PixelFormat::Nv12,
                ColorMatrix::Bt709Full,
            );
            nv12.y_plane.fill(y_fill);
            nv12.uv_plane.fill(128);
            VideoFrame {
                frame_id,
                width: 64,
                height: 64,
                pixel_format: PixelFormat::Nv12,
                matrix: ColorMatrix::Bt709Full,
                is_keyframe: true,
                capture_ts_us: 0,
                decode_done_us: 0,
                backing: FrameBacking::CpuNv12(nv12),
            }
        };

        // Bind and render frame 10 with identity (10, 5).
        let frame_10 = make_frame(10, 32);
        renderer.render_frame(&frame_10).expect("render frame 10");
        renderer
            .set_active_frame_identity(10, 5)
            .expect("bind (10, 5)");

        // Bind and render delayed frame 9: `active_frame_id` must clear to `None` while the
        // independent monotonic watermark stays at `(5, Some(10))`.
        let frame_9 = make_frame(9, 64);
        renderer
            .render_frame(&frame_9)
            .expect("render delayed frame 9");
        let baseline_9 = renderer.readback_rgba().expect("readback frame 9");

        let state_after_bind = renderer
            .core
            .with_gpu_on(
                native_teardown_registry(),
                TEARDOWN_BUDGET,
                |gpu, _health, _last_err| {
                    Ok((
                        gpu.nv12.active_frame_identity(),
                        gpu.nv12.max_seen_stream_gen,
                        gpu.nv12.max_seen_frame_id,
                    ))
                },
                |gpu| gpu.nv12.mark_retired(),
                retire_gpu_state,
            )
            .expect("inspect watermark");
        assert_eq!(state_after_bind, (None, 5, Some(10)));

        // Delayed identity (9, 5) must be rejected on both HeadlessVideoRenderer and Nv12Renderer.
        assert!(matches!(
            renderer.set_active_frame_identity(9, 5),
            Err(WgpuMediaError::Media(MediaError::Unavailable(_)))
        ));
        let identity_after_direct = renderer
            .core
            .with_gpu_on(
                native_teardown_registry(),
                TEARDOWN_BUDGET,
                |gpu, _health, _last_err| {
                    gpu.nv12.set_active_frame_identity(9, 5);
                    Ok(gpu.nv12.active_frame_identity())
                },
                |gpu| gpu.nv12.mark_retired(),
                retire_gpu_state,
            )
            .expect("inspect identity after direct reject");
        assert_eq!(identity_after_direct, None);

        // Red fenced tile patch for (9, 5) must be rejected and leave GPU readback clean.
        let red_bytes = [255u8, 0, 0, 255].repeat(8 * 8);
        let red_patch = StaticTilePatch {
            x: 0,
            y: 0,
            width: 8,
            height: 8,
            rgba: &red_bytes,
        };
        assert!(matches!(
            renderer.apply_static_tile_patch_fenced(9, 5, red_patch),
            Err(WgpuMediaError::Media(MediaError::Unavailable(_)))
        ));
        assert!(matches!(
            renderer.apply_static_tile_patch_fenced(10, 5, red_patch),
            Err(WgpuMediaError::Media(MediaError::Unavailable(_)))
        ));

        renderer
            .render_static_tile_overlay()
            .expect("overlay pass after delayed-frame rejection");
        let after = renderer.readback_rgba().expect("post-rejection readback");
        assert_eq!(after, baseline_9);
        assert!(
            after
                .as_chunks::<4>()
                .0
                .iter()
                .all(|px| !(px[0] > 200 && px[1] < 40 && px[2] < 40)),
            "rejected red patch for delayed frame 9 must not draw any red pixel"
        );
    }

    #[test]
    fn r47_m7_reset_active_frame_identity_clears_static_tile_overlay() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut renderer = rt
            .block_on(HeadlessVideoRenderer::new())
            .expect("init headless wgpu Metal/Vulkan renderer");

        let mut nv12 = plugged_in_media::Nv12Buffer::with_format(
            64,
            64,
            PixelFormat::Nv12,
            ColorMatrix::Bt709Full,
        );
        nv12.y_plane.fill(32);
        nv12.uv_plane.fill(128);
        let frame_10 = VideoFrame {
            frame_id: 10,
            width: 64,
            height: 64,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(nv12),
        };
        renderer.render_frame(&frame_10).expect("render frame 10");
        renderer
            .set_active_frame_identity(10, 5)
            .expect("bind (10, 5)");
        let baseline = renderer.readback_rgba().expect("baseline readback");

        let red_bytes = [255u8, 0, 0, 255].repeat(8 * 8);
        let red_patch = StaticTilePatch {
            x: 0,
            y: 0,
            width: 8,
            height: 8,
            rgba: &red_bytes,
        };
        renderer
            .apply_static_tile_patch_fenced(10, 5, red_patch)
            .expect("apply red tile on (10, 5)");
        renderer
            .render_static_tile_overlay()
            .expect("render red overlay");
        let with_red = renderer.readback_rgba().expect("red readback");
        assert_eq!(&with_red[0..4], &[255, 0, 0, 255]);

        // Reset identity and activate (10, 1) without rebinding base frame: tile overlay MUST be
        // cleared so GPU readback restores grey base pixels rather than stale red tiles.
        renderer
            .reset_active_frame_identity()
            .expect("reset active frame identity");
        renderer
            .set_active_frame_identity(10, 1)
            .expect("bind (10, 1)");
        renderer
            .render_static_tile_overlay()
            .expect("render overlay after identity reset");
        let after_reset = renderer.readback_rgba().expect("post-reset readback");
        assert_eq!(after_reset, baseline);
        // R48 M9: Advancing frame identity directly via `set_active_frame_identity` (both
        // same-frame newer stream_gen `(10, 6)` and newer frame `(11, 6)`) must also clear tiles.
        renderer
            .apply_static_tile_patch_fenced(10, 1, red_patch)
            .expect("apply red tile on (10, 1)");
        renderer
            .render_static_tile_overlay()
            .expect("render red overlay on (10, 1)");
        assert_eq!(
            &renderer.readback_rgba().expect("red (10,1)")[0..4],
            &[255, 0, 0, 255]
        );

        renderer
            .set_active_frame_identity(10, 6)
            .expect("advance to (10, 6)");
        renderer
            .render_static_tile_overlay()
            .expect("render overlay after (10, 6)");
        assert_eq!(
            renderer.readback_rgba().expect("readback after (10, 6)"),
            baseline,
            "R48 M9: advancing stream_gen to (10, 6) must clear stale red tiles"
        );

        renderer
            .apply_static_tile_patch_fenced(10, 6, red_patch)
            .expect("apply red tile on (10, 6)");
        renderer
            .render_static_tile_overlay()
            .expect("render red overlay on (10, 6)");
        assert_eq!(
            &renderer.readback_rgba().expect("red (10,6)")[0..4],
            &[255, 0, 0, 255]
        );

        renderer
            .set_active_frame_identity(11, 6)
            .expect("advance to (11, 6)");
        renderer
            .render_static_tile_overlay()
            .expect("render overlay after (11, 6)");
        assert_eq!(
            renderer.readback_rgba().expect("readback after (11, 6)"),
            baseline,
            "R48 M9: advancing frame_id to (11, 6) must clear stale red tiles"
        );
    }
}
