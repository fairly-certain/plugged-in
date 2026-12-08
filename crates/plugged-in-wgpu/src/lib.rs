//! `plugged-in-wgpu` — opt-in zero-copy `VideoFrame` → `wgpu::Texture` NV12→RGB renderer
//! kept outside `plugged-in-core` so host apps with pinned `wgpu-hal` (like Rune)
//! never hit Cargo diamond conflicts.
//!
//! Includes [`HeadlessVideoRenderer`] for windowless GPU verification & PNG artifact
//! capture on macOS (Metal zero-copy `IOSurface`) and Linux (Vulkan).

#[cfg(target_os = "macos")]
mod macos_iosurface;
#[cfg(target_os = "linux")]
mod linux_dmabuf;

use std::sync::mpsc;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use plugged_in_media::FrameBacking;
use plugged_in_media::{ColorMatrix, MediaError, Nv12PlanesRef, PixelFormat, VideoFrame, now_monotonic_us};
use thiserror::Error;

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
@group(0) @binding(3) var<uniform> color_params: vec4<f32>; // x: 0=Bt709Full, 1=Bt709Video

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let y_raw = textureSample(y_tex, tex_sampler, in.uv).r;
    let uv_raw = textureSample(uv_tex, tex_sampler, in.uv).rg;

    var y = y_raw;
    var u = uv_raw.r - 0.5019608; // 128.0 / 255.0
    var v = uv_raw.g - 0.5019608;

    if (color_params.x > 0.5) {
        // BT.709 video range: Y in [16..235], UV in [16..240]
        y = clamp((y_raw - 0.0627451) * 1.1643835, 0.0, 1.0);
        u = (uv_raw.r - 0.5019608) * 1.1383929;
        v = (uv_raw.g - 0.5019608) * 1.1383929;
    }

    let r = clamp(y + 1.5748 * v, 0.0, 1.0);
    let g = clamp(y - 0.1873 * u - 0.4681 * v, 0.0, 1.0);
    let b = clamp(y + 1.8556 * u, 0.0, 1.0);
    return vec4<f32>(r, g, b, 1.0);
}
"#;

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
    last_matrix: Option<ColorMatrix>,
    dims: (u32, u32, PixelFormat),
    y_tex: Option<wgpu::Texture>,
    uv_tex: Option<wgpu::Texture>,
    bind_group: Option<wgpu::BindGroup>,
    #[cfg(target_os = "macos")]
    retained_pb: Option<plugged_in_media::macos::MacPixelBuffer>,
    #[cfg(target_os = "linux")]
    dmabuf_cache: linux_dmabuf::DmabufImportCache,
    #[cfg(target_os = "linux")]
    retained_dmabuf: Option<plugged_in_media::linux::LinuxDmabufFrame>,
    #[cfg(target_os = "linux")]
    active_dmabuf_bg: Option<wgpu::BindGroup>,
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

        Self {
            pipeline,
            bind_group_layout,
            sampler,
            uniform_buf,
            last_matrix: None,
            dims: (0, 0, PixelFormat::Nv12),
            y_tex: None,
            uv_tex: None,
            bind_group: None,
            #[cfg(target_os = "macos")]
            retained_pb: None,
            #[cfg(target_os = "linux")]
            dmabuf_cache: linux_dmabuf::DmabufImportCache::default(),
            #[cfg(target_os = "linux")]
            retained_dmabuf: None,
            #[cfg(target_os = "linux")]
            active_dmabuf_bg: None,
        }
    }

    fn write_color_matrix(&mut self, queue: &wgpu::Queue, matrix: ColorMatrix) {
        if self.last_matrix == Some(matrix) {
            return;
        }
        let matrix_flag: f32 = match matrix {
            ColorMatrix::Bt709Full => 0.0,
            ColorMatrix::Bt709Video => 1.0,
        };
        let params: [f32; 4] = [matrix_flag, 0.0, 0.0, 0.0];
        let mut param_bytes = [0u8; 16];
        for (i, v) in params.iter().enumerate() {
            param_bytes[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
        }
        queue.write_buffer(&self.uniform_buf, 0, &param_bytes);
        self.last_matrix = Some(matrix);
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
        if self.dims == (width, height, pixel_format) && self.bind_group.is_some() {
            return;
        }
        let uv_height = height / pixel_format.chroma_height_div();
        let (y_fmt, uv_fmt) = match pixel_format {
            PixelFormat::Nv12 => (wgpu::TextureFormat::R8Unorm, wgpu::TextureFormat::Rg8Unorm),
            PixelFormat::P422_10 => (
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
                width: width / 2,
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

        self.dims = (width, height, pixel_format);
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
        self.write_color_matrix(queue, frame.matrix);

        #[cfg(target_os = "macos")]
        if let FrameBacking::MacPixelBuffer(pb) = &frame.backing
            && pb.has_iosurface()
            && let Some((y_tex, uv_tex)) = macos_iosurface::import_iosurface_biplanar(
                device,
                pb.iosurface_ptr(),
                frame.width,
                frame.height,
                frame.pixel_format,
            )
        {
            let bg = self.make_bind_group(device, &y_tex, &uv_tex);
            self.dims = (frame.width, frame.height, frame.pixel_format);
            self.y_tex = Some(y_tex);
            self.uv_tex = Some(uv_tex);
            self.bind_group = Some(bg);
            self.retained_pb = Some(pb.clone());
            return Ok(true);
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
            self.dims = (frame.width, frame.height, frame.pixel_format);
            self.active_dmabuf_bg = Some(bg);
            self.retained_dmabuf = Some(dmabuf.clone());
            return Ok(true);
        }

        #[cfg(target_os = "linux")]
        {
            self.active_dmabuf_bg = None;
            self.retained_dmabuf = None;
        }

        frame.with_nv12_planes(|planes| {
            self.upload_nv12(device, queue, planes);
        })?;
        Ok(false)
    }

    /// Upload biplanar Y & UV planes directly into GPU textures (preserving arbitrary row stride).
    pub fn upload_nv12(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        planes: Nv12PlanesRef<'_>,
    ) {
        self.ensure_textures(device, planes.width, planes.height, planes.pixel_format);
        self.write_color_matrix(queue, planes.matrix);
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
                width: planes.width / 2,
                height: uv_height,
                depth_or_array_layers: 1,
            },
        );
    }

    /// Release any GPU-pinned backing frame (`IOSurface` / `DMA-BUF`) after GPU submission completes
    /// so upstream hardware decoder buffer pools never starve.
    pub fn release_retained_frame(&mut self) {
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
    pub fn encode_pass(
        &self,
        encoder: &mut wgpu::CommandEncoder,
        target_view: &wgpu::TextureView,
    ) {
        #[cfg(target_os = "linux")]
        let bg_opt = self.active_dmabuf_bg.as_ref().or(self.bind_group.as_ref());
        #[cfg(not(target_os = "linux"))]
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

/// Windowless GPU `wgpu` renderer for headless video verification, oracle checks, and PNG dumps.
pub struct HeadlessVideoRenderer {
    device: wgpu::Device,
    queue: wgpu::Queue,
    adapter_name: String,
    backend_name: String,
    target_format: wgpu::TextureFormat,
    nv12: Nv12Renderer,
    target_dims: (u32, u32),
    target_tex: Option<wgpu::Texture>,
    target_view: Option<wgpu::TextureView>,
    readback_buf: Option<wgpu::Buffer>,
    padded_bytes_per_row: u32,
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

        let nv12 = Nv12Renderer::new(&device, target_format);

        Ok(Self {
            device,
            queue,
            adapter_name: info.name,
            backend_name: format!("{:?}", info.backend),
            target_format,
            nv12,
            target_dims: (0, 0),
            target_tex: None,
            target_view: None,
            readback_buf: None,
            padded_bytes_per_row: 0,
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

    fn ensure_target(&mut self, width: u32, height: u32) {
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
            format: self.target_format,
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

    /// Bind (zero-copy `IOSurface` on macOS) and render a [`VideoFrame`] through the WGSL
    /// NV12→RGB pipeline, waiting for GPU completion so `gpu_done_us` measures true GPU latency.
    pub fn render_frame(&mut self, frame: &VideoFrame) -> Result<GpuRenderTiming, WgpuMediaError> {
        let t0 = now_monotonic_us();
        self.ensure_target(frame.width, frame.height);

        let used_zero_copy = self.nv12.bind_frame(&self.device, &self.queue, frame)?;

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("plugged-in-headless-encoder"),
            });
        let view = self.target_view.as_ref().expect("target allocated");
        self.nv12.encode_pass(&mut encoder, view);
        let sub_idx = self.queue.submit(Some(encoder.finish()));
        let t_sub = now_monotonic_us();

        let _ = self.device.poll(wgpu::PollType::Wait {
            submission_index: Some(sub_idx),
            timeout: None,
        });
        let t_done = now_monotonic_us();
        self.nv12.release_retained_frame();

        Ok(GpuRenderTiming {
            upload_and_submit_us: t_sub.saturating_sub(t0),
            gpu_done_us: t_done.saturating_sub(t0),
            present_ts_us: t_done,
            used_zero_copy,
        })
    }

    /// Read the most recently rendered offscreen frame back to CPU in the renderer's native
    /// `target_format` (packed 4 bytes/pixel, e.g. `Rgba8Unorm` or `Bgra8Unorm`).
    pub fn readback_bytes(&self) -> Result<Vec<u8>, WgpuMediaError> {
        let (width, height) = self.target_dims;
        let tex = self.target_tex.as_ref().expect("render_frame called first");
        let buf = self.readback_buf.as_ref().expect("readback buffer");

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("plugged-in-headless-readback-copy"),
            });
        encoder.copy_texture_to_buffer(
            tex.as_image_copy(),
            wgpu::TexelCopyBufferInfo {
                buffer: buf,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(self.padded_bytes_per_row),
                    rows_per_image: Some(height),
                },
            },
            wgpu::Extent3d {
                width,
                height,
                depth_or_array_layers: 1,
            },
        );
        self.queue.submit(Some(encoder.finish()));

        let slice = buf.slice(..);
        let (tx, rx) = mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |res| {
            let _ = tx.send(res);
        });
        let _ = self.device.poll(wgpu::PollType::wait_indefinitely());
        rx.recv()
            .map_err(|e| WgpuMediaError::BufferMap(e.to_string()))?
            .map_err(|e| WgpuMediaError::BufferMap(format!("{e:?}")))?;

        let mapped = slice
            .get_mapped_range()
            .map_err(|e| WgpuMediaError::BufferMap(format!("{e:?}")))?;
        let row_bytes = (width * 4) as usize;
        let stride = self.padded_bytes_per_row as usize;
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
    }

    /// Read the most recently rendered offscreen `Rgba8Unorm` frame back to CPU RGBA8 bytes
    /// (for barcode verification, PSNR/SSIM oracle checks, and PNG visual dumps).
    pub fn readback_rgba(&self) -> Result<Vec<u8>, WgpuMediaError> {
        self.readback_bytes()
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

        let timing = renderer.render_frame(&frame).expect("render P422_10 on GPU");
        let rendered_rgba = renderer.readback_rgba().expect("readback RGBA");
        let report = verify_rendered_rgba(&ref_rgba, &rendered_rgba, 640, 360, 0x2468);
        assert!(report.barcode_ok, "GPU P422_10 barcode mismatch: {report:?}");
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
}
