// SPDX-License-Identifier: Apache-2.0
//! Single-pass lossless RGB static tile overlay for [`crate::Nv12Renderer`].
//!
//! Lazily allocates a reusable `Rgba8Unorm` overlay texture sized to the active frame and a
//! fixed-capacity quad vertex buffer only when the first static tile patch arrives, so
//! motion-only sessions pay zero extra GPU memory and zero extra draw calls.

#![forbid(unsafe_code)]

use plugged_in_media::MediaError;

/// Maximum number of active dirty tile quads composited in one draw call.
pub const MAX_STATIC_TILE_RECTS: usize = 4096;

const VERTICES_PER_RECT: usize = 6;
const FLOATS_PER_VERTEX: usize = 4; // pos.xy, uv.xy
const BYTES_PER_VERTEX: usize = FLOATS_PER_VERTEX * std::mem::size_of::<f32>();
const BYTES_PER_RECT: usize = VERTICES_PER_RECT * BYTES_PER_VERTEX;
const VERTEX_BUFFER_BYTES: u64 = (MAX_STATIC_TILE_RECTS * BYTES_PER_RECT) as u64;

const TILE_VERTEX_ATTRIBUTES: [wgpu::VertexAttribute; 2] =
    wgpu::vertex_attr_array![0 => Float32x2, 1 => Float32x2];

/// Clean-room WGSL pipeline sampling packed `Rgba8Unorm` static tiles with nearest-neighbour
/// filtering for exact 1:1 pixel output in the same render pass as the NV12 fullscreen pass.
pub(crate) const TILE_OVERLAY_WGSL: &str = r#"
struct VsIn {
    @location(0) pos: vec2<f32>,
    @location(1) uv: vec2<f32>,
};

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(in: VsIn) -> VsOut {
    var out: VsOut;
    out.pos = vec4<f32>(in.pos, 0.0, 1.0);
    out.uv = in.uv;
    return out;
}

@group(0) @binding(0) var tile_tex: texture_2d<f32>;
@group(0) @binding(1) var tile_sampler: sampler;

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    return textureSample(tile_tex, tile_sampler, in.uv);
}
"#;

/// Borrowed RGBA8 dirty sub-rectangle patch targeting pixel coordinates `(x, y)` of the
/// currently bound video frame.
#[derive(Clone, Copy, Debug)]
pub struct StaticTilePatch<'a> {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub rgba: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TileRect {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

impl TileRect {
    fn from_patch(patch: StaticTilePatch<'_>) -> Self {
        Self {
            x: patch.x,
            y: patch.y,
            width: patch.width,
            height: patch.height,
        }
    }

    fn contains(self, other: Self) -> bool {
        let self_x1 = u64::from(self.x) + u64::from(self.width);
        let self_y1 = u64::from(self.y) + u64::from(self.height);
        let other_x1 = u64::from(other.x) + u64::from(other.width);
        let other_y1 = u64::from(other.y) + u64::from(other.height);
        self.x <= other.x && self.y <= other.y && self_x1 >= other_x1 && self_y1 >= other_y1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RectUpdate {
    /// Existing quad already covers this patch area; vertex buffer needs no write.
    Unchanged,
    /// Single slot was appended or replaced in place.
    WriteSlot(usize),
    /// Multiple subsumed entries were compacted; rewrite the active prefix `0..len`.
    RewriteAll,
}

#[derive(Default)]
struct TileRectList {
    /// Active dirty tile quads kept in strict FIFO order (oldest at index `0`, newest at end).
    rects: Vec<TileRect>,
}

impl TileRectList {
    fn len(&self) -> usize {
        self.rects.len()
    }

    fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    fn clear(&mut self) {
        self.rects.clear();
    }

    /// Insert `rect` in strict FIFO order. Returns `(vertex_buffer_update, evicted_oldest)`.
    fn insert(&mut self, rect: TileRect) -> (RectUpdate, bool) {
        if self.rects.iter().any(|existing| existing.contains(rect)) {
            return (RectUpdate::Unchanged, false);
        }

        // Remove any earlier quads fully covered by `rect` while preserving insertion order for
        // surviving entries, then append `rect` as newest. Subsumed pixels are overwritten by
        // `rect`, so no base redraw is required.
        let mut first_removed: Option<usize> = None;
        let mut i = 0;
        while i < self.rects.len() {
            if rect.contains(self.rects[i]) {
                self.rects.remove(i);
                if first_removed.is_none() {
                    first_removed = Some(i);
                }
                continue;
            }
            i += 1;
        }
        if let Some(first_idx) = first_removed {
            let slot = self.rects.len();
            self.rects.push(rect);
            let update = if first_idx == slot {
                RectUpdate::WriteSlot(slot)
            } else {
                RectUpdate::RewriteAll
            };
            return (update, false);
        }

        if self.rects.len() < MAX_STATIC_TILE_RECTS {
            let slot = self.rects.len();
            self.rects.push(rect);
            return (RectUpdate::WriteSlot(slot), false);
        }

        // Capacity reached: evict the oldest inserted rect (index 0) in strict FIFO order.
        self.rects.remove(0);
        self.rects.push(rect);
        (RectUpdate::RewriteAll, true)
    }
}

fn validate_patch(
    patch: StaticTilePatch<'_>,
    frame_width: u32,
    frame_height: u32,
) -> Result<TileRect, MediaError> {
    if frame_width == 0 || frame_height == 0 {
        return Err(MediaError::Unavailable(
            "cannot apply static tile patch before a video frame is bound".into(),
        ));
    }
    if patch.width == 0 || patch.height == 0 {
        return Err(MediaError::InvalidDimensions {
            width: patch.width,
            height: patch.height,
        });
    }
    let Some(x_end) = patch.x.checked_add(patch.width) else {
        return Err(MediaError::InvalidBitstream(format!(
            "static tile patch {}x{} at ({}, {}) overflows frame width {}",
            patch.width, patch.height, patch.x, patch.y, frame_width
        )));
    };
    let Some(y_end) = patch.y.checked_add(patch.height) else {
        return Err(MediaError::InvalidBitstream(format!(
            "static tile patch {}x{} at ({}, {}) overflows frame height {}",
            patch.width, patch.height, patch.x, patch.y, frame_height
        )));
    };
    if x_end > frame_width || y_end > frame_height {
        return Err(MediaError::InvalidBitstream(format!(
            "static tile patch {}x{} at ({}, {}) exceeds frame bounds {}x{}",
            patch.width, patch.height, patch.x, patch.y, frame_width, frame_height
        )));
    }
    let expected_len = (patch.width as usize)
        .checked_mul(patch.height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or(MediaError::InvalidDimensions {
            width: patch.width,
            height: patch.height,
        })?;
    if patch.rgba.len() != expected_len {
        return Err(MediaError::InvalidBitstream(format!(
            "static tile patch RGBA length mismatch: got {}, expected {} for {}x{}",
            patch.rgba.len(),
            expected_len,
            patch.width,
            patch.height
        )));
    }
    Ok(TileRect::from_patch(patch))
}

fn encode_quad_vertices(
    rect: TileRect,
    frame_width: u32,
    frame_height: u32,
) -> [u8; BYTES_PER_RECT] {
    // Compute normalized UVs and NDC bounds in f64 before narrowing to f32 for maximum accuracy.
    let fw = f64::from(frame_width);
    let fh = f64::from(frame_height);
    let u0 = (f64::from(rect.x) / fw) as f32;
    let u1 = (f64::from(rect.x + rect.width) / fw) as f32;
    let v0 = (f64::from(rect.y) / fh) as f32;
    let v1 = (f64::from(rect.y + rect.height) / fh) as f32;

    let x0 = (f64::from(rect.x) / fw * 2.0 - 1.0) as f32;
    let x1 = (f64::from(rect.x + rect.width) / fw * 2.0 - 1.0) as f32;
    let y0 = (1.0 - f64::from(rect.y) / fh * 2.0) as f32;
    let y1 = (1.0 - f64::from(rect.y + rect.height) / fh * 2.0) as f32;

    // Two counter-clockwise triangles covering [x, x + width) x [y, y + height).
    let verts: [[f32; FLOATS_PER_VERTEX]; VERTICES_PER_RECT] = [
        [x0, y0, u0, v0],
        [x0, y1, u0, v1],
        [x1, y1, u1, v1],
        [x0, y0, u0, v0],
        [x1, y1, u1, v1],
        [x1, y0, u1, v0],
    ];

    let mut out = [0u8; BYTES_PER_RECT];
    for (vi, vert) in verts.iter().enumerate() {
        for (fi, component) in vert.iter().enumerate() {
            let offset = vi * BYTES_PER_VERTEX + fi * std::mem::size_of::<f32>();
            out[offset..offset + 4].copy_from_slice(&component.to_le_bytes());
        }
    }
    out
}

/// GPU pipeline and lazily allocated texture/vertex resources for lossless RGB tile overlays.
pub(crate) struct StaticTileOverlay {
    pipeline: wgpu::RenderPipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    tex_dims: (u32, u32),
    overlay_tex: Option<wgpu::Texture>,
    bind_group: Option<wgpu::BindGroup>,
    vertex_buf: Option<wgpu::Buffer>,
    active_rects: TileRectList,
    /// `true` after eviction or clearing previously active tiles so the next overlay render
    /// re-draws the clean NV12 base before compositing surviving quads.
    needs_base_redraw: bool,
}

impl StaticTileOverlay {
    pub(crate) fn new(device: &wgpu::Device, target_format: wgpu::TextureFormat) -> Self {
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("plugged-in-tile-overlay-shader"),
            source: wgpu::ShaderSource::Wgsl(TILE_OVERLAY_WGSL.into()),
        });

        let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("plugged-in-tile-overlay-bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: false },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::NonFiltering),
                    count: None,
                },
            ],
        });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("plugged-in-tile-overlay-layout"),
            bind_group_layouts: &[Some(&bind_group_layout)],
            immediate_size: 0,
        });

        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("plugged-in-tile-overlay-pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_main"),
                buffers: &[Some(wgpu::VertexBufferLayout {
                    array_stride: BYTES_PER_VERTEX as u64,
                    step_mode: wgpu::VertexStepMode::Vertex,
                    attributes: &TILE_VERTEX_ATTRIBUTES,
                })],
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
            label: Some("plugged-in-tile-overlay-sampler"),
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            mag_filter: wgpu::FilterMode::Nearest,
            min_filter: wgpu::FilterMode::Nearest,
            mipmap_filter: wgpu::MipmapFilterMode::Nearest,
            ..Default::default()
        });

        Self {
            pipeline,
            bind_group_layout,
            sampler,
            tex_dims: (0, 0),
            overlay_tex: None,
            bind_group: None,
            vertex_buf: None,
            active_rects: TileRectList::default(),
            needs_base_redraw: false,
        }
    }

    /// Clear active tile quads while keeping GPU resources allocated for reuse. If any quad was
    /// active, marks `needs_base_redraw` so previously painted pixels revert to the NV12 base.
    pub(crate) fn clear(&mut self) {
        if !self.active_rects.is_empty() {
            self.needs_base_redraw = true;
        }
        self.active_rects.clear();
    }

    /// Reset active quads for a newly bound video frame (which will render a fresh base pass).
    pub(crate) fn reset_for_new_frame(&mut self) {
        self.active_rects.clear();
        self.needs_base_redraw = false;
    }

    pub(crate) fn needs_base_redraw(&self) -> bool {
        self.needs_base_redraw
    }

    pub(crate) fn mark_base_redrawn(&mut self) {
        self.needs_base_redraw = false;
    }

    /// Release the overlay texture if frame dimensions changed so stale-sized memory is freed.
    pub(crate) fn retain_for_dims(&mut self, frame_width: u32, frame_height: u32) {
        if self.tex_dims != (frame_width, frame_height) && self.overlay_tex.is_some() {
            self.overlay_tex = None;
            self.bind_group = None;
            self.tex_dims = (0, 0);
        }
    }

    pub(crate) fn has_active_tiles(&self) -> bool {
        !self.active_rects.is_empty()
    }

    fn ensure_resources(&mut self, device: &wgpu::Device, frame_width: u32, frame_height: u32) {
        if self.tex_dims != (frame_width, frame_height) || self.overlay_tex.is_none() {
            let tex = device.create_texture(&wgpu::TextureDescriptor {
                label: Some("plugged-in-tile-overlay-rgba"),
                size: wgpu::Extent3d {
                    width: frame_width,
                    height: frame_height,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::Rgba8Unorm,
                usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
                view_formats: &[],
            });
            let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
            let bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: Some("plugged-in-tile-overlay-bg"),
                layout: &self.bind_group_layout,
                entries: &[
                    wgpu::BindGroupEntry {
                        binding: 0,
                        resource: wgpu::BindingResource::TextureView(&view),
                    },
                    wgpu::BindGroupEntry {
                        binding: 1,
                        resource: wgpu::BindingResource::Sampler(&self.sampler),
                    },
                ],
            });
            self.overlay_tex = Some(tex);
            self.bind_group = Some(bg);
            self.tex_dims = (frame_width, frame_height);
        }

        if self.vertex_buf.is_none() {
            self.vertex_buf = Some(device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("plugged-in-tile-overlay-vb"),
                size: VERTEX_BUFFER_BYTES,
                usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            }));
        }
    }

    pub(crate) fn apply_patch(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        frame_width: u32,
        frame_height: u32,
        patch: StaticTilePatch<'_>,
    ) -> Result<(), MediaError> {
        let rect = validate_patch(patch, frame_width, frame_height)?;
        self.ensure_resources(device, frame_width, frame_height);

        let tex = self
            .overlay_tex
            .as_ref()
            .expect("overlay texture allocated");
        queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: tex,
                mip_level: 0,
                origin: wgpu::Origin3d {
                    x: rect.x,
                    y: rect.y,
                    z: 0,
                },
                aspect: wgpu::TextureAspect::All,
            },
            patch.rgba,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(rect.width * 4),
                rows_per_image: Some(rect.height),
            },
            wgpu::Extent3d {
                width: rect.width,
                height: rect.height,
                depth_or_array_layers: 1,
            },
        );

        let vertex_buf = self.vertex_buf.as_ref().expect("vertex buffer allocated");
        let (update, evicted) = self.active_rects.insert(rect);
        if evicted {
            self.needs_base_redraw = true;
        }
        match update {
            RectUpdate::Unchanged => {}
            RectUpdate::WriteSlot(slot) => {
                let bytes = encode_quad_vertices(rect, frame_width, frame_height);
                queue.write_buffer(vertex_buf, (slot * BYTES_PER_RECT) as u64, &bytes);
            }
            RectUpdate::RewriteAll => {
                let mut bytes = Vec::with_capacity(self.active_rects.len() * BYTES_PER_RECT);
                for r in &self.active_rects.rects {
                    bytes.extend_from_slice(&encode_quad_vertices(*r, frame_width, frame_height));
                }
                queue.write_buffer(vertex_buf, 0, &bytes);
            }
        }
        Ok(())
    }

    pub(crate) fn encode_into_pass(&self, rpass: &mut wgpu::RenderPass<'_>) {
        if self.active_rects.is_empty() {
            return;
        }
        let (Some(bind_group), Some(vertex_buf)) =
            (self.bind_group.as_ref(), self.vertex_buf.as_ref())
        else {
            return;
        };
        let vertex_count = (self.active_rects.len() * VERTICES_PER_RECT) as u32;
        rpass.set_pipeline(&self.pipeline);
        rpass.set_bind_group(0, bind_group, &[]);
        rpass.set_vertex_buffer(0, vertex_buf.slice(..));
        rpass.draw(0..vertex_count, 0..1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HeadlessVideoRenderer, WgpuMediaError};
    use plugged_in_media::{
        ColorMatrix, FrameBacking, PixelFormat, VideoFrame, render_code_scroll_rgba,
        rgba_to_nv12_bt709_full,
    };

    fn extract_tile_rgba(rgba: &[u8], frame_w: u32, x: u32, y: u32, w: u32, h: u32) -> Vec<u8> {
        let mut out = vec![0u8; (w * h * 4) as usize];
        let stride = (frame_w * 4) as usize;
        let row_bytes = (w * 4) as usize;
        for row in 0..h as usize {
            let src_off = (y as usize + row) * stride + (x as usize) * 4;
            let dst_off = row * row_bytes;
            out[dst_off..dst_off + row_bytes].copy_from_slice(&rgba[src_off..src_off + row_bytes]);
        }
        out
    }

    fn rect_metrics(ref_rgba: &[u8], got: &[u8], frame_w: u32, rect: TileRect) -> (f64, u8, f64) {
        let mut abs_sum = 0u64;
        let mut sq_sum = 0u64;
        let mut max_err = 0u8;
        let mut samples = 0u64;
        let stride = (frame_w * 4) as usize;
        for row in rect.y..(rect.y + rect.height) {
            for col in rect.x..(rect.x + rect.width) {
                let off = row as usize * stride + col as usize * 4;
                for c in 0..3 {
                    let d = ref_rgba[off + c].abs_diff(got[off + c]);
                    abs_sum += u64::from(d);
                    sq_sum += u64::from(d) * u64::from(d);
                    max_err = max_err.max(d);
                    samples += 1;
                }
            }
        }
        let mae = abs_sum as f64 / samples as f64;
        let psnr = if sq_sum == 0 {
            f64::INFINITY
        } else {
            let mse = sq_sum as f64 / samples as f64;
            10.0 * (255.0_f64 * 255.0_f64 / mse).log10()
        };
        (mae, max_err, psnr)
    }

    fn rect_max_byte_diff(a: &[u8], b: &[u8], frame_w: u32, rect: TileRect) -> u8 {
        let mut max_err = 0u8;
        let stride = (frame_w * 4) as usize;
        for row in rect.y..(rect.y + rect.height) {
            for col in rect.x..(rect.x + rect.width) {
                let off = row as usize * stride + col as usize * 4;
                for c in 0..4 {
                    max_err = max_err.max(a[off + c].abs_diff(b[off + c]));
                }
            }
        }
        max_err
    }

    fn rect_bgra_max_byte_diff(
        ref_rgba: &[u8],
        got_bgra: &[u8],
        frame_w: u32,
        rect: TileRect,
    ) -> u8 {
        let mut max_err = 0u8;
        let stride = (frame_w * 4) as usize;
        for row in rect.y..(rect.y + rect.height) {
            for col in rect.x..(rect.x + rect.width) {
                let off = row as usize * stride + col as usize * 4;
                let expected = [
                    ref_rgba[off + 2],
                    ref_rgba[off + 1],
                    ref_rgba[off],
                    ref_rgba[off + 3],
                ];
                for c in 0..4 {
                    max_err = max_err.max(expected[c].abs_diff(got_bgra[off + c]));
                }
            }
        }
        max_err
    }

    fn make_nv12_frame(frame_id: u32, rgba: &[u8], width: u32, height: u32) -> VideoFrame {
        let nv12 = rgba_to_nv12_bt709_full(rgba, width, height);
        VideoFrame {
            frame_id,
            width,
            height,
            pixel_format: PixelFormat::Nv12,
            matrix: ColorMatrix::Bt709Full,
            is_keyframe: true,
            capture_ts_us: 0,
            decode_done_us: 0,
            backing: FrameBacking::CpuNv12(nv12),
        }
    }

    fn init_renderer(bgra: bool) -> Option<HeadlessVideoRenderer> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let res = rt.block_on(async {
            if bgra {
                HeadlessVideoRenderer::new_bgra().await
            } else {
                HeadlessVideoRenderer::new().await
            }
        });
        match res {
            Ok(renderer) => Some(renderer),
            Err(WgpuMediaError::NoAdapter) => {
                eprintln!("skipping GPU tile_overlay test: no suitable GPU adapter found");
                None
            }
            Err(err) => panic!("unexpected headless wgpu init error: {err}"),
        }
    }

    #[test]
    fn tile_overlay_validate_patch_rejects_invalid_inputs() {
        let bytes_64x64 = vec![0u8; 64 * 64 * 4];
        let patch = StaticTilePatch {
            x: 0,
            y: 0,
            width: 64,
            height: 64,
            rgba: &bytes_64x64,
        };
        assert!(validate_patch(patch, 0, 0).is_err());
        assert!(validate_patch(patch, 64, 0).is_err());

        assert!(
            validate_patch(
                StaticTilePatch {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 64,
                    rgba: &[],
                },
                640,
                360
            )
            .is_err()
        );
        assert!(
            validate_patch(
                StaticTilePatch {
                    x: 0,
                    y: 0,
                    width: 64,
                    height: 0,
                    rgba: &[],
                },
                640,
                360
            )
            .is_err()
        );
        assert!(
            validate_patch(
                StaticTilePatch {
                    x: 600,
                    y: 0,
                    width: 64,
                    height: 64,
                    rgba: &bytes_64x64,
                },
                640,
                360
            )
            .is_err()
        );
        assert!(
            validate_patch(
                StaticTilePatch {
                    x: u32::MAX,
                    y: 0,
                    width: 64,
                    height: 64,
                    rgba: &bytes_64x64,
                },
                640,
                360
            )
            .is_err()
        );
        assert!(
            validate_patch(
                StaticTilePatch {
                    x: 0,
                    y: 0,
                    width: 64,
                    height: 64,
                    rgba: &bytes_64x64[..bytes_64x64.len() - 4],
                },
                640,
                360
            )
            .is_err()
        );
        assert!(
            validate_patch(
                StaticTilePatch {
                    x: 0,
                    y: 0,
                    width: 64,
                    height: 64,
                    rgba: &vec![0u8; 64 * 64 * 4 + 4],
                },
                640,
                360
            )
            .is_err()
        );
    }

    #[test]
    fn tile_overlay_rect_list_deduplicates_subsumes_and_evicts_strict_fifo() {
        let mut list = TileRectList::default();
        let a = TileRect {
            x: 64,
            y: 64,
            width: 64,
            height: 64,
        };
        assert_eq!(list.insert(a), (RectUpdate::WriteSlot(0), false));
        // Exact duplicate is a no-op.
        assert_eq!(list.insert(a), (RectUpdate::Unchanged, false));
        // Contained sub-rect is a no-op.
        let sub = TileRect {
            x: 80,
            y: 80,
            width: 16,
            height: 16,
        };
        assert_eq!(list.insert(sub), (RectUpdate::Unchanged, false));
        assert_eq!(list.len(), 1);

        // Superseding rect replaces the covered slot(s) cleanly without eviction.
        let b = TileRect {
            x: 128,
            y: 64,
            width: 64,
            height: 64,
        };
        assert_eq!(list.insert(b), (RectUpdate::WriteSlot(1), false));
        let sup = TileRect {
            x: 64,
            y: 64,
            width: 128,
            height: 64,
        };
        assert_eq!(list.insert(sup), (RectUpdate::WriteSlot(0), false));
        assert_eq!(list.len(), 1);
        assert_eq!(list.rects[0], sup);

        // Subsuming an older entry while leaving newer entries must preserve FIFO order
        // (never scrambling order via swap_remove).
        list.clear();
        let r0 = TileRect {
            x: 0,
            y: 0,
            width: 4,
            height: 4,
        };
        let r1 = TileRect {
            x: 16,
            y: 0,
            width: 4,
            height: 4,
        };
        let r2 = TileRect {
            x: 32,
            y: 0,
            width: 4,
            height: 4,
        };
        let r3 = TileRect {
            x: 48,
            y: 0,
            width: 4,
            height: 4,
        };
        let r0_big = TileRect {
            x: 0,
            y: 0,
            width: 8,
            height: 8,
        };
        assert_eq!(list.insert(r0), (RectUpdate::WriteSlot(0), false));
        assert_eq!(list.insert(r1), (RectUpdate::WriteSlot(1), false));
        assert_eq!(list.insert(r2), (RectUpdate::WriteSlot(2), false));
        assert_eq!(list.insert(r3), (RectUpdate::WriteSlot(3), false));
        assert_eq!(list.insert(r0_big), (RectUpdate::RewriteAll, false));
        assert_eq!(list.rects, vec![r1, r2, r3, r0_big]);

        // Fill to capacity and verify eviction removes index 0 (oldest) and appends newest.
        list.clear();
        for idx in 0..MAX_STATIC_TILE_RECTS {
            let r = TileRect {
                x: (idx as u32) * 2,
                y: 0,
                width: 2,
                height: 2,
            };
            assert_eq!(list.insert(r), (RectUpdate::WriteSlot(idx), false));
        }
        assert_eq!(list.len(), MAX_STATIC_TILE_RECTS);
        let overflow1 = TileRect {
            x: 0,
            y: 16,
            width: 2,
            height: 2,
        };
        let overflow2 = TileRect {
            x: 2,
            y: 16,
            width: 2,
            height: 2,
        };
        assert_eq!(list.insert(overflow1), (RectUpdate::RewriteAll, true));
        assert_eq!(list.len(), MAX_STATIC_TILE_RECTS);
        assert_eq!(list.rects[0].x, 2);
        assert_eq!(list.rects[MAX_STATIC_TILE_RECTS - 1], overflow1);
        assert_eq!(list.insert(overflow2), (RectUpdate::RewriteAll, true));
        assert_eq!(list.rects[0].x, 4);
        assert_eq!(list.rects[MAX_STATIC_TILE_RECTS - 1], overflow2);
    }

    #[test]
    fn tile_overlay_gpu_readback_is_bit_exact_and_motion_invalidates() {
        let Some(mut renderer) = init_renderer(false) else {
            return;
        };

        let (width, height) = (640u32, 360u32);
        let dummy = [0u8; 4];
        // Error paths before any frame is bound.
        assert!(
            renderer
                .apply_static_tile_patch(StaticTilePatch {
                    x: 0,
                    y: 0,
                    width: 1,
                    height: 1,
                    rgba: &dummy,
                })
                .is_err()
        );
        assert!(renderer.render_static_tile_overlay().is_err());
        assert!(!renderer.has_static_tile_overlay());

        let ref_rgba_0 = render_code_scroll_rgba(width, height, 0);
        let frame_0 = make_nv12_frame(0, &ref_rgba_0, width, height);
        renderer
            .render_frame(&frame_0)
            .expect("render baseline NV12 frame");
        assert!(!renderer.has_static_tile_overlay());
        let baseline = renderer.readback_rgba().expect("readback baseline NV12");

        // Error paths after frame is bound.
        let tile_64_bytes = vec![0u8; 64 * 64 * 4];
        assert!(
            renderer
                .apply_static_tile_patch(StaticTilePatch {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 64,
                    rgba: &[],
                })
                .is_err()
        );
        assert!(
            renderer
                .apply_static_tile_patch(StaticTilePatch {
                    x: width - 32,
                    y: 0,
                    width: 64,
                    height: 64,
                    rgba: &tile_64_bytes,
                })
                .is_err()
        );
        assert!(
            renderer
                .apply_static_tile_patch(StaticTilePatch {
                    x: 0,
                    y: 0,
                    width: 64,
                    height: 64,
                    rgba: &tile_64_bytes[..64],
                })
                .is_err()
        );

        // Score all 64x64 grid tiles (plus bottom partial edge height=40) against original RGBA8.
        let mut candidates = Vec::new();
        let mut ty = 0u32;
        while ty < height {
            let th = (height - ty).min(64);
            let mut tx = 0u32;
            while tx < width {
                let tw = (width - tx).min(64);
                let rect = TileRect {
                    x: tx,
                    y: ty,
                    width: tw,
                    height: th,
                };
                let (mae, max_err, psnr) = rect_metrics(&ref_rgba_0, &baseline, width, rect);
                candidates.push((mae, max_err, psnr, rect));
                tx += 64;
            }
            ty += 64;
        }
        candidates.sort_by(|a, b| b.0.total_cmp(&a.0));
        assert!(
            candidates.len() >= 4,
            "expected multiple tiles in {width}x{height}"
        );

        let full_64_tiles: Vec<_> = candidates
            .iter()
            .filter(|c| c.3.width == 64 && c.3.height == 64)
            .copied()
            .collect();
        let refined_rects = [
            full_64_tiles[0].3,
            full_64_tiles[1].3,
            // Also include an odd/partial bottom-edge tile to exercise non-multiple-of-64 uploads.
            TileRect {
                x: width - 64,
                y: height - 40,
                width: 64,
                height: 40,
            },
        ];
        let unrefined_rect = full_64_tiles[2].3;

        let worst_mae_before = full_64_tiles[0].0;
        let worst_max_before = full_64_tiles[0].1;
        let worst_psnr_before = full_64_tiles[0].2;
        let (full_mae_before, full_max_before, full_psnr_before) = rect_metrics(
            &ref_rgba_0,
            &baseline,
            width,
            TileRect {
                x: 0,
                y: 0,
                width,
                height,
            },
        );
        println!(
            "tile_overlay RGBA8 baseline ({} {}): full MAE={full_mae_before:.3} max={full_max_before} PSNR={full_psnr_before:.2} dB; worst_tile={:?} MAE={worst_mae_before:.3} max={worst_max_before} PSNR={worst_psnr_before:.2} dB",
            renderer.backend_name(),
            renderer.adapter_name(),
            full_64_tiles[0].3,
        );
        assert!(
            worst_mae_before > 5.0,
            "expected 4:2:0 coloured-text tile MAE > 5.0, got {worst_mae_before:.3}"
        );

        for rect in refined_rects {
            let patch_rgba =
                extract_tile_rgba(&ref_rgba_0, width, rect.x, rect.y, rect.width, rect.height);
            renderer
                .apply_static_tile_patch(StaticTilePatch {
                    x: rect.x,
                    y: rect.y,
                    width: rect.width,
                    height: rect.height,
                    rgba: &patch_rgba,
                })
                .expect("apply static tile patch");
        }
        assert!(renderer.has_static_tile_overlay());

        let timing = renderer
            .render_static_tile_overlay()
            .expect("render single-pass static tile overlay");
        let after = renderer.readback_rgba().expect("readback refined frame");

        for rect in refined_rects {
            let (mae, max_err, psnr) = rect_metrics(&ref_rgba_0, &after, width, rect);
            let max_rgba_diff = rect_max_byte_diff(&ref_rgba_0, &after, width, rect);
            println!(
                "tile_overlay refined tile {rect:?}: MAE={mae:.3} max_rgb={max_err} max_rgba={max_rgba_diff} PSNR={psnr:.2} dB (gpu_done_us={})",
                timing.gpu_done_us
            );
            assert_eq!(max_rgba_diff, 0, "refined tile {rect:?} must be bit-exact");
            assert_eq!(mae, 0.0);
            assert!(psnr.is_infinite());
        }

        // Unrefined text tile must remain identical to the baseline NV12 GPU output.
        let unrefined_diff = rect_max_byte_diff(&baseline, &after, width, unrefined_rect);
        let (unrefined_mae, _, _) = rect_metrics(&ref_rgba_0, &after, width, unrefined_rect);
        println!(
            "tile_overlay unrefined tile {unrefined_rect:?}: vs_nv12_max={unrefined_diff} vs_rgba_MAE={unrefined_mae:.3}"
        );
        assert_eq!(
            unrefined_diff, 0,
            "unrefined tile must preserve underlying NV12 output verbatim"
        );
        assert!(
            unrefined_mae > 1.0,
            "unrefined text tile should still show 4:2:0 error vs original RGBA8"
        );

        // Motion frame MUST automatically clear static tile overlay and produce zero ghosting.
        let ref_rgba_1 = render_code_scroll_rgba(width, height, 1);
        let frame_1 = make_nv12_frame(1, &ref_rgba_1, width, height);
        renderer
            .render_frame(&frame_1)
            .expect("render new motion NV12 frame");
        assert!(
            !renderer.has_static_tile_overlay(),
            "motion frame must automatically invalidate static tile overlay"
        );
        let motion_readback = renderer.readback_rgba().expect("readback motion frame");

        // Compare against a clean renderer that never saw static tiles.
        let mut clean = init_renderer(false).expect("init clean comparison renderer");
        clean
            .render_frame(&frame_1)
            .expect("render clean motion NV12 frame");
        let clean_readback = clean.readback_rgba().expect("readback clean motion frame");
        let ghost_max = rect_max_byte_diff(
            &clean_readback,
            &motion_readback,
            width,
            TileRect {
                x: 0,
                y: 0,
                width,
                height,
            },
        );
        println!("tile_overlay motion invalidation max_rgba_diff={ghost_max}");
        assert_eq!(ghost_max, 0, "motion frame must have zero tile ghosting");

        // Direct `upload_nv12` must also invalidate active static tile overlay.
        let patch_0 = extract_tile_rgba(&ref_rgba_1, width, 0, 0, 64, 64);
        renderer
            .apply_static_tile_patch(StaticTilePatch {
                x: 0,
                y: 0,
                width: 64,
                height: 64,
                rgba: &patch_0,
            })
            .expect("re-apply tile patch");
        assert!(renderer.has_static_tile_overlay());

        let nv12_2 = rgba_to_nv12_bt709_full(&ref_rgba_0, width, height);
        renderer
            .core
            .with_gpu_on(
                plugged_in_media::bounded_native::native_teardown_registry(),
                plugged_in_media::bounded_native::TEARDOWN_BUDGET,
                |gpu, _health, _last_err| {
                    gpu.nv12
                        .upload_nv12(&gpu.device, &gpu.queue, nv12_2.planes());
                    Ok(())
                },
                |gpu| gpu.nv12.mark_retired(),
                crate::retire_gpu_state,
            )
            .expect("direct upload_nv12");
        assert!(
            !renderer.has_static_tile_overlay(),
            "upload_nv12 must automatically invalidate static tile overlay"
        );
    }

    #[test]
    fn tile_overlay_bgra8_target_swizzles_exact_bytes() {
        let Some(mut renderer) = init_renderer(true) else {
            return;
        };
        assert_eq!(renderer.target_format(), wgpu::TextureFormat::Bgra8Unorm);

        let (width, height) = (640u32, 360u32);
        let ref_rgba = render_code_scroll_rgba(width, height, 0);
        let frame = make_nv12_frame(0, &ref_rgba, width, height);
        renderer
            .render_frame(&frame)
            .expect("render NV12 into BGRA8 target");

        let rect = TileRect {
            x: 64,
            y: 64,
            width: 64,
            height: 64,
        };
        let patch_rgba =
            extract_tile_rgba(&ref_rgba, width, rect.x, rect.y, rect.width, rect.height);
        renderer
            .apply_static_tile_patch(StaticTilePatch {
                x: rect.x,
                y: rect.y,
                width: rect.width,
                height: rect.height,
                rgba: &patch_rgba,
            })
            .expect("apply RGBA8 static tile patch on BGRA8 target");
        renderer
            .render_static_tile_overlay()
            .expect("render static tile overlay on BGRA8 target");

        let got_bgra = renderer.readback_bytes().expect("readback BGRA8");
        let max_diff = rect_bgra_max_byte_diff(&ref_rgba, &got_bgra, width, rect);
        println!(
            "tile_overlay BGRA8 ({} {}): refined tile {rect:?} max_bgra_diff={max_diff}",
            renderer.backend_name(),
            renderer.adapter_name(),
        );
        assert_eq!(
            max_diff, 0,
            "BGRA8 target must swizzle Rgba8Unorm tile bytes losslessly"
        );
    }

    #[test]
    fn tile_overlay_eviction_and_clear_restore_underlying_nv12_base_pixels() {
        let Some(mut renderer) = init_renderer(false) else {
            return;
        };

        // 256x128 holds 128x64 = 8192 disjoint 2x2 tiles, plenty to overflow MAX_STATIC_TILE_RECTS.
        let (width, height) = (256u32, 128u32);
        let mut base_with_alpha = vec![0u8; (width * height * 4) as usize];
        for px in base_with_alpha.as_chunks_mut::<4>().0 {
            px[0] = 32;
            px[1] = 64;
            px[2] = 96;
            px[3] = 255;
        }
        let frame = make_nv12_frame(7, &base_with_alpha, width, height);
        renderer
            .render_frame(&frame)
            .expect("render NV12 base frame");
        let baseline = renderer.readback_rgba().expect("readback baseline");

        let red = [255u8, 0, 0, 255].repeat(4);
        let green = [0u8, 255, 0, 255].repeat(4);
        let blue = [0u8, 0, 255, 255].repeat(4);

        let tile_rect = |idx: usize| {
            let cols = (width / 2) as usize;
            let tx = (idx % cols) as u32 * 2;
            let ty = (idx / cols) as u32 * 2;
            TileRect {
                x: tx,
                y: ty,
                width: 2,
                height: 2,
            }
        };

        // Fill all MAX_STATIC_TILE_RECTS slots: slot 0 red, slots 1..MAX_STATIC_TILE_RECTS green.
        let first_rect = tile_rect(0);
        let second_rect = tile_rect(1);
        renderer
            .apply_static_tile_patch(StaticTilePatch {
                x: first_rect.x,
                y: first_rect.y,
                width: 2,
                height: 2,
                rgba: &red,
            })
            .expect("apply tile 0");
        for idx in 1..MAX_STATIC_TILE_RECTS {
            let r = tile_rect(idx);
            renderer
                .apply_static_tile_patch(StaticTilePatch {
                    x: r.x,
                    y: r.y,
                    width: 2,
                    height: 2,
                    rgba: &green,
                })
                .expect("apply tile");
        }
        renderer
            .render_static_tile_overlay()
            .expect("render full MAX_STATIC_TILE_RECTS tile overlay");
        let before_evict = renderer.readback_rgba().expect("readback before eviction");
        let expected_red_full = {
            let mut buf = baseline.clone();
            for row in first_rect.y..(first_rect.y + 2) {
                for col in first_rect.x..(first_rect.x + 2) {
                    let off = ((row * width + col) * 4) as usize;
                    buf[off..off + 4].copy_from_slice(&[255, 0, 0, 255]);
                }
            }
            buf
        };
        assert_eq!(
            rect_max_byte_diff(&expected_red_full, &before_evict, width, first_rect),
            0,
            "tile 0 must be painted red before eviction"
        );

        // Insert overflow tile (blue) -> evicts tile 0 (oldest) and triggers base redraw.
        let overflow_rect = tile_rect(MAX_STATIC_TILE_RECTS);
        renderer
            .apply_static_tile_patch(StaticTilePatch {
                x: overflow_rect.x,
                y: overflow_rect.y,
                width: 2,
                height: 2,
                rgba: &blue,
            })
            .expect("apply overflow tile");
        renderer
            .render_static_tile_overlay()
            .expect("re-render base + remaining tiles after eviction");
        let after_evict = renderer.readback_rgba().expect("readback after eviction");

        assert_eq!(
            rect_max_byte_diff(&baseline, &after_evict, width, first_rect),
            0,
            "evicted tile 0 region must revert cleanly to underlying NV12 base pixels"
        );
        let expected_green_second = {
            let mut buf = baseline.clone();
            for row in second_rect.y..(second_rect.y + 2) {
                for col in second_rect.x..(second_rect.x + 2) {
                    let off = ((row * width + col) * 4) as usize;
                    buf[off..off + 4].copy_from_slice(&[0, 255, 0, 255]);
                }
            }
            buf
        };
        assert_eq!(
            rect_max_byte_diff(&expected_green_second, &after_evict, width, second_rect),
            0,
            "tile 1 (not evicted) must remain exact green"
        );
        let expected_blue_overflow = {
            let mut buf = baseline.clone();
            for row in overflow_rect.y..(overflow_rect.y + 2) {
                for col in overflow_rect.x..(overflow_rect.x + 2) {
                    let off = ((row * width + col) * 4) as usize;
                    buf[off..off + 4].copy_from_slice(&[0, 0, 255, 255]);
                }
            }
            buf
        };
        assert_eq!(
            rect_max_byte_diff(&expected_blue_overflow, &after_evict, width, overflow_rect),
            0,
            "overflow tile must render exact blue"
        );

        // Clearing the overlay must also redraw the clean NV12 base with zero stale pixels.
        renderer.clear_static_tile_overlay();
        assert!(!renderer.has_static_tile_overlay());
        renderer
            .render_static_tile_overlay()
            .expect("re-render base after clearing overlay");
        let after_clear = renderer.readback_rgba().expect("readback after clear");
        let full_diff = rect_max_byte_diff(
            &baseline,
            &after_clear,
            width,
            TileRect {
                x: 0,
                y: 0,
                width,
                height,
            },
        );
        assert_eq!(
            full_diff, 0,
            "clear_static_tile_overlay must restore full underlying NV12 base"
        );
    }

    #[test]
    fn tile_overlay_rejects_delayed_patch_for_older_frame_or_wrong_stream_gen() {
        let Some(mut renderer) = init_renderer(false) else {
            return;
        };

        let (width, height) = (320u32, 240u32);
        let ref_rgba_2 = render_code_scroll_rgba(width, height, 2);
        let frame_2 = make_nv12_frame(2, &ref_rgba_2, width, height);
        let patch_bytes = [255u8, 0, 0, 255].repeat(8 * 8);
        let patch = StaticTilePatch {
            x: 8,
            y: 8,
            width: 8,
            height: 8,
            rgba: &patch_bytes,
        };

        // Fenced patch before any frame identity is bound must fail closed.
        assert!(
            renderer
                .apply_static_tile_patch_fenced(1, 0, patch)
                .is_err()
        );

        renderer.render_frame(&frame_2).expect("render frame 2");
        let baseline_2 = renderer.readback_rgba().expect("readback frame 2");

        // Delayed tile for frame 1 must be rejected after frame 2 is bound.
        assert!(
            renderer
                .apply_static_tile_patch_fenced(1, 0, patch)
                .is_err(),
            "delayed tile for frame 1 must be rejected after frame 2 is bound"
        );
        assert!(!renderer.has_static_tile_overlay());

        // Advance stream generation and verify wrong stream_gen is rejected.
        renderer
            .set_active_frame_identity(2, 5)
            .expect("set active frame identity");
        assert!(
            renderer
                .apply_static_tile_patch_fenced(2, 4, patch)
                .is_err(),
            "tile with stale stream_gen must be rejected"
        );
        assert!(
            renderer
                .apply_static_tile_patch_fenced(2, 6, patch)
                .is_err(),
            "tile with mismatched future stream_gen must be rejected"
        );
        assert!(!renderer.has_static_tile_overlay());

        // Rendering overlay must preserve frame 2 untouched.
        renderer
            .render_static_tile_overlay()
            .expect("render noop overlay");
        let after_reject = renderer.readback_rgba().expect("readback after reject");
        assert_eq!(
            rect_max_byte_diff(
                &baseline_2,
                &after_reject,
                width,
                TileRect {
                    x: 0,
                    y: 0,
                    width,
                    height,
                },
            ),
            0,
            "rejected patches must leave frame 2 untouched"
        );

        // Matching (frame_id=2, stream_gen=5) patch succeeds and renders exact red.
        renderer
            .apply_static_tile_patch_fenced(2, 5, patch)
            .expect("matching frame_id and stream_gen must succeed");
        assert!(renderer.has_static_tile_overlay());
        renderer
            .render_static_tile_overlay()
            .expect("render matching tile patch");
        let after_accept = renderer.readback_rgba().expect("readback after accept");
        let expected = {
            let mut buf = baseline_2;
            for row in 8..16 {
                for col in 8..16 {
                    let off = ((row * width + col) * 4) as usize;
                    buf[off..off + 4].copy_from_slice(&[255, 0, 0, 255]);
                }
            }
            buf
        };
        assert_eq!(
            rect_max_byte_diff(
                &expected,
                &after_accept,
                width,
                TileRect {
                    x: 8,
                    y: 8,
                    width: 8,
                    height: 8,
                },
            ),
            0
        );
    }

    #[test]
    fn r43_m10_4k_2040_tiles_retain_full_frame_without_eviction() {
        const FRAME_W: u32 = 3840;
        const FRAME_H: u32 = 2160;
        const TILE_SIZE: u32 = 64;
        const EXPECTED_TILES: usize = 2040;

        assert_eq!(MAX_STATIC_TILE_RECTS, 4096);

        let mut list = TileRectList::default();
        let mut idx = 0usize;
        let mut ty = 0u32;
        while ty < FRAME_H {
            let th = (FRAME_H - ty).min(TILE_SIZE);
            let mut tx = 0u32;
            while tx < FRAME_W {
                let tw = (FRAME_W - tx).min(TILE_SIZE);
                let rect = TileRect {
                    x: tx,
                    y: ty,
                    width: tw,
                    height: th,
                };
                let (update, evicted) = list.insert(rect);
                assert_eq!(update, RectUpdate::WriteSlot(idx));
                assert!(!evicted, "4K tile {idx} must not trigger eviction");
                idx += 1;
                tx += TILE_SIZE;
            }
            ty += TILE_SIZE;
        }

        assert_eq!(idx, EXPECTED_TILES);
        assert_eq!(list.len(), EXPECTED_TILES);
        let covered_area: u64 = list
            .rects
            .iter()
            .map(|r| u64::from(r.width) * u64::from(r.height))
            .sum();
        assert_eq!(covered_area, u64::from(FRAME_W) * u64::from(FRAME_H));
        assert_eq!(covered_area, 8_294_400);
    }
}
