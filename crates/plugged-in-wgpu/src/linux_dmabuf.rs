//! Zero-copy Linux `DMA-BUF` (`VA-API` NV12 / P010) → Vulkan `VkImage`
//! (`VK_FORMAT_G8_B8R8_2PLANE_420_UNORM` / `VK_FORMAT_G10X6_B10X6R10X6_2PLANE_420_UNORM_3PACK16`
//! with `VK_EXT_image_drm_format_modifier`) → `wgpu::Texture` (`TextureFormat::NV12` /
//! `TextureFormat::P010`) import with pinned `(st_dev, st_ino)` surface-pool caching.
//!
//! Eliminates `hwdownload`, 1 MB pipe readback, and 3.11 MB/frame CPU→GPU `write_texture` uploads.

use std::os::fd::IntoRawFd;

use ash::vk;
use plugged_in_media::linux::LinuxDmabufFrame;
use plugged_in_media::linux::gst_ffi::{DRM_FORMAT_NV12, DRM_FORMAT_P010};

const MAX_CACHED_SURFACES: usize = 16;

#[derive(Clone, Copy)]
struct DmabufFormatSpec {
    label: &'static str,
    wgpu_feature: wgpu::Features,
    wgpu_format: wgpu::TextureFormat,
    wgpu_y_format: wgpu::TextureFormat,
    wgpu_uv_format: wgpu::TextureFormat,
    vk_format: vk::Format,
    vk_view_formats: [vk::Format; 2],
}

fn dmabuf_format_spec(drm_fourcc: u32) -> Result<DmabufFormatSpec, String> {
    match drm_fourcc {
        DRM_FORMAT_NV12 => Ok(DmabufFormatSpec {
            label: "NV12",
            wgpu_feature: wgpu::Features::TEXTURE_FORMAT_NV12,
            wgpu_format: wgpu::TextureFormat::NV12,
            wgpu_y_format: wgpu::TextureFormat::R8Unorm,
            wgpu_uv_format: wgpu::TextureFormat::Rg8Unorm,
            vk_format: vk::Format::G8_B8R8_2PLANE_420_UNORM,
            vk_view_formats: [vk::Format::R8_UNORM, vk::Format::R8G8_UNORM],
        }),
        DRM_FORMAT_P010 => Ok(DmabufFormatSpec {
            label: "P010",
            wgpu_feature: wgpu::Features::TEXTURE_FORMAT_P010,
            wgpu_format: wgpu::TextureFormat::P010,
            wgpu_y_format: wgpu::TextureFormat::R16Unorm,
            wgpu_uv_format: wgpu::TextureFormat::Rg16Unorm,
            vk_format: vk::Format::G10X6_B10X6R10X6_2PLANE_420_UNORM_3PACK16,
            vk_view_formats: [vk::Format::R16_UNORM, vk::Format::R16G16_UNORM],
        }),
        other => Err(format!(
            "unsupported DMA-BUF fourcc {other:#x}; expected NV12 or P010"
        )),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DmabufCacheKey {
    drm_fourcc: u32,
    dev0: u64,
    ino0: u64,
    dev1: u64,
    ino1: u64,
    width: u32,
    height: u32,
    drm_modifier: u64,
    offset0: u64,
    stride0: u64,
    offset1: u64,
    stride1: u64,
}

impl DmabufCacheKey {
    fn from_frame(f: &LinuxDmabufFrame) -> Self {
        Self {
            drm_fourcc: f.drm_fourcc,
            dev0: f.planes[0].dev,
            ino0: f.planes[0].ino,
            dev1: f.planes[1].dev,
            ino1: f.planes[1].ino,
            width: f.width,
            height: f.height,
            drm_modifier: f.drm_modifier,
            offset0: f.planes[0].offset,
            stride0: f.planes[0].stride,
            offset1: f.planes[1].offset,
            stride1: f.planes[1].stride,
        }
    }
}

struct CachedEntry {
    key: DmabufCacheKey,
    _texture: wgpu::Texture,
    bind_group: wgpu::BindGroup,
}

/// Bounded LRU cache of Vulkan-imported VA-API `DMA-BUF` `wgpu::Texture`s + `BindGroup`s.
///
/// VA-API reuses a small fixed pool (~6–12) of `DMA-BUF` surfaces across a stream; caching by
/// kernel `(st_dev, st_ino)` + exact layout drops steady-state per-frame GPU import cost to ~0 µs.
#[derive(Default)]
pub struct DmabufImportCache {
    entries: Vec<CachedEntry>,
}

impl DmabufImportCache {
    pub fn get_or_import(
        &mut self,
        device: &wgpu::Device,
        dmabuf: &LinuxDmabufFrame,
        make_bind_group: impl FnOnce(&wgpu::TextureView, &wgpu::TextureView) -> wgpu::BindGroup,
    ) -> Result<(&wgpu::BindGroup, bool), String> {
        // Strictly validate NV12/P010 format, 2 planes, positive strides, and single-BO identity
        // BEFORE cache lookup so mismatched multi-BO surfaces can never alias a cached bind group.
        let spec = dmabuf_format_spec(dmabuf.drm_fourcc)?;
        if dmabuf.num_planes != 2 || dmabuf.planes[0].stride == 0 || dmabuf.planes[1].stride == 0 {
            return Err(format!(
                "invalid {} DMA-BUF layout (planes={}, strides=[{}, {}])",
                spec.label, dmabuf.num_planes, dmabuf.planes[0].stride, dmabuf.planes[1].stride
            ));
        }
        if !dmabuf.is_single_bo() {
            return Err(format!(
                "disjoint multi-BO {} DMA-BUF not supported",
                spec.label
            ));
        }

        let key = DmabufCacheKey::from_frame(dmabuf);
        if key.ino0 != 0
            && let Some(pos) = self.entries.iter().position(|e| e.key == key)
        {
            let entry = self.entries.remove(pos);
            self.entries.push(entry);
            return Ok((&self.entries.last().expect("just pushed").bind_group, true));
        }

        let texture = import_biplanar_dmabuf_texture(device, dmabuf, spec)?;
        let y_view = texture.create_view(&wgpu::TextureViewDescriptor {
            label: Some("plugged-in-dmabuf-y"),
            format: Some(spec.wgpu_y_format),
            aspect: wgpu::TextureAspect::Plane0,
            ..Default::default()
        });
        let uv_view = texture.create_view(&wgpu::TextureViewDescriptor {
            label: Some("plugged-in-dmabuf-uv"),
            format: Some(spec.wgpu_uv_format),
            aspect: wgpu::TextureAspect::Plane1,
            ..Default::default()
        });
        let bind_group = make_bind_group(&y_view, &uv_view);

        if self.entries.len() >= MAX_CACHED_SURFACES {
            self.entries.remove(0);
        }
        self.entries.push(CachedEntry {
            key,
            _texture: texture,
            bind_group,
        });
        Ok((&self.entries.last().expect("just pushed").bind_group, false))
    }
}

fn find_memory_type_index(
    mem_props: &vk::PhysicalDeviceMemoryProperties,
    type_bits_req: u32,
) -> Option<u32> {
    (0..mem_props.memory_type_count).find(|&i| (type_bits_req & (1u32 << i)) != 0)
}

/// Import a single-BO multi-plane NV12 or P010 `DMA-BUF` (including tiled AMD GFX11/RDNA 3
/// modifiers like `0x0200000010401b04`) as a native `wgpu::Texture`.
fn import_biplanar_dmabuf_texture(
    device: &wgpu::Device,
    dmabuf: &LinuxDmabufFrame,
    spec: DmabufFormatSpec,
) -> Result<wgpu::Texture, String> {
    if !device
        .features()
        .contains(wgpu::Features::VULKAN_EXTERNAL_MEMORY_DMA_BUF)
    {
        return Err("wgpu device missing VULKAN_EXTERNAL_MEMORY_DMA_BUF feature".into());
    }
    if !device.features().contains(spec.wgpu_feature) {
        return Err(format!(
            "wgpu device missing {:?} feature",
            spec.wgpu_feature
        ));
    }
    if dmabuf.num_planes != 2 {
        return Err(format!(
            "expected 2 {} planes, got {}",
            spec.label, dmabuf.num_planes
        ));
    }
    if !dmabuf.is_single_bo() {
        return Err(format!(
            "disjoint multi-BO {} DMA-BUF not yet supported",
            spec.label
        ));
    }

    let dup_fd = dmabuf
        .dup_plane_fd(0)
        .ok_or_else(|| "failed to dup DMA-BUF plane 0 fd".to_string())?;

    let wgpu_desc = wgpu::TextureDescriptor {
        label: Some("plugged-in-dmabuf-biplanar"),
        size: wgpu::Extent3d {
            width: dmabuf.width,
            height: dmabuf.height,
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: spec.wgpu_format,
        usage: wgpu::TextureUsages::TEXTURE_BINDING,
        view_formats: &[],
    };

    let hal_desc = wgpu::hal::TextureDescriptor {
        label: Some("plugged-in-dmabuf-biplanar"),
        size: wgpu_desc.size,
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu_desc.dimension,
        format: wgpu_desc.format,
        usage: wgpu::wgt::TextureUses::RESOURCE,
        memory_flags: wgpu::hal::MemoryFlags::empty(),
        view_formats: vec![spec.wgpu_y_format, spec.wgpu_uv_format],
    };

    // SAFETY: Borrows the active `wgpu::hal::api::Vulkan` device to create and bind a
    // multi-plane image backed by `dup_fd`, then transfers full ownership
    // of both `vk_image` and `vk_memory` to `wgpu-hal` via `TextureMemory::Dedicated`.
    let hal_tex = unsafe {
        let hal_dev = device
            .as_hal::<wgpu::hal::api::Vulkan>()
            .ok_or_else(|| "wgpu device is not running on Vulkan backend".to_string())?;
        let raw_dev = hal_dev.raw_device();
        let raw_instance = hal_dev.shared_instance().raw_instance();
        let phys = hal_dev.raw_physical_device();

        // 1. Verify modifier support & DRM memory plane count on this physical device.
        let mut mod_list_count = vk::DrmFormatModifierPropertiesListEXT::default();
        let mut fmt_props2 = vk::FormatProperties2::default().push_next(&mut mod_list_count);
        raw_instance.get_physical_device_format_properties2(phys, spec.vk_format, &mut fmt_props2);
        let count = mod_list_count.drm_format_modifier_count as usize;
        if count == 0 {
            return Err(format!(
                "Vulkan driver reports 0 DRM format modifiers for {}",
                spec.label
            ));
        }
        let mut mod_props = vec![vk::DrmFormatModifierPropertiesEXT::default(); count];
        let mut mod_list = vk::DrmFormatModifierPropertiesListEXT::default()
            .drm_format_modifier_properties(&mut mod_props);
        let mut fmt_props2 = vk::FormatProperties2::default().push_next(&mut mod_list);
        raw_instance.get_physical_device_format_properties2(phys, spec.vk_format, &mut fmt_props2);

        let matched = mod_props
            .iter()
            .find(|p| p.drm_format_modifier == dmabuf.drm_modifier)
            .ok_or_else(|| {
                format!(
                    "Vulkan driver does not support {} modifier {:#x}",
                    spec.label, dmabuf.drm_modifier
                )
            })?;
        if !matched
            .drm_format_modifier_tiling_features
            .contains(vk::FormatFeatureFlags::SAMPLED_IMAGE)
        {
            return Err(format!(
                "{} modifier {:#x} lacks SAMPLED_IMAGE feature",
                spec.label, dmabuf.drm_modifier
            ));
        }
        if matched.drm_format_modifier_plane_count != dmabuf.num_planes as u32 {
            return Err(format!(
                "{} modifier {:#x} expects {} DRM memory planes, got {}",
                spec.label,
                dmabuf.drm_modifier,
                matched.drm_format_modifier_plane_count,
                dmabuf.num_planes
            ));
        }

        // 2. Create `VkImage` with explicit DRM modifier plane layouts + mandatory format list.
        let plane_layouts = [
            vk::SubresourceLayout {
                offset: dmabuf.planes[0].offset,
                size: 0,
                row_pitch: dmabuf.planes[0].stride,
                array_pitch: 0,
                depth_pitch: 0,
            },
            vk::SubresourceLayout {
                offset: dmabuf.planes[1].offset,
                size: 0,
                row_pitch: dmabuf.planes[1].stride,
                array_pitch: 0,
                depth_pitch: 0,
            },
        ];
        let view_formats = spec.vk_view_formats;

        let mut ext_mem_info = vk::ExternalMemoryImageCreateInfo::default()
            .handle_types(vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT);
        let mut drm_mod_info = vk::ImageDrmFormatModifierExplicitCreateInfoEXT::default()
            .drm_format_modifier(dmabuf.drm_modifier)
            .plane_layouts(&plane_layouts);
        let mut fmt_list_info =
            vk::ImageFormatListCreateInfo::default().view_formats(&view_formats);

        let img_info = vk::ImageCreateInfo::default()
            .flags(vk::ImageCreateFlags::MUTABLE_FORMAT | vk::ImageCreateFlags::EXTENDED_USAGE)
            .image_type(vk::ImageType::TYPE_2D)
            .format(spec.vk_format)
            .extent(vk::Extent3D {
                width: dmabuf.width,
                height: dmabuf.height,
                depth: 1,
            })
            .mip_levels(1)
            .array_layers(1)
            .samples(vk::SampleCountFlags::TYPE_1)
            .tiling(vk::ImageTiling::DRM_FORMAT_MODIFIER_EXT)
            .usage(vk::ImageUsageFlags::SAMPLED)
            .sharing_mode(vk::SharingMode::EXCLUSIVE)
            .initial_layout(vk::ImageLayout::UNDEFINED)
            .push_next(&mut ext_mem_info)
            .push_next(&mut drm_mod_info)
            .push_next(&mut fmt_list_info);

        let vk_image = raw_dev
            .create_image(&img_info, None)
            .map_err(|e| format!("vkCreateImage(NV12 DMABuf): {e:?}"))?;

        let mem_reqs = raw_dev.get_image_memory_requirements(vk_image);
        let ext_fd_fn = ash::khr::external_memory_fd::Device::new(raw_instance, raw_dev);

        let fd_raw = dup_fd.into_raw_fd();
        let mut fd_props = vk::MemoryFdPropertiesKHR::default();
        if let Err(e) = ext_fd_fn.get_memory_fd_properties(
            vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT,
            fd_raw,
            &mut fd_props,
        ) {
            libc::close(fd_raw);
            raw_dev.destroy_image(vk_image, None);
            return Err(format!("vkGetMemoryFdPropertiesKHR: {e:?}"));
        }

        let phys_mem_props = raw_instance.get_physical_device_memory_properties(phys);
        let Some(mem_type_idx) = find_memory_type_index(
            &phys_mem_props,
            mem_reqs.memory_type_bits & fd_props.memory_type_bits,
        ) else {
            libc::close(fd_raw);
            raw_dev.destroy_image(vk_image, None);
            return Err("no compatible Vulkan memory type for NV12 DMA-BUF".into());
        };

        let mut dedicated = vk::MemoryDedicatedAllocateInfo::default().image(vk_image);
        let mut import_fd = vk::ImportMemoryFdInfoKHR::default()
            .handle_type(vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT)
            .fd(fd_raw);
        let alloc_info = vk::MemoryAllocateInfo::default()
            .allocation_size(mem_reqs.size)
            .memory_type_index(mem_type_idx)
            .push_next(&mut import_fd)
            .push_next(&mut dedicated);

        // `vkAllocateMemory` takes ownership of `fd_raw` on success; on error we close it.
        let vk_mem = match raw_dev.allocate_memory(&alloc_info, None) {
            Ok(mem) => mem,
            Err(e) => {
                libc::close(fd_raw);
                raw_dev.destroy_image(vk_image, None);
                return Err(format!("vkAllocateMemory(NV12 DMABuf): {e:?}"));
            }
        };

        if let Err(e) = raw_dev.bind_image_memory(vk_image, vk_mem, 0) {
            raw_dev.free_memory(vk_mem, None);
            raw_dev.destroy_image(vk_image, None);
            return Err(format!("vkBindImageMemory(NV12 DMABuf): {e:?}"));
        }

        hal_dev.texture_from_raw(
            vk_image,
            &hal_desc,
            None,
            wgpu::hal::vulkan::TextureMemory::Dedicated(vk_mem),
        )
    };

    // SAFETY: `hal_tex` was created on `device`'s Vulkan HAL with matching `wgpu_desc`;
    // `UNINITIALIZED` lets `wgpu` emit the initial `UNDEFINED -> SHADER_READ_ONLY_OPTIMAL`
    // layout transition cleanly on first use (preserving pixels on non-DCC modifiers).
    let texture = unsafe {
        device.create_texture_from_hal::<wgpu::hal::api::Vulkan>(
            hal_tex,
            &wgpu_desc,
            wgpu::wgt::TextureUses::UNINITIALIZED,
        )
    };

    Ok(texture)
}
