//! Zero-copy macOS `IOSurface` → `MTLTexture` (Y=`R8Unorm`, UV=`RG8Unorm`) → `wgpu::Texture`
//! import via `wgpu::hal::api::Metal`.
//!
//! Eliminates `CVPixelBufferLockBaseAddress` and 3.1 MB/frame CPU→GPU `write_texture` copies.

use std::ffi::c_void;

use objc2_io_surface::IOSurfaceRef;
use objc2_metal::{
    MTLDevice, MTLPixelFormat, MTLTextureDescriptor, MTLTextureType, MTLTextureUsage,
};
use plugged_in_media::PixelFormat;

use crate::iosurface_cache::{IosurfaceCache, IosurfaceCacheKey};

/// Return the non-zero kernel `IOSurfaceID`, or `None` if `iosurface_ptr` is null or ID is `0`.
fn iosurface_id(iosurface_ptr: *mut c_void) -> Option<u32> {
    if iosurface_ptr.is_null() {
        return None;
    }
    // SAFETY: `iosurface_ptr` is non-null and supplied by a retained `MacPixelBuffer` for the
    // duration of `bind_frame`. `IOSurfaceRef::id` wraps `IOSurfaceGetID`, a read-only IOSurface
    // framework lookup that does not take ownership or retain the pointer.
    let id = unsafe { (&*iosurface_ptr.cast::<IOSurfaceRef>()).id() };
    (id != 0).then_some(id)
}

struct CachedIosurface {
    _y_tex: wgpu::Texture,
    _uv_tex: wgpu::Texture,
    bind_group: wgpu::BindGroup,
}

/// Bounded LRU cache of Metal-imported `IOSurface` textures and `wgpu::BindGroup`s.
///
/// VideoToolbox reuses a small fixed pool of `IOSurface`-backed `CVPixelBuffer`s per stream;
/// caching by `(IOSurfaceGetID, width, height, pixel_format)` avoids allocating and destroying
/// 2 `MTLTextureDescriptor`s, 2 `MTLTexture`s, 2 `wgpu::Texture`s, 2 views, and 1 `BindGroup`
/// on every steady-state frame.
#[derive(Default)]
pub struct IosurfaceImportCache {
    cache: IosurfaceCache<CachedIosurface>,
}

/// Result of looking up or importing an `IOSurface` into [`IosurfaceImportCache`].
pub enum IosurfaceImport<'a> {
    /// Returned from cache (`hit = true`) or newly imported and cached (`hit = false`).
    Cached(&'a wgpu::BindGroup, bool),
    /// `IOSurfaceGetID` returned `0` (or pointer was null); caller should fall back to uncached
    /// import.
    Uncacheable,
    /// Metal texture import failed.
    Failed,
}

impl IosurfaceImportCache {
    pub fn clear(&mut self) {
        self.cache.clear();
    }

    /// Look up or import `(y_tex, uv_tex, bind_group)` for `iosurface_ptr`.
    pub fn get_or_import(
        &mut self,
        device: &wgpu::Device,
        iosurface_ptr: *mut c_void,
        width: u32,
        height: u32,
        pixel_format: PixelFormat,
        make_bind_group: impl FnOnce(&wgpu::Texture, &wgpu::Texture) -> wgpu::BindGroup,
    ) -> IosurfaceImport<'_> {
        let Some(id) = iosurface_id(iosurface_ptr) else {
            return IosurfaceImport::Uncacheable;
        };
        let Some(key) = IosurfaceCacheKey::new(id, width, height, pixel_format) else {
            return IosurfaceImport::Failed;
        };
        let Some((entry, hit)) = self.cache.get_or_insert_with(key, || {
            let (y_tex, uv_tex) =
                import_iosurface_biplanar(device, iosurface_ptr, width, height, pixel_format)?;
            let bind_group = make_bind_group(&y_tex, &uv_tex);
            Some(CachedIosurface {
                _y_tex: y_tex,
                _uv_tex: uv_tex,
                bind_group,
            })
        }) else {
            return IosurfaceImport::Failed;
        };
        IosurfaceImport::Cached(&entry.bind_group, hit)
    }
}

/// Import a planar biplanar `IOSurfaceRef` (`Nv12` 8-bit 4:2:0, `P010` 10-bit 4:2:0 `'xf20'`/`'x420'`,
/// `P422_10` 10-bit 4:2:2 `'xf22'`, or `P444_8` 8-bit 4:4:4 `'444f'`) as two zero-copy
/// `wgpu::Texture`s `(y_tex, uv_tex)`.
///
/// The caller MUST keep the owning `MacPixelBuffer` / `IOSurface` retained for at least as long
/// as any submitted GPU command buffer references the returned textures.
pub fn import_iosurface_biplanar(
    device: &wgpu::Device,
    iosurface_ptr: *mut c_void,
    width: u32,
    height: u32,
    pixel_format: PixelFormat,
) -> Option<(wgpu::Texture, wgpu::Texture)> {
    if iosurface_ptr.is_null() || width == 0 || height == 0 {
        return None;
    }

    let uv_width = width / pixel_format.chroma_width_div();
    let uv_height = height / pixel_format.chroma_height_div();
    let (mtl_y_fmt, mtl_uv_fmt, wgpu_y_fmt, wgpu_uv_fmt) = match pixel_format {
        PixelFormat::Nv12 | PixelFormat::P444_8 => (
            MTLPixelFormat::R8Unorm,
            MTLPixelFormat::RG8Unorm,
            wgpu::TextureFormat::R8Unorm,
            wgpu::TextureFormat::Rg8Unorm,
        ),
        PixelFormat::P422_10 | PixelFormat::P010 => (
            MTLPixelFormat::R16Unorm,
            MTLPixelFormat::RG16Unorm,
            wgpu::TextureFormat::R16Unorm,
            wgpu::TextureFormat::Rg16Unorm,
        ),
    };

    // SAFETY: `device.as_hal` accesses the underlying Metal HAL device for this `wgpu::Device`.
    let (y_hal, uv_hal) = unsafe {
        let hal_dev = device.as_hal::<wgpu::hal::api::Metal>()?;
        let mtl_dev = hal_dev.raw_device();
        let iosurface_ref: &IOSurfaceRef = &*iosurface_ptr.cast::<IOSurfaceRef>();

        let y_desc =
            MTLTextureDescriptor::texture2DDescriptorWithPixelFormat_width_height_mipmapped(
                mtl_y_fmt,
                width as usize,
                height as usize,
                false,
            );
        y_desc.setUsage(MTLTextureUsage::ShaderRead);
        let y_mtl = mtl_dev.newTextureWithDescriptor_iosurface_plane(&y_desc, iosurface_ref, 0)?;

        let uv_desc =
            MTLTextureDescriptor::texture2DDescriptorWithPixelFormat_width_height_mipmapped(
                mtl_uv_fmt,
                uv_width as usize,
                uv_height as usize,
                false,
            );
        uv_desc.setUsage(MTLTextureUsage::ShaderRead);
        let uv_mtl =
            mtl_dev.newTextureWithDescriptor_iosurface_plane(&uv_desc, iosurface_ref, 1)?;

        let y_hal = wgpu::hal::metal::Device::texture_from_raw(
            y_mtl,
            wgpu_y_fmt,
            MTLTextureType::Type2D,
            1,
            1,
            wgpu::hal::CopyExtent {
                width,
                height,
                depth: 1,
            },
            None,
        );

        let uv_hal = wgpu::hal::metal::Device::texture_from_raw(
            uv_mtl,
            wgpu_uv_fmt,
            MTLTextureType::Type2D,
            1,
            1,
            wgpu::hal::CopyExtent {
                width: uv_width,
                height: uv_height,
                depth: 1,
            },
            None,
        );

        (y_hal, uv_hal)
    };

    let y_wgpu_desc = wgpu::TextureDescriptor {
        label: Some("plugged-in-iosurface-y"),
        size: wgpu::Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: wgpu_y_fmt,
        usage: wgpu::TextureUsages::TEXTURE_BINDING,
        view_formats: &[],
    };

    let uv_wgpu_desc = wgpu::TextureDescriptor {
        label: Some("plugged-in-iosurface-uv"),
        size: wgpu::Extent3d {
            width: uv_width,
            height: uv_height,
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: wgpu_uv_fmt,
        usage: wgpu::TextureUsages::TEXTURE_BINDING,
        view_formats: &[],
    };

    // SAFETY: `y_hal` and `uv_hal` were created from `device`'s Metal HAL device with matching
    // descriptors and `MTLTextureUsage::ShaderRead` (`TextureUses::RESOURCE`).
    let (y_tex, uv_tex) = unsafe {
        let y_tex = device.create_texture_from_hal::<wgpu::hal::api::Metal>(
            y_hal,
            &y_wgpu_desc,
            wgpu::wgt::TextureUses::RESOURCE,
        );
        let uv_tex = device.create_texture_from_hal::<wgpu::hal::api::Metal>(
            uv_hal,
            &uv_wgpu_desc,
            wgpu::wgt::TextureUses::RESOURCE,
        );
        (y_tex, uv_tex)
    };

    Some((y_tex, uv_tex))
}
