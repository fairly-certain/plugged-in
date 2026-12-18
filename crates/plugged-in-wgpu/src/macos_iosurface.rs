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

/// Import a planar biplanar `IOSurfaceRef` (`Nv12` 8-bit 4:2:0 or `P422_10` 10-bit 4:2:2 `'xf22'`)
/// as two zero-copy `wgpu::Texture`s `(y_tex, uv_tex)`.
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
        PixelFormat::P422_10 => (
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

        let y_desc = MTLTextureDescriptor::texture2DDescriptorWithPixelFormat_width_height_mipmapped(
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
