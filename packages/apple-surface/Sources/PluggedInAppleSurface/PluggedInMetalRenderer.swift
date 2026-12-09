import CoreFoundation
import CoreGraphics
import Foundation
import IOSurface
import Metal
import QuartzCore

/// Embedded clean-room ITU-R BT.709 full-range NV12 zero-copy Metal shader compiled once per
/// `MTLDevice` so external SwiftPM / Xcode consumers never suffer `.metallib` bundle lookup issues.
private let nv12Bt709MetalShaderSource = """
#include <metal_stdlib>
using namespace metal;

struct VertexOut {
    float4 position [[position]];
    float2 texCoord;
};

vertex VertexOut nv12Vertex(uint vertexID [[vertex_id]]) {
    constexpr float2 positions[3] = {
        float2(-1.0, -1.0),
        float2( 3.0, -1.0),
        float2(-1.0,  3.0)
    };
    constexpr float2 texCoords[3] = {
        float2(0.0,  1.0),
        float2(2.0,  1.0),
        float2(0.0, -1.0)
    };

    VertexOut out;
    out.position = float4(positions[vertexID], 0.0, 1.0);
    out.texCoord = texCoords[vertexID];
    return out;
}

fragment float4 nv12Fragment(
    VertexOut in [[stage_in]],
    texture2d<float> yTex [[texture(0)]],
    texture2d<float> uvTex [[texture(1)]],
    sampler linearSampler [[sampler(0)]]
) {
    // Exact BT.709 full-range inverse matching plugged-in-media::pattern::yuv_to_rgb_bt709_full.
    const float y = yTex.sample(linearSampler, in.texCoord).r;
    const float2 uv = uvTex.sample(linearSampler, in.texCoord).rg - float2(128.0 / 255.0);
    const float u = uv.x;
    const float v = uv.y;

    const float r = y + 1.5748 * v;
    const float g = y - 0.1873 * u - 0.4681 * v;
    const float b = y + 1.8556 * u;

    return float4(saturate(float3(r, g, b)), 1.0);
}
"""

/// Pending zero-copy decoded frame waiting for the dedicated Metal render queue.
private struct PendingFrame {
    let frameId: UInt32
    let width: Int
    let height: Int
    let iosurface: IOSurfaceRef
}

/// Zero-copy `CAMetalLayer` renderer that binds VideoToolbox's `IOSurface` Plane 0 (`r8Unorm`)
/// and Plane 1 (`rg8Unorm`) directly into Metal textures without any CPU pixel copy and reports
/// `CAMetalDrawable.presentedTime` back to `plugged-in-session` for true `to_vsync` telemetry.
final class PluggedInMetalRenderer: @unchecked Sendable {
    private static let shaderCacheLock = NSLock()
    private static var shaderCache: [ObjectIdentifier: MTLLibrary] = [:]

    private let device: MTLDevice
    private let commandQueue: MTLCommandQueue
    private let pipelineState: MTLRenderPipelineState
    private let samplerState: MTLSamplerState
    private let renderQueue = DispatchQueue(
        label: "dev.pluggedin.surface.metal",
        qos: .userInteractive
    )

    private let lock = NSLock()
    private weak var metalLayer: CAMetalLayer?
    private var pendingFrame: PendingFrame?
    private var drainScheduled = false
    private var currentVideoSize: CGSize = .zero

    /// Invoked asynchronously from `CAMetalDrawable.addPresentedHandler` with `(frameId, presentedTime)`.
    var onFramePresented: ((UInt32, Double) -> Void)?
    /// Invoked if an unrendered pending frame is coalesced by a newer frame during a burst.
    var onFrameOverwritten: ((UInt32) -> Void)?

    private static func makeShaderLibrary(device: MTLDevice) -> MTLLibrary? {
        let key = ObjectIdentifier(device)
        shaderCacheLock.lock()
        if let cached = shaderCache[key] {
            shaderCacheLock.unlock()
            return cached
        }
        shaderCacheLock.unlock()

        guard let compiled = try? device.makeLibrary(source: nv12Bt709MetalShaderSource, options: nil) else {
            return nil
        }

        shaderCacheLock.lock()
        shaderCache[key] = compiled
        shaderCacheLock.unlock()
        return compiled
    }

    init?() {
        guard let device = MTLCreateSystemDefaultDevice(),
              let commandQueue = device.makeCommandQueue(),
              let library = Self.makeShaderLibrary(device: device),
              let vertexFn = library.makeFunction(name: "nv12Vertex"),
              let fragmentFn = library.makeFunction(name: "nv12Fragment")
        else {
            return nil
        }

        let pipelineDesc = MTLRenderPipelineDescriptor()
        pipelineDesc.vertexFunction = vertexFn
        pipelineDesc.fragmentFunction = fragmentFn
        pipelineDesc.colorAttachments[0].pixelFormat = .bgra8Unorm

        guard let pipelineState = try? device.makeRenderPipelineState(descriptor: pipelineDesc) else {
            return nil
        }

        let samplerDesc = MTLSamplerDescriptor()
        samplerDesc.minFilter = .linear
        samplerDesc.magFilter = .linear
        samplerDesc.sAddressMode = .clampToEdge
        samplerDesc.tAddressMode = .clampToEdge
        guard let samplerState = device.makeSamplerState(descriptor: samplerDesc) else {
            return nil
        }

        self.device = device
        self.commandQueue = commandQueue
        self.pipelineState = pipelineState
        self.samplerState = samplerState
    }

    func attach(layer: CAMetalLayer) {
        layer.device = device
        layer.pixelFormat = .bgra8Unorm
        layer.framebufferOnly = true
        layer.presentsWithTransaction = false
        layer.maximumDrawableCount = 3
        layer.allowsNextDrawableTimeout = true

        lock.lock()
        self.metalLayer = layer
        lock.unlock()
    }

    /// Enqueue a newly decoded `IOSurface` (already retained by caller) using latest-frame-wins
    /// coalescing so the Rust decode thread never blocks on GPU drawable availability.
    func enqueueFrame(frameId: UInt32, width: Int, height: Int, iosurface: IOSurfaceRef) {
        lock.lock()
        let overwrittenId = pendingFrame?.frameId
        pendingFrame = PendingFrame(
            frameId: frameId,
            width: width,
            height: height,
            iosurface: iosurface
        )
        currentVideoSize = CGSize(width: width, height: height)
        let shouldSchedule = !drainScheduled
        if shouldSchedule {
            drainScheduled = true
        }
        lock.unlock()

        if let overwrittenId {
            onFrameOverwritten?(overwrittenId)
        }

        if shouldSchedule {
            renderQueue.async { [weak self] in
                self?.drainPendingFrame()
            }
        }
    }

    /// Compute the normalized aspect-fit video rectangle inside `viewBounds` for touch & cursor mapping.
    func videoRect(in viewBounds: CGRect) -> CGRect {
        lock.lock()
        let videoSize = currentVideoSize
        lock.unlock()

        guard viewBounds.width > 0, viewBounds.height > 0,
              videoSize.width > 0, videoSize.height > 0
        else {
            return viewBounds
        }

        let viewAspect = viewBounds.width / viewBounds.height
        let videoAspect = videoSize.width / videoSize.height
        if videoAspect > viewAspect {
            let fittedHeight = viewBounds.width / videoAspect
            let yOffset = (viewBounds.height - fittedHeight) * 0.5
            return CGRect(x: 0, y: yOffset, width: viewBounds.width, height: fittedHeight)
        } else {
            let fittedWidth = viewBounds.height * videoAspect
            let xOffset = (viewBounds.width - fittedWidth) * 0.5
            return CGRect(x: xOffset, y: 0, width: fittedWidth, height: viewBounds.height)
        }
    }

    private func drainPendingFrame() {
        while true {
            lock.lock()
            let next = pendingFrame
            pendingFrame = nil
            let layer = metalLayer
            if next == nil {
                drainScheduled = false
                lock.unlock()
                return
            }
            lock.unlock()

            if let frame = next, let layer = layer {
                render(frame: frame, to: layer)
            }
        }
    }

    private func render(frame: PendingFrame, to layer: CAMetalLayer) {
        guard frame.width >= 2, frame.height >= 2,
              layer.drawableSize.width >= 1, layer.drawableSize.height >= 1
        else {
            onFrameOverwritten?(frame.frameId)
            return
        }

        // Zero-copy Metal textures directly backed by VideoToolbox's IOSurface planes.
        let yDesc = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: .r8Unorm,
            width: frame.width,
            height: frame.height,
            mipmapped: false
        )
        yDesc.usage = .shaderRead

        let uvDesc = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: .rg8Unorm,
            width: frame.width / 2,
            height: frame.height / 2,
            mipmapped: false
        )
        uvDesc.usage = .shaderRead

        guard let yTex = device.makeTexture(descriptor: yDesc, iosurface: frame.iosurface, plane: 0),
              let uvTex = device.makeTexture(descriptor: uvDesc, iosurface: frame.iosurface, plane: 1),
              let drawable = layer.nextDrawable(),
              let commandBuffer = commandQueue.makeCommandBuffer()
        else {
            onFrameOverwritten?(frame.frameId)
            return
        }

        let passDesc = MTLRenderPassDescriptor()
        passDesc.colorAttachments[0].texture = drawable.texture
        passDesc.colorAttachments[0].loadAction = .clear
        passDesc.colorAttachments[0].storeAction = .store
        passDesc.colorAttachments[0].clearColor = MTLClearColor(red: 0, green: 0, blue: 0, alpha: 1)

        guard let encoder = commandBuffer.makeRenderCommandEncoder(descriptor: passDesc) else {
            onFrameOverwritten?(frame.frameId)
            return
        }

        let dw = Double(drawable.texture.width)
        let dh = Double(drawable.texture.height)
        let vw = Double(frame.width)
        let vh = Double(frame.height)
        let drawableAspect = dw / dh
        let videoAspect = vw / vh

        let viewport: MTLViewport
        if videoAspect > drawableAspect {
            let h = dw / videoAspect
            viewport = MTLViewport(
                originX: 0,
                originY: (dh - h) * 0.5,
                width: dw,
                height: h,
                znear: 0,
                zfar: 1
            )
        } else {
            let w = dh * videoAspect
            viewport = MTLViewport(
                originX: (dw - w) * 0.5,
                originY: 0,
                width: w,
                height: dh,
                znear: 0,
                zfar: 1
            )
        }

        encoder.setViewport(viewport)
        encoder.setRenderPipelineState(pipelineState)
        encoder.setFragmentTexture(yTex, index: 0)
        encoder.setFragmentTexture(uvTex, index: 1)
        encoder.setFragmentSamplerState(samplerState, index: 0)
        encoder.drawPrimitives(type: .triangle, vertexStart: 0, vertexCount: 3)
        encoder.endEncoding()

        let frameId = frame.frameId
        let presentedCallback = self.onFramePresented
        #if !targetEnvironment(simulator)
        drawable.addPresentedHandler { presentedDrawable in
            presentedCallback?(frameId, presentedDrawable.presentedTime)
        }
        #else
        // The iOS Simulator SDK has no `addPresentedHandler`: approximate the present time on
        // GPU completion so present telemetry still advances.
        commandBuffer.addCompletedHandler { _ in
            presentedCallback?(frameId, CACurrentMediaTime())
        }
        #endif

        // Submit drawable on GPU-scheduled boundary for lowest compositor latency.
        commandBuffer.addScheduledHandler { _ in
            drawable.present()
        }
        commandBuffer.commit()
    }
}
