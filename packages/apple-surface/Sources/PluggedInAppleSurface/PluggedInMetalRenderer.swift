import CoreFoundation
import CoreGraphics
import Foundation
import IOSurface
import Metal
import QuartzCore

/// Embedded clean-room ITU-R BT.709 NV12/P010 zero-copy Metal shader compiled once per
/// `MTLDevice` so external SwiftPM / Xcode consumers never suffer `.metallib` bundle lookup issues.
///
/// Renders a 4-vertex quad placed from `(originX, originY, contentW, contentH)` over a full-
/// drawable viewport (avoiding letterbox smearing and out-of-bounds viewport clipping) with
/// scale-adaptive luma sampling:
/// - Shrinking (`scaleRatio < 0.75`): 2x2 luma box filter to reduce 4K text shimmer.
/// - `0.75..=2.0`: hardware linear sampling.
/// - Zoomed (`scaleRatio > 2.0`): sharp-bilinear luma sampling for crisp magnified text.
private let nv12Bt709MetalShaderSource = """
#include <metal_stdlib>
using namespace metal;

struct VertexOut {
    float4 position [[position]];
    float2 texCoord;
};

// quadNdc = (x0, y0_bottom, x1, y1_top) in Metal NDC [-1, 1].
vertex VertexOut nv12Vertex(
    uint vertexID [[vertex_id]],
    constant float4 &quadNdc [[buffer(0)]]
) {
    float2 pos;
    float2 uv;
    switch (vertexID) {
        case 0:
            pos = float2(quadNdc.x, quadNdc.y); // bottom-left
            uv  = float2(0.0, 1.0);
            break;
        case 1:
            pos = float2(quadNdc.z, quadNdc.y); // bottom-right
            uv  = float2(1.0, 1.0);
            break;
        case 2:
            pos = float2(quadNdc.x, quadNdc.w); // top-left
            uv  = float2(0.0, 0.0);
            break;
        default:
            pos = float2(quadNdc.z, quadNdc.w); // top-right
            uv  = float2(1.0, 0.0);
            break;
    }

    VertexOut out;
    out.position = float4(pos, 0.0, 1.0);
    out.texCoord = uv;
    return out;
}

// sampleParams = (invTexW, invTexH, scaleRatio, 0) where scaleRatio = contentPx / videoPx.
fragment float4 nv12Fragment(
    VertexOut in [[stage_in]],
    texture2d<float> yTex [[texture(0)]],
    texture2d<float> uvTex [[texture(1)]],
    sampler linearSampler [[sampler(0)]],
    constant float4 &colorParams [[buffer(0)]],
    constant float4 &sampleParams [[buffer(1)]]
) {
    const float2 invTex = sampleParams.xy;
    const float scaleRatio = sampleParams.z;
    float yRaw;

    if (scaleRatio < 0.75) {
        // 2x2 luma supersampling when downscaling high-res desktops onto small phone screens.
        const float2 offset = invTex * min(0.5 / max(scaleRatio, 0.2), 1.5);
        float y0 = yTex.sample(linearSampler, in.texCoord + float2(-offset.x, -offset.y)).r;
        float y1 = yTex.sample(linearSampler, in.texCoord + float2( offset.x, -offset.y)).r;
        float y2 = yTex.sample(linearSampler, in.texCoord + float2(-offset.x,  offset.y)).r;
        float y3 = yTex.sample(linearSampler, in.texCoord + float2( offset.x,  offset.y)).r;
        yRaw = 0.25 * (y0 + y1 + y2 + y3);
    } else if (scaleRatio > 2.0) {
        // Sharp-bilinear on luma only when magnified > 2x: keeps text edges crisp without ringing.
        const float2 texSize = float2(1.0 / max(invTex.x, 1e-6), 1.0 / max(invTex.y, 1e-6));
        const float2 texelPos = in.texCoord * texSize - 0.5;
        const float2 f = fract(texelPos);
        const float2 snapped = clamp((f - 0.5) * scaleRatio + 0.5, 0.0, 1.0);
        const float2 sharpUv = (floor(texelPos) + snapped + 0.5) * invTex;
        yRaw = yTex.sample(linearSampler, sharpUv).r;
    } else {
        yRaw = yTex.sample(linearSampler, in.texCoord).r;
    }

    // Exact BT.709 inverse matching plugged-in-wgpu `color_params`:
    // colorParams = (y_offset, y_scale, uv_offset, uv_scale).
    const float y = saturate((yRaw - colorParams.x) * colorParams.y);
    const float2 uv = (uvTex.sample(linearSampler, in.texCoord).rg - float2(colorParams.z)) * colorParams.w;
    const float u = uv.x;
    const float v = uv.y;

    const float r = y + 1.5748 * v;
    const float g = y - 0.1873 * u - 0.4681 * v;
    const float b = y + 1.8556 * u;

    return float4(saturate(float3(r, g, b)), 1.0);
}
"""

/// RAII wrapper keeping `IOSurfaceIncrementUseCount` balanced with `IOSurfaceDecrementUseCount`
/// across retained static frames and in-flight GPU command buffers so VideoToolbox's buffer pool
/// cannot overwrite a frame while a static zoom/pan/rotation redraw is reading it.
final class UseCountedIOSurface: @unchecked Sendable {
    let surface: IOSurfaceRef

    init(_ surface: IOSurfaceRef) {
        self.surface = surface
        IOSurfaceIncrementUseCount(surface)
    }

    deinit {
        IOSurfaceDecrementUseCount(surface)
    }
}

/// Pending zero-copy decoded frame waiting for the dedicated Metal render queue.
private struct PendingFrame {
    let frameId: UInt32
    let width: Int
    let height: Int
    let surface: UseCountedIOSurface
    let generation: UInt64
    let sessionGeneration: UInt64?
}

/// Last successfully bound frame retained for zero-latency static redraws on pinch/pan/rotation.
private struct RetainedFrame {
    let width: Int
    let height: Int
    let surface: UseCountedIOSurface
    let yTex: MTLTexture
    let uvTex: MTLTexture
    let colorParams: SIMD4<Float>
    let generation: UInt64
    let sessionGeneration: UInt64?
}

/// Pure NDC quad calculation exposed for unit testing.
///
/// Maps a view-point rectangle `(originX, originY, contentW, contentH)` (top-left origin) into
/// Metal NDC `(x0, y0_bottom, x1, y1_top)` inside a drawable of pixel size `(drawableW, drawableH)`.
func computeMetalQuadNdc(
    drawableWidth: Double,
    drawableHeight: Double,
    viewportRect: CGRect,
    contentsScale: CGFloat
) -> SIMD4<Float> {
    guard drawableWidth > 0, drawableHeight > 0,
          viewportRect.width > 0, viewportRect.height > 0,
          contentsScale > 0
    else {
        return SIMD4<Float>(-1, -1, 1, 1)
    }
    let s = Double(contentsScale)
    let leftPx = Double(viewportRect.minX) * s
    let rightPx = Double(viewportRect.maxX) * s
    let topPx = Double(viewportRect.minY) * s
    let bottomPx = Double(viewportRect.maxY) * s

    let x0 = Float((leftPx / drawableWidth) * 2.0 - 1.0)
    let x1 = Float((rightPx / drawableWidth) * 2.0 - 1.0)
    // UIKit Y increases downward; Metal NDC Y increases upward (+1 top, -1 bottom).
    let y1Top = Float(1.0 - (topPx / drawableHeight) * 2.0)
    let y0Bottom = Float(1.0 - (bottomPx / drawableHeight) * 2.0)
    return SIMD4<Float>(x0, y0Bottom, x1, y1Top)
}

/// Zero-copy `CAMetalLayer` renderer that binds VideoToolbox's `IOSurface` planes directly into
/// Metal textures without any CPU pixel copy, supports zoomed/panned quad rendering and static
/// redraws on idle hosts, and reports `CAMetalDrawable.presentedTime` only for fresh video frames.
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

    /// Delivers `onFramePresented*` away from CoreAnimation's presented callback. CoreAnimation
    /// runs that callback with its own layer lock held, so nothing in it may wait for ours.
    private let presentedQueue = DispatchQueue(
        label: "dev.pluggedin.surface.presented",
        qos: .userInteractive
    )

    /// Orders `drawable.present()` against `clearRetainedFrame()`, so a cleared session never
    /// presents. Taken before `lock`, never while holding it. `present()` can wait for
    /// CoreAnimation, so only this lock is held across it: touches and the decoder need `lock`.
    private let presentLock = NSLock()
    private let lock = NSLock()
    private weak var metalLayer: CAMetalLayer?
    private var sessionGeneration: UInt64 = 0
    private var pendingFrame: PendingFrame?
    private var retainedFrame: RetainedFrame?
    private var staticRedrawPending = false
    private var drainScheduled = false
    private var currentVideoSize: CGSize = .zero
    private var viewportRectOverride: CGRect?
    private var viewportContentsScale: CGFloat = 1.0
    private var lastSampleScaleRatio: Float?

    /// Invoked asynchronously from `CAMetalDrawable.addPresentedHandler` for newly decoded frames
    /// only (never for static zoom/pan/rotation redraws).
    var onFramePresented: ((UInt32, Double) -> Void)?
    /// Session-tagged variant of `onFramePresented` so callers can reject delayed callbacks from
    /// stopped sessions.
    var onFramePresentedWithSession: ((UInt64?, UInt32, Double) -> Void)?
    /// Invoked if an unrendered pending frame is coalesced by a newer frame during a burst.
    var onFrameOverwritten: ((UInt32) -> Void)?
    /// Session-tagged variant of `onFrameOverwritten`.
    var onFrameOverwrittenWithSession: ((UInt64?, UInt32) -> Void)?
    /// Invoked when the incoming video resolution changes (`(width, height)` in pixels).
    var onVideoSizeChanged: ((Int, Int) -> Void)?
    /// Session-tagged variant of `onVideoSizeChanged` so callers can reject delayed callbacks
    /// from stopped sessions.
    var onVideoSizeChangedWithSession: ((UInt64?, Int, Int) -> Void)?
    /// Testing hook invoked when a committed Metal command buffer completes (`true` for static
    /// redraw, `false` for newly decoded video frame).
    var onDrawCompletedForTesting: ((Bool) -> Void)?
    /// Testing hook invoked on `renderQueue` after texture binding and before re-checking
    /// `sessionGeneration` to retain/present a frame.
    var onBeforeRetainForTesting: ((UInt64) -> Void)?
    /// Testing hook invoked inside `addScheduledHandler` right before re-checking
    /// `sessionGeneration` and calling `drawable.present()`.
    var onBeforeScheduledPresentForTesting: ((UInt64) -> Void)?
    /// Testing hook invoked when `addScheduledHandler` skips `drawable.present()` because
    /// `sessionGeneration` advanced before scheduling.
    var onPresentSkippedForTesting: ((UInt64) -> Void)?
    /// Testing hook invoked right before `drawable.present()` is called inside
    /// `addScheduledHandler`.
    var onPresentCalledForTesting: ((UInt64) -> Void)?
    /// Testing hook invoked in place of CoreAnimation's own locking: right before
    /// `drawable.present()`, with the same locks held.
    var onPresentingForTesting: ((UInt64) -> Void)?

    var hasRetainedFrameForTesting: Bool {
        lock.lock()
        let hasRetained = retainedFrame != nil
        lock.unlock()
        return hasRetained
    }

    var currentContentsScaleForTesting: CGFloat {
        lock.lock()
        let scale = viewportContentsScale
        lock.unlock()
        return scale
    }

    var lastSampleScaleRatioForTesting: Float? {
        lock.lock()
        let ratio = lastSampleScaleRatio
        lock.unlock()
        return ratio
    }

    func currentGeneration() -> UInt64 {
        lock.lock()
        let gen = sessionGeneration
        lock.unlock()
        return gen
    }

    func waitForIdleForTesting() {
        renderQueue.sync {}
        presentedQueue.sync {}
    }

    private func isCurrentGeneration(_ generation: UInt64) -> Bool {
        lock.lock()
        let matches = (sessionGeneration == generation)
        lock.unlock()
        return matches
    }

    private func emitFramePresented(
        frameId: UInt32,
        presentedTime: Double,
        sessionGeneration: UInt64?
    ) {
        onFramePresented?(frameId, presentedTime)
        onFramePresentedWithSession?(sessionGeneration, frameId, presentedTime)
    }

    /// Report a presented frame from CoreAnimation's callback without waiting for any lock there.
    func framePresented(
        frameId: UInt32,
        presentedTime: Double,
        generation: UInt64,
        sessionGeneration: UInt64?
    ) {
        presentedQueue.async { [weak self] in
            guard let self, self.isCurrentGeneration(generation) else { return }
            self.emitFramePresented(
                frameId: frameId,
                presentedTime: presentedTime,
                sessionGeneration: sessionGeneration
            )
        }
    }

    private func emitFrameOverwritten(frameId: UInt32, sessionGeneration: UInt64?) {
        onFrameOverwritten?(frameId)
        onFrameOverwrittenWithSession?(sessionGeneration, frameId)
    }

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
        // Cap swapchain depth at 2 (double-buffering) instead of 3 so CoreAnimation never queues
        // an extra 16.7 ms frame ahead of display vsync on 60 Hz iPads while latest-frame-wins
        // overwrite protection in `enqueueFrame` remains intact.
        layer.maximumDrawableCount = 2
        layer.allowsNextDrawableTimeout = true

        lock.lock()
        if self.metalLayer !== layer {
            // Do not advance `sessionGeneration` here: SwiftUI may recreate the Metal view
            // mid-session while a live session's callback context holds its `rendererGeneration`.
            // Session boundaries advance `sessionGeneration` via `clearRetainedFrame()`.
            retainedFrame = nil
            pendingFrame = nil
            staticRedrawPending = false
            currentVideoSize = .zero
            self.metalLayer = layer
        }
        lock.unlock()
    }

    /// Update the viewport transform produced by Rust `ViewportTouchEngine` and schedule a
    /// coalesced static redraw if a retained frame is available.
    func setViewportRect(_ rect: CGRect, contentsScale: CGFloat) {
        guard rect.width > 0, rect.height > 0, contentsScale > 0 else { return }
        lock.lock()
        viewportRectOverride = rect
        viewportContentsScale = contentsScale
        let hasRetained = retainedFrame != nil
        var shouldSchedule = false
        if hasRetained {
            staticRedrawPending = true
            if !drainScheduled {
                drainScheduled = true
                shouldSchedule = true
            }
        }
        lock.unlock()

        if shouldSchedule {
            renderQueue.async { [weak self] in
                self?.drainPendingWork()
            }
        }
    }

    /// Update the display backing scale without changing the logical viewport rectangle,
    /// scheduling a coalesced static redraw if a retained frame is present.
    func setViewportContentsScale(_ contentsScale: CGFloat) {
        guard contentsScale > 0 else { return }
        lock.lock()
        let scaleChanged = viewportContentsScale != contentsScale
        viewportContentsScale = contentsScale
        let hasRetained = retainedFrame != nil
        var shouldSchedule = false
        if scaleChanged && hasRetained {
            staticRedrawPending = true
            if !drainScheduled {
                drainScheduled = true
                shouldSchedule = true
            }
        }
        lock.unlock()

        if shouldSchedule {
            renderQueue.async { [weak self] in
                self?.drainPendingWork()
            }
        }
    }

    /// Trigger a static redraw of the last decoded frame (for example after rotation/resize while
    /// the remote desktop is idle). Does not report a newly presented frame to telemetry.
    func requestStaticRedraw() {
        lock.lock()
        guard retainedFrame != nil else {
            lock.unlock()
            return
        }
        staticRedrawPending = true
        let shouldSchedule = !drainScheduled
        if shouldSchedule {
            drainScheduled = true
        }
        lock.unlock()

        if shouldSchedule {
            renderQueue.async { [weak self] in
                self?.drainPendingWork()
            }
        }
    }

    /// Clear the retained static frame and advance `sessionGeneration` so any in-flight frame
    /// bind or presentation callback from the previous session is discarded.
    @discardableResult
    func clearRetainedFrame() -> UInt64 {
        presentLock.lock()
        defer { presentLock.unlock() }
        lock.lock()
        sessionGeneration &+= 1
        let nextGeneration = sessionGeneration
        retainedFrame = nil
        pendingFrame = nil
        staticRedrawPending = false
        currentVideoSize = .zero
        lock.unlock()
        return nextGeneration
    }

    /// Enqueue a newly decoded `IOSurface` (already retained by caller) using latest-frame-wins
    /// coalescing so the Rust decode thread never blocks on GPU drawable availability.
    func enqueueFrame(
        frameId: UInt32,
        width: Int,
        height: Int,
        iosurface: IOSurfaceRef,
        sessionGeneration externalSessionGeneration: UInt64? = nil,
        expectedRendererGeneration: UInt64? = nil
    ) {
        let counted = UseCountedIOSurface(iosurface)
        let newSize = CGSize(width: width, height: height)

        lock.lock()
        if let expectedRendererGeneration, expectedRendererGeneration != sessionGeneration {
            lock.unlock()
            return
        }
        let gen = sessionGeneration
        let overwrittenFrame = pendingFrame
        pendingFrame = PendingFrame(
            frameId: frameId,
            width: width,
            height: height,
            surface: counted,
            generation: gen,
            sessionGeneration: externalSessionGeneration
        )
        let sizeChanged = currentVideoSize != newSize
        currentVideoSize = newSize
        let shouldSchedule = !drainScheduled
        if shouldSchedule {
            drainScheduled = true
        }
        lock.unlock()

        if let overwrittenFrame {
            emitFrameOverwritten(
                frameId: overwrittenFrame.frameId,
                sessionGeneration: overwrittenFrame.sessionGeneration
            )
        }
        if sizeChanged {
            let frameGen = gen
            let sessionGen = externalSessionGeneration
            DispatchQueue.main.async { [weak self] in
                guard let self, self.isCurrentGeneration(frameGen) else { return }
                self.onVideoSizeChanged?(width, height)
                self.onVideoSizeChangedWithSession?(sessionGen, width, height)
            }
        }

        if shouldSchedule {
            renderQueue.async { [weak self] in
                self?.drainPendingWork()
            }
        }
    }

    /// Compute the active video rectangle inside `viewBounds` (uses viewport override when set,
    /// falling back to aspect-fit).
    func videoRect(in viewBounds: CGRect) -> CGRect {
        lock.lock()
        let overrideRect = viewportRectOverride
        let videoSize = currentVideoSize
        lock.unlock()

        if let overrideRect, overrideRect.width > 0, overrideRect.height > 0 {
            return overrideRect
        }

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

    private func drainPendingWork() {
        while true {
            lock.lock()
            let currentGen = sessionGeneration
            let nextFrame = pendingFrame
            pendingFrame = nil
            let shouldRedrawStatic = (nextFrame == nil) && staticRedrawPending
            if nextFrame != nil || shouldRedrawStatic {
                staticRedrawPending = false
            }
            let layer = metalLayer
            let existingRetained = retainedFrame
            let overrideRect = viewportRectOverride
            let contentsScale = viewportContentsScale
            let beforeRetainHook = onBeforeRetainForTesting
            if nextFrame == nil && !shouldRedrawStatic {
                drainScheduled = false
                lock.unlock()
                return
            }
            lock.unlock()

            guard let layer else { continue }
            if let frame = nextFrame {
                guard frame.generation == currentGen else {
                    continue
                }
                if let bound = bindTextures(for: frame) {
                    beforeRetainHook?(frame.generation)
                    // Re-check generation under lock BEFORE saving retainedFrame or presenting.
                    lock.lock()
                    guard sessionGeneration == frame.generation else {
                        lock.unlock()
                        continue
                    }
                    retainedFrame = bound
                    let latestOverrideRect = viewportRectOverride
                    let latestContentsScale = viewportContentsScale
                    lock.unlock()

                    render(
                        retained: bound,
                        frameId: frame.frameId,
                        isStaticRedraw: false,
                        to: layer,
                        overrideRect: latestOverrideRect,
                        contentsScale: latestContentsScale
                    )
                } else {
                    if isCurrentGeneration(frame.generation) {
                        emitFrameOverwritten(
                            frameId: frame.frameId,
                            sessionGeneration: frame.sessionGeneration
                        )
                    }
                }
            } else if shouldRedrawStatic, let bound = existingRetained {
                guard bound.generation == currentGen else {
                    continue
                }
                render(
                    retained: bound,
                    frameId: 0,
                    isStaticRedraw: true,
                    to: layer,
                    overrideRect: overrideRect,
                    contentsScale: contentsScale
                )
            }
        }
    }

    private func bindTextures(for frame: PendingFrame) -> RetainedFrame? {
        guard frame.width >= 2, frame.height >= 2 else { return nil }

        let osType = IOSurfaceGetPixelFormat(frame.surface.surface)
        let is10Bit: Bool
        let uvWidthDiv: Int
        let uvHeightDiv: Int
        let colorParams: SIMD4<Float>
        switch osType {
        case 0x78663230: // 'xf20' (10-bit 4:2:0 P010 full range)
            is10Bit = true
            uvWidthDiv = 2
            uvHeightDiv = 2
            colorParams = SIMD4<Float>(0.0, 65535.0 / 65472.0, 32768.0 / 65535.0, 65535.0 / 65472.0)
        case 0x78343230: // 'x420' (10-bit 4:2:0 P010 video range)
            is10Bit = true
            uvWidthDiv = 2
            uvHeightDiv = 2
            colorParams = SIMD4<Float>(4096.0 / 65535.0, 65535.0 / 56064.0, 32768.0 / 65535.0, 65535.0 / 57344.0)
        case 0x78663232: // 'xf22' (10-bit 4:2:2 P210 full range)
            is10Bit = true
            uvWidthDiv = 2
            uvHeightDiv = 1
            colorParams = SIMD4<Float>(0.0, 65535.0 / 65472.0, 32768.0 / 65535.0, 65535.0 / 65472.0)
        case 0x78343232: // 'x422' (10-bit 4:2:2 P210 video range)
            is10Bit = true
            uvWidthDiv = 2
            uvHeightDiv = 1
            colorParams = SIMD4<Float>(4096.0 / 65535.0, 65535.0 / 56064.0, 32768.0 / 65535.0, 65535.0 / 57344.0)
        case 0x34343466: // '444f' (8-bit 4:4:4 full range)
            is10Bit = false
            uvWidthDiv = 1
            uvHeightDiv = 1
            colorParams = SIMD4<Float>(0.0, 1.0, 128.0 / 255.0, 1.0)
        case 0x34343476: // '444v' (8-bit 4:4:4 video range)
            is10Bit = false
            uvWidthDiv = 1
            uvHeightDiv = 1
            colorParams = SIMD4<Float>(16.0 / 255.0, 255.0 / 219.0, 128.0 / 255.0, 255.0 / 224.0)
        case 0x34323076: // '420v' (8-bit 4:2:0 NV12 video range)
            is10Bit = false
            uvWidthDiv = 2
            uvHeightDiv = 2
            colorParams = SIMD4<Float>(16.0 / 255.0, 255.0 / 219.0, 128.0 / 255.0, 255.0 / 224.0)
        default: // '420f' (8-bit 4:2:0 NV12 full range)
            is10Bit = false
            uvWidthDiv = 2
            uvHeightDiv = 2
            colorParams = SIMD4<Float>(0.0, 1.0, 128.0 / 255.0, 1.0)
        }

        let yDesc = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: is10Bit ? .r16Unorm : .r8Unorm,
            width: frame.width,
            height: frame.height,
            mipmapped: false
        )
        yDesc.usage = .shaderRead

        let uvDesc = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: is10Bit ? .rg16Unorm : .rg8Unorm,
            width: max(1, frame.width / uvWidthDiv),
            height: max(1, frame.height / uvHeightDiv),
            mipmapped: false
        )
        uvDesc.usage = .shaderRead

        guard let yTex = device.makeTexture(descriptor: yDesc, iosurface: frame.surface.surface, plane: 0),
              let uvTex = device.makeTexture(descriptor: uvDesc, iosurface: frame.surface.surface, plane: 1)
        else {
            return nil
        }

        return RetainedFrame(
            width: frame.width,
            height: frame.height,
            surface: frame.surface,
            yTex: yTex,
            uvTex: uvTex,
            colorParams: colorParams,
            generation: frame.generation,
            sessionGeneration: frame.sessionGeneration
        )
    }

    private func render(
        retained: RetainedFrame,
        frameId: UInt32,
        isStaticRedraw: Bool,
        to layer: CAMetalLayer,
        overrideRect: CGRect?,
        contentsScale: CGFloat
    ) {
        guard isCurrentGeneration(retained.generation) else {
            return
        }
        guard layer.drawableSize.width >= 1, layer.drawableSize.height >= 1,
              let drawable = layer.nextDrawable(),
              let commandBuffer = commandQueue.makeCommandBuffer()
        else {
            if !isStaticRedraw && isCurrentGeneration(retained.generation) {
                emitFrameOverwritten(
                    frameId: frameId,
                    sessionGeneration: retained.sessionGeneration
                )
            }
            return
        }

        let passDesc = MTLRenderPassDescriptor()
        passDesc.colorAttachments[0].texture = drawable.texture
        passDesc.colorAttachments[0].loadAction = .clear
        passDesc.colorAttachments[0].storeAction = .store
        passDesc.colorAttachments[0].clearColor = MTLClearColor(red: 0, green: 0, blue: 0, alpha: 1)

        guard let encoder = commandBuffer.makeRenderCommandEncoder(descriptor: passDesc) else {
            if !isStaticRedraw && isCurrentGeneration(retained.generation) {
                emitFrameOverwritten(
                    frameId: frameId,
                    sessionGeneration: retained.sessionGeneration
                )
            }
            return
        }

        let dw = Double(drawable.texture.width)
        let dh = Double(drawable.texture.height)
        let vw = Double(retained.width)
        let vh = Double(retained.height)

        let quadNdc: SIMD4<Float>
        let contentPxW: Double
        if let rect = overrideRect, rect.width > 0, rect.height > 0, contentsScale > 0 {
            quadNdc = computeMetalQuadNdc(
                drawableWidth: dw,
                drawableHeight: dh,
                viewportRect: rect,
                contentsScale: contentsScale
            )
            contentPxW = Double(rect.width * contentsScale)
        } else {
            let drawableAspect = dw / dh
            let videoAspect = vw / vh
            let fitRect: CGRect
            if videoAspect > drawableAspect {
                let h = dw / videoAspect
                fitRect = CGRect(x: 0, y: (dh - h) * 0.5, width: dw, height: h)
            } else {
                let w = dh * videoAspect
                fitRect = CGRect(x: (dw - w) * 0.5, y: 0, width: w, height: dh)
            }
            quadNdc = computeMetalQuadNdc(
                drawableWidth: dw,
                drawableHeight: dh,
                viewportRect: fitRect,
                contentsScale: 1.0
            )
            contentPxW = Double(fitRect.width)
        }

        var quadUniform = quadNdc
        var colorParams = retained.colorParams
        let scaleRatio = Float(contentPxW / max(1.0, vw))
        var sampleParams = SIMD4<Float>(
            Float(1.0 / max(1.0, vw)),
            Float(1.0 / max(1.0, vh)),
            scaleRatio,
            0.0
        )

        encoder.setViewport(MTLViewport(originX: 0, originY: 0, width: dw, height: dh, znear: 0, zfar: 1))
        encoder.setRenderPipelineState(pipelineState)
        encoder.setVertexBytes(&quadUniform, length: MemoryLayout<SIMD4<Float>>.stride, index: 0)
        encoder.setFragmentTexture(retained.yTex, index: 0)
        encoder.setFragmentTexture(retained.uvTex, index: 1)
        encoder.setFragmentSamplerState(samplerState, index: 0)
        encoder.setFragmentBytes(&colorParams, length: MemoryLayout<SIMD4<Float>>.stride, index: 0)
        encoder.setFragmentBytes(&sampleParams, length: MemoryLayout<SIMD4<Float>>.stride, index: 1)
        encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)
        encoder.endEncoding()

        // Re-check generation right before presenting or committing so a cleared session never
        // presents or records presentation telemetry.
        guard isCurrentGeneration(retained.generation) else {
            return
        }

        let frameGen = retained.generation
        let expectedSessionGen = retained.sessionGeneration

        lock.lock()
        lastSampleScaleRatio = scaleRatio
        let drawCompletedForTesting = self.onDrawCompletedForTesting
        let beforeScheduledPresentForTesting = self.onBeforeScheduledPresentForTesting
        let presentSkippedForTesting = self.onPresentSkippedForTesting
        let presentCalledForTesting = self.onPresentCalledForTesting
        let presentingForTesting = self.onPresentingForTesting
        lock.unlock()

        // Keep the use-counted IOSurface alive until the GPU finishes reading it.
        let heldSurface = retained.surface
        commandBuffer.addCompletedHandler { _ in
            withExtendedLifetime(heldSurface) {}
            drawCompletedForTesting?(isStaticRedraw)
        }

        if !isStaticRedraw {
            #if !targetEnvironment(simulator)
            drawable.addPresentedHandler { [weak self] presentedDrawable in
                self?.framePresented(
                    frameId: frameId,
                    presentedTime: presentedDrawable.presentedTime,
                    generation: frameGen,
                    sessionGeneration: expectedSessionGen
                )
            }
            #else
            commandBuffer.addCompletedHandler { [weak self] _ in
                self?.framePresented(
                    frameId: frameId,
                    presentedTime: CACurrentMediaTime(),
                    generation: frameGen,
                    sessionGeneration: expectedSessionGen
                )
            }
            #endif
        }

        commandBuffer.addScheduledHandler { [weak self] _ in
            beforeScheduledPresentForTesting?(frameGen)
            guard let self else { return }
            self.presentLock.lock()
            let stillCurrent = self.isCurrentGeneration(frameGen)
            if stillCurrent {
                presentingForTesting?(frameGen)
                drawable.present()
            }
            self.presentLock.unlock()
            if stillCurrent {
                presentCalledForTesting?(frameGen)
            } else {
                presentSkippedForTesting?(frameGen)
            }
        }
        commandBuffer.commit()
    }
}
