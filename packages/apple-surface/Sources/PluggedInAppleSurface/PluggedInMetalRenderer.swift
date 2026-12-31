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

// Vertex shader projecting normalized dirty tile UVs onto `primaryQuadNdc` in one draw call.
vertex VertexOut rgbTileAtlasVertex(
    uint vertexID [[vertex_id]],
    const device float2 *uvVertices [[buffer(0)]],
    constant float4 &primaryQuadNdc [[buffer(1)]]
) {
    const float2 uv = uvVertices[vertexID];
    VertexOut out;
    out.position = float4(
        mix(primaryQuadNdc.x, primaryQuadNdc.z, uv.x),
        mix(primaryQuadNdc.w, primaryQuadNdc.y, uv.y),
        0.0,
        1.0
    );
    out.texCoord = uv;
    return out;
}

// Lossless static RGB tile overlay sampled with nearest-neighbour filtering for crisp 1:1 text.
fragment float4 rgbTileFragment(
    VertexOut in [[stage_in]],
    texture2d<float> rgbaTex [[texture(0)]],
    sampler nearestSampler [[sampler(0)]]
) {
    return rgbaTex.sample(nearestSampler, in.texCoord);
}
"""

/// Normalized rectangle describing a secondary Portal video overlay inside the primary frame.
public struct PluggedInPortalRect: Equatable, Sendable {
    public let streamId: UInt8
    public let normX: Float
    public let normY: Float
    public let normW: Float
    public let normH: Float
    public let zOrder: Int32
    public let visible: Bool

    public init(
        streamId: UInt8,
        normX: Float,
        normY: Float,
        normW: Float,
        normH: Float,
        zOrder: Int32 = 0,
        visible: Bool = true
    ) {
        self.streamId = streamId
        self.normX = normX
        self.normY = normY
        self.normW = normW
        self.normH = normH
        self.zOrder = zOrder
        self.visible = visible
    }

    public var isValid: Bool {
        guard streamId >= 1, streamId <= 15,
              normX.isFinite, normY.isFinite, normW.isFinite, normH.isFinite,
              normX >= 0, normY >= 0
        else {
            return false
        }
        if !visible {
            return true
        }
        return normW > 0
            && normH > 0
            && normX + normW <= Float(1.0001)
            && normY + normH <= Float(1.0001)
    }
}

/// Lossless RGBA8 static tile patch refined over a sub-rectangle of the retained primary frame.
public struct PluggedInStaticTilePatch: Sendable {
    public let frameId: UInt32
    public let streamGen: UInt32
    public let x: Int
    public let y: Int
    public let width: Int
    public let height: Int
    public let rgbaBytes: Data

    public init(
        frameId: UInt32,
        streamGen: UInt32 = 0,
        x: Int,
        y: Int,
        width: Int,
        height: Int,
        rgbaBytes: Data
    ) {
        self.frameId = frameId
        self.streamGen = streamGen
        self.x = x
        self.y = y
        self.width = width
        self.height = height
        self.rgbaBytes = rgbaBytes
    }

    public var hasValidPayload: Bool {
        guard x >= 0, y >= 0, width > 0, height > 0 else { return false }
        let (pixelCount, pixelOverflow) = width.multipliedReportingOverflow(by: height)
        guard !pixelOverflow else { return false }
        let (byteCount, byteOverflow) = pixelCount.multipliedReportingOverflow(by: 4)
        guard !byteOverflow else { return false }
        return rgbaBytes.count == byteCount
    }

    func fits(inFrameWidth frameWidth: Int, height frameHeight: Int) -> Bool {
        guard hasValidPayload, frameWidth > 0, frameHeight > 0 else { return false }
        return x <= frameWidth && y <= frameHeight
            && width <= frameWidth - x && height <= frameHeight - y
    }
}

/// RAII wrapper keeping `IOSurfaceIncrementUseCount` balanced with `IOSurfaceDecrementUseCount`
/// across retained static frames and in-flight GPU command buffers so VideoToolbox's buffer pool
/// cannot overwrite a frame while a static zoom/pan/rotation redraw is reading it.
public final class UseCountedIOSurface: @unchecked Sendable {
    public let surface: IOSurfaceRef

    public init(_ surface: IOSurfaceRef) {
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
    let streamGen: UInt32
    let width: Int
    let height: Int
    let surface: UseCountedIOSurface
    let generation: UInt64
    let sessionGeneration: UInt64?
}

/// Last successfully bound frame retained for zero-latency static redraws on pinch/pan/rotation.
private struct RetainedFrame {
    let frameId: UInt32
    let streamGen: UInt32
    let width: Int
    let height: Int
    let surface: UseCountedIOSurface
    let yTex: MTLTexture
    let uvTex: MTLTexture
    let colorParams: SIMD4<Float>
    let generation: UInt64
    let sessionGeneration: UInt64?
}

/// Pending zero-copy decoded Portal frame waiting for the dedicated Metal render queue.
private struct PendingPortalFrame {
    let streamId: UInt8
    let frameId: UInt32
    let width: Int
    let height: Int
    let surface: UseCountedIOSurface
    let generation: UInt64
    let visibilityGen: UInt64
}

/// Last successfully bound Portal frame retained for single-pass compositing over the primary frame.
private struct RetainedPortalFrame {
    let streamId: UInt8
    let frameId: UInt32
    let width: Int
    let height: Int
    let surface: UseCountedIOSurface
    let yTex: MTLTexture
    let uvTex: MTLTexture
    let colorParams: SIMD4<Float>
    let generation: UInt64
    let visibilityGen: UInt64
}

/// Active dirty tile rectangle painted into the reusable full-frame `Rgba8Unorm` overlay atlas.
private struct ActiveStaticTileRect: Equatable {
    let x: Int
    let y: Int
    let width: Int
    let height: Int
    let frameId: UInt32
    let streamGen: UInt32
    let generation: UInt64

    func contains(_ other: ActiveStaticTileRect) -> Bool {
        x <= other.x
            && y <= other.y
            && x + width >= other.x + other.width
            && y + height >= other.y + other.height
    }

    func intersects(_ other: ActiveStaticTileRect) -> Bool {
        x < other.x + other.width
            && x + width > other.x
            && y < other.y + other.height
            && y + height > other.y
    }
}

/// Queued lossless RGBA8 tile upload blitted onto `overlayTexture` inside the same
/// `MTLCommandBuffer` before the render pass so CPU writes never race an in-flight GPU sample.
private struct PendingTileUpload {
    var uploadId: UInt64
    let x: Int
    let y: Int
    let width: Int
    let height: Int
    var rgbaBytes: Data
    let frameId: UInt32
    let streamGen: UInt32
    let generation: UInt64

    func isCovered(by rect: ActiveStaticTileRect) -> Bool {
        rect.x <= x
            && rect.y <= y
            && rect.x + rect.width >= x + width
            && rect.y + rect.height >= y + height
    }

    func contains(_ rect: ActiveStaticTileRect) -> Bool {
        x <= rect.x
            && y <= rect.y
            && x + width >= rect.x + rect.width
            && y + height >= rect.y + rect.height
    }

    func intersects(_ rect: ActiveStaticTileRect) -> Bool {
        x < rect.x + rect.width
            && x + width > rect.x
            && y < rect.y + rect.height
            && y + height > rect.y
    }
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

/// Pure helper mapping a normalized Portal sub-rect inside `primaryViewportRect` (respecting
/// active zoom and pan) into Metal NDC `(x0, y0_bottom, x1, y1_top)`.
func computePortalSubQuadNdc(
    primaryViewportRect: CGRect,
    portalRect: PluggedInPortalRect,
    drawableWidth: Double,
    drawableHeight: Double,
    contentsScale: CGFloat
) -> SIMD4<Float> {
    guard portalRect.isValid, portalRect.visible,
          drawableWidth > 0, drawableHeight > 0,
          primaryViewportRect.width > 0, primaryViewportRect.height > 0,
          contentsScale > 0
    else {
        return SIMD4<Float>(0, 0, 0, 0)
    }
    let x0Norm = Double(portalRect.normX)
    let y0Norm = Double(portalRect.normY)
    let x1Norm = min(1.0, x0Norm + Double(portalRect.normW))
    let y1Norm = min(1.0, y0Norm + Double(portalRect.normH))
    guard x1Norm > x0Norm, y1Norm > y0Norm else {
        return SIMD4<Float>(0, 0, 0, 0)
    }
    let subRect = CGRect(
        x: primaryViewportRect.minX + CGFloat(x0Norm) * primaryViewportRect.width,
        y: primaryViewportRect.minY + CGFloat(y0Norm) * primaryViewportRect.height,
        width: CGFloat(x1Norm - x0Norm) * primaryViewportRect.width,
        height: CGFloat(y1Norm - y0Norm) * primaryViewportRect.height
    )
    return computeMetalQuadNdc(
        drawableWidth: drawableWidth,
        drawableHeight: drawableHeight,
        viewportRect: subRect,
        contentsScale: contentsScale
    )
}

/// Pure helper mapping a pixel-space static tile rectangle inside the primary video frame through
/// `primaryViewportRect` (respecting zoom and pan) into Metal NDC `(x0, y0_bottom, x1, y1_top)`.
func computeTileSubQuadNdc(
    primaryViewportRect: CGRect,
    videoWidth: Int,
    videoHeight: Int,
    tileX: Int,
    tileY: Int,
    tileWidth: Int,
    tileHeight: Int,
    drawableWidth: Double,
    drawableHeight: Double,
    contentsScale: CGFloat
) -> SIMD4<Float> {
    guard videoWidth > 0, videoHeight > 0,
          tileX >= 0, tileY >= 0, tileWidth > 0, tileHeight > 0,
          tileX <= videoWidth, tileY <= videoHeight,
          tileWidth <= videoWidth - tileX, tileHeight <= videoHeight - tileY,
          drawableWidth > 0, drawableHeight > 0,
          primaryViewportRect.width > 0, primaryViewportRect.height > 0,
          contentsScale > 0
    else {
        return SIMD4<Float>(0, 0, 0, 0)
    }
    let vw = Double(videoWidth)
    let vh = Double(videoHeight)
    let subRect = CGRect(
        x: primaryViewportRect.minX + CGFloat(Double(tileX) / vw) * primaryViewportRect.width,
        y: primaryViewportRect.minY + CGFloat(Double(tileY) / vh) * primaryViewportRect.height,
        width: CGFloat(Double(tileWidth) / vw) * primaryViewportRect.width,
        height: CGFloat(Double(tileHeight) / vh) * primaryViewportRect.height
    )
    return computeMetalQuadNdc(
        drawableWidth: drawableWidth,
        drawableHeight: drawableHeight,
        viewportRect: subRect,
        contentsScale: contentsScale
    )
}

/// Zero-copy `CAMetalLayer` renderer that binds VideoToolbox's `IOSurface` planes directly into
/// Metal textures without any CPU pixel copy, supports zoomed/panned quad rendering and static
/// redraws on idle hosts, and reports `CAMetalDrawable.presentedTime` only for fresh video frames.
final class PluggedInMetalRenderer: @unchecked Sendable {
    private static let shaderCacheLock = NSLock()
    private static var shaderCache: [ObjectIdentifier: MTLLibrary] = [:]
    private static let maxStaticTiles = 4096

    private let device: MTLDevice
    private let commandQueue: MTLCommandQueue
    private let pipelineState: MTLRenderPipelineState
    private let rgbTilePipelineState: MTLRenderPipelineState
    private let samplerState: MTLSamplerState
    private let nearestSamplerState: MTLSamplerState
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
    private var retainedPrimaryFrameId: UInt32 = 0
    private var retainedPrimaryStreamGen: UInt32 = 0
    private var latestSubmittedPrimaryFrameId: UInt32 = 0
    private var latestSubmittedPrimaryStreamGen: UInt32 = 0
    private var pendingFrame: PendingFrame?
    private var retainedFrame: RetainedFrame?
    private var portalRect: PluggedInPortalRect?
    private var portalVisibilityGenerations: [UInt8: UInt64] = [:]
    private var nextPortalVisibilityGen: UInt64 = 1
    private var pendingPortalFrames: [UInt8: PendingPortalFrame] = [:]
    private var retainedPortalFrames: [UInt8: RetainedPortalFrame] = [:]
    private var overlayTexture: MTLTexture?
    private var overlayTextureWidth = 0
    private var overlayTextureHeight = 0
    private var activeTileRects: [ActiveStaticTileRect] = []
    private var pendingTileUploads: [PendingTileUpload] = []
    private var nextTileUploadId: UInt64 = 1
    private var _failNextTileStagingForTesting = false
    private var overlayVersion: UInt64 = 0
    private var cachedTileVertexBuffer: MTLBuffer?
    private var cachedTileVertexVersion: UInt64 = 0
    private var cachedTileVertexCount = 0

    /// Bounded descriptor reuse keyed only by pixel format and dimensions. Never keyed by
    /// `IOSurfaceID`: surfaces can be recycled after deallocation, so texture caching must stay
    /// tied to the live `UseCountedIOSurface` retained alongside each `MTLTexture`.
    private struct TextureDescriptorKey: Equatable {
        let pixelFormat: UInt
        let width: Int
        let height: Int
    }
    private var cachedYTextureDescriptor: (key: TextureDescriptorKey, descriptor: MTLTextureDescriptor)?
    private var cachedUVTextureDescriptor: (key: TextureDescriptorKey, descriptor: MTLTextureDescriptor)?
    private var staticRedrawPending = false
    private var drainScheduled = false
    private var currentVideoSize: CGSize = .zero
    private var viewportRectOverride: CGRect?
    private var viewportContentsScale: CGFloat = 1.0
    private var lastSampleScaleRatio: Float?
    private var lastRenderCompositedPortal = false
    private var lastRenderTileCount = 0
    private var lastRenderTileDrawCalls = 0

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
    /// Testing hook invoked on `renderQueue` after Portal texture binding and before re-checking
    /// session generation, visibility, streamId, and visibility generation to retain the surface.
    var onBeforeRetainPortalForTesting: ((UInt8) -> Void)?
    /// Testing fault-injection flag causing the next tile staging buffer allocation to fail once.
    var failNextTileStagingForTesting: Bool {
        get {
            lock.lock()
            let value = _failNextTileStagingForTesting
            lock.unlock()
            return value
        }
        set {
            lock.lock()
            _failNextTileStagingForTesting = newValue
            lock.unlock()
        }
    }
    /// Testing hook invoked inside `addScheduledHandler` right before re-checking
    /// `sessionGeneration` and calling `drawable.present()`.
    var onBeforeScheduledPresentForTesting: ((UInt64) -> Void)?
    /// Testing hook invoked on `renderQueue` immediately after `layer.nextDrawable()` returns
    /// and before checking for a newer coalesced `pendingFrame`.
    var onAfterNextDrawableForTesting: ((UInt32) -> Void)?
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

    var hasRetainedPortalFrameForTesting: Bool {
        lock.lock()
        let hasPortal = !retainedPortalFrames.isEmpty
        lock.unlock()
        return hasPortal
    }

    func hasRetainedPortalFrameForTesting(streamId: UInt8) -> Bool {
        lock.lock()
        let hasPortal = retainedPortalFrames[streamId] != nil
        lock.unlock()
        return hasPortal
    }

    var hasActiveStaticTileOverlayForTesting: Bool {
        lock.lock()
        let hasTiles = !activeTileRects.isEmpty
        lock.unlock()
        return hasTiles
    }

    var activeStaticTileCountForTesting: Int {
        lock.lock()
        let count = activeTileRects.count
        lock.unlock()
        return count
    }

    var pendingTileUploadCountForTesting: Int {
        lock.lock()
        let count = pendingTileUploads.count
        lock.unlock()
        return count
    }

    var lastRenderCompositedPortalForTesting: Bool {
        lock.lock()
        let composited = lastRenderCompositedPortal
        lock.unlock()
        return composited
    }

    var lastRenderTileCountForTesting: Int {
        lock.lock()
        let count = lastRenderTileCount
        lock.unlock()
        return count
    }

    var lastRenderTileDrawCallsForTesting: Int {
        lock.lock()
        let count = lastRenderTileDrawCalls
        lock.unlock()
        return count
    }

    func hasPendingPortalFrameForTesting(streamId: UInt8) -> Bool {
        lock.lock()
        let hasPending = pendingPortalFrames[streamId] != nil
        lock.unlock()
        return hasPending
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

    private func allocatePortalVisibilityGenLocked() -> UInt64 {
        let gen = nextPortalVisibilityGen
        nextPortalVisibilityGen &+= 1
        if nextPortalVisibilityGen == 0 {
            nextPortalVisibilityGen = 1
        }
        return gen
    }

    private func bumpPortalVisibilityGenLocked(for streamId: UInt8) {
        portalVisibilityGenerations[streamId] = allocatePortalVisibilityGenLocked()
    }

    private func bumpAllPortalVisibilityGenerationsLocked() {
        var affected = Set(portalVisibilityGenerations.keys)
        affected.formUnion(pendingPortalFrames.keys)
        affected.formUnion(retainedPortalFrames.keys)
        if let activeStreamId = portalRect?.streamId {
            affected.insert(activeStreamId)
        }
        for streamId in affected {
            bumpPortalVisibilityGenLocked(for: streamId)
        }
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
              let fragmentFn = library.makeFunction(name: "nv12Fragment"),
              let rgbTileVertexFn = library.makeFunction(name: "rgbTileAtlasVertex"),
              let rgbTileFragmentFn = library.makeFunction(name: "rgbTileFragment")
        else {
            return nil
        }

        let pipelineDesc = MTLRenderPipelineDescriptor()
        pipelineDesc.vertexFunction = vertexFn
        pipelineDesc.fragmentFunction = fragmentFn
        pipelineDesc.colorAttachments[0].pixelFormat = .bgra8Unorm

        let rgbTilePipelineDesc = MTLRenderPipelineDescriptor()
        rgbTilePipelineDesc.vertexFunction = rgbTileVertexFn
        rgbTilePipelineDesc.fragmentFunction = rgbTileFragmentFn
        rgbTilePipelineDesc.colorAttachments[0].pixelFormat = .bgra8Unorm
        rgbTilePipelineDesc.colorAttachments[0].isBlendingEnabled = false

        guard let pipelineState = try? device.makeRenderPipelineState(descriptor: pipelineDesc),
              let rgbTilePipelineState = try? device.makeRenderPipelineState(descriptor: rgbTilePipelineDesc)
        else {
            return nil
        }

        let samplerDesc = MTLSamplerDescriptor()
        samplerDesc.minFilter = .linear
        samplerDesc.magFilter = .linear
        samplerDesc.sAddressMode = .clampToEdge
        samplerDesc.tAddressMode = .clampToEdge

        let nearestSamplerDesc = MTLSamplerDescriptor()
        nearestSamplerDesc.minFilter = .nearest
        nearestSamplerDesc.magFilter = .nearest
        nearestSamplerDesc.sAddressMode = .clampToEdge
        nearestSamplerDesc.tAddressMode = .clampToEdge

        guard let samplerState = device.makeSamplerState(descriptor: samplerDesc),
              let nearestSamplerState = device.makeSamplerState(descriptor: nearestSamplerDesc)
        else {
            return nil
        }

        self.device = device
        self.commandQueue = commandQueue
        self.pipelineState = pipelineState
        self.rgbTilePipelineState = rgbTilePipelineState
        self.samplerState = samplerState
        self.nearestSamplerState = nearestSamplerState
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
        var droppedPrimary: (PendingFrame?, RetainedFrame?) = (nil, nil)
        if self.metalLayer !== layer {
            // Do not advance `sessionGeneration` or clear Portal state here: SwiftUI may recreate
            // the Metal view mid-session while a live session's callback context holds its
            // `rendererGeneration` and static portals do not resend frames. Portal
            // `UseCountedIOSurface` and Metal textures are owned by `self.device`, not the
            // replaced `CAMetalLayer`; real session boundaries advance `sessionGeneration` and
            // clear Portal state via `clearRetainedFrame()`.
            droppedPrimary = (pendingFrame, retainedFrame)
            retainedFrame = nil
            pendingFrame = nil
            retainedPrimaryFrameId = 0
            retainedPrimaryStreamGen = 0
            latestSubmittedPrimaryFrameId = 0
            latestSubmittedPrimaryStreamGen = 0
            overlayTexture = nil
            overlayTextureWidth = 0
            overlayTextureHeight = 0
            activeTileRects.removeAll()
            pendingTileUploads.removeAll()
            overlayVersion &+= 1
            cachedTileVertexBuffer = nil
            cachedTileVertexCount = 0
            staticRedrawPending = false
            currentVideoSize = .zero
            lastRenderCompositedPortal = false
            lastRenderTileCount = 0
            lastRenderTileDrawCalls = 0
            self.metalLayer = layer
        }
        lock.unlock()
        withExtendedLifetime(droppedPrimary) {}
    }

    /// Update the viewport transform produced by Rust `ViewportTouchEngine` and schedule a
    /// coalesced static redraw if a retained frame is available.
    func setViewportRect(_ rect: CGRect, contentsScale: CGFloat) {
        guard rect.width > 0, rect.height > 0, contentsScale > 0 else { return }
        lock.lock()
        let changed = viewportRectOverride != rect || viewportContentsScale != contentsScale
        viewportRectOverride = rect
        viewportContentsScale = contentsScale
        let hasRetained = retainedFrame != nil
        var shouldSchedule = false
        if changed && hasRetained {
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

    /// Update the active Portal overlay rectangle. Passing `nil` or a rect with `visible == false`
    /// removes the overlay immediately on the next coalesced static redraw. When hiding a stream,
    /// both its pending and retained `UseCountedIOSurface` references are released immediately
    /// outside the lock. Invalid non-nil rects or mismatched `expectedRendererGeneration` are
    /// rejected without disturbing existing state.
    @discardableResult
    func setPortalRect(
        _ rect: PluggedInPortalRect?,
        expectedRendererGeneration: UInt64? = nil
    ) -> Bool {
        if let rect, !rect.isValid {
            return false
        }
        lock.lock()
        if let expectedRendererGeneration, expectedRendererGeneration != sessionGeneration {
            lock.unlock()
            return false
        }
        let previous = portalRect
        var droppedPending: [PendingPortalFrame] = []
        var droppedRetained: [RetainedPortalFrame] = []
        if let rect {
            if !rect.visible {
                bumpPortalVisibilityGenLocked(for: rect.streamId)
                if let p = pendingPortalFrames.removeValue(forKey: rect.streamId) {
                    droppedPending.append(p)
                }
                if let r = retainedPortalFrames.removeValue(forKey: rect.streamId) {
                    droppedRetained.append(r)
                }
                if portalRect?.streamId == rect.streamId {
                    portalRect = rect
                }
            } else {
                if let prev = previous, prev.streamId != rect.streamId {
                    bumpPortalVisibilityGenLocked(for: prev.streamId)
                    if let p = pendingPortalFrames.removeValue(forKey: prev.streamId) {
                        droppedPending.append(p)
                    }
                    if let r = retainedPortalFrames.removeValue(forKey: prev.streamId) {
                        droppedRetained.append(r)
                    }
                }
                if previous == nil || previous?.visible != true || previous?.streamId != rect.streamId {
                    bumpPortalVisibilityGenLocked(for: rect.streamId)
                }
                portalRect = rect
            }
        } else {
            bumpAllPortalVisibilityGenerationsLocked()
            droppedPending = Array(pendingPortalFrames.values)
            droppedRetained = Array(retainedPortalFrames.values)
            pendingPortalFrames.removeAll()
            retainedPortalFrames.removeAll()
            portalRect = nil
        }
        let changed = previous != portalRect
            || !droppedPending.isEmpty
            || !droppedRetained.isEmpty
        let hasRetained = retainedFrame != nil
        var shouldSchedule = false
        if changed && hasRetained {
            staticRedrawPending = true
            if !drainScheduled {
                drainScheduled = true
                shouldSchedule = true
            }
        }
        lock.unlock()
        // Release use-counted surfaces outside `lock`.
        withExtendedLifetime(droppedPending) {}
        withExtendedLifetime(droppedRetained) {}

        if shouldSchedule {
            renderQueue.async { [weak self] in
                self?.drainPendingWork()
            }
        }
        return true
    }

    /// Enqueue a zero-copy Portal `IOSurface` using latest-frame-wins coalescing per `streamId`.
    /// Never blocks the decode thread and never inflates primary `onFramePresented` telemetry.
    func enqueuePortalFrame(
        streamId: UInt8,
        frameId: UInt32,
        width: Int,
        height: Int,
        iosurface: IOSurfaceRef,
        expectedRendererGeneration: UInt64? = nil
    ) {
        guard streamId >= 1, streamId <= 15, width >= 2, height >= 2 else { return }
        let counted = UseCountedIOSurface(iosurface)

        lock.lock()
        if let expectedRendererGeneration, expectedRendererGeneration != sessionGeneration {
            lock.unlock()
            withExtendedLifetime(counted) {}
            return
        }
        guard portalRect?.visible == true, portalRect?.streamId == streamId,
              let visibilityGen = portalVisibilityGenerations[streamId], visibilityGen != 0
        else {
            lock.unlock()
            withExtendedLifetime(counted) {}
            return
        }
        let gen = sessionGeneration
        let overwritten = pendingPortalFrames.updateValue(
            PendingPortalFrame(
                streamId: streamId,
                frameId: frameId,
                width: width,
                height: height,
                surface: counted,
                generation: gen,
                visibilityGen: visibilityGen
            ),
            forKey: streamId
        )
        let shouldRedraw = retainedFrame != nil
        var shouldSchedule = false
        if shouldRedraw {
            staticRedrawPending = true
            if !drainScheduled {
                drainScheduled = true
                shouldSchedule = true
            }
        }
        lock.unlock()
        // Release any superseded surface outside `lock`.
        withExtendedLifetime(overwritten) {}

        if shouldSchedule {
            renderQueue.async { [weak self] in
                self?.drainPendingWork()
            }
        }
    }

    /// Clear all pending and retained Portal surfaces and schedule a redraw if a visible portal
    /// was active over a retained primary frame.
    func clearPortalFrames() {
        lock.lock()
        bumpAllPortalVisibilityGenerationsLocked()
        let oldPending = pendingPortalFrames
        let oldRetained = retainedPortalFrames
        pendingPortalFrames.removeAll()
        retainedPortalFrames.removeAll()
        let hadPortal = !oldPending.isEmpty || !oldRetained.isEmpty
        let shouldRedraw = hadPortal && retainedFrame != nil && portalRect?.visible == true
        var shouldSchedule = false
        if shouldRedraw {
            staticRedrawPending = true
            if !drainScheduled {
                drainScheduled = true
                shouldSchedule = true
            }
        }
        lock.unlock()
        // Release use-counted surfaces outside `lock`.
        withExtendedLifetime(oldPending) {}
        withExtendedLifetime(oldRetained) {}

        if shouldSchedule {
            renderQueue.async { [weak self] in
                self?.drainPendingWork()
            }
        }
    }

    /// Upload a lossless RGBA8 static tile patch into the lazy full-frame `Rgba8Unorm` overlay
    /// atlas and schedule a coalesced single-pass static redraw. Returns `false` if generation,
    /// primary frame/streamGen identity, payload size, or bounds validation fails.
    @discardableResult
    func applyStaticTilePatch(
        _ patch: PluggedInStaticTilePatch,
        expectedRendererGeneration: UInt64? = nil
    ) -> Bool {
        guard patch.hasValidPayload else { return false }

        lock.lock()
        let gen = sessionGeneration
        if let expectedRendererGeneration, expectedRendererGeneration != gen {
            lock.unlock()
            return false
        }
        guard let retained = retainedFrame,
              retained.generation == gen,
              patch.fits(inFrameWidth: retained.width, height: retained.height)
        else {
            lock.unlock()
            return false
        }
        if latestSubmittedPrimaryFrameId != 0 {
            guard patch.frameId != 0,
                  patch.frameId == latestSubmittedPrimaryFrameId,
                  patch.frameId >= retainedPrimaryFrameId,
                  patch.streamGen == latestSubmittedPrimaryStreamGen
            else {
                lock.unlock()
                return false
            }
        }
        let targetWidth = retained.width
        let targetHeight = retained.height
        let needsAtlasAlloc = (overlayTexture == nil
            || overlayTextureWidth != targetWidth
            || overlayTextureHeight != targetHeight)
        lock.unlock()

        var newlyAllocatedTexture: MTLTexture?
        if needsAtlasAlloc {
            let texDesc = MTLTextureDescriptor.texture2DDescriptor(
                pixelFormat: .rgba8Unorm,
                width: targetWidth,
                height: targetHeight,
                mipmapped: false
            )
            texDesc.usage = .shaderRead
            guard let texture = device.makeTexture(descriptor: texDesc) else {
                return false
            }
            newlyAllocatedTexture = texture
        }

        let newRect = ActiveStaticTileRect(
            x: patch.x,
            y: patch.y,
            width: patch.width,
            height: patch.height,
            frameId: patch.frameId,
            streamGen: patch.streamGen,
            generation: gen
        )

        lock.lock()
        // Re-check generation, frame identity, and bounds under lock so a clear, resize, or newer
        // frame racing lazy atlas allocation drops this patch cleanly without mutating the atlas.
        guard sessionGeneration == gen,
              let currentRetained = retainedFrame,
              currentRetained.generation == gen,
              currentRetained.width == targetWidth,
              currentRetained.height == targetHeight,
              patch.fits(inFrameWidth: currentRetained.width, height: currentRetained.height)
        else {
            lock.unlock()
            return false
        }
        if latestSubmittedPrimaryFrameId != 0 {
            guard patch.frameId != 0,
                  patch.frameId == latestSubmittedPrimaryFrameId,
                  patch.frameId >= retainedPrimaryFrameId,
                  patch.streamGen == latestSubmittedPrimaryStreamGen
            else {
                lock.unlock()
                return false
            }
        }
        if overlayTexture == nil
            || overlayTextureWidth != targetWidth
            || overlayTextureHeight != targetHeight
        {
            guard let tex = newlyAllocatedTexture else {
                lock.unlock()
                return false
            }
            overlayTexture = tex
            overlayTextureWidth = targetWidth
            overlayTextureHeight = targetHeight
            activeTileRects.removeAll(keepingCapacity: true)
            pendingTileUploads.removeAll(keepingCapacity: true)
            overlayVersion &+= 1
            cachedTileVertexBuffer = nil
            cachedTileVertexCount = 0
        }
        guard overlayTexture != nil else {
            lock.unlock()
            return false
        }

        // Queue pixel data for GPU-ordered MTLBlitCommandEncoder upload inside the next render
        // command buffer rather than mutating the atlas from the CPU while a GPU pass may read it.
        pendingTileUploads.removeAll { existing in
            existing.generation != gen || existing.isCovered(by: newRect)
        }
        let uploadId = nextTileUploadId
        nextTileUploadId &+= 1
        if nextTileUploadId == 0 {
            nextTileUploadId = 1
        }
        var compositedInPlace = false
        for idx in stride(from: pendingTileUploads.count - 1, through: 0, by: -1) {
            let matchesIdentity = pendingTileUploads[idx].generation == gen
                && pendingTileUploads[idx].frameId == patch.frameId
                && pendingTileUploads[idx].streamGen == patch.streamGen
            guard matchesIdentity else { continue }
            if pendingTileUploads[idx].contains(newRect) {
                let ex = pendingTileUploads[idx].x
                let ey = pendingTileUploads[idx].y
                let ew = pendingTileUploads[idx].width
                let eh = pendingTileUploads[idx].height
                let expectedDstBytes = ew * eh * 4
                let srcRowBytes = patch.width * 4
                let dx = patch.x - ex
                let dy = patch.y - ey
                patch.rgbaBytes.withUnsafeBytes { srcRaw in
                    guard let srcBase = srcRaw.baseAddress,
                          srcRaw.count == srcRowBytes * patch.height
                    else {
                        return
                    }
                    pendingTileUploads[idx].rgbaBytes.withUnsafeMutableBytes { dstRaw in
                        guard let dstBase = dstRaw.baseAddress,
                              dstRaw.count == expectedDstBytes
                        else {
                            return
                        }
                        for row in 0..<patch.height {
                            let srcPtr = srcBase.advanced(by: row * srcRowBytes)
                            let dstPtr = dstBase.advanced(by: ((dy + row) * ew + dx) * 4)
                            memcpy(dstPtr, srcPtr, srcRowBytes)
                        }
                    }
                }
                pendingTileUploads[idx].uploadId = uploadId
                compositedInPlace = true
                break
            }
            if pendingTileUploads[idx].intersects(newRect) {
                // Preserve painter's order when a newer pending upload partially overlaps `newRect`.
                break
            }
        }
        if !compositedInPlace {
            if pendingTileUploads.count >= Self.maxStaticTiles {
                let evicted = pendingTileUploads.removeFirst()
                let evictedRect = ActiveStaticTileRect(
                    x: evicted.x,
                    y: evicted.y,
                    width: evicted.width,
                    height: evicted.height,
                    frameId: evicted.frameId,
                    streamGen: evicted.streamGen,
                    generation: evicted.generation
                )
                let beforeCount = activeTileRects.count
                activeTileRects.removeAll { existing in
                    existing.generation == evictedRect.generation
                        && existing.frameId == evictedRect.frameId
                        && existing.streamGen == evictedRect.streamGen
                        && existing.intersects(evictedRect)
                }
                if activeTileRects.count != beforeCount {
                    overlayVersion &+= 1
                    cachedTileVertexBuffer = nil
                    cachedTileVertexCount = 0
                }
            }
            pendingTileUploads.append(PendingTileUpload(
                uploadId: uploadId,
                x: patch.x,
                y: patch.y,
                width: patch.width,
                height: patch.height,
                rgbaBytes: patch.rgbaBytes,
                frameId: patch.frameId,
                streamGen: patch.streamGen,
                generation: gen
            ))
        }

        let alreadyCovered = activeTileRects.contains { existing in
            existing.frameId == newRect.frameId
                && existing.streamGen == newRect.streamGen
                && existing.generation == newRect.generation
                && existing.contains(newRect)
        }
        if !alreadyCovered {
            // Preserve strict FIFO insertion order after removing any covered earlier quads.
            activeTileRects.removeAll { existing in
                newRect.contains(existing)
            }
            if activeTileRects.count >= Self.maxStaticTiles {
                activeTileRects.removeFirst()
            }
            activeTileRects.append(newRect)
            overlayVersion &+= 1
            cachedTileVertexBuffer = nil
            cachedTileVertexCount = 0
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
        return true
    }

    /// Clear all active lossless static RGB tile overlays and schedule a coalesced redraw if a
    /// retained primary frame exists. Retains the atlas backing texture for fast reuse.
    func clearStaticTileOverlay() {
        lock.lock()
        let hadTiles = !activeTileRects.isEmpty || !pendingTileUploads.isEmpty
        activeTileRects.removeAll(keepingCapacity: true)
        pendingTileUploads.removeAll(keepingCapacity: true)
        overlayVersion &+= 1
        cachedTileVertexBuffer = nil
        cachedTileVertexCount = 0
        var shouldSchedule = false
        if hadTiles && retainedFrame != nil {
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

    /// Clear the retained static frame, Portal frames, and static RGB tile overlay, and advance
    /// `sessionGeneration` so any in-flight bind or presentation callback from the previous session
    /// is discarded.
    @discardableResult
    func clearRetainedFrame() -> UInt64 {
        presentLock.lock()
        defer { presentLock.unlock() }
        lock.lock()
        sessionGeneration &+= 1
        let nextGeneration = sessionGeneration
        bumpAllPortalVisibilityGenerationsLocked()
        let oldPending = pendingFrame
        let oldRetained = retainedFrame
        let oldPendingPortals = pendingPortalFrames
        let oldRetainedPortals = retainedPortalFrames
        let oldOverlayTexture = overlayTexture
        let oldTileVertexBuffer = cachedTileVertexBuffer
        retainedFrame = nil
        pendingFrame = nil
        retainedPrimaryFrameId = 0
        retainedPrimaryStreamGen = 0
        latestSubmittedPrimaryFrameId = 0
        latestSubmittedPrimaryStreamGen = 0
        portalRect = nil
        pendingPortalFrames.removeAll()
        retainedPortalFrames.removeAll()
        overlayTexture = nil
        overlayTextureWidth = 0
        overlayTextureHeight = 0
        activeTileRects.removeAll()
        pendingTileUploads.removeAll()
        overlayVersion &+= 1
        cachedTileVertexBuffer = nil
        cachedTileVertexCount = 0
        staticRedrawPending = false
        currentVideoSize = .zero
        lastRenderCompositedPortal = false
        lastRenderTileCount = 0
        lastRenderTileDrawCalls = 0
        lock.unlock()
        // Release all use-counted surfaces and GPU buffers outside `lock`.
        _ = (oldPending, oldRetained, oldPendingPortals, oldRetainedPortals, oldOverlayTexture, oldTileVertexBuffer)
        return nextGeneration
    }

    /// Enqueue a newly decoded `IOSurface` (already retained by caller) using latest-frame-wins
    /// coalescing so the Rust decode thread never blocks on GPU drawable availability.
    /// Automatically clears active static RGB tile rects in O(1) while retaining the atlas
    /// texture for instant reuse on the next settle (dropping it only when dimensions change).
    func enqueueFrame(
        frameId: UInt32,
        width: Int,
        height: Int,
        iosurface: IOSurfaceRef,
        sessionGeneration externalSessionGeneration: UInt64? = nil,
        expectedRendererGeneration: UInt64? = nil,
        streamGen: UInt32 = 0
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
            streamGen: streamGen,
            width: width,
            height: height,
            surface: counted,
            generation: gen,
            sessionGeneration: externalSessionGeneration
        )
        latestSubmittedPrimaryFrameId = frameId
        latestSubmittedPrimaryStreamGen = streamGen
        // Automatically invalidate static lossless tile rects in O(1) on every new motion frame,
        // retaining the backing atlas texture unless dimensions changed.
        if !activeTileRects.isEmpty || !pendingTileUploads.isEmpty {
            activeTileRects.removeAll(keepingCapacity: true)
            pendingTileUploads.removeAll(keepingCapacity: true)
            overlayVersion &+= 1
            cachedTileVertexBuffer = nil
            cachedTileVertexCount = 0
        }
        var droppedOverlayTexture: MTLTexture?
        if overlayTexture != nil && (overlayTextureWidth != width || overlayTextureHeight != height) {
            droppedOverlayTexture = overlayTexture
            overlayTexture = nil
            overlayTextureWidth = 0
            overlayTextureHeight = 0
        }
        let sizeChanged = currentVideoSize != newSize
        currentVideoSize = newSize
        let shouldSchedule = !drainScheduled
        if shouldSchedule {
            drainScheduled = true
        }
        lock.unlock()
        _ = droppedOverlayTexture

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
            let activePortalRect = portalRect
            var nextPortalFrame: PendingPortalFrame?
            var droppedStalePortal: PendingPortalFrame?
            if let rect = activePortalRect, rect.visible {
                if let candidate = pendingPortalFrames.removeValue(forKey: rect.streamId) {
                    if candidate.visibilityGen == portalVisibilityGenerations[rect.streamId] {
                        nextPortalFrame = candidate
                    } else {
                        droppedStalePortal = candidate
                    }
                }
            }
            let shouldRedrawStatic = (nextFrame == nil) && (staticRedrawPending || nextPortalFrame != nil)
            if nextFrame != nil || shouldRedrawStatic {
                staticRedrawPending = false
            }
            let layer = metalLayer
            let existingRetained = retainedFrame
            let overrideRect = viewportRectOverride
            let contentsScale = viewportContentsScale
            let beforeRetainHook = onBeforeRetainForTesting
            let beforeRetainPortalHook = onBeforeRetainPortalForTesting
            if nextFrame == nil && !shouldRedrawStatic {
                drainScheduled = false
                lock.unlock()
                withExtendedLifetime(droppedStalePortal) {}
                return
            }
            lock.unlock()
            withExtendedLifetime(droppedStalePortal) {}

            // Bind any pending Portal frame for the visible stream BEFORE checking `metalLayer`,
            // because `bindTextures(surface:width:height:)` depends only on `self.device`, not
            // `layer`. Retaining the portal textures here ensures static portal frames drained
            // while `metalLayer == nil` (before `attach(layer:)` or during layer replacement) are
            // never dropped and composite immediately once a layer and primary frame arrive.
            if let portalFrame = nextPortalFrame, portalFrame.generation == currentGen {
                if let boundPortal = bindTextures(
                    surface: portalFrame.surface,
                    width: portalFrame.width,
                    height: portalFrame.height
                ) {
                    beforeRetainPortalHook?(portalFrame.streamId)
                    let retainedPortal = RetainedPortalFrame(
                        streamId: portalFrame.streamId,
                        frameId: portalFrame.frameId,
                        width: portalFrame.width,
                        height: portalFrame.height,
                        surface: portalFrame.surface,
                        yTex: boundPortal.yTex,
                        uvTex: boundPortal.uvTex,
                        colorParams: boundPortal.colorParams,
                        generation: portalFrame.generation,
                        visibilityGen: portalFrame.visibilityGen
                    )
                    lock.lock()
                    let oldPortal: RetainedPortalFrame?
                    let discardedPortal: RetainedPortalFrame?
                    if sessionGeneration == portalFrame.generation,
                       portalRect?.visible == true,
                       portalRect?.streamId == portalFrame.streamId,
                       portalVisibilityGenerations[portalFrame.streamId] == portalFrame.visibilityGen
                    {
                        oldPortal = retainedPortalFrames.updateValue(
                            retainedPortal,
                            forKey: portalFrame.streamId
                        )
                        discardedPortal = nil
                    } else {
                        oldPortal = nil
                        discardedPortal = retainedPortal
                    }
                    lock.unlock()
                    withExtendedLifetime(oldPortal) {}
                    withExtendedLifetime(discardedPortal) {}
                }
            }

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
                    retainedPrimaryFrameId = frame.frameId
                    retainedPrimaryStreamGen = frame.streamGen
                    let latestOverrideRect = viewportRectOverride
                    let latestContentsScale = viewportContentsScale
                    lock.unlock()

                    let needsDeferredRetry = render(
                        retained: bound,
                        frameId: frame.frameId,
                        isStaticRedraw: false,
                        to: layer,
                        overrideRect: latestOverrideRect,
                        contentsScale: latestContentsScale
                    )
                    if needsDeferredRetry {
                        scheduleDeferredTileRetry(forGeneration: frame.generation)
                        return
                    }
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
                let needsDeferredRetry = render(
                    retained: bound,
                    frameId: 0,
                    isStaticRedraw: true,
                    to: layer,
                    overrideRect: overrideRect,
                    contentsScale: contentsScale
                )
                if needsDeferredRetry {
                    scheduleDeferredTileRetry(forGeneration: bound.generation)
                    return
                }
            }
        }
    }

    private func scheduleDeferredTileRetry(forGeneration generation: UInt64) {
        lock.lock()
        drainScheduled = false
        let shouldRetry = staticRedrawPending && sessionGeneration == generation
        lock.unlock()
        guard shouldRetry else { return }
        renderQueue.asyncAfter(deadline: .now() + .milliseconds(16)) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            guard self.staticRedrawPending, !self.drainScheduled else {
                self.lock.unlock()
                return
            }
            self.drainScheduled = true
            self.lock.unlock()
            self.drainPendingWork()
        }
    }

    private static func cachedTextureDescriptor(
        pixelFormat: MTLPixelFormat,
        width: Int,
        height: Int,
        cache: inout (key: TextureDescriptorKey, descriptor: MTLTextureDescriptor)?
    ) -> MTLTextureDescriptor {
        let key = TextureDescriptorKey(
            pixelFormat: pixelFormat.rawValue,
            width: width,
            height: height
        )
        if let cached = cache, cached.key == key {
            return cached.descriptor
        }
        let descriptor = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: pixelFormat,
            width: width,
            height: height,
            mipmapped: false
        )
        descriptor.usage = .shaderRead
        cache = (key, descriptor)
        return descriptor
    }

    private func bindTextures(
        surface: UseCountedIOSurface,
        width: Int,
        height: Int
    ) -> (yTex: MTLTexture, uvTex: MTLTexture, colorParams: SIMD4<Float>)? {
        guard width >= 2, height >= 2 else { return nil }

        let osType = IOSurfaceGetPixelFormat(surface.surface)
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

        let yDesc = Self.cachedTextureDescriptor(
            pixelFormat: is10Bit ? .r16Unorm : .r8Unorm,
            width: width,
            height: height,
            cache: &cachedYTextureDescriptor
        )
        let uvDesc = Self.cachedTextureDescriptor(
            pixelFormat: is10Bit ? .rg16Unorm : .rg8Unorm,
            width: max(1, width / uvWidthDiv),
            height: max(1, height / uvHeightDiv),
            cache: &cachedUVTextureDescriptor
        )

        guard let yTex = device.makeTexture(descriptor: yDesc, iosurface: surface.surface, plane: 0),
              let uvTex = device.makeTexture(descriptor: uvDesc, iosurface: surface.surface, plane: 1)
        else {
            return nil
        }

        return (yTex, uvTex, colorParams)
    }

    private func bindTextures(for frame: PendingFrame) -> RetainedFrame? {
        guard let bound = bindTextures(surface: frame.surface, width: frame.width, height: frame.height) else {
            return nil
        }
        return RetainedFrame(
            frameId: frame.frameId,
            streamGen: frame.streamGen,
            width: frame.width,
            height: frame.height,
            surface: frame.surface,
            yTex: bound.yTex,
            uvTex: bound.uvTex,
            colorParams: bound.colorParams,
            generation: frame.generation,
            sessionGeneration: frame.sessionGeneration
        )
    }

    private func snapshotOverlaysLocked(for retained: RetainedFrame) -> (
        portalRect: PluggedInPortalRect?,
        portalFrame: RetainedPortalFrame?,
        overlayTexture: MTLTexture?,
        tileVertexBuffer: MTLBuffer?,
        tileCount: Int,
        pendingUploads: [PendingTileUpload]
    ) {
        let generation = retained.generation
        guard sessionGeneration == generation else {
            return (nil, nil, nil, nil, 0, [])
        }
        let tileFrameMatches = (latestSubmittedPrimaryFrameId == 0)
            || (retained.frameId == latestSubmittedPrimaryFrameId
                && retained.streamGen == latestSubmittedPrimaryStreamGen)
        var resolvedOverlayTex: MTLTexture?
        var resolvedTileVB: MTLBuffer?
        var resolvedTileCount = 0
        var uploadsToBlit: [PendingTileUpload] = []
        if tileFrameMatches,
           let atlas = overlayTexture,
           overlayTextureWidth == retained.width,
           overlayTextureHeight == retained.height,
           !activeTileRects.isEmpty
        {
            let matchingRects = activeTileRects.filter { rect in
                rect.generation == generation
                    && (latestSubmittedPrimaryFrameId == 0
                        || (rect.frameId == retained.frameId && rect.streamGen == retained.streamGen))
            }
            if !matchingRects.isEmpty {
                let count = matchingRects.count
                if matchingRects.count == activeTileRects.count,
                   let cached = cachedTileVertexBuffer,
                   cachedTileVertexVersion == overlayVersion,
                   cachedTileVertexCount == count
                {
                    resolvedOverlayTex = atlas
                    resolvedTileVB = cached
                    resolvedTileCount = count
                } else {
                    let vw = Double(overlayTextureWidth)
                    let vh = Double(overlayTextureHeight)
                    var uvs: [SIMD2<Float>] = []
                    uvs.reserveCapacity(count * 6)
                    for r in matchingRects {
                        let u0 = Float(Double(r.x) / vw)
                        let u1 = Float(Double(r.x + r.width) / vw)
                        let v0 = Float(Double(r.y) / vh)
                        let v1 = Float(Double(r.y + r.height) / vh)
                        uvs.append(SIMD2<Float>(u0, v0))
                        uvs.append(SIMD2<Float>(u0, v1))
                        uvs.append(SIMD2<Float>(u1, v1))
                        uvs.append(SIMD2<Float>(u0, v0))
                        uvs.append(SIMD2<Float>(u1, v1))
                        uvs.append(SIMD2<Float>(u1, v0))
                    }
                    let builtBuffer = uvs.withUnsafeBytes { raw -> MTLBuffer? in
                        guard let base = raw.baseAddress, raw.count > 0 else { return nil }
                        return device.makeBuffer(
                            bytes: base,
                            length: raw.count,
                            options: .storageModeShared
                        )
                    }
                    if let builtBuffer {
                        resolvedOverlayTex = atlas
                        resolvedTileVB = builtBuffer
                        resolvedTileCount = count
                        if matchingRects.count == activeTileRects.count {
                            cachedTileVertexBuffer = builtBuffer
                            cachedTileVertexVersion = overlayVersion
                            cachedTileVertexCount = count
                        }
                    }
                }
                if resolvedOverlayTex != nil && !pendingTileUploads.isEmpty {
                    uploadsToBlit = pendingTileUploads.filter { upload in
                        upload.generation == generation
                            && (latestSubmittedPrimaryFrameId == 0
                                || (upload.frameId == retained.frameId && upload.streamGen == retained.streamGen))
                    }
                }
            }
        }
        if let rect = portalRect, rect.visible,
           let portal = retainedPortalFrames[rect.streamId],
           portal.generation == generation,
           portal.visibilityGen == portalVisibilityGenerations[rect.streamId]
        {
            return (rect, portal, resolvedOverlayTex, resolvedTileVB, resolvedTileCount, uploadsToBlit)
        }
        return (nil, nil, resolvedOverlayTex, resolvedTileVB, resolvedTileCount, uploadsToBlit)
    }

    private func encodePendingTileBlits(
        commandBuffer: MTLCommandBuffer,
        atlas: MTLTexture?,
        uploads: [PendingTileUpload]
    ) -> (stagingBuffers: [MTLBuffer], completedUploadIds: Set<UInt64>, failedAny: Bool) {
        guard !uploads.isEmpty else {
            return ([], [], false)
        }
        guard let atlas, let blit = commandBuffer.makeBlitCommandEncoder() else {
            return ([], [], true)
        }
        var stagingBuffers: [MTLBuffer] = []
        var completedUploadIds: Set<UInt64> = []
        var failedAny = false
        stagingBuffers.reserveCapacity(uploads.count)
        for upload in uploads {
            let bytesPerRow = upload.width * 4
            let expectedBytes = bytesPerRow * upload.height
            guard upload.rgbaBytes.count == expectedBytes,
                  upload.x >= 0, upload.y >= 0,
                  upload.x + upload.width <= atlas.width,
                  upload.y + upload.height <= atlas.height
            else {
                continue
            }
            lock.lock()
            let injectFailure = _failNextTileStagingForTesting
            if injectFailure {
                _failNextTileStagingForTesting = false
            }
            lock.unlock()
            let staging: MTLBuffer?
            if injectFailure {
                staging = nil
            } else {
                staging = upload.rgbaBytes.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress, raw.count == expectedBytes else { return nil }
                    return device.makeBuffer(bytes: base, length: raw.count, options: .storageModeShared)
                }
            }
            guard let staging else {
                failedAny = true
                break
            }
            stagingBuffers.append(staging)
            blit.copy(
                from: staging,
                sourceOffset: 0,
                sourceBytesPerRow: bytesPerRow,
                sourceBytesPerImage: expectedBytes,
                sourceSize: MTLSize(width: upload.width, height: upload.height, depth: 1),
                to: atlas,
                destinationSlice: 0,
                destinationLevel: 0,
                destinationOrigin: MTLOrigin(x: upload.x, y: upload.y, z: 0)
            )
            completedUploadIds.insert(upload.uploadId)
        }
        blit.endEncoding()
        return (stagingBuffers, completedUploadIds, failedAny)
    }

    private func encodeSingleRenderPass(
        encoder: MTLRenderCommandEncoder,
        retained: RetainedFrame,
        portalRect: PluggedInPortalRect?,
        portalFrame: RetainedPortalFrame?,
        overlayTexture: MTLTexture?,
        tileVertexBuffer: MTLBuffer?,
        tileCount: Int,
        drawableWidth dw: Double,
        drawableHeight dh: Double,
        overrideRect: CGRect?,
        contentsScale: CGFloat
    ) -> Float {
        let vw = Double(retained.width)
        let vh = Double(retained.height)

        let primaryViewportRect: CGRect
        let effectiveScale: CGFloat
        if let rect = overrideRect, rect.width > 0, rect.height > 0, contentsScale > 0 {
            primaryViewportRect = rect
            effectiveScale = contentsScale
        } else {
            let drawableAspect = dw / dh
            let videoAspect = vw / vh
            if videoAspect > drawableAspect {
                let h = dw / videoAspect
                primaryViewportRect = CGRect(x: 0, y: (dh - h) * 0.5, width: dw, height: h)
            } else {
                let w = dh * videoAspect
                primaryViewportRect = CGRect(x: (dw - w) * 0.5, y: 0, width: w, height: dh)
            }
            effectiveScale = 1.0
        }

        var quadUniform = computeMetalQuadNdc(
            drawableWidth: dw,
            drawableHeight: dh,
            viewportRect: primaryViewportRect,
            contentsScale: effectiveScale
        )
        let contentPxW = Double(primaryViewportRect.width * effectiveScale)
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

        // Composite all active lossless static RGB tiles from the full-frame atlas in ONE draw call.
        if let overlayTexture, let tileVertexBuffer, tileCount > 0 {
            encoder.setRenderPipelineState(rgbTilePipelineState)
            encoder.setVertexBuffer(tileVertexBuffer, offset: 0, index: 0)
            encoder.setVertexBytes(&quadUniform, length: MemoryLayout<SIMD4<Float>>.stride, index: 1)
            encoder.setFragmentTexture(overlayTexture, index: 0)
            encoder.setFragmentSamplerState(nearestSamplerState, index: 0)
            encoder.drawPrimitives(type: .triangle, vertexStart: 0, vertexCount: tileCount * 6)
        }

        // Composite the active secondary Portal IOSurface in the exact same single render pass.
        if let portalRect, let portalFrame {
            var portalQuad = computePortalSubQuadNdc(
                primaryViewportRect: primaryViewportRect,
                portalRect: portalRect,
                drawableWidth: dw,
                drawableHeight: dh,
                contentsScale: effectiveScale
            )
            if portalQuad.z > portalQuad.x, portalQuad.w > portalQuad.y {
                let pw = Double(portalFrame.width)
                let ph = Double(portalFrame.height)
                let portalContentPxW = Double(
                    (min(1.0, Double(portalRect.normX) + Double(portalRect.normW)) - Double(portalRect.normX))
                        * Double(primaryViewportRect.width)
                        * Double(effectiveScale)
                )
                var portalColorParams = portalFrame.colorParams
                var portalSampleParams = SIMD4<Float>(
                    Float(1.0 / max(1.0, pw)),
                    Float(1.0 / max(1.0, ph)),
                    Float(portalContentPxW / max(1.0, pw)),
                    0.0
                )
                encoder.setRenderPipelineState(pipelineState)
                encoder.setVertexBytes(&portalQuad, length: MemoryLayout<SIMD4<Float>>.stride, index: 0)
                encoder.setFragmentTexture(portalFrame.yTex, index: 0)
                encoder.setFragmentTexture(portalFrame.uvTex, index: 1)
                encoder.setFragmentSamplerState(samplerState, index: 0)
                encoder.setFragmentBytes(&portalColorParams, length: MemoryLayout<SIMD4<Float>>.stride, index: 0)
                encoder.setFragmentBytes(&portalSampleParams, length: MemoryLayout<SIMD4<Float>>.stride, index: 1)
                encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)
            }
        }

        return scaleRatio
    }

    /// Render the currently retained primary frame, active static RGB tiles, and active Portal
    /// surface into an offscreen `.bgra8Unorm` texture using the exact same single-pass encoder.
    @discardableResult
    func renderToTextureForTesting(
        destination: MTLTexture,
        overrideRect: CGRect? = nil,
        contentsScale: CGFloat = 1.0
    ) -> Bool {
        guard destination.pixelFormat == .bgra8Unorm,
              destination.usage.contains(.renderTarget),
              destination.width >= 1,
              destination.height >= 1
        else {
            return false
        }

        let snapshot: (
            retained: RetainedFrame,
            portalRect: PluggedInPortalRect?,
            portalFrame: RetainedPortalFrame?,
            overlayTexture: MTLTexture?,
            tileVertexBuffer: MTLBuffer?,
            tileCount: Int,
            pendingUploads: [PendingTileUpload]
        )? = renderQueue.sync {
            lock.lock()
            defer { lock.unlock() }
            guard let retained = retainedFrame, retained.generation == sessionGeneration else {
                return nil
            }
            let overlays = snapshotOverlaysLocked(for: retained)
            return (
                retained,
                overlays.portalRect,
                overlays.portalFrame,
                overlays.overlayTexture,
                overlays.tileVertexBuffer,
                overlays.tileCount,
                overlays.pendingUploads
            )
        }

        guard let snapshot,
              let commandBuffer = commandQueue.makeCommandBuffer()
        else {
            return false
        }

        let blitResult = encodePendingTileBlits(
            commandBuffer: commandBuffer,
            atlas: snapshot.overlayTexture,
            uploads: snapshot.pendingUploads
        )
        let heldTileStagingBuffers = blitResult.stagingBuffers
        let effectiveTileCount = blitResult.failedAny ? 0 : snapshot.tileCount

        let passDesc = MTLRenderPassDescriptor()
        passDesc.colorAttachments[0].texture = destination
        passDesc.colorAttachments[0].loadAction = .clear
        passDesc.colorAttachments[0].storeAction = .store
        passDesc.colorAttachments[0].clearColor = MTLClearColor(red: 0, green: 0, blue: 0, alpha: 1)

        guard let encoder = commandBuffer.makeRenderCommandEncoder(descriptor: passDesc) else {
            if !snapshot.pendingUploads.isEmpty {
                lock.lock()
                if sessionGeneration == snapshot.retained.generation && !pendingTileUploads.isEmpty {
                    staticRedrawPending = true
                }
                lock.unlock()
            }
            return false
        }

        let scaleRatio = encodeSingleRenderPass(
            encoder: encoder,
            retained: snapshot.retained,
            portalRect: snapshot.portalRect,
            portalFrame: snapshot.portalFrame,
            overlayTexture: snapshot.overlayTexture,
            tileVertexBuffer: snapshot.tileVertexBuffer,
            tileCount: effectiveTileCount,
            drawableWidth: Double(destination.width),
            drawableHeight: Double(destination.height),
            overrideRect: overrideRect,
            contentsScale: contentsScale
        )
        encoder.endEncoding()

        let heldSurface = snapshot.retained.surface
        let heldPortalSurface = snapshot.portalFrame?.surface
        let heldOverlayTexture = snapshot.overlayTexture
        let heldTileVertexBuffer = snapshot.tileVertexBuffer
        commandBuffer.addCompletedHandler { _ in
            withExtendedLifetime(heldSurface) {}
            withExtendedLifetime(heldPortalSurface) {}
            withExtendedLifetime(heldOverlayTexture) {}
            withExtendedLifetime(heldTileVertexBuffer) {}
            withExtendedLifetime(heldTileStagingBuffers) {}
        }

        lock.lock()
        let stillCurrent = (sessionGeneration == snapshot.retained.generation)
        let tileFenceOk = (effectiveTileCount == 0 && blitResult.completedUploadIds.isEmpty)
            || (latestSubmittedPrimaryFrameId == 0)
            || (snapshot.retained.frameId == latestSubmittedPrimaryFrameId
                && snapshot.retained.streamGen == latestSubmittedPrimaryStreamGen)
        guard stillCurrent && tileFenceOk else {
            lock.unlock()
            return false
        }
        if !blitResult.completedUploadIds.isEmpty {
            pendingTileUploads.removeAll { blitResult.completedUploadIds.contains($0.uploadId) }
        }
        if blitResult.failedAny && !pendingTileUploads.isEmpty {
            staticRedrawPending = true
        } else if !blitResult.failedAny && pendingTileUploads.isEmpty {
            staticRedrawPending = false
        }
        lastSampleScaleRatio = scaleRatio
        lastRenderCompositedPortal = (snapshot.portalFrame != nil)
        lastRenderTileCount = effectiveTileCount
        lastRenderTileDrawCalls = effectiveTileCount > 0 ? 1 : 0
        lock.unlock()

        commandBuffer.commit()
        commandBuffer.waitUntilCompleted()
        return commandBuffer.status == .completed
    }

    @discardableResult
    private func render(
        retained: RetainedFrame,
        frameId: UInt32,
        isStaticRedraw: Bool,
        to layer: CAMetalLayer,
        overrideRect: CGRect?,
        contentsScale: CGFloat
    ) -> Bool {
        guard isCurrentGeneration(retained.generation) else {
            return false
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
            return false
        }

        // `layer.nextDrawable()` can block up to one vsync under double-buffering; if a fresher
        // decoded primary frame arrived while waiting (even during a static redraw), supersede
        // immediately so we never spend a full vsync presenting stale pixels behind an already-
        // decoded newer frame.
        var activeRetained = retained
        var activeFrameId = frameId
        var activeIsStaticRedraw = isStaticRedraw
        var activeOverrideRect = overrideRect
        var activeContentsScale = contentsScale
        do {
            lock.lock()
            let afterDrawableHook = onAfterNextDrawableForTesting
            lock.unlock()
            afterDrawableHook?(activeFrameId)

            lock.lock()
            let newerFrame: PendingFrame?
            if let candidate = pendingFrame,
               candidate.generation == sessionGeneration,
               sessionGeneration == activeRetained.generation
            {
                newerFrame = candidate
                pendingFrame = nil
                activeOverrideRect = viewportRectOverride
                activeContentsScale = viewportContentsScale
            } else {
                newerFrame = nil
            }
            lock.unlock()

            if let newerFrame {
                if let boundNewer = bindTextures(for: newerFrame) {
                    lock.lock()
                    guard sessionGeneration == newerFrame.generation else {
                        lock.unlock()
                        return false
                    }
                    let supersededFrameId = activeFrameId
                    let supersededSessionGen = activeRetained.sessionGeneration
                    let wasStatic = activeIsStaticRedraw
                    retainedFrame = boundNewer
                    retainedPrimaryFrameId = newerFrame.frameId
                    retainedPrimaryStreamGen = newerFrame.streamGen
                    activeOverrideRect = viewportRectOverride
                    activeContentsScale = viewportContentsScale
                    lock.unlock()

                    if !wasStatic {
                        emitFrameOverwritten(
                            frameId: supersededFrameId,
                            sessionGeneration: supersededSessionGen
                        )
                    }
                    activeRetained = boundNewer
                    activeFrameId = newerFrame.frameId
                    activeIsStaticRedraw = false
                } else if isCurrentGeneration(newerFrame.generation) {
                    emitFrameOverwritten(
                        frameId: newerFrame.frameId,
                        sessionGeneration: newerFrame.sessionGeneration
                    )
                }
            }
        }

        lock.lock()
        let overlays = snapshotOverlaysLocked(for: activeRetained)
        lock.unlock()

        let blitResult = encodePendingTileBlits(
            commandBuffer: commandBuffer,
            atlas: overlays.overlayTexture,
            uploads: overlays.pendingUploads
        )
        let heldTileStagingBuffers = blitResult.stagingBuffers
        let effectiveTileCount = blitResult.failedAny ? 0 : overlays.tileCount

        let passDesc = MTLRenderPassDescriptor()
        passDesc.colorAttachments[0].texture = drawable.texture
        passDesc.colorAttachments[0].loadAction = .clear
        passDesc.colorAttachments[0].storeAction = .store
        passDesc.colorAttachments[0].clearColor = MTLClearColor(red: 0, green: 0, blue: 0, alpha: 1)

        guard let encoder = commandBuffer.makeRenderCommandEncoder(descriptor: passDesc) else {
            if !overlays.pendingUploads.isEmpty {
                lock.lock()
                if sessionGeneration == activeRetained.generation && !pendingTileUploads.isEmpty {
                    staticRedrawPending = true
                }
                lock.unlock()
            }
            if !activeIsStaticRedraw && isCurrentGeneration(activeRetained.generation) {
                emitFrameOverwritten(
                    frameId: activeFrameId,
                    sessionGeneration: activeRetained.sessionGeneration
                )
            }
            return !overlays.pendingUploads.isEmpty
        }

        let scaleRatio = encodeSingleRenderPass(
            encoder: encoder,
            retained: activeRetained,
            portalRect: overlays.portalRect,
            portalFrame: overlays.portalFrame,
            overlayTexture: overlays.overlayTexture,
            tileVertexBuffer: overlays.tileVertexBuffer,
            tileCount: effectiveTileCount,
            drawableWidth: Double(drawable.texture.width),
            drawableHeight: Double(drawable.texture.height),
            overrideRect: activeOverrideRect,
            contentsScale: activeContentsScale
        )
        encoder.endEncoding()

        let frameGen = activeRetained.generation
        let expectedSessionGen = activeRetained.sessionGeneration

        // Re-check generation and tile frame identity right before committing so a cleared session
        // never presents, a delayed tile pass never paints over a newer queued frame, and pending
        // tile uploads are only retired once command-buffer submission is guaranteed.
        lock.lock()
        let stillCurrent = (sessionGeneration == frameGen)
        let tileFenceOk = (effectiveTileCount == 0 && blitResult.completedUploadIds.isEmpty)
            || (latestSubmittedPrimaryFrameId == 0)
            || (activeRetained.frameId == latestSubmittedPrimaryFrameId
                && activeRetained.streamGen == latestSubmittedPrimaryStreamGen)
        guard stillCurrent && tileFenceOk else {
            lock.unlock()
            return false
        }
        if !blitResult.completedUploadIds.isEmpty {
            pendingTileUploads.removeAll { blitResult.completedUploadIds.contains($0.uploadId) }
        }
        let needsRetry = blitResult.failedAny && !pendingTileUploads.isEmpty
        if needsRetry {
            staticRedrawPending = true
        }
        lastSampleScaleRatio = scaleRatio
        lastRenderCompositedPortal = (overlays.portalFrame != nil)
        lastRenderTileCount = effectiveTileCount
        lastRenderTileDrawCalls = effectiveTileCount > 0 ? 1 : 0
        let drawCompletedForTesting = self.onDrawCompletedForTesting
        let beforeScheduledPresentForTesting = self.onBeforeScheduledPresentForTesting
        let presentSkippedForTesting = self.onPresentSkippedForTesting
        let presentCalledForTesting = self.onPresentCalledForTesting
        let presentingForTesting = self.onPresentingForTesting
        lock.unlock()

        // Keep primary/portal use-counted IOSurfaces, overlay atlas, and vertex buffer alive until GPU completion.
        let heldSurface = activeRetained.surface
        let heldPortalSurface = overlays.portalFrame?.surface
        let heldOverlayTexture = overlays.overlayTexture
        let heldTileVertexBuffer = overlays.tileVertexBuffer
        commandBuffer.addCompletedHandler { _ in
            withExtendedLifetime(heldSurface) {}
            withExtendedLifetime(heldPortalSurface) {}
            withExtendedLifetime(heldOverlayTexture) {}
            withExtendedLifetime(heldTileVertexBuffer) {}
            withExtendedLifetime(heldTileStagingBuffers) {}
            drawCompletedForTesting?(activeIsStaticRedraw)
        }

        if !activeIsStaticRedraw {
            #if !targetEnvironment(simulator)
            drawable.addPresentedHandler { [weak self] presentedDrawable in
                self?.framePresented(
                    frameId: activeFrameId,
                    presentedTime: presentedDrawable.presentedTime,
                    generation: frameGen,
                    sessionGeneration: expectedSessionGen
                )
            }
            #else
            commandBuffer.addCompletedHandler { [weak self] _ in
                self?.framePresented(
                    frameId: activeFrameId,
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
        return needsRetry
    }
}
