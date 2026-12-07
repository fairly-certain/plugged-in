import CoreFoundation
import IOSurface
import Metal
import QuartzCore
import SwiftUI
import UIKit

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
final class MetalVideoRenderer: @unchecked Sendable {
    private let device: MTLDevice
    private let commandQueue: MTLCommandQueue
    private let pipelineState: MTLRenderPipelineState
    private let samplerState: MTLSamplerState
    private let renderQueue = DispatchQueue(
        label: "dev.pluggedin.iosprobe.metal",
        qos: .userInteractive
    )

    private let lock = NSLock()
    private weak var metalLayer: CAMetalLayer?
    private var pendingFrame: PendingFrame?
    private var drainScheduled = false
    private var currentVideoSize: CGSize = .zero

    /// Invoked asynchronously from `CAMetalDrawable.addPresentedHandler` with `(frameId, presentedTime)`.
    var onFramePresented: ((UInt32, Double) -> Void)?

    private static func makeShaderLibrary(device: MTLDevice) -> MTLLibrary? {
        if let defaultLib = device.makeDefaultLibrary() {
            return defaultLib
        }
        if let shaderURL = Bundle.main.url(forResource: "Shaders", withExtension: "metal"),
           let source = try? String(contentsOf: shaderURL, encoding: .utf8),
           let compiled = try? device.makeLibrary(source: source, options: nil)
        {
            return compiled
        }
        return nil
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
        layer.maximumDrawableCount = 2
        layer.allowsNextDrawableTimeout = true

        lock.lock()
        self.metalLayer = layer
        lock.unlock()
    }

    /// Enqueue a newly decoded `IOSurface` (already retained by caller) using latest-frame-wins
    /// coalescing so the Rust decode thread never blocks on GPU drawable availability.
    func enqueueFrame(frameId: UInt32, width: Int, height: Int, iosurface: IOSurfaceRef) {
        lock.lock()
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

        if shouldSchedule {
            renderQueue.async { [weak self] in
                self?.drainPendingFrame()
            }
        }
    }

    /// Compute the normalized aspect-fit video rectangle inside `viewBounds` for touch mapping.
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
            return
        }

        let passDesc = MTLRenderPassDescriptor()
        passDesc.colorAttachments[0].texture = drawable.texture
        passDesc.colorAttachments[0].loadAction = .clear
        passDesc.colorAttachments[0].storeAction = .store
        passDesc.colorAttachments[0].clearColor = MTLClearColor(red: 0, green: 0, blue: 0, alpha: 1)

        guard let encoder = commandBuffer.makeRenderCommandEncoder(descriptor: passDesc) else {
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
        drawable.addPresentedHandler { presentedDrawable in
            presentedCallback?(frameId, presentedDrawable.presentedTime)
        }

        commandBuffer.present(drawable)
        commandBuffer.commit()
    }
}

/// UIKit view backed directly by `CAMetalLayer` for zero-copy Metal rendering and low-latency
/// touch coordinate forwarding.
final class MetalVideoUIView: UIView {
    override class var layerClass: AnyClass {
        CAMetalLayer.self
    }

    var metalLayer: CAMetalLayer {
        // Guaranteed by `layerClass`.
        layer as! CAMetalLayer
    }

    weak var renderer: MetalVideoRenderer?
    var onTouch: ((Int32, Float, Float) -> Void)?

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .black
        isMultipleTouchEnabled = false
        contentScaleFactor = UIScreen.main.scale
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        let scale = window?.screen.scale ?? UIScreen.main.scale
        metalLayer.contentsScale = scale
        let width = max(1.0, bounds.width * scale)
        let height = max(1.0, bounds.height * scale)
        if metalLayer.drawableSize.width != width || metalLayer.drawableSize.height != height {
            metalLayer.drawableSize = CGSize(width: width, height: height)
        }
    }

    private func forwardTouch(_ touches: Set<UITouch>, action: Int32) {
        guard let touch = touches.first else { return }
        let pt = touch.location(in: self)
        let rect = renderer?.videoRect(in: bounds) ?? bounds
        guard rect.width > 0, rect.height > 0 else { return }
        let nx = Float(max(0.0, min(1.0, (pt.x - rect.minX) / rect.width)))
        let ny = Float(max(0.0, min(1.0, (pt.y - rect.minY) / rect.height)))
        onTouch?(action, nx, ny)
    }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        forwardTouch(touches, action: Int32(PLUGGED_IN_TOUCH_DOWN))
    }

    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
        forwardTouch(touches, action: Int32(PLUGGED_IN_TOUCH_MOVE))
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        forwardTouch(touches, action: Int32(PLUGGED_IN_TOUCH_UP))
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        forwardTouch(touches, action: Int32(PLUGGED_IN_TOUCH_CANCEL))
    }
}

/// SwiftUI bridge hosting [`MetalVideoUIView`].
struct MetalVideoView: UIViewRepresentable {
    let controller: ProbeSessionController

    func makeUIView(context: Context) -> MetalVideoUIView {
        let view = MetalVideoUIView(frame: .zero)
        controller.attachMetalView(view)
        return view
    }

    func updateUIView(_ uiView: MetalVideoUIView, context: Context) {
        controller.attachMetalView(uiView)
    }
}
