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
    /// Invoked if an unrendered pending frame is coalesced by a newer frame during a burst.
    var onFrameOverwritten: ((UInt32) -> Void)?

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
        drawable.addPresentedHandler { presentedDrawable in
            presentedCallback?(frameId, presentedDrawable.presentedTime)
        }

        // Submit drawable on GPU-scheduled boundary for lowest compositor latency on iPadOS 60 Hz.
        commandBuffer.addScheduledHandler { _ in
            drawable.present()
        }
        commandBuffer.commit()
    }
}

/// Crisp vector `CAShapeLayer` cursor overlay driven at full display refresh rate by separated
/// `PICR` datagrams (`CursorOwner::PicrOverlay`), with implicit CoreAnimation animations disabled.
private final class CursorOverlayLayer: CAShapeLayer {
    private var currentShape: UInt16 = 0

    override init() {
        super.init()
        configureStyle()
    }

    override init(layer: Any) {
        super.init(layer: layer)
        configureStyle()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private func configureStyle() {
        fillColor = UIColor.white.cgColor
        strokeColor = UIColor.black.cgColor
        lineWidth = 1.6
        lineJoin = .round
        lineCap = .round
        shadowColor = UIColor.black.cgColor
        shadowOpacity = 0.45
        shadowRadius = 2.0
        shadowOffset = CGSize(width: 0, height: 1)
        isHidden = true
        zPosition = 50
        applyShape(1)
    }

    func applyShape(_ shapeKind: UInt16) {
        guard shapeKind != currentShape else { return }
        currentShape = shapeKind
        let p = UIBezierPath()
        switch shapeKind {
        case 2: // IBeam
            p.move(to: CGPoint(x: -4, y: -9))
            p.addLine(to: CGPoint(x: 4, y: -9))
            p.move(to: CGPoint(x: 0, y: -9))
            p.addLine(to: CGPoint(x: 0, y: 9))
            p.move(to: CGPoint(x: -4, y: 9))
            p.addLine(to: CGPoint(x: 4, y: 9))
            fillColor = UIColor.clear.cgColor
            strokeColor = UIColor.white.cgColor
        case 6: // Crosshair
            p.move(to: CGPoint(x: -8, y: 0))
            p.addLine(to: CGPoint(x: 8, y: 0))
            p.move(to: CGPoint(x: 0, y: -8))
            p.addLine(to: CGPoint(x: 0, y: 8))
            fillColor = UIColor.clear.cgColor
            strokeColor = UIColor.white.cgColor
        default: // Crisp desktop arrow pointer (tip at 0,0)
            p.move(to: CGPoint(x: 0, y: 0))
            p.addLine(to: CGPoint(x: 0, y: 18))
            p.addLine(to: CGPoint(x: 4.5, y: 14))
            p.addLine(to: CGPoint(x: 8, y: 21))
            p.addLine(to: CGPoint(x: 10.8, y: 19.6))
            p.addLine(to: CGPoint(x: 7.4, y: 12.8))
            p.addLine(to: CGPoint(x: 13.5, y: 12.8))
            p.close()
            fillColor = UIColor.white.cgColor
            strokeColor = UIColor.black.cgColor
        }
        path = p.cgPath
    }
}

/// UIKit view backed directly by `CAMetalLayer` for zero-copy Metal rendering, separated 120 Hz
/// `PICR` cursor overlay, coalesced multi-touch (`TouchGestureEngine`), Apple Pencil direct
/// hover/draw, Magic Keyboard trackpad hover + continuous two-finger scroll, and hardware keyboard
/// USB HID forwarding.
final class MetalVideoUIView: UIView {
    override class var layerClass: AnyClass {
        CAMetalLayer.self
    }

    var metalLayer: CAMetalLayer {
        // Guaranteed by `layerClass`.
        layer as! CAMetalLayer
    }

    override var canBecomeFirstResponder: Bool {
        true
    }

    weak var renderer: MetalVideoRenderer?
    var onTouch: ((Int32, Float, Float) -> Void)?
    var onPointerMove: ((Float, Float) -> Void)?
    var onMouseButton: ((UInt16, Bool) -> Void)?
    var onScroll: ((Float, Float, Int32) -> Void)?
    var onKey: ((UInt16, Bool) -> Void)?

    private let cursorLayer = CursorOverlayLayer()
    private var pointerIds: [ObjectIdentifier: Int32] = [:]
    private var nextPointerId: Int32 = 1
    private var lastScrollTranslation: CGPoint = .zero

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .black
        isMultipleTouchEnabled = true
        contentScaleFactor = UIScreen.main.scale
        layer.addSublayer(cursorLayer)

        // Apple Pencil hover + Magic Keyboard trackpad pointer hover.
        let hover = UIHoverGestureRecognizer(target: self, action: #selector(handleHover(_:)))
        addGestureRecognizer(hover)

        // Magic Keyboard / trackpad continuous two-finger indirect scroll.
        let scrollPan = UIPanGestureRecognizer(target: self, action: #selector(handleTrackpadScroll(_:)))
        scrollPan.allowedScrollTypesMask = .all
        scrollPan.maximumNumberOfTouches = 0
        addGestureRecognizer(scrollPan)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        if window != nil {
            _ = becomeFirstResponder()
        }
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

    /// Update the separated `PICR` cursor overlay layer with zero implicit animation.
    func updateCursor(
        visible: Bool,
        normX: Float,
        normY: Float,
        shapeKind: UInt16,
        hotspotX: Float,
        hotspotY: Float,
        scale: Float
    ) {
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        if !visible {
            cursorLayer.isHidden = true
        } else {
            let rect = renderer?.videoRect(in: bounds) ?? bounds
            let px = rect.minX + CGFloat(max(0, min(1, normX))) * rect.width
            let py = rect.minY + CGFloat(max(0, min(1, normY))) * rect.height
            let _ = (hotspotX, hotspotY, scale)
            cursorLayer.applyShape(shapeKind)
            cursorLayer.position = CGPoint(x: px, y: py)
            cursorLayer.isHidden = false
        }
        CATransaction.commit()
    }

    private func normalizedPoint(_ pt: CGPoint) -> (Float, Float)? {
        let rect = renderer?.videoRect(in: bounds) ?? bounds
        guard rect.width > 0, rect.height > 0 else { return nil }
        let nx = Float(max(0.0, min(1.0, (pt.x - rect.minX) / rect.width)))
        let ny = Float(max(0.0, min(1.0, (pt.y - rect.minY) / rect.height)))
        return (nx, ny)
    }

    private func pointerId(for touch: UITouch) -> Int32 {
        let key = ObjectIdentifier(touch)
        if let existing = pointerIds[key] {
            return existing
        }
        let pid = nextPointerId & 0xFFFF
        nextPointerId = (nextPointerId % 60000) + 1
        pointerIds[key] = pid
        return pid
    }

    @objc private func handleHover(_ gr: UIHoverGestureRecognizer) {
        let pt = gr.location(in: self)
        if let (nx, ny) = normalizedPoint(pt) {
            onPointerMove?(nx, ny)
        }
    }

    @objc private func handleTrackpadScroll(_ gr: UIPanGestureRecognizer) {
        let translation = gr.translation(in: self)
        let phase: Int32
        let dx: Float
        let dy: Float
        switch gr.state {
        case .began:
            phase = Int32(PLUGGED_IN_SCROLL_PHASE_BEGAN)
            dx = Float(translation.x)
            dy = Float(translation.y)
            lastScrollTranslation = translation
        case .changed:
            phase = Int32(PLUGGED_IN_SCROLL_PHASE_CHANGED)
            dx = Float(translation.x - lastScrollTranslation.x)
            dy = Float(translation.y - lastScrollTranslation.y)
            lastScrollTranslation = translation
        case .ended:
            phase = Int32(PLUGGED_IN_SCROLL_PHASE_ENDED)
            dx = 0
            dy = 0
            lastScrollTranslation = .zero
        default:
            phase = Int32(PLUGGED_IN_SCROLL_PHASE_CANCELLED)
            dx = 0
            dy = 0
            lastScrollTranslation = .zero
        }
        onScroll?(dx, dy, phase)
    }

    private func dispatchTouchSamples(_ touches: Set<UITouch>, action: Int32, with event: UIEvent?) {
        for touch in touches {
            if touch.type == .pencil {
                let samples = (action == Int32(PLUGGED_IN_TOUCH_MOVE))
                    ? (event?.coalescedTouches(for: touch) ?? [touch])
                    : [touch]
                for sample in samples {
                    if let (nx, ny) = normalizedPoint(sample.location(in: self)) {
                        onPointerMove?(nx, ny)
                    }
                }
                if action == Int32(PLUGGED_IN_TOUCH_DOWN) {
                    onMouseButton?(0, true)
                } else if action == Int32(PLUGGED_IN_TOUCH_UP) || action == Int32(PLUGGED_IN_TOUCH_CANCEL) {
                    onMouseButton?(0, false)
                }
                continue
            }

            let pid = pointerId(for: touch)
            let packedAction = (action & 0xFF) | ((pid & 0xFFFF) << 8)
            let samples = (action == Int32(PLUGGED_IN_TOUCH_MOVE))
                ? (event?.coalescedTouches(for: touch) ?? [touch])
                : [touch]
            for sample in samples {
                if let (nx, ny) = normalizedPoint(sample.location(in: self)) {
                    onTouch?(packedAction, nx, ny)
                }
            }
            if action == Int32(PLUGGED_IN_TOUCH_UP) || action == Int32(PLUGGED_IN_TOUCH_CANCEL) {
                pointerIds.removeValue(forKey: ObjectIdentifier(touch))
            }
        }
    }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        _ = becomeFirstResponder()
        dispatchTouchSamples(touches, action: Int32(PLUGGED_IN_TOUCH_DOWN), with: event)
    }

    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
        dispatchTouchSamples(touches, action: Int32(PLUGGED_IN_TOUCH_MOVE), with: event)
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        dispatchTouchSamples(touches, action: Int32(PLUGGED_IN_TOUCH_UP), with: event)
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        dispatchTouchSamples(touches, action: Int32(PLUGGED_IN_TOUCH_CANCEL), with: event)
    }

    override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        var handled = false
        for press in presses {
            if let key = press.key {
                let usage = UInt16(truncatingIfNeeded: key.keyCode.rawValue)
                if usage != 0 {
                    onKey?(usage, true)
                    handled = true
                }
            }
        }
        if !handled {
            super.pressesBegan(presses, with: event)
        }
    }

    override func pressesEnded(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        var handled = false
        for press in presses {
            if let key = press.key {
                let usage = UInt16(truncatingIfNeeded: key.keyCode.rawValue)
                if usage != 0 {
                    onKey?(usage, false)
                    handled = true
                }
            }
        }
        if !handled {
            super.pressesEnded(presses, with: event)
        }
    }

    override func pressesCancelled(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        pressesEnded(presses, with: event)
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
