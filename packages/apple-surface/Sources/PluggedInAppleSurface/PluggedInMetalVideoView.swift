import PluggedInFFI
import QuartzCore
import SwiftUI
import UIKit

/// Crisp vector `CAShapeLayer` cursor overlay driven at full display refresh rate by separated
/// `PICR` datagrams (`CursorOwner::PicrOverlay`), with implicit CoreAnimation animations disabled.
public final class PluggedInCursorOverlayLayer: CAShapeLayer {
    private var currentShape: UInt16 = 0

    public override init() {
        super.init()
        configureStyle()
    }

    public override init(layer: Any) {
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

    public func applyShape(_ shapeKind: UInt16) {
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

/// Embeddable UIKit view backed directly by `CAMetalLayer` for zero-copy Metal rendering,
/// separated 120 Hz `PICR` cursor overlay, coalesced multi-touch (`TouchGestureEngine`), Apple
/// Pencil direct hover/draw, Magic Keyboard trackpad hover + continuous two-finger scroll, and
/// hardware keyboard USB HID forwarding.
public final class PluggedInMetalVideoView: UIView {
    public override class var layerClass: AnyClass {
        CAMetalLayer.self
    }

    public var metalLayer: CAMetalLayer {
        // Guaranteed by `layerClass`.
        layer as! CAMetalLayer
    }

    public override var canBecomeFirstResponder: Bool {
        true
    }

    weak var renderer: PluggedInMetalRenderer?
    var onTouch: ((Int32, Float, Float) -> Void)?
    var onPointerMove: ((Float, Float) -> Void)?
    var onMouseButton: ((UInt16, Bool) -> Void)?
    var onScroll: ((Float, Float, Int32) -> Void)?
    var onKey: ((UInt16, Bool) -> Void)?

    private let cursorLayer = PluggedInCursorOverlayLayer()
    private var pointerIds: [ObjectIdentifier: Int32] = [:]
    private var nextPointerId: Int32 = 1
    private var lastScrollTranslation: CGPoint = .zero

    public override init(frame: CGRect) {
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

    public override func didMoveToWindow() {
        super.didMoveToWindow()
        if window != nil {
            _ = becomeFirstResponder()
        }
    }

    public override func layoutSubviews() {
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
    public func updateCursor(_ snapshot: PluggedInCursorSnapshot) {
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        if !snapshot.visible {
            cursorLayer.isHidden = true
        } else {
            let rect = renderer?.videoRect(in: bounds) ?? bounds
            let px = rect.minX + CGFloat(max(0, min(1, snapshot.normX))) * rect.width
            let py = rect.minY + CGFloat(max(0, min(1, snapshot.normY))) * rect.height
            cursorLayer.applyShape(snapshot.shapeKind)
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

    public override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        _ = becomeFirstResponder()
        dispatchTouchSamples(touches, action: Int32(PLUGGED_IN_TOUCH_DOWN), with: event)
    }

    public override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
        dispatchTouchSamples(touches, action: Int32(PLUGGED_IN_TOUCH_MOVE), with: event)
    }

    public override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        dispatchTouchSamples(touches, action: Int32(PLUGGED_IN_TOUCH_UP), with: event)
    }

    public override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        dispatchTouchSamples(touches, action: Int32(PLUGGED_IN_TOUCH_CANCEL), with: event)
    }

    public override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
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

    public override func pressesEnded(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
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

    public override func pressesCancelled(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        pressesEnded(presses, with: event)
    }
}

/// SwiftUI view embedding a zero-copy Metal `PluggedInMetalVideoView` bound to a
/// `PluggedInViewerSession`.
public struct PluggedInVideoSurface: UIViewRepresentable {
    public let session: PluggedInViewerSession

    public init(session: PluggedInViewerSession) {
        self.session = session
    }

    public func makeUIView(context: Context) -> PluggedInMetalVideoView {
        let view = PluggedInMetalVideoView(frame: .zero)
        session.attach(view: view)
        return view
    }

    public func updateUIView(_ uiView: PluggedInMetalVideoView, context: Context) {
        session.attach(view: uiView)
    }
}
