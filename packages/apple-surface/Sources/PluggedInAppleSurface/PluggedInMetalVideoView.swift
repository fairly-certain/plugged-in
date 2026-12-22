import PluggedInFFI
import QuartzCore
import SwiftUI
import UIKit

/// Crisp vector `CAShapeLayer` cursor overlay driven at full display refresh rate by separated
/// `PICR` datagrams (`CursorOwner::PicrOverlay`), with implicit CoreAnimation animations disabled.
public final class PluggedInCursorOverlayLayer: CAShapeLayer {
    private var currentShape: UInt16 = 0
    private let innerLayer = CAShapeLayer()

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

        innerLayer.fillColor = UIColor.clear.cgColor
        innerLayer.strokeColor = UIColor.white.cgColor
        innerLayer.lineWidth = 1.4
        innerLayer.lineJoin = .round
        innerLayer.lineCap = .round
        innerLayer.isHidden = true
        addSublayer(innerLayer)

        applyShape(1)
    }

    public func applyShape(_ shapeKind: UInt16) {
        guard shapeKind != currentShape else { return }
        currentShape = shapeKind
        let p = UIBezierPath()
        switch shapeKind {
        case 2: // IBeam — dark outer halo + crisp white inner stroke so it reads on light & dark UI
            p.move(to: CGPoint(x: -4, y: -9))
            p.addLine(to: CGPoint(x: 4, y: -9))
            p.move(to: CGPoint(x: 0, y: -9))
            p.addLine(to: CGPoint(x: 0, y: 9))
            p.move(to: CGPoint(x: -4, y: 9))
            p.addLine(to: CGPoint(x: 4, y: 9))
            fillColor = UIColor.clear.cgColor
            strokeColor = UIColor.black.cgColor
            lineWidth = 3.2
            innerLayer.path = p.cgPath
            innerLayer.isHidden = false
        case 6: // Crosshair — dark outer halo + crisp white inner stroke
            p.move(to: CGPoint(x: -8, y: 0))
            p.addLine(to: CGPoint(x: 8, y: 0))
            p.move(to: CGPoint(x: 0, y: -8))
            p.addLine(to: CGPoint(x: 0, y: 8))
            fillColor = UIColor.clear.cgColor
            strokeColor = UIColor.black.cgColor
            lineWidth = 3.0
            innerLayer.path = p.cgPath
            innerLayer.isHidden = false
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
            lineWidth = 1.6
            innerLayer.isHidden = true
        }
        path = p.cgPath
    }
}

/// Embeddable UIKit view backed directly by `CAMetalLayer` for zero-copy Metal rendering,
/// separated 120 Hz `PICR` cursor overlay, unified Rust viewport zoom/pan & atomic multi-touch
/// arbitration, Apple Pencil direct hover/draw, Magic Keyboard trackpad hover + continuous
/// two-finger scroll, and hardware keyboard USB HID forwarding.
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
    var onTouchFrame: (([PluggedInTouchFramePoint], UInt64) -> Void)?
    var onCoalescedTouchBatch: (([(point: PluggedInTouchFramePoint, tsUs: UInt64)]) -> Void)?
    var onViewportTick: ((UInt64) -> Void)?
    var onLayoutChanged: ((CGSize, CGFloat) -> Void)?
    var onPointerMove: ((Float, Float) -> Void)?
    var onMouseButton: ((UInt16, Bool) -> Void)?
    var onScroll: ((Float, Float, Int32) -> Void)?
    var onKey: ((UInt16, Bool) -> Void)?

    private static let maxTouchFingers = 5
    private let cursorLayer = PluggedInCursorOverlayLayer()
    private let hapticGenerator = UIImpactFeedbackGenerator(style: .medium)
    private var pointerIds: [ObjectIdentifier: UInt32] = [:]
    private var activeFingerTouches: [ObjectIdentifier: UITouch] = [:]
    private var activePointerButtons: [ObjectIdentifier: UInt16] = [:]
    private var scratchChangedTouches: [UITouch] = []
    private var scratchIncludedIds: Set<ObjectIdentifier> = []
    private var scratchFramePoints: [PluggedInTouchFramePoint] = []
    private var scratchCoalescedSamples: [(point: PluggedInTouchFramePoint, tsUs: UInt64)] = []
    private var nextPointerId: UInt32 = 1
    private var lastScrollTranslation: CGPoint = .zero

    private var viewportRect: CGRect = .zero
    private var lastViewportScale: CGFloat = 0
    private var lastViewportState = PluggedInViewportState()
    private var lastRemoteCursor = PluggedInCursorSnapshot.hidden
    private var displayLink: CADisplayLink?
    private var lastReportedBoundsSize: CGSize = .zero
    private var lastReportedScale: CGFloat = 0

    public override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .black
        isMultipleTouchEnabled = true
        clipsToBounds = true
        contentScaleFactor = UIScreen.main.scale
        scratchChangedTouches.reserveCapacity(Self.maxTouchFingers)
        scratchIncludedIds.reserveCapacity(Self.maxTouchFingers)
        scratchFramePoints.reserveCapacity(Self.maxTouchFingers)
        scratchCoalescedSamples.reserveCapacity(16)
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

    deinit {
        stopDisplayLink()
    }

    public override func didMoveToWindow() {
        super.didMoveToWindow()
        if window != nil {
            _ = becomeFirstResponder()
            hapticGenerator.prepare()
            updateDrawableMetrics(forceLayoutReport: true)
        } else {
            stopDisplayLink()
        }
    }

    public override func traitCollectionDidChange(_ previousTraitCollection: UITraitCollection?) {
        super.traitCollectionDidChange(previousTraitCollection)
        if previousTraitCollection?.displayScale != traitCollection.displayScale {
            updateDrawableMetrics()
        }
    }

    public override func layoutSubviews() {
        super.layoutSubviews()
        updateDrawableMetrics()
    }

    private func currentDisplayScale() -> CGFloat {
        let candidate = window?.screen.scale ?? traitCollection.displayScale
        if candidate > 0 {
            return candidate
        }
        return UIScreen.main.scale
    }

    private func updateDrawableMetrics(forceLayoutReport: Bool = false) {
        let scale = currentDisplayScale()
        let scaleChanged = (lastReportedScale > 0 && scale != lastReportedScale)
            || metalLayer.contentsScale != scale
            || contentScaleFactor != scale
        if contentScaleFactor != scale {
            contentScaleFactor = scale
        }
        if metalLayer.contentsScale != scale {
            metalLayer.contentsScale = scale
        }
        let width = max(1.0, bounds.width * scale)
        let height = max(1.0, bounds.height * scale)
        let drawableChanged =
            metalLayer.drawableSize.width != width || metalLayer.drawableSize.height != height
        if drawableChanged {
            metalLayer.drawableSize = CGSize(width: width, height: height)
        }
        let changed = scaleChanged || drawableChanged
        reportLayoutIfNeeded(force: forceLayoutReport || changed)
        if scaleChanged {
            lastViewportScale = scale
            renderer?.setViewportContentsScale(scale)
        }
        if drawableChanged {
            renderer?.requestStaticRedraw()
        }
    }

    /// Apply a viewport snapshot returned by Rust `ViewportTouchEngine`: updates Metal quad,
    /// cursor overlay position, on-demand `CADisplayLink`, and one-shot haptics.
    func applyViewportState(
        _ state: PluggedInViewportState,
        cursor: PluggedInCursorSnapshot? = nil
    ) {
        if let cursor {
            lastRemoteCursor = cursor
        }
        lastViewportState = state
        let scale = currentDisplayScale()
        let scaleChanged = scale != lastViewportScale
        if state.content_w > 0, state.content_h > 0 {
            let rect = CGRect(
                x: CGFloat(state.origin_x),
                y: CGFloat(state.origin_y),
                width: CGFloat(state.content_w),
                height: CGFloat(state.content_h)
            )
            let changed = (state.flags & UInt32(PLUGGED_IN_VIEWPORT_FLAG_TRANSFORM_CHANGED)) != 0
                || rect != viewportRect
                || scaleChanged
            viewportRect = rect
            lastViewportScale = scale
            if changed {
                renderer?.setViewportRect(rect, contentsScale: scale)
            }
        } else if scaleChanged {
            lastViewportScale = scale
            renderer?.setViewportContentsScale(scale)
        }

        if (state.flags & UInt32(PLUGGED_IN_VIEWPORT_FLAG_HAPTIC)) != 0 {
            hapticGenerator.impactOccurred()
            hapticGenerator.prepare()
        }

        let needsTick = (state.flags & UInt32(PLUGGED_IN_VIEWPORT_FLAG_NEEDS_TICK)) != 0
        if needsTick {
            startDisplayLinkIfNeeded()
        } else {
            stopDisplayLink()
        }

        refreshCursorLayer()
    }

    /// Update the separated `PICR` cursor overlay layer with zero implicit animation.
    public func updateCursor(_ snapshot: PluggedInCursorSnapshot) {
        lastRemoteCursor = snapshot
        refreshCursorLayer()
    }

    private func refreshCursorLayer() {
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        if !lastRemoteCursor.visible {
            cursorLayer.isHidden = true
        } else {
            let rect = activeContentRect()
            let usePredicted = (lastViewportState.flags & UInt32(PLUGGED_IN_VIEWPORT_FLAG_PREDICTED_CURSOR)) != 0
            let normX = usePredicted ? lastViewportState.cursor_norm_x : lastRemoteCursor.normX
            let normY = usePredicted ? lastViewportState.cursor_norm_y : lastRemoteCursor.normY
            let px = rect.minX + CGFloat(max(0, min(1, normX))) * rect.width
            let py = rect.minY + CGFloat(max(0, min(1, normY))) * rect.height
            let visibleInBounds = bounds.insetBy(dx: -24, dy: -24).contains(CGPoint(x: px, y: py))
            cursorLayer.applyShape(lastRemoteCursor.shapeKind)
            cursorLayer.position = CGPoint(x: px, y: py)
            cursorLayer.isHidden = !visibleInBounds
        }
        CATransaction.commit()
    }

    private func activeContentRect() -> CGRect {
        if viewportRect.width > 0, viewportRect.height > 0 {
            return viewportRect
        }
        return renderer?.videoRect(in: bounds) ?? bounds
    }

    private func reportLayoutIfNeeded(force: Bool) {
        let scale = currentDisplayScale()
        guard bounds.width > 0, bounds.height > 0 else { return }
        if force || bounds.size != lastReportedBoundsSize || scale != lastReportedScale {
            lastReportedBoundsSize = bounds.size
            lastReportedScale = scale
            onLayoutChanged?(bounds.size, scale)
        }
    }

    private func startDisplayLinkIfNeeded() {
        guard displayLink == nil, window != nil else { return }
        let link = CADisplayLink(target: self, selector: #selector(handleDisplayLink(_:)))
        if #available(iOS 15.0, *) {
            link.preferredFrameRateRange = CAFrameRateRange(minimum: 60, maximum: 120, preferred: 120)
        }
        link.add(to: .main, forMode: .common)
        displayLink = link
    }

    private func stopDisplayLink() {
        displayLink?.invalidate()
        displayLink = nil
    }

    @objc private func handleDisplayLink(_ link: CADisplayLink) {
        let tsUs = Self.timestampToUs(link.timestamp)
        onViewportTick?(tsUs)
    }

    private static func timestampToUs(_ secs: TimeInterval) -> UInt64 {
        guard secs.isFinite, secs > 0 else { return 0 }
        return UInt64(secs * 1_000_000.0)
    }

    private func normalizedPoint(_ pt: CGPoint) -> (Float, Float)? {
        let rect = activeContentRect()
        guard rect.width > 0, rect.height > 0 else { return nil }
        guard rect.contains(pt) else { return nil }
        let nx = Float(max(0.0, min(1.0, (pt.x - rect.minX) / rect.width)))
        let ny = Float(max(0.0, min(1.0, (pt.y - rect.minY) / rect.height)))
        return (nx, ny)
    }

    private func pointerId(for touch: UITouch) -> UInt32 {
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

    private func handleDirectPointerTouch(_ touch: UITouch, action: Int32, with event: UIEvent?) {
        let samples = (action == Int32(PLUGGED_IN_TOUCH_MOVE))
            ? (event?.coalescedTouches(for: touch) ?? [touch])
            : [touch]
        for sample in samples {
            if let (nx, ny) = normalizedPoint(sample.location(in: self)) {
                onPointerMove?(nx, ny)
            }
        }
        let key = ObjectIdentifier(touch)
        if action == Int32(PLUGGED_IN_TOUCH_DOWN) {
            if normalizedPoint(touch.location(in: self)) != nil {
                let button: UInt16
                if touch.type == .indirectPointer, let mask = event?.buttonMask, mask.contains(.secondary) {
                    button = 1
                } else {
                    button = 0
                }
                activePointerButtons[key] = button
                onMouseButton?(button, true)
            }
        } else if action == Int32(PLUGGED_IN_TOUCH_UP) || action == Int32(PLUGGED_IN_TOUCH_CANCEL) {
            if let heldButton = activePointerButtons.removeValue(forKey: key) {
                onMouseButton?(heldButton, false)
            }
        }
    }

    /// Dispatch all active finger touches as one atomic frame so two-finger span & centroid never
    /// jitter across separate finger callbacks. Caps tracked contacts at 5 and orders changed
    /// contacts first so an `Up` event can never be truncated by the 5-finger FFI cap (B5).
    private func dispatchFingerTouches(_ changedTouches: Set<UITouch>, action: Int32, with event: UIEvent?) {
        scratchChangedTouches.removeAll(keepingCapacity: true)
        defer { scratchChangedTouches.removeAll(keepingCapacity: true) }

        for touch in changedTouches {
            if touch.type == .pencil || touch.type == .indirectPointer {
                handleDirectPointerTouch(touch, action: action, with: event)
                continue
            }
            let key = ObjectIdentifier(touch)
            if action == Int32(PLUGGED_IN_TOUCH_DOWN) {
                if activeFingerTouches[key] == nil, activeFingerTouches.count >= Self.maxTouchFingers {
                    // Cap tracked fingers at 5 so every tracked contact always receives its Up.
                    continue
                }
                activeFingerTouches[key] = touch
                scratchChangedTouches.append(touch)
            } else if action == Int32(PLUGGED_IN_TOUCH_MOVE) {
                guard activeFingerTouches[key] != nil else { continue }
                activeFingerTouches[key] = touch
                scratchChangedTouches.append(touch)
            } else {
                // Up or Cancel: only dispatch if tracked (or always allow Cancel).
                if action == Int32(PLUGGED_IN_TOUCH_CANCEL) || activeFingerTouches[key] != nil {
                    scratchChangedTouches.append(touch)
                }
            }
        }
        guard !scratchChangedTouches.isEmpty else { return }

        if action == Int32(PLUGGED_IN_TOUCH_CANCEL) {
            let tsUs = Self.timestampToUs(event?.timestamp ?? scratchChangedTouches[0].timestamp)
            scratchFramePoints.removeAll(keepingCapacity: true)
            scratchFramePoints.append(PluggedInTouchFramePoint(
                id: 0,
                x_pt: 0,
                y_pt: 0,
                phase: Int32(PLUGGED_IN_TOUCH_CANCEL)
            ))
            activeFingerTouches.removeAll(keepingCapacity: true)
            pointerIds.removeAll(keepingCapacity: true)
            onTouchFrame?(scratchFramePoints, tsUs)
            return
        }

        // For 1-finger move, replay coalesced high-rate samples chronologically in one batch so
        // Trackpad velocity curves see true inter-sample timing while applying the final viewport
        // snapshot once. For multi-finger moves, emit one atomic frame at the synchronized event
        // timestamp so two-finger span never jitters.
        if action == Int32(PLUGGED_IN_TOUCH_MOVE),
           activeFingerTouches.count == 1,
           let sole = scratchChangedTouches.first,
           let coalesced = event?.coalescedTouches(for: sole),
           coalesced.count > 1 {
            let pid = pointerId(for: sole)
            scratchCoalescedSamples.removeAll(keepingCapacity: true)
            defer { scratchCoalescedSamples.removeAll(keepingCapacity: true) }
            for sample in coalesced {
                let pt = sample.location(in: self)
                scratchCoalescedSamples.append((
                    point: PluggedInTouchFramePoint(
                        id: pid,
                        x_pt: Float(pt.x),
                        y_pt: Float(pt.y),
                        phase: Int32(PLUGGED_IN_TOUCH_MOVE)
                    ),
                    tsUs: Self.timestampToUs(sample.timestamp)
                ))
            }
            if let onCoalescedTouchBatch {
                onCoalescedTouchBatch(scratchCoalescedSamples)
            } else {
                for entry in scratchCoalescedSamples {
                    scratchFramePoints.removeAll(keepingCapacity: true)
                    scratchFramePoints.append(entry.point)
                    onTouchFrame?(scratchFramePoints, entry.tsUs)
                }
            }
            return
        }

        scratchFramePoints.removeAll(keepingCapacity: true)
        scratchIncludedIds.removeAll(keepingCapacity: true)

        // Put changed touches FIRST so an Up/Down is never dropped past the 5-contact FFI cap.
        for touch in scratchChangedTouches where scratchFramePoints.count < Self.maxTouchFingers {
            let key = ObjectIdentifier(touch)
            scratchIncludedIds.insert(key)
            let pt = touch.location(in: self)
            scratchFramePoints.append(PluggedInTouchFramePoint(
                id: pointerId(for: touch),
                x_pt: Float(pt.x),
                y_pt: Float(pt.y),
                phase: action
            ))
        }
        for (key, touch) in activeFingerTouches where !scratchIncludedIds.contains(key) && scratchFramePoints.count < Self.maxTouchFingers {
            let pt = touch.location(in: self)
            scratchFramePoints.append(PluggedInTouchFramePoint(
                id: pointerId(for: touch),
                x_pt: Float(pt.x),
                y_pt: Float(pt.y),
                phase: Int32(PLUGGED_IN_TOUCH_MOVE)
            ))
        }

        let tsUs = Self.timestampToUs(event?.timestamp ?? scratchChangedTouches[0].timestamp)
        onTouchFrame?(scratchFramePoints, tsUs)

        if action == Int32(PLUGGED_IN_TOUCH_UP) {
            for touch in scratchChangedTouches {
                let key = ObjectIdentifier(touch)
                activeFingerTouches.removeValue(forKey: key)
                pointerIds.removeValue(forKey: key)
            }
            if activeFingerTouches.isEmpty {
                pointerIds.removeAll(keepingCapacity: true)
            }
        }
    }

    public override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        _ = becomeFirstResponder()
        dispatchFingerTouches(touches, action: Int32(PLUGGED_IN_TOUCH_DOWN), with: event)
    }

    public override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
        dispatchFingerTouches(touches, action: Int32(PLUGGED_IN_TOUCH_MOVE), with: event)
    }

    public override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        dispatchFingerTouches(touches, action: Int32(PLUGGED_IN_TOUCH_UP), with: event)
    }

    public override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        dispatchFingerTouches(touches, action: Int32(PLUGGED_IN_TOUCH_CANCEL), with: event)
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
