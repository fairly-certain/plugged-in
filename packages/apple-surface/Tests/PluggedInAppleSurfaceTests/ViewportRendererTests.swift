import CoreGraphics
import XCTest
@testable import PluggedInAppleSurface

final class ViewportRendererTests: XCTestCase {
    func testQuadNdcMapsFullDrawableExactly() {
        let ndc = computeMetalQuadNdc(
            drawableWidth: 1170,
            drawableHeight: 2532,
            viewportRect: CGRect(x: 0, y: 0, width: 390, height: 844),
            contentsScale: 3.0
        )
        XCTAssertEqual(ndc.x, -1.0, accuracy: 1e-4)
        XCTAssertEqual(ndc.y, -1.0, accuracy: 1e-4)
        XCTAssertEqual(ndc.z, 1.0, accuracy: 1e-4)
        XCTAssertEqual(ndc.w, 1.0, accuracy: 1e-4)
    }

    func testQuadNdcMapsZoomedAndPannedRectBeyondBoundsWithoutClamping() {
        // 2x zoomed content shifted left by 100 pt and up by 50 pt on 390x844 @ 2x.
        let ndc = computeMetalQuadNdc(
            drawableWidth: 780,
            drawableHeight: 1688,
            viewportRect: CGRect(x: -100, y: -50, width: 780, height: 438.75),
            contentsScale: 2.0
        )
        // leftPx = -200 -> (-200/780)*2 - 1 = -1.5128
        XCTAssertEqual(ndc.x, Float((-200.0 / 780.0) * 2.0 - 1.0), accuracy: 1e-4)
        // rightPx = 1360 -> (1360/780)*2 - 1 = 2.4872
        XCTAssertEqual(ndc.z, Float((1360.0 / 780.0) * 2.0 - 1.0), accuracy: 1e-4)
        // topPx = -100 -> 1 - (-100/1688)*2 = 1.1185
        XCTAssertEqual(ndc.w, Float(1.0 - (-100.0 / 1688.0) * 2.0), accuracy: 1e-4)
        XCTAssertTrue(ndc.w > ndc.y, "top NDC must exceed bottom NDC")
    }

    func testStaticRedrawNeverInvokesFramePresentedTelemetry() {
        guard let renderer = PluggedInMetalRenderer() else {
            // Metal unavailable in headless environment.
            return
        }
        var presentedCount = 0
        renderer.onFramePresented = { _, _ in
            presentedCount += 1
        }
        renderer.setViewportRect(CGRect(x: 0, y: 100, width: 390, height: 220), contentsScale: 3.0)
        renderer.requestStaticRedraw()
        XCTAssertEqual(presentedCount, 0)
    }
}
