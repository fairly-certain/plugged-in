import CoreGraphics
import IOSurface
import Metal
import QuartzCore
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
        XCTAssertEqual(ndc.x, Float((-200.0 / 780.0) * 2.0 - 1.0), accuracy: 1e-4)
        XCTAssertEqual(ndc.z, Float((1360.0 / 780.0) * 2.0 - 1.0), accuracy: 1e-4)
        XCTAssertEqual(ndc.w, Float(1.0 - (-100.0 / 1688.0) * 2.0), accuracy: 1e-4)
        XCTAssertTrue(ndc.w > ndc.y, "top NDC must exceed bottom NDC")
    }

    func testStaticRedrawWithRetainedIOSurfaceNeverInflatesPresentedTelemetry() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        // Create a real NV12 IOSurface so retainedFrame is genuinely populated.
        let props: [IOSurfacePropertyKey: Any] = [
            .width: 64,
            .height: 64,
            .pixelFormat: UInt32(0x34323066), // '420f'
            .planeInfo: [
                [
                    IOSurfacePropertyKey.planeWidth: 64,
                    IOSurfacePropertyKey.planeHeight: 64,
                    IOSurfacePropertyKey.planeBytesPerElement: 1,
                    IOSurfacePropertyKey.planeBytesPerRow: 64,
                    IOSurfacePropertyKey.planeOffset: 0,
                    IOSurfacePropertyKey.planeSize: 64 * 64,
                ],
                [
                    IOSurfacePropertyKey.planeWidth: 32,
                    IOSurfacePropertyKey.planeHeight: 32,
                    IOSurfacePropertyKey.planeBytesPerElement: 2,
                    IOSurfacePropertyKey.planeBytesPerRow: 64,
                    IOSurfacePropertyKey.planeOffset: 64 * 64,
                    IOSurfacePropertyKey.planeSize: 64 * 32,
                ],
            ],
        ]
        guard let surface = IOSurfaceCreate(props as CFDictionary) else {
            throw XCTSkip("IOSurfaceCreate unavailable in test environment")
        }

        let lock = NSLock()
        var presentedIds: [UInt32] = []
        let firstFramePresented = expectation(description: "frame 7 presented once")
        firstFramePresented.assertForOverFulfill = false
        renderer.onFramePresented = { frameId, _ in
            lock.lock()
            presentedIds.append(frameId)
            lock.unlock()
            if frameId == 7 {
                firstFramePresented.fulfill()
            }
        }

        renderer.enqueueFrame(frameId: 7, width: 64, height: 64, iosurface: surface)
        wait(for: [firstFramePresented], timeout: 2.0)

        renderer.setViewportRect(CGRect(x: -10, y: 20, width: 128, height: 128), contentsScale: 1.0)
        renderer.requestStaticRedraw()
        renderer.requestStaticRedraw()

        // Allow Metal renderQueue to drain static redraws.
        Thread.sleep(forTimeInterval: 0.15)
        lock.lock()
        let snapshot = presentedIds
        lock.unlock()
        // Frame 7 must have presented exactly once; static redraws must never inflate telemetry.
        XCTAssertEqual(snapshot, [7], "static redraw leaked into presented telemetry: \(snapshot)")
    }
}
