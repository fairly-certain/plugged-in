import CoreGraphics
import CoreVideo
import Foundation
import IOSurface
import Metal
import QuartzCore
import XCTest
@testable import PluggedInAppleSurface

final class PortalAndTileRendererTests: XCTestCase {
    private func makeNv12TestIOSurface(
        width: Int = 64,
        height: Int = 64,
        yValue: UInt8 = 128,
        uValue: UInt8 = 128,
        vValue: UInt8 = 128
    ) throws -> IOSurfaceRef {
        let props: [IOSurfacePropertyKey: Any] = [
            .width: width,
            .height: height,
            .pixelFormat: UInt32(0x34323066), // '420f'
            .planeInfo: [
                [
                    IOSurfacePropertyKey.planeWidth: width,
                    IOSurfacePropertyKey.planeHeight: height,
                    IOSurfacePropertyKey.planeBytesPerElement: 1,
                    IOSurfacePropertyKey.planeBytesPerRow: width,
                    IOSurfacePropertyKey.planeOffset: 0,
                    IOSurfacePropertyKey.planeSize: width * height,
                ],
                [
                    IOSurfacePropertyKey.planeWidth: width / 2,
                    IOSurfacePropertyKey.planeHeight: height / 2,
                    IOSurfacePropertyKey.planeBytesPerElement: 2,
                    IOSurfacePropertyKey.planeBytesPerRow: width,
                    IOSurfacePropertyKey.planeOffset: width * height,
                    IOSurfacePropertyKey.planeSize: width * (height / 2),
                ],
            ],
        ]
        guard let surface = IOSurfaceCreate(props as CFDictionary) else {
            throw XCTSkip("IOSurfaceCreate unavailable in test environment")
        }

        IOSurfaceLock(surface, [], nil)
        defer { IOSurfaceUnlock(surface, [], nil) }

        let yBase = IOSurfaceGetBaseAddressOfPlane(surface, 0)
        let yPtr = yBase.assumingMemoryBound(to: UInt8.self)
        let yStride = IOSurfaceGetBytesPerRowOfPlane(surface, 0)
        for row in 0..<height {
            memset(yPtr.advanced(by: row * yStride), Int32(yValue), width)
        }
        let uvBase = IOSurfaceGetBaseAddressOfPlane(surface, 1)
        let uvPtr = uvBase.assumingMemoryBound(to: UInt8.self)
        let uvStride = IOSurfaceGetBytesPerRowOfPlane(surface, 1)
        for row in 0..<(height / 2) {
            let rowPtr = uvPtr.advanced(by: row * uvStride)
            for col in 0..<(width / 2) {
                rowPtr[col * 2] = uValue
                rowPtr[col * 2 + 1] = vValue
            }
        }
        return surface
    }

    private func makeOffscreenBgraTexture(width: Int, height: Int) throws -> MTLTexture {
        guard let device = MTLCreateSystemDefaultDevice() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let desc = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: .bgra8Unorm,
            width: width,
            height: height,
            mipmapped: false
        )
        desc.usage = [.renderTarget, .shaderRead]
        guard let texture = device.makeTexture(descriptor: desc) else {
            throw XCTSkip("Could not allocate offscreen Metal texture")
        }
        return texture
    }

    private func readBgraBytes(from texture: MTLTexture) -> [UInt8] {
        let width = texture.width
        let height = texture.height
        let bytesPerRow = width * 4
        var bytes = [UInt8](repeating: 0, count: bytesPerRow * height)
        bytes.withUnsafeMutableBytes { rawBuffer in
            if let base = rawBuffer.baseAddress {
                texture.getBytes(
                    base,
                    bytesPerRow: bytesPerRow,
                    from: MTLRegionMake2D(0, 0, width, height),
                    mipmapLevel: 0
                )
            }
        }
        return bytes
    }

    func testPortalSubQuadNdcFitAndZoomedPan() {
        let fitPortal = PluggedInPortalRect(
            streamId: 1,
            normX: 0.25,
            normY: 0.25,
            normW: 0.5,
            normH: 0.5,
            zOrder: 1,
            visible: true
        )
        let fitNdc = computePortalSubQuadNdc(
            primaryViewportRect: CGRect(x: 0, y: 0, width: 1000, height: 500),
            portalRect: fitPortal,
            drawableWidth: 1000,
            drawableHeight: 500,
            contentsScale: 1.0
        )
        XCTAssertEqual(fitNdc.x, -0.5, accuracy: 1e-4)
        XCTAssertEqual(fitNdc.z, 0.5, accuracy: 1e-4)
        XCTAssertEqual(fitNdc.y, -0.5, accuracy: 1e-4)
        XCTAssertEqual(fitNdc.w, 0.5, accuracy: 1e-4)

        // 2x zoomed primary viewport shifted left by 100 pt and up by 50 pt on a 400x200 @ 2x drawable.
        let zoomedViewport = CGRect(x: -100, y: -50, width: 800, height: 400)
        let cornerPortal = PluggedInPortalRect(
            streamId: 2,
            normX: 0.5,
            normY: 0.25,
            normW: 0.25,
            normH: 0.5,
            zOrder: 2,
            visible: true
        )
        let zoomNdc = computePortalSubQuadNdc(
            primaryViewportRect: zoomedViewport,
            portalRect: cornerPortal,
            drawableWidth: 800,
            drawableHeight: 400,
            contentsScale: 2.0
        )
        // subRect in pts: x = -100 + 400 = 300, w = 200 (right = 500); y = -50 + 100 = 50, h = 200 (bottom = 250).
        // In px @ 2x: x in [600, 1000] / 800, y in [100, 500] / 400.
        XCTAssertEqual(zoomNdc.x, Float((600.0 / 800.0) * 2.0 - 1.0), accuracy: 1e-4)
        XCTAssertEqual(zoomNdc.z, Float((1000.0 / 800.0) * 2.0 - 1.0), accuracy: 1e-4)
        XCTAssertEqual(zoomNdc.w, Float(1.0 - (100.0 / 400.0) * 2.0), accuracy: 1e-4)
        XCTAssertEqual(zoomNdc.y, Float(1.0 - (500.0 / 400.0) * 2.0), accuracy: 1e-4)
    }

    func testPortalRectValidationRejectsInvalidValues() {
        XCTAssertFalse(PluggedInPortalRect(streamId: 0, normX: 0, normY: 0, normW: 0.5, normH: 0.5).isValid)
        XCTAssertFalse(PluggedInPortalRect(streamId: 16, normX: 0, normY: 0, normW: 0.5, normH: 0.5).isValid)
        XCTAssertFalse(PluggedInPortalRect(streamId: 1, normX: -0.01, normY: 0, normW: 0.5, normH: 0.5).isValid)
        XCTAssertFalse(PluggedInPortalRect(streamId: 1, normX: 0.6, normY: 0, normW: 0.5, normH: 0.5).isValid)
        XCTAssertFalse(PluggedInPortalRect(streamId: 1, normX: 0, normY: 0, normW: 0, normH: 0.5).isValid)
        XCTAssertFalse(PluggedInPortalRect(streamId: 1, normX: .nan, normY: 0, normW: 0.5, normH: 0.5).isValid)
        XCTAssertTrue(PluggedInPortalRect(streamId: 1, normX: 0.5, normY: 0.5, normW: 0.5, normH: 0.5).isValid)
        XCTAssertTrue(PluggedInPortalRect(streamId: 15, normX: 0.5, normY: 0.5, normW: 0.50005, normH: 0.5).isValid)
        // Exact Rust f32 boundary (`0.5_f32 + 0.5001_f32 <= 1.0001_f32`) must match Rust `PortalRect::is_valid`.
        XCTAssertTrue(PluggedInPortalRect(streamId: 1, normX: 0.5, normY: 0.5, normW: 0.5001, normH: 0.5001).isValid)
        // Hidden hide-sentinel rect (matching Rust PortalRect::is_valid) must be accepted.
        XCTAssertTrue(PluggedInPortalRect(streamId: 1, normX: 0, normY: 0, normW: 0, normH: 0, visible: false).isValid)
    }

    func testPortalInputHitTesterRemappingZOrderAndFocusTransitions() {
        let low = PluggedInPortalRect(
            streamId: 1,
            normX: 0.2,
            normY: 0.2,
            normW: 0.6,
            normH: 0.6,
            zOrder: 1,
            visible: true
        )
        let high = PluggedInPortalRect(
            streamId: 2,
            normX: 0.4,
            normY: 0.4,
            normW: 0.4,
            normH: 0.4,
            zOrder: 5,
            visible: true
        )
        let hidden = PluggedInPortalRect(
            streamId: 3,
            normX: 0.0,
            normY: 0.0,
            normW: 1.0,
            normH: 1.0,
            zOrder: 99,
            visible: false
        )

        var hitTester = PluggedInPortalInputHitTester(portals: [low, high, hidden])

        // Outside all portals -> stays on primary with no release-all.
        let r0 = hitTester.routePointer(normX: 0.1, normY: 0.1)
        XCTAssertEqual(r0.target, .primary)
        XCTAssertEqual(r0.normX, 0.1, accuracy: 1e-4)
        XCTAssertEqual(r0.normY, 0.1, accuracy: 1e-4)
        XCTAssertFalse(r0.needsReleaseAll)

        // Move into low portal (outside high overlap): primary -> portal(1).
        let r1 = hitTester.routePointer(normX: 0.35, normY: 0.35)
        XCTAssertEqual(r1.target, .portal(streamId: 1))
        XCTAssertEqual(r1.previousTarget, .primary)
        XCTAssertEqual(r1.normX, Float((0.35 - 0.2) / 0.6), accuracy: 1e-4)
        XCTAssertEqual(r1.normY, Float((0.35 - 0.2) / 0.6), accuracy: 1e-4)
        XCTAssertTrue(r1.needsReleaseAll)

        // Stay in portal(1) -> no release-all.
        let r2 = hitTester.routePointer(normX: 0.25, normY: 0.25)
        XCTAssertEqual(r2.target, .portal(streamId: 1))
        XCTAssertFalse(r2.needsReleaseAll)

        // Enter overlapping region -> higher zOrder (portal 2) wins; portal(1) -> portal(2).
        let r3 = hitTester.routePointer(normX: 0.6, normY: 0.6)
        XCTAssertEqual(r3.target, .portal(streamId: 2))
        XCTAssertEqual(r3.previousTarget, .portal(streamId: 1))
        XCTAssertEqual(r3.normX, 0.5, accuracy: 1e-4)
        XCTAssertEqual(r3.normY, 0.5, accuracy: 1e-4)
        XCTAssertTrue(r3.needsReleaseAll)

        // Stay in portal(2) -> no release-all.
        let r4 = hitTester.routePointer(normX: 0.7, normY: 0.5)
        XCTAssertEqual(r4.target, .portal(streamId: 2))
        XCTAssertFalse(r4.needsReleaseAll)

        // Leave all portals -> portal(2) -> primary.
        let r5 = hitTester.routePointer(normX: 0.95, normY: 0.95)
        XCTAssertEqual(r5.target, .primary)
        XCTAssertEqual(r5.previousTarget, .portal(streamId: 2))
        XCTAssertTrue(r5.needsReleaseAll)

        // Re-focus portal(2) and then remove it -> updatePortals returns true (needs ReleaseAll).
        let r6 = hitTester.routePointer(normX: 0.5, normY: 0.5)
        XCTAssertEqual(r6.target, .portal(streamId: 2))
        XCTAssertTrue(r6.needsReleaseAll)
        XCTAssertTrue(hitTester.updatePortals([low]))
        XCTAssertEqual(hitTester.activeTarget, .primary)

        // R48 L12: Right-edge Float parity with Rust (`Float(0.1) + Float(0.9) == 1.0`).
        let rightEdgePortal = PluggedInPortalRect(
            streamId: 4,
            normX: 0.1,
            normY: 0.1,
            normW: 0.9,
            normH: 0.9,
            zOrder: 1,
            visible: true
        )
        var edgeTester = PluggedInPortalInputHitTester(portals: [rightEdgePortal])
        let e1 = edgeTester.routePointer(normX: 0.95, normY: 0.5)
        XCTAssertEqual(e1.target, .portal(streamId: 4))
        let e2 = edgeTester.routePointer(normX: 1.0, normY: 0.5)
        XCTAssertEqual(e2.target, .portal(streamId: 4))
        XCTAssertFalse(e2.needsReleaseAll)
        XCTAssertEqual(e2.normX, 1.0, accuracy: 1e-4)
    }

    func testDualIOSurfaceSinglePassCompositingAndClearRetainedFrame() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        // Primary = dark gray/black (Y=0), Portal = bright green-ish (Y=180, U=64, V=64).
        let primarySurface = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        let portalSurface = try makeNv12TestIOSurface(width: 32, height: 32, yValue: 180, uValue: 64, vValue: 64)

        let lock = NSLock()
        var presentedIds: [UInt32] = []
        var staticDrawCount = 0
        var videoDrawCount = 0
        var awaitingStatic = false

        let primaryPresented = expectation(description: "primary frame 10 presented")
        primaryPresented.assertForOverFulfill = false
        let portalStaticDraw = expectation(description: "portal static redraw completed")
        portalStaticDraw.assertForOverFulfill = false

        renderer.onFramePresented = { frameId, _ in
            lock.lock()
            presentedIds.append(frameId)
            lock.unlock()
            if frameId == 10 {
                primaryPresented.fulfill()
            }
        }
        renderer.onDrawCompletedForTesting = { isStatic in
            lock.lock()
            if isStatic {
                staticDrawCount += 1
            } else {
                videoDrawCount += 1
            }
            let notify = isStatic && awaitingStatic
            lock.unlock()
            if notify {
                portalStaticDraw.fulfill()
            }
        }

        renderer.enqueueFrame(frameId: 10, width: 64, height: 64, iosurface: primarySurface)
        wait(for: [primaryPresented], timeout: 2.0)
        renderer.waitForIdleForTesting()

        lock.lock()
        awaitingStatic = true
        lock.unlock()

        XCTAssertTrue(renderer.setPortalRect(
            PluggedInPortalRect(streamId: 1, normX: 0.5, normY: 0.5, normW: 0.5, normH: 0.5, zOrder: 1, visible: true)
        ))
        renderer.enqueuePortalFrame(streamId: 1, frameId: 1, width: 32, height: 32, iosurface: portalSurface)
        wait(for: [portalStaticDraw], timeout: 2.0)
        renderer.waitForIdleForTesting()
        Thread.sleep(forTimeInterval: 0.05)

        lock.lock()
        let recordedPresented = presentedIds
        let recordedStaticDraws = staticDrawCount
        let recordedVideoDraws = videoDrawCount
        lock.unlock()

        XCTAssertEqual(recordedVideoDraws, 1)
        XCTAssertGreaterThanOrEqual(recordedStaticDraws, 1)
        XCTAssertTrue(renderer.hasRetainedPortalFrameForTesting(streamId: 1))
        XCTAssertTrue(renderer.lastRenderCompositedPortalForTesting)
        XCTAssertEqual(recordedPresented, [10], "portal static redraws must never inflate onFramePresented")

        // Verify clearing the portal rect rejects invalid rects and removes compositing cleanly.
        XCTAssertFalse(renderer.setPortalRect(
            PluggedInPortalRect(streamId: 0, normX: 0, normY: 0, normW: 0.5, normH: 0.5)
        ))
        XCTAssertTrue(renderer.setPortalRect(nil))
        renderer.waitForIdleForTesting()
        XCTAssertFalse(renderer.lastRenderCompositedPortalForTesting)

        // Restore portal, then ensure clearRetainedFrame() clears BOTH primary and portal state.
        XCTAssertTrue(renderer.setPortalRect(
            PluggedInPortalRect(streamId: 1, normX: 0.25, normY: 0.25, normW: 0.5, normH: 0.5, zOrder: 1, visible: true)
        ))
        let oldGen = renderer.currentGeneration()
        let newGen = renderer.clearRetainedFrame()
        XCTAssertGreaterThan(newGen, oldGen)
        XCTAssertFalse(renderer.hasRetainedFrameForTesting)
        XCTAssertFalse(renderer.hasRetainedPortalFrameForTesting)

        // Pre-clear portal frame must be rejected cleanly.
        renderer.enqueuePortalFrame(
            streamId: 1,
            frameId: 2,
            width: 32,
            height: 32,
            iosurface: portalSurface,
            expectedRendererGeneration: oldGen
        )
        renderer.waitForIdleForTesting()
        XCTAssertFalse(renderer.hasRetainedPortalFrameForTesting)
    }

    func testStaticTileValidationAndAutoInvalidationOnNewMotionFrame() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let surface = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        let firstPresented = expectation(description: "frame 1 presented")
        let tileRedraw = expectation(description: "tile redraw completed")
        tileRedraw.assertForOverFulfill = false
        let lock = NSLock()
        var waitTile = false

        renderer.onFramePresented = { frameId, _ in
            if frameId == 1 {
                firstPresented.fulfill()
            }
        }
        renderer.onDrawCompletedForTesting = { isStatic in
            lock.lock()
            let shouldFulfill = isStatic && waitTile
            lock.unlock()
            if shouldFulfill {
                tileRedraw.fulfill()
            }
        }

        renderer.enqueueFrame(frameId: 1, width: 64, height: 64, iosurface: surface)
        wait(for: [firstPresented], timeout: 2.0)
        renderer.waitForIdleForTesting()

        // Invalid payload length rejected.
        XCTAssertFalse(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(frameId: 1, x: 0, y: 0, width: 4, height: 4, rgbaBytes: Data([255, 0, 0]))
        ))
        // Out-of-bounds rect rejected.
        XCTAssertFalse(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(frameId: 1, x: 60, y: 0, width: 8, height: 4, rgbaBytes: Data(repeating: 255, count: 8 * 4 * 4))
        ))
        // Stale renderer generation rejected.
        XCTAssertFalse(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(frameId: 1, x: 0, y: 0, width: 4, height: 4, rgbaBytes: Data(repeating: 255, count: 4 * 4 * 4)),
            expectedRendererGeneration: renderer.currentGeneration() &+ 99
        ))
        XCTAssertFalse(renderer.hasActiveStaticTileOverlayForTesting)

        lock.lock()
        waitTile = true
        lock.unlock()

        // Valid 8x8 tile accepted and scheduled.
        let redTile = Data((0..<(8 * 8)).flatMap { _ in [UInt8(255), 0, 0, 255] })
        XCTAssertTrue(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(frameId: 1, x: 8, y: 8, width: 8, height: 8, rgbaBytes: redTile)
        ))
        XCTAssertTrue(renderer.hasActiveStaticTileOverlayForTesting)
        XCTAssertEqual(renderer.activeStaticTileCountForTesting, 1)
        wait(for: [tileRedraw], timeout: 2.0)
        renderer.waitForIdleForTesting()
        XCTAssertEqual(renderer.lastRenderTileCountForTesting, 1)

        // New motion frame automatically invalidates static tile overlay immediately.
        renderer.enqueueFrame(frameId: 2, width: 64, height: 64, iosurface: surface)
        XCTAssertFalse(renderer.hasActiveStaticTileOverlayForTesting)
        XCTAssertEqual(renderer.activeStaticTileCountForTesting, 0)
        renderer.waitForIdleForTesting()
    }

    func testOffscreenPixelExactRedTileAndDualIOSurfaceSinglePass() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        // Primary = pure black (Y=0, U=128, V=128).
        let primarySurface = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        // Portal = pure white (Y=255, U=128, V=128) occupying bottom-right quadrant [32..64, 32..64].
        let portalSurface = try makeNv12TestIOSurface(width: 32, height: 32, yValue: 255, uValue: 128, vValue: 128)

        renderer.enqueueFrame(frameId: 1, width: 64, height: 64, iosurface: primarySurface)
        renderer.waitForIdleForTesting()

        // Pure-red (255, 0, 0, 255) lossless static RGB tile at [8..24, 12..28].
        let tileW = 16
        let tileH = 16
        let tileX = 8
        let tileY = 12
        var redBytes = Data(capacity: tileW * tileH * 4)
        for _ in 0..<(tileW * tileH) {
            redBytes.append(contentsOf: [255, 0, 0, 255])
        }
        XCTAssertTrue(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(frameId: 1, x: tileX, y: tileY, width: tileW, height: tileH, rgbaBytes: redBytes)
        ))
        XCTAssertTrue(renderer.setPortalRect(
            PluggedInPortalRect(streamId: 1, normX: 0.5, normY: 0.5, normW: 0.5, normH: 0.5, zOrder: 1, visible: true)
        ))
        renderer.enqueuePortalFrame(streamId: 1, frameId: 1, width: 32, height: 32, iosurface: portalSurface)
        renderer.waitForIdleForTesting()

        let offscreen = try makeOffscreenBgraTexture(width: 64, height: 64)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: offscreen))
        XCTAssertTrue(renderer.lastRenderCompositedPortalForTesting)
        XCTAssertEqual(renderer.lastRenderTileCountForTesting, 1)

        let bgra = readBgraBytes(from: offscreen)
        let stride = 64 * 4

        // Every pixel inside the red tile rect must be exact (R=255, G=0, B=0, A=255) with 0 max error.
        var maxTileError = 0
        for y in tileY..<(tileY + tileH) {
            for x in tileX..<(tileX + tileW) {
                let idx = y * stride + x * 4
                let b = Int(bgra[idx])
                let g = Int(bgra[idx + 1])
                let r = Int(bgra[idx + 2])
                let a = Int(bgra[idx + 3])
                maxTileError = max(maxTileError, abs(r - 255), g, b, abs(a - 255))
            }
        }
        XCTAssertEqual(maxTileError, 0, "lossless static RGB tile must render with 0 max error")

        // Immediate 1 px borders outside the tile must remain pure black (no linear blur bleed).
        for (bx, by) in [(tileX - 1, tileY), (tileX + tileW, tileY), (tileX, tileY - 1), (tileX, tileY + tileH)] {
            let idx = by * stride + bx * 4
            XCTAssertEqual(bgra[idx], 0, "blue bleed at (\(bx),\(by))")
            XCTAssertEqual(bgra[idx + 1], 0, "green bleed at (\(bx),\(by))")
            XCTAssertEqual(bgra[idx + 2], 0, "red bleed at (\(bx),\(by))")
        }

        // Background primary region (2, 2) must be pure black (0, 0, 0).
        let bgIdx = 2 * stride + 2 * 4
        XCTAssertEqual(bgra[bgIdx], 0)
        XCTAssertEqual(bgra[bgIdx + 1], 0)
        XCTAssertEqual(bgra[bgIdx + 2], 0)

        // Portal region (48, 48) must sample the white second IOSurface (255, 255, 255).
        let portalIdx = 48 * stride + 48 * 4
        XCTAssertEqual(bgra[portalIdx], 255)
        XCTAssertEqual(bgra[portalIdx + 1], 255)
        XCTAssertEqual(bgra[portalIdx + 2], 255)
    }

    func testPortalDecoderValidationAndIdempotentInvalidate() throws {
        XCTAssertThrowsError(
            try PluggedInPortalDecoder(streamId: 0) { _, _, _, _, _ in }
        ) { error in
            XCTAssertEqual(error as? PluggedInPortalDecoderError, .invalidStreamId(0))
        }

        let decoder = try PluggedInPortalDecoder(streamId: 1) { _, _, _, _, _ in }
        XCTAssertFalse(decoder.isInvalidated)

        XCTAssertTrue(PluggedInPortalDecoder.isValidHvccAccessUnit(Data([0, 0, 0, 2, 0x40, 0x01])))
        XCTAssertFalse(PluggedInPortalDecoder.isValidHvccAccessUnit(Data([0, 0, 0, 5, 0x40, 0x01])))
        XCTAssertFalse(PluggedInPortalDecoder.isValidHvccAccessUnit(Data([0, 0, 0, 0])))

        XCTAssertThrowsError(
            try decoder.configureParameterSets(vps: Data(), sps: Data([1]), pps: Data([1]))
        ) { error in
            XCTAssertEqual(error as? PluggedInPortalDecoderError, .invalidParameterSets)
        }

        XCTAssertThrowsError(
            try decoder.decodeAccessUnit(Data([0, 0, 0, 2, 0x40, 0x01]), frameId: 1)
        ) { error in
            XCTAssertEqual(error as? PluggedInPortalDecoderError, .missingFormatDescription)
        }

        decoder.invalidate()
        XCTAssertTrue(decoder.isInvalidated)
        decoder.invalidate() // idempotent

        XCTAssertThrowsError(
            try decoder.decodeAccessUnit(Data([0, 0, 0, 2, 0x40, 0x01]), frameId: 2)
        ) { error in
            XCTAssertEqual(error as? PluggedInPortalDecoderError, .decoderInvalidated)
        }
    }

    func testPortalDecoderDecodesRealHevcIdrIntoMetalIOSurfaceAndComposites() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        // Valid 64x64 8-bit 4:2:0 white HEVC Main IDR (VPS/SPS/PPS + 4-byte HVCC IDR).
        let vps = Data([
            0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00,
            0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x1e, 0x92, 0x80, 0x90,
        ])
        let sps = Data([
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00,
            0x03, 0x00, 0x00, 0x03, 0x00, 0x1e, 0xa0, 0x20, 0x81, 0x05, 0x96, 0x4a,
            0x92, 0x4c, 0xaf, 0x01, 0x68, 0x08, 0x00, 0x00, 0x03, 0x00, 0x08, 0x00,
            0x00, 0x03, 0x00, 0xc8, 0x40,
        ])
        let pps = Data([0x44, 0x01, 0xc1, 0x72, 0xb4, 0x22, 0x40])
        let hvccIdr = Data([
            0x00, 0x00, 0x00, 0x0e, 0x28, 0x01, 0xaf, 0x1d, 0x80, 0xf7, 0x01, 0x5b,
            0xaa, 0xf1, 0x7a, 0x7e, 0xcc, 0xf0,
        ])

        final class DecodedBox: @unchecked Sendable {
            let lock = NSLock()
            var dims: (Int, Int)?
            var surface: UseCountedIOSurface?
        }

        let decodedExpectation = expectation(description: "VideoToolbox decoded real HEVC IDR")
        let box = DecodedBox()

        XCTAssertTrue(
            renderer.setPortalRect(
                PluggedInPortalRect(
                    streamId: 1,
                    normX: 0.5,
                    normY: 0.5,
                    normW: 0.5,
                    normH: 0.5,
                    zOrder: 1,
                    visible: true
                )
            )
        )

        let decoder = try PluggedInPortalDecoder(streamId: 1) { streamId, frameId, width, height, counted in
            XCTAssertEqual(streamId, 1)
            XCTAssertEqual(frameId, 42)
            box.lock.lock()
            box.dims = (width, height)
            box.surface = counted
            box.lock.unlock()
            renderer.enqueuePortalFrame(
                streamId: streamId,
                frameId: frameId,
                width: width,
                height: height,
                iosurface: counted.surface
            )
            decodedExpectation.fulfill()
        }
        defer { decoder.invalidate() }

        try decoder.decodeAccessUnit(
            hvccIdr,
            frameId: 42,
            vps: vps,
            sps: sps,
            pps: pps,
            synchronous: true
        )
        wait(for: [decodedExpectation], timeout: 5.0)

        box.lock.lock()
        let dims = box.dims
        let surface = box.surface
        box.lock.unlock()

        XCTAssertEqual(dims?.0, 64)
        XCTAssertEqual(dims?.1, 64)
        XCTAssertNotNil(surface)
        XCTAssertEqual(decoder.sessionCreateCountForTesting, 1)

        // Composite the decoded white portal IOSurface over a black primary surface in one pass.
        let blackPrimary = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        renderer.enqueueFrame(frameId: 1, width: 64, height: 64, iosurface: blackPrimary)
        renderer.waitForIdleForTesting()

        let dest = try makeOffscreenBgraTexture(width: 64, height: 64)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: dest))
        XCTAssertTrue(renderer.lastRenderCompositedPortalForTesting)

        let bgra = readBgraBytes(from: dest)
        let stride = 64 * 4
        // Outside portal (8, 8) stays black.
        let bgIdx = 8 * stride + 8 * 4
        XCTAssertEqual(bgra[bgIdx], 0)
        XCTAssertEqual(bgra[bgIdx + 1], 0)
        XCTAssertEqual(bgra[bgIdx + 2], 0)
        // Inside portal (48, 48) reflects the VideoToolbox-decoded white HEVC IDR (>= 235 luma).
        let portalIdx = 48 * stride + 48 * 4
        XCTAssertGreaterThanOrEqual(bgra[portalIdx], 230)
        XCTAssertGreaterThanOrEqual(bgra[portalIdx + 1], 230)
        XCTAssertGreaterThanOrEqual(bgra[portalIdx + 2], 230)
    }

    func testDelayedStaticTileForOlderFrameIsRejectedAfterNewerFrame() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        // Frame 2 is pure black (Y=0, U=128, V=128) on streamGen=1.
        let frame2Surface = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        renderer.enqueueFrame(frameId: 2, width: 64, height: 64, iosurface: frame2Surface, streamGen: 1)
        renderer.waitForIdleForTesting()

        let redTile = Data((0..<(16 * 16)).flatMap { _ in [UInt8(255), 0, 0, 255] })

        // Delayed patch for frame 1 must be rejected.
        XCTAssertFalse(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(frameId: 1, streamGen: 1, x: 8, y: 8, width: 16, height: 16, rgbaBytes: redTile)
        ))
        // Patch with frameId == 0 must be rejected when primary frame identity is tracked.
        XCTAssertFalse(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(frameId: 0, streamGen: 1, x: 8, y: 8, width: 16, height: 16, rgbaBytes: redTile)
        ))
        // Patch with mismatched streamGen must be rejected.
        XCTAssertFalse(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(frameId: 2, streamGen: 0, x: 8, y: 8, width: 16, height: 16, rgbaBytes: redTile)
        ))
        XCTAssertFalse(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(frameId: 2, streamGen: 2, x: 8, y: 8, width: 16, height: 16, rgbaBytes: redTile)
        ))
        XCTAssertFalse(renderer.hasActiveStaticTileOverlayForTesting)

        let offscreen = try makeOffscreenBgraTexture(width: 64, height: 64)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: offscreen))
        XCTAssertEqual(renderer.lastRenderTileCountForTesting, 0)
        let bgra = readBgraBytes(from: offscreen)
        for y in 8..<24 {
            for x in 8..<24 {
                let idx = (y * 64 + x) * 4
                XCTAssertEqual(bgra[idx], 0, "stale tile leaked blue at (\(x),\(y))")
                XCTAssertEqual(bgra[idx + 1], 0, "stale tile leaked green at (\(x),\(y))")
                XCTAssertEqual(bgra[idx + 2], 0, "stale tile leaked red at (\(x),\(y))")
            }
        }

        // Matching frameId=2 and streamGen=1 must succeed.
        XCTAssertTrue(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(frameId: 2, streamGen: 1, x: 8, y: 8, width: 16, height: 16, rgbaBytes: redTile)
        ))
        XCTAssertTrue(renderer.hasActiveStaticTileOverlayForTesting)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: offscreen))
        XCTAssertEqual(renderer.lastRenderTileCountForTesting, 1)
        let afterMatch = readBgraBytes(from: offscreen)
        let sampleIdx = (12 * 64 + 12) * 4
        XCTAssertEqual(afterMatch[sampleIdx], 0)
        XCTAssertEqual(afterMatch[sampleIdx + 1], 0)
        XCTAssertEqual(afterMatch[sampleIdx + 2], 255)
    }

    func testFull1080p510TileAtlasExactReadback() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let width = 1920
        let height = 1080
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: width, height: height)
        renderer.attach(layer: layer)

        // Pure black 1920x1080 NV12 base surface.
        let baseSurface = try makeNv12TestIOSurface(width: width, height: height, yValue: 0, uValue: 128, vValue: 128)
        renderer.enqueueFrame(frameId: 100, width: width, height: height, iosurface: baseSurface, streamGen: 1)
        renderer.waitForIdleForTesting()

        // Apply all 510 disjoint 64x64 (bottom row edge-clamped to 56 px) RGB tiles across 1920x1080.
        var tiles: [(x: Int, y: Int, w: Int, h: Int, r: UInt8, g: UInt8, b: UInt8)] = []
        tiles.reserveCapacity(510)
        var tileIndex = 0
        var ty = 0
        while ty < height {
            let th = min(64, height - ty)
            var tx = 0
            while tx < width {
                let tw = min(64, width - tx)
                let r = UInt8((tileIndex * 37 + 17) & 0xFF)
                let g = UInt8((tileIndex * 73 + 91) & 0xFF)
                let b = UInt8((tileIndex * 113 + 203) & 0xFF)
                var rgba = Data(count: tw * th * 4)
                rgba.withUnsafeMutableBytes { raw in
                    guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return }
                    let pxCount = tw * th
                    for p in 0..<pxCount {
                        let off = p * 4
                        ptr[off] = r
                        ptr[off + 1] = g
                        ptr[off + 2] = b
                        ptr[off + 3] = 255
                    }
                }
                XCTAssertTrue(renderer.applyStaticTilePatch(
                    PluggedInStaticTilePatch(
                        frameId: 100,
                        streamGen: 1,
                        x: tx,
                        y: ty,
                        width: tw,
                        height: th,
                        rgbaBytes: rgba
                    )
                ), "tile \(tileIndex) at (\(tx),\(ty)) \(tw)x\(th) must be accepted")
                tiles.append((tx, ty, tw, th, r, g, b))
                tileIndex += 1
                tx += 64
            }
            ty += 64
        }
        XCTAssertEqual(tiles.count, 510)
        XCTAssertEqual(renderer.activeStaticTileCountForTesting, 510)

        let offscreen = try makeOffscreenBgraTexture(width: width, height: height)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: offscreen))
        XCTAssertEqual(renderer.lastRenderTileCountForTesting, 510)
        XCTAssertEqual(renderer.lastRenderTileDrawCallsForTesting, 1)

        let bgra = readBgraBytes(from: offscreen)
        let stride = width * 4
        // Sample first tile, middle tile, last full-height row tile, and bottom-right 64x56 edge tile.
        let sampledIndices = [0, 15, 29, 240, 255, 479, 480, 509]
        var maxDiff = 0
        for idx in sampledIndices {
            let t = tiles[idx]
            for y in t.y..<(t.y + t.h) {
                for x in t.x..<(t.x + t.w) {
                    let off = y * stride + x * 4
                    let b = Int(bgra[off])
                    let g = Int(bgra[off + 1])
                    let r = Int(bgra[off + 2])
                    let a = Int(bgra[off + 3])
                    maxDiff = max(
                        maxDiff,
                        abs(r - Int(t.r)),
                        abs(g - Int(t.g)),
                        abs(b - Int(t.b)),
                        abs(a - 255)
                    )
                }
            }
        }
        XCTAssertEqual(maxDiff, 0, "all sampled 1080p tiles across 510-tile atlas must read back bit-exact")
    }

    func testSetPortalRectGenerationFenceAndHiddenPortalSurfaceRetirement() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let primarySurface = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        let portalSurface = try makeNv12TestIOSurface(width: 32, height: 32, yValue: 220, uValue: 128, vValue: 128)
        let currentGen = renderer.currentGeneration()

        renderer.enqueueFrame(frameId: 1, width: 64, height: 64, iosurface: primarySurface)
        renderer.waitForIdleForTesting()

        // Stale renderer generation must be rejected without modifying state.
        let visibleRect = PluggedInPortalRect(
            streamId: 3,
            normX: 0.5,
            normY: 0.5,
            normW: 0.5,
            normH: 0.5,
            zOrder: 1,
            visible: true
        )
        XCTAssertFalse(renderer.setPortalRect(visibleRect, expectedRendererGeneration: currentGen &+ 7))
        XCTAssertFalse(renderer.lastRenderCompositedPortalForTesting)

        // Matching generation succeeds and retains the portal surface.
        XCTAssertTrue(renderer.setPortalRect(visibleRect, expectedRendererGeneration: currentGen))
        renderer.enqueuePortalFrame(streamId: 3, frameId: 1, width: 32, height: 32, iosurface: portalSurface)
        renderer.waitForIdleForTesting()
        XCTAssertTrue(renderer.hasRetainedPortalFrameForTesting(streamId: 3))
        XCTAssertTrue(IOSurfaceIsInUse(portalSurface))

        // Enqueue a second pending portal frame, then hide with stale generation (must be ignored).
        let hideRect = PluggedInPortalRect(
            streamId: 3,
            normX: 0,
            normY: 0,
            normW: 0,
            normH: 0,
            zOrder: 0,
            visible: false
        )
        XCTAssertFalse(renderer.setPortalRect(hideRect, expectedRendererGeneration: currentGen &+ 1))
        XCTAssertTrue(renderer.hasRetainedPortalFrameForTesting(streamId: 3))

        // Queue a pending frame and hide with matching generation -> both pending and retained drop immediately.
        renderer.enqueuePortalFrame(streamId: 3, frameId: 2, width: 32, height: 32, iosurface: portalSurface)
        XCTAssertTrue(renderer.setPortalRect(hideRect, expectedRendererGeneration: currentGen))
        XCTAssertFalse(renderer.hasPendingPortalFrameForTesting(streamId: 3))
        XCTAssertFalse(renderer.hasRetainedPortalFrameForTesting(streamId: 3))
        renderer.waitForIdleForTesting()
        XCTAssertFalse(renderer.lastRenderCompositedPortalForTesting)
        XCTAssertFalse(IOSurfaceIsInUse(portalSurface), "hidden portal must release UseCountedIOSurface immediately")
    }

    func testPortalDecoderVerifiesHardwareDecodeAndReportsDecodeErrors() throws {
        // Valid 64x64 8-bit 4:2:0 HEVC Main parameter sets.
        let vps = Data([
            0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00,
            0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x1e, 0x92, 0x80, 0x90,
        ])
        let sps = Data([
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00,
            0x03, 0x00, 0x00, 0x03, 0x00, 0x1e, 0xa0, 0x20, 0x81, 0x05, 0x96, 0x4a,
            0x92, 0x4c, 0xaf, 0x01, 0x68, 0x08, 0x00, 0x00, 0x03, 0x00, 0x08, 0x00,
            0x00, 0x03, 0x00, 0xc8, 0x40,
        ])
        let pps = Data([0x44, 0x01, 0xc1, 0x72, 0xb4, 0x22, 0x40])

        let errorExpectation = expectation(description: "onDecodeError fired on corrupted HEVC payload")
        let errorLock = NSLock()
        var capturedError: (UInt8, UInt32, OSStatus)?

        let decoder = try PluggedInPortalDecoder(streamId: 2) { _, _, _, _, _ in }
        defer { decoder.invalidate() }
        decoder.onDecodeError = { streamId, frameId, status in
            errorLock.lock()
            let first = (capturedError == nil)
            if first {
                capturedError = (streamId, frameId, status)
            }
            errorLock.unlock()
            if first {
                errorExpectation.fulfill()
            }
        }

        XCTAssertFalse(decoder.usingHardwareDecoder)
        try decoder.configureParameterSets(vps: vps, sps: sps, pps: pps)
        XCTAssertTrue(decoder.usingHardwareDecoder, "Apple Silicon VideoToolbox must confirm hardware decoding")

        // Valid HVCC 4-byte framing carrying garbage slice payload bytes (triggers decode error).
        let corruptNal = Data([
            0x00, 0x00, 0x00, 0x10,
            0x26, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03,
        ])
        do {
            try decoder.decodeAccessUnit(corruptNal, frameId: 77, synchronous: true)
        } catch {
            // Synchronous failure is also expected alongside invoking `onDecodeError`.
        }
        wait(for: [errorExpectation], timeout: 5.0)

        errorLock.lock()
        let recorded = capturedError
        errorLock.unlock()
        XCTAssertEqual(recorded?.0, 2)
        XCTAssertEqual(recorded?.1, 77)
        XCTAssertNotEqual(recorded?.2, noErr)
    }

    func testPortalHiddenMidBindAndDelayedEnqueueNeverRetainSurface() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let primarySurface = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        let midBindSurface = try makeNv12TestIOSurface(width: 32, height: 32, yValue: 200, uValue: 128, vValue: 128)
        let delayedSurface = try makeNv12TestIOSurface(width: 32, height: 32, yValue: 240, uValue: 128, vValue: 128)

        renderer.enqueueFrame(frameId: 1, width: 64, height: 64, iosurface: primarySurface)
        renderer.waitForIdleForTesting()

        let visibleRect = PluggedInPortalRect(
            streamId: 4,
            normX: 0.5,
            normY: 0.5,
            normW: 0.5,
            normH: 0.5,
            zOrder: 1,
            visible: true
        )
        let hideRect = PluggedInPortalRect(
            streamId: 4,
            normX: 0,
            normY: 0,
            normW: 0,
            normH: 0,
            zOrder: 0,
            visible: false
        )

        XCTAssertTrue(renderer.setPortalRect(visibleRect))

        let hookRan = expectation(description: "portal hidden mid-bind")
        let hookLock = NSLock()
        var hookStreamIds: [UInt8] = []
        renderer.onBeforeRetainPortalForTesting = { streamId in
            hookLock.lock()
            hookStreamIds.append(streamId)
            hookLock.unlock()
            // Hide the portal while bindTextures has already finished, then simulate a delayed decoder frame.
            XCTAssertTrue(renderer.setPortalRect(hideRect))
            renderer.enqueuePortalFrame(
                streamId: streamId,
                frameId: 2,
                width: 32,
                height: 32,
                iosurface: delayedSurface
            )
            hookRan.fulfill()
        }

        renderer.enqueuePortalFrame(
            streamId: 4,
            frameId: 1,
            width: 32,
            height: 32,
            iosurface: midBindSurface
        )
        wait(for: [hookRan], timeout: 2.0)
        renderer.waitForIdleForTesting()
        renderer.onBeforeRetainPortalForTesting = nil

        hookLock.lock()
        let recordedStreamIds = hookStreamIds
        hookLock.unlock()
        XCTAssertEqual(recordedStreamIds, [4])
        XCTAssertFalse(renderer.hasPendingPortalFrameForTesting(streamId: 4))
        XCTAssertFalse(renderer.hasRetainedPortalFrameForTesting)
        XCTAssertFalse(renderer.lastRenderCompositedPortalForTesting)
        XCTAssertFalse(IOSurfaceIsInUse(midBindSurface), "surface bound before hide must not be retained")
        XCTAssertFalse(IOSurfaceIsInUse(delayedSurface), "delayed surface enqueued after hide must be dropped")

        // Also ensure setPortalRect(nil) mid-bind discards the surface cleanly.
        let nilSurface = try makeNv12TestIOSurface(width: 32, height: 32, yValue: 180, uValue: 128, vValue: 128)
        XCTAssertTrue(renderer.setPortalRect(visibleRect))
        let nilHookRan = expectation(description: "portal cleared to nil mid-bind")
        renderer.onBeforeRetainPortalForTesting = { _ in
            XCTAssertTrue(renderer.setPortalRect(nil))
            nilHookRan.fulfill()
        }
        renderer.enqueuePortalFrame(streamId: 4, frameId: 3, width: 32, height: 32, iosurface: nilSurface)
        wait(for: [nilHookRan], timeout: 2.0)
        renderer.waitForIdleForTesting()
        renderer.onBeforeRetainPortalForTesting = nil

        XCTAssertFalse(renderer.hasRetainedPortalFrameForTesting)
        XCTAssertFalse(renderer.lastRenderCompositedPortalForTesting)
        XCTAssertFalse(IOSurfaceIsInUse(nilSurface), "surface bound before setPortalRect(nil) must not be retained")
    }

    func testTileStagingFailureRetainsUploadsSuppressesStaleDrawAndRetriesCleanly() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        // Primary = pure black (Y=0, U=128, V=128).
        let baseSurface = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        renderer.enqueueFrame(frameId: 5, width: 64, height: 64, iosurface: baseSurface, streamGen: 2)
        renderer.waitForIdleForTesting()

        let tileX = 8
        let tileY = 12
        let tileW = 16
        let tileH = 16
        let redTile = Data((0..<(tileW * tileH)).flatMap { _ in [UInt8(255), 0, 0, 255] })

        let pass1Done = expectation(description: "pass 1 completed with staging failure")
        let pass2Done = expectation(description: "pass 2 retry completed cleanly")
        pass1Done.assertForOverFulfill = false
        pass2Done.assertForOverFulfill = false

        let stateLock = NSLock()
        var staticSnapshots: [(tileCount: Int, pendingUploads: Int)] = []
        renderer.onDrawCompletedForTesting = { isStatic in
            guard isStatic else { return }
            let tileCount = renderer.lastRenderTileCountForTesting
            let pendingCount = renderer.pendingTileUploadCountForTesting
            stateLock.lock()
            staticSnapshots.append((tileCount: tileCount, pendingUploads: pendingCount))
            let count = staticSnapshots.count
            stateLock.unlock()
            if count == 1 {
                pass1Done.fulfill()
            } else if count == 2 {
                pass2Done.fulfill()
            }
        }

        // Inject one staging buffer allocation failure before applying the patch.
        renderer.failNextTileStagingForTesting = true
        XCTAssertTrue(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(
                frameId: 5,
                streamGen: 2,
                x: tileX,
                y: tileY,
                width: tileW,
                height: tileH,
                rgbaBytes: redTile
            )
        ))

        wait(for: [pass1Done], timeout: 2.0)
        wait(for: [pass2Done], timeout: 2.0)
        renderer.waitForIdleForTesting()
        renderer.onDrawCompletedForTesting = nil

        stateLock.lock()
        let recorded = staticSnapshots
        stateLock.unlock()
        XCTAssertGreaterThanOrEqual(recorded.count, 2)
        XCTAssertEqual(recorded[0].tileCount, 0, "pass 1 must suppress static tile draw when staging fails")
        XCTAssertEqual(recorded[0].pendingUploads, 1, "pass 1 must retain failed upload for retry")
        XCTAssertEqual(recorded[1].tileCount, 1, "pass 2 retry must blit and draw the retained upload")
        XCTAssertEqual(recorded[1].pendingUploads, 0, "pass 2 must retire the upload once submitted")

        // Verify offscreen pixel-exact RGB readback matches (255, 0, 0, 255) with 0 max error.
        let offscreen = try makeOffscreenBgraTexture(width: 64, height: 64)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: offscreen))
        XCTAssertEqual(renderer.lastRenderTileCountForTesting, 1)
        let bgra = readBgraBytes(from: offscreen)
        let stride = 64 * 4
        var maxTileError = 0
        for y in tileY..<(tileY + tileH) {
            for x in tileX..<(tileX + tileW) {
                let off = y * stride + x * 4
                let b = Int(bgra[off])
                let g = Int(bgra[off + 1])
                let r = Int(bgra[off + 2])
                let a = Int(bgra[off + 3])
                maxTileError = max(maxTileError, abs(r - 255), g, b, abs(a - 255))
            }
        }
        XCTAssertEqual(maxTileError, 0, "retried tile upload must render pixel-exact RGB")
    }

    func testContainedSubPatchesNeverEvictParentUploadOrExposeStaleAtlasPixels() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        // Seed the atlas during frame 1 with a 64x64 pure red (255, 0, 0, 255) tile.
        let frame1Surface = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        renderer.enqueueFrame(frameId: 1, width: 64, height: 64, iosurface: frame1Surface, streamGen: 1)
        renderer.waitForIdleForTesting()

        let redTile = Data((0..<(64 * 64)).flatMap { _ in [UInt8(255), 0, 0, 255] })
        XCTAssertTrue(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(
                frameId: 1,
                streamGen: 1,
                x: 0,
                y: 0,
                width: 64,
                height: 64,
                rgbaBytes: redTile
            )
        ))
        let offscreen = try makeOffscreenBgraTexture(width: 64, height: 64)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: offscreen))

        // Enqueue frame 2, then apply one 64x64 green tile and 4,096 contained 2x2 blue patches
        // at (2, 2) BEFORE rendering.
        let frame2Surface = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        renderer.enqueueFrame(frameId: 2, width: 64, height: 64, iosurface: frame2Surface, streamGen: 1)
        renderer.waitForIdleForTesting()

        let greenTile = Data((0..<(64 * 64)).flatMap { _ in [UInt8(0), 255, 0, 255] })
        XCTAssertTrue(renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(
                frameId: 2,
                streamGen: 1,
                x: 0,
                y: 0,
                width: 64,
                height: 64,
                rgbaBytes: greenTile
            )
        ))
        let bluePatch = Data((0..<(2 * 2)).flatMap { _ in [UInt8(0), 0, 255, 255] })
        for _ in 0..<4096 {
            XCTAssertTrue(renderer.applyStaticTilePatch(
                PluggedInStaticTilePatch(
                    frameId: 2,
                    streamGen: 1,
                    x: 2,
                    y: 2,
                    width: 2,
                    height: 2,
                    rgbaBytes: bluePatch
                )
            ))
        }

        XCTAssertEqual(renderer.pendingTileUploadCountForTesting, 1)
        XCTAssertEqual(renderer.activeStaticTileCountForTesting, 1)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: offscreen))
        XCTAssertEqual(renderer.lastRenderTileCountForTesting, 1)

        let bgra = readBgraBytes(from: offscreen)
        let stride = 64 * 4
        // (2, 2) must be exact blue (BGRA: 255, 0, 0, 255).
        let blueIdx = 2 * stride + 2 * 4
        XCTAssertEqual(bgra[blueIdx], 255)
        XCTAssertEqual(bgra[blueIdx + 1], 0)
        XCTAssertEqual(bgra[blueIdx + 2], 0)
        XCTAssertEqual(bgra[blueIdx + 3], 255)

        // (32, 32) must be exact green (BGRA: 0, 255, 0, 255), never stale frame-1 red.
        let greenIdx = 32 * stride + 32 * 4
        XCTAssertEqual(bgra[greenIdx], 0)
        XCTAssertEqual(bgra[greenIdx + 1], 255)
        XCTAssertEqual(bgra[greenIdx + 2], 0)
        XCTAssertEqual(bgra[greenIdx + 3], 255)
    }

    func testFull4k2040TileRetentionWithoutEviction() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let width = 3840
        let height = 2160
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: width, height: height)
        renderer.attach(layer: layer)

        // Pure black 3840x2160 NV12 base surface.
        let baseSurface = try makeNv12TestIOSurface(width: width, height: height, yValue: 0, uValue: 128, vValue: 128)
        renderer.enqueueFrame(frameId: 200, width: width, height: height, iosurface: baseSurface, streamGen: 1)
        renderer.waitForIdleForTesting()

        // Apply all 2,040 disjoint 64x64 (bottom row edge-clamped to 48 px) RGB tiles across 3840x2160.
        var tiles: [(x: Int, y: Int, w: Int, h: Int, r: UInt8, g: UInt8, b: UInt8)] = []
        tiles.reserveCapacity(2040)
        var totalArea = 0
        var tileIndex = 0
        var ty = 0
        while ty < height {
            let th = min(64, height - ty)
            var tx = 0
            while tx < width {
                let tw = min(64, width - tx)
                let r = UInt8((tileIndex * 37 + 17) & 0xFF)
                let g = UInt8((tileIndex * 73 + 91) & 0xFF)
                let b = UInt8((tileIndex * 113 + 203) & 0xFF)
                var rgba = Data(count: tw * th * 4)
                rgba.withUnsafeMutableBytes { raw in
                    guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return }
                    let pxCount = tw * th
                    for p in 0..<pxCount {
                        let off = p * 4
                        ptr[off] = r
                        ptr[off + 1] = g
                        ptr[off + 2] = b
                        ptr[off + 3] = 255
                    }
                }
                XCTAssertTrue(renderer.applyStaticTilePatch(
                    PluggedInStaticTilePatch(
                        frameId: 200,
                        streamGen: 1,
                        x: tx,
                        y: ty,
                        width: tw,
                        height: th,
                        rgbaBytes: rgba
                    )
                ), "4K tile \(tileIndex) at (\(tx),\(ty)) \(tw)x\(th) must be accepted")
                tiles.append((tx, ty, tw, th, r, g, b))
                totalArea += tw * th
                tileIndex += 1
                tx += 64
            }
            ty += 64
        }
        XCTAssertEqual(tiles.count, 2040)
        XCTAssertEqual(totalArea, width * height)
        XCTAssertEqual(renderer.activeStaticTileCountForTesting, 2040)

        let offscreen = try makeOffscreenBgraTexture(width: width, height: height)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: offscreen))
        XCTAssertEqual(renderer.lastRenderTileCountForTesting, 2040)
        XCTAssertEqual(renderer.lastRenderTileDrawCallsForTesting, 1)

        let bgra = readBgraBytes(from: offscreen)
        let stride = width * 4
        // Verify oldest tile (0), old 1024 boundary (1023/1024), middle, and bottom-right 64x48 edge tile (2039).
        let sampledIndices = [0, 59, 1023, 1024, 1500, 1980, 2039]
        var maxDiff = 0
        for idx in sampledIndices {
            let t = tiles[idx]
            for y in t.y..<(t.y + t.h) {
                for x in t.x..<(t.x + t.w) {
                    let off = y * stride + x * 4
                    let b = Int(bgra[off])
                    let g = Int(bgra[off + 1])
                    let r = Int(bgra[off + 2])
                    let a = Int(bgra[off + 3])
                    maxDiff = max(
                        maxDiff,
                        abs(r - Int(t.r)),
                        abs(g - Int(t.g)),
                        abs(b - Int(t.b)),
                        abs(a - 255)
                    )
                }
            }
        }
        XCTAssertEqual(maxDiff, 0, "all sampled 4K tiles across 2,040-tile atlas must read back bit-exact without eviction")
    }

    func testLayerRecreationRetainsStaticPortalAndCompositesOnNextPrimaryFrame() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer1 = CAMetalLayer()
        layer1.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer1)

        // Primary = pure black (Y=0, U=128, V=128); static Portal = pure white (Y=255, U=128, V=128).
        let primarySurface1 = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        let primarySurface2 = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        let portalSurface = try makeNv12TestIOSurface(width: 32, height: 32, yValue: 255, uValue: 128, vValue: 128)

        let initialGen = renderer.currentGeneration()
        let visiblePortal = PluggedInPortalRect(
            streamId: 1,
            normX: 0.5,
            normY: 0.5,
            normW: 0.5,
            normH: 0.5,
            zOrder: 1,
            visible: true
        )

        renderer.enqueueFrame(frameId: 1, width: 64, height: 64, iosurface: primarySurface1)
        renderer.waitForIdleForTesting()
        XCTAssertTrue(renderer.setPortalRect(visiblePortal, expectedRendererGeneration: initialGen))
        renderer.enqueuePortalFrame(
            streamId: 1,
            frameId: 1,
            width: 32,
            height: 32,
            iosurface: portalSurface,
            expectedRendererGeneration: initialGen
        )
        renderer.waitForIdleForTesting()

        XCTAssertTrue(renderer.hasRetainedPortalFrameForTesting(streamId: 1))
        XCTAssertTrue(renderer.lastRenderCompositedPortalForTesting)
        XCTAssertTrue(IOSurfaceIsInUse(portalSurface))

        // Recreate CAMetalLayer mid-session (SwiftUI view recreation): portal must stay retained.
        let layer2 = CAMetalLayer()
        layer2.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer2)

        XCTAssertEqual(renderer.currentGeneration(), initialGen)
        XCTAssertFalse(renderer.hasRetainedFrameForTesting)
        XCTAssertTrue(renderer.hasRetainedPortalFrameForTesting(streamId: 1))
        XCTAssertTrue(IOSurfaceIsInUse(portalSurface))
        XCTAssertFalse(renderer.lastRenderCompositedPortalForTesting)

        // Submit a new primary frame to layer2 WITHOUT resending any portal frame.
        let frame2Drawn = expectation(description: "frame 2 rendered to recreated layer with retained static portal")
        frame2Drawn.assertForOverFulfill = false
        renderer.onDrawCompletedForTesting = { isStatic in
            if !isStatic {
                frame2Drawn.fulfill()
            }
        }
        renderer.enqueueFrame(
            frameId: 2,
            width: 64,
            height: 64,
            iosurface: primarySurface2,
            expectedRendererGeneration: initialGen
        )
        wait(for: [frame2Drawn], timeout: 2.0)
        renderer.waitForIdleForTesting()
        renderer.onDrawCompletedForTesting = nil

        XCTAssertTrue(renderer.hasRetainedFrameForTesting)
        XCTAssertTrue(renderer.hasRetainedPortalFrameForTesting(streamId: 1))
        XCTAssertTrue(renderer.lastRenderCompositedPortalForTesting)

        // Verify offscreen single-pass readback renders the retained white portal over black primary.
        let offscreen = try makeOffscreenBgraTexture(width: 64, height: 64)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: offscreen))
        XCTAssertTrue(renderer.lastRenderCompositedPortalForTesting)

        let bgra = readBgraBytes(from: offscreen)
        let stride = 64 * 4
        let bgIdx = 8 * stride + 8 * 4
        XCTAssertEqual(bgra[bgIdx], 0)
        XCTAssertEqual(bgra[bgIdx + 1], 0)
        XCTAssertEqual(bgra[bgIdx + 2], 0)

        let portalIdx = 48 * stride + 48 * 4
        XCTAssertEqual(bgra[portalIdx], 255)
        XCTAssertEqual(bgra[portalIdx + 1], 255)
        XCTAssertEqual(bgra[portalIdx + 2], 255)

        // Real session boundaries via clearRetainedFrame() still clear retained portal frames.
        let nextGen = renderer.clearRetainedFrame()
        XCTAssertGreaterThan(nextGen, initialGen)
        XCTAssertFalse(renderer.hasRetainedPortalFrameForTesting)
    }

    func testPendingPortalFrameSurvivesDrainWhileMetalLayerAbsent() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }

        // Primary = pure black (Y=0, U=128, V=128); static Portal = pure white (Y=255, U=128, V=128).
        let primarySurface1 = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        let primarySurface2 = try makeNv12TestIOSurface(width: 64, height: 64, yValue: 0, uValue: 128, vValue: 128)
        let portalSurface = try makeNv12TestIOSurface(width: 32, height: 32, yValue: 255, uValue: 128, vValue: 128)

        let initialGen = renderer.currentGeneration()
        let visiblePortal = PluggedInPortalRect(
            streamId: 1,
            normX: 0.5,
            normY: 0.5,
            normW: 0.5,
            normH: 0.5,
            zOrder: 1,
            visible: true
        )

        // Drain a pending portal frame + primary frame while `metalLayer == nil` (before attach).
        XCTAssertTrue(renderer.setPortalRect(visiblePortal, expectedRendererGeneration: initialGen))
        renderer.enqueuePortalFrame(
            streamId: 1,
            frameId: 1,
            width: 32,
            height: 32,
            iosurface: portalSurface,
            expectedRendererGeneration: initialGen
        )
        renderer.enqueueFrame(
            frameId: 1,
            width: 64,
            height: 64,
            iosurface: primarySurface1,
            expectedRendererGeneration: initialGen
        )
        renderer.waitForIdleForTesting()

        XCTAssertFalse(renderer.hasPendingPortalFrameForTesting(streamId: 1))
        XCTAssertTrue(renderer.hasRetainedPortalFrameForTesting(streamId: 1))
        XCTAssertTrue(IOSurfaceIsInUse(portalSurface))

        // Attach a CAMetalLayer and submit a fresh primary frame WITHOUT resending the portal frame.
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let frame2Drawn = expectation(description: "frame 2 rendered to newly attached layer with retained portal")
        frame2Drawn.assertForOverFulfill = false
        renderer.onDrawCompletedForTesting = { isStatic in
            if !isStatic {
                frame2Drawn.fulfill()
            }
        }
        renderer.enqueueFrame(
            frameId: 2,
            width: 64,
            height: 64,
            iosurface: primarySurface2,
            expectedRendererGeneration: initialGen
        )
        wait(for: [frame2Drawn], timeout: 2.0)
        renderer.waitForIdleForTesting()
        renderer.onDrawCompletedForTesting = nil

        XCTAssertTrue(renderer.hasRetainedFrameForTesting)
        XCTAssertTrue(renderer.hasRetainedPortalFrameForTesting(streamId: 1))
        XCTAssertTrue(renderer.lastRenderCompositedPortalForTesting)

        let offscreen = try makeOffscreenBgraTexture(width: 64, height: 64)
        XCTAssertTrue(renderer.renderToTextureForTesting(destination: offscreen))
        XCTAssertTrue(renderer.lastRenderCompositedPortalForTesting)

        let bgra = readBgraBytes(from: offscreen)
        let stride = 64 * 4
        let bgIdx = 8 * stride + 8 * 4
        XCTAssertEqual(bgra[bgIdx], 0)
        XCTAssertEqual(bgra[bgIdx + 1], 0)
        XCTAssertEqual(bgra[bgIdx + 2], 0)

        let portalIdx = 48 * stride + 48 * 4
        XCTAssertEqual(bgra[portalIdx], 255)
        XCTAssertEqual(bgra[portalIdx + 1], 255)
        XCTAssertEqual(bgra[portalIdx + 2], 255)
    }
}
