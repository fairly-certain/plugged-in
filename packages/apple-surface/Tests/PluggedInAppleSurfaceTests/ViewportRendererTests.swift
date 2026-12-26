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

    private func makeNv12TestIOSurface(width: Int = 64, height: Int = 64) throws -> IOSurfaceRef {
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
        return surface
    }

    func testStaticRedrawWithRetainedIOSurfaceNeverInflatesPresentedTelemetry() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let surface = try makeNv12TestIOSurface()

        let lock = NSLock()
        var presentedIds: [UInt32] = []
        var staticDrawCount = 0
        var videoDrawCount = 0
        let firstFramePresented = expectation(description: "frame 7 presented once")
        firstFramePresented.assertForOverFulfill = false
        let staticRedrawCompleted = expectation(description: "static redraw executed")
        staticRedrawCompleted.assertForOverFulfill = false
        var waitingForStatic = false

        renderer.onFramePresented = { frameId, _ in
            lock.lock()
            presentedIds.append(frameId)
            lock.unlock()
            if frameId == 7 {
                firstFramePresented.fulfill()
            }
        }
        renderer.onDrawCompletedForTesting = { isStaticRedraw in
            lock.lock()
            if isStaticRedraw {
                staticDrawCount += 1
            } else {
                videoDrawCount += 1
            }
            let shouldFulfillStatic = isStaticRedraw && waitingForStatic
            lock.unlock()
            if shouldFulfillStatic {
                staticRedrawCompleted.fulfill()
            }
        }

        renderer.enqueueFrame(frameId: 7, width: 64, height: 64, iosurface: surface)
        wait(for: [firstFramePresented], timeout: 2.0)

        lock.lock()
        waitingForStatic = true
        lock.unlock()

        renderer.setViewportRect(CGRect(x: -10, y: 20, width: 128, height: 128), contentsScale: 1.0)
        renderer.requestStaticRedraw()
        renderer.requestStaticRedraw()

        wait(for: [staticRedrawCompleted], timeout: 2.0)
        renderer.waitForIdleForTesting()
        Thread.sleep(forTimeInterval: 0.05)

        lock.lock()
        let snapshot = presentedIds
        let recordedStaticDraws = staticDrawCount
        let recordedVideoDraws = videoDrawCount
        lock.unlock()

        XCTAssertEqual(recordedVideoDraws, 1, "expected exactly 1 video draw")
        XCTAssertGreaterThanOrEqual(recordedStaticDraws, 1, "expected at least 1 static redraw to execute")
        // Frame 7 must have presented exactly once; static redraws must never inflate telemetry.
        XCTAssertEqual(snapshot, [7], "static redraw leaked into presented telemetry: \(snapshot)")
    }

    func testClearRetainedFrameIncrementsGenerationAndDropsStaleFrame() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let surface = try makeNv12TestIOSurface()
        let initialGeneration = renderer.currentGeneration()

        let lock = NSLock()
        var presentedIds: [UInt32] = []
        var drawCount = 0
        var clearedGeneration: UInt64 = initialGeneration
        let hookRan = expectation(description: "clearRetainedFrame raced bind -> retain")

        renderer.onFramePresented = { frameId, _ in
            lock.lock()
            presentedIds.append(frameId)
            lock.unlock()
        }
        renderer.onDrawCompletedForTesting = { _ in
            lock.lock()
            drawCount += 1
            lock.unlock()
        }
        renderer.onBeforeRetainForTesting = { _ in
            renderer.clearRetainedFrame()
            lock.lock()
            clearedGeneration = renderer.currentGeneration()
            lock.unlock()
            hookRan.fulfill()
        }

        renderer.enqueueFrame(frameId: 42, width: 64, height: 64, iosurface: surface)
        wait(for: [hookRan], timeout: 2.0)
        renderer.waitForIdleForTesting()
        renderer.onBeforeRetainForTesting = nil

        // A stale enqueue referencing the pre-clear renderer generation must also be dropped.
        renderer.enqueueFrame(
            frameId: 43,
            width: 64,
            height: 64,
            iosurface: surface,
            expectedRendererGeneration: initialGeneration
        )
        renderer.requestStaticRedraw()
        renderer.waitForIdleForTesting()
        Thread.sleep(forTimeInterval: 0.05)

        lock.lock()
        let snapshot = presentedIds
        let recordedDraws = drawCount
        let genAfterClear = clearedGeneration
        lock.unlock()

        XCTAssertGreaterThan(genAfterClear, initialGeneration, "clearRetainedFrame must advance generation")
        XCTAssertFalse(renderer.hasRetainedFrameForTesting, "stale frame must not be retained after clear")
        XCTAssertEqual(recordedDraws, 0, "stale frame must not draw or present after clear")
        XCTAssertEqual(snapshot, [], "stale frame must never emit presentation telemetry")
    }

    func testDisplayScaleChangeRedrawsWithUnchangedLogicalBounds() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 780, height: 1688) // 390x844 @ 2x
        renderer.attach(layer: layer)

        let surface = try makeNv12TestIOSurface()
        let logicalRect = CGRect(x: 0, y: 0, width: 390, height: 219.375)
        renderer.setViewportRect(logicalRect, contentsScale: 2.0)

        let lock = NSLock()
        var presentedIds: [UInt32] = []
        let firstFramePresented = expectation(description: "frame 1 presented")
        firstFramePresented.assertForOverFulfill = false
        let initialDrawCompleted = expectation(description: "initial 2x draw completed")
        initialDrawCompleted.assertForOverFulfill = false
        let scaleRedrawCompleted = expectation(description: "3x scale invalidation redraw completed")
        scaleRedrawCompleted.assertForOverFulfill = false
        var waitingForScaleRedraw = false

        renderer.onFramePresented = { frameId, _ in
            lock.lock()
            presentedIds.append(frameId)
            lock.unlock()
            if frameId == 1 {
                firstFramePresented.fulfill()
            }
        }
        renderer.onDrawCompletedForTesting = { isStaticRedraw in
            lock.lock()
            let awaitingScale = waitingForScaleRedraw
            lock.unlock()
            if !isStaticRedraw {
                initialDrawCompleted.fulfill()
            } else if awaitingScale {
                scaleRedrawCompleted.fulfill()
            }
        }

        renderer.enqueueFrame(frameId: 1, width: 64, height: 64, iosurface: surface)
        wait(for: [initialDrawCompleted, firstFramePresented], timeout: 2.0)
        renderer.waitForIdleForTesting()
        XCTAssertEqual(renderer.currentContentsScaleForTesting, 2.0, accuracy: 1e-4)
        let ratio2x = renderer.lastSampleScaleRatioForTesting ?? 0
        XCTAssertEqual(ratio2x, Float((390.0 * 2.0) / 64.0), accuracy: 1e-3)

        // Simulate moving the window from a 2x display to a 3x display with identical logical bounds.
        layer.drawableSize = CGSize(width: 1170, height: 2532) // 390x844 @ 3x
        lock.lock()
        waitingForScaleRedraw = true
        lock.unlock()
        renderer.setViewportContentsScale(3.0)

        wait(for: [scaleRedrawCompleted], timeout: 2.0)
        renderer.waitForIdleForTesting()
        Thread.sleep(forTimeInterval: 0.05)

        lock.lock()
        let snapshot = presentedIds
        lock.unlock()

        XCTAssertEqual(renderer.currentContentsScaleForTesting, 3.0, accuracy: 1e-4)
        let ratio3x = renderer.lastSampleScaleRatioForTesting ?? 0
        XCTAssertEqual(ratio3x, Float((390.0 * 3.0) / 64.0), accuracy: 1e-3)
        XCTAssertEqual(snapshot, [1], "display-scale redraw must not inflate presented telemetry: \(snapshot)")
    }

    func testStaleExpectedRendererGenerationIsRejectedCleanly() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let surface = try makeNv12TestIOSurface()
        let oldGen = renderer.currentGeneration()
        let newGen = renderer.clearRetainedFrame()
        XCTAssertGreaterThan(newGen, oldGen)

        let lock = NSLock()
        var presentedIds: [UInt32] = []
        var drawCount = 0
        var sizeUpdates: [(Int, Int)] = []

        renderer.onFramePresented = { frameId, _ in
            lock.lock()
            presentedIds.append(frameId)
            lock.unlock()
        }
        renderer.onDrawCompletedForTesting = { _ in
            lock.lock()
            drawCount += 1
            lock.unlock()
        }
        renderer.onVideoSizeChanged = { width, height in
            lock.lock()
            sizeUpdates.append((width, height))
            lock.unlock()
        }

        renderer.enqueueFrame(
            frameId: 99,
            width: 64,
            height: 64,
            iosurface: surface,
            expectedRendererGeneration: oldGen
        )
        renderer.waitForIdleForTesting()
        let mainDrained = expectation(description: "main queue drained")
        DispatchQueue.main.async { mainDrained.fulfill() }
        wait(for: [mainDrained], timeout: 2.0)

        lock.lock()
        let recordedDraws = drawCount
        let recordedPresented = presentedIds
        let recordedSizes = sizeUpdates
        lock.unlock()

        XCTAssertFalse(renderer.hasRetainedFrameForTesting)
        XCTAssertEqual(recordedDraws, 0, "stale expectedRendererGeneration must not draw")
        XCTAssertEqual(recordedPresented, [], "stale expectedRendererGeneration must not present")
        XCTAssertTrue(recordedSizes.isEmpty, "stale expectedRendererGeneration must not emit video size")
    }

    func testClearBetweenEncodeAndScheduledHandlerSkipsPresent() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let surface = try makeNv12TestIOSurface()

        let lock = NSLock()
        var presentSkipped = false
        var presentCalled = false
        var presentedIds: [UInt32] = []
        let scheduledSkipped = expectation(description: "scheduled handler skipped present after clear")

        renderer.onFramePresented = { frameId, _ in
            lock.lock()
            presentedIds.append(frameId)
            lock.unlock()
        }
        renderer.onBeforeScheduledPresentForTesting = { _ in
            renderer.clearRetainedFrame()
        }
        renderer.onPresentCalledForTesting = { _ in
            lock.lock()
            presentCalled = true
            lock.unlock()
        }
        renderer.onPresentSkippedForTesting = { _ in
            lock.lock()
            presentSkipped = true
            lock.unlock()
            scheduledSkipped.fulfill()
        }

        renderer.enqueueFrame(frameId: 55, width: 64, height: 64, iosurface: surface)
        wait(for: [scheduledSkipped], timeout: 2.0)
        renderer.waitForIdleForTesting()
        Thread.sleep(forTimeInterval: 0.05)

        lock.lock()
        let wasSkipped = presentSkipped
        let wasCalled = presentCalled
        let snapshot = presentedIds
        lock.unlock()

        XCTAssertTrue(wasSkipped, "scheduled handler must skip present after clearRetainedFrame")
        XCTAssertFalse(wasCalled, "drawable.present() must not run for a cleared generation")
        XCTAssertEqual(snapshot, [], "cleared generation must never emit presentation telemetry")
    }

    /// `drawable.present()` can wait for CoreAnimation's layer lock while CoreAnimation, holding
    /// it, runs the presented callback. The callback, touches and the decoder must all get
    /// through meanwhile. They used to wait for the presenting thread, which froze the app until
    /// iOS killed it (0x8BADF00D, iPad, 2026-12-23).
    func testPresentedCallbackTouchAndDecoderRunWhilePresentWaits() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)
        let surface = try makeNv12TestIOSurface()

        let presenting = expectation(description: "present reached")
        let lock = NSLock()
        var blocked: [String] = []
        var checked = false
        renderer.onPresentingForTesting = { generation in
            lock.lock()
            let first = !checked
            checked = true
            lock.unlock()
            guard first else { return }
            let calls: [(String, () -> Void)] = [
                ("presented callback", {
                    renderer.framePresented(
                        frameId: 1, presentedTime: 1, generation: generation, sessionGeneration: nil
                    )
                }),
                ("touch", {
                    renderer.setViewportRect(
                        CGRect(x: 0, y: 0, width: 32, height: 32), contentsScale: 1
                    )
                }),
                ("decoder", {
                    renderer.enqueueFrame(frameId: 2, width: 64, height: 64, iosurface: surface)
                }),
            ]
            for (name, call) in calls {
                let done = DispatchSemaphore(value: 0)
                Thread.detachNewThread {
                    call()
                    done.signal()
                }
                if done.wait(timeout: .now() + 2) == .timedOut {
                    lock.lock()
                    blocked.append(name)
                    lock.unlock()
                }
            }
            presenting.fulfill()
        }

        renderer.enqueueFrame(frameId: 1, width: 64, height: 64, iosurface: surface)
        wait(for: [presenting], timeout: 10.0)
        lock.lock()
        let waited = blocked
        lock.unlock()
        XCTAssertEqual(waited, [], "these waited for drawable.present()")
        renderer.waitForIdleForTesting()
    }

    func testStaleVideoSizeChangedSuppressedAfterClearRetainedFrame() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let surface = try makeNv12TestIOSurface()

        let lock = NSLock()
        var sizeUpdates: [(Int, Int)] = []
        renderer.onVideoSizeChanged = { width, height in
            lock.lock()
            sizeUpdates.append((width, height))
            lock.unlock()
        }

        // Enqueue on the current thread so the main-queue dispatch cannot run before clearRetainedFrame().
        let enqueueDone = expectation(description: "enqueued and cleared")
        let nextSize = expectation(description: "fresh generation video size delivered")
        DispatchQueue.main.async {
            renderer.enqueueFrame(frameId: 1, width: 64, height: 64, iosurface: surface)
            renderer.clearRetainedFrame()
            enqueueDone.fulfill()
        }
        wait(for: [enqueueDone], timeout: 2.0)

        let drainedAfterClear = expectation(description: "main queue drained after clear")
        DispatchQueue.main.async { drainedAfterClear.fulfill() }
        wait(for: [drainedAfterClear], timeout: 2.0)

        lock.lock()
        let afterClearUpdates = sizeUpdates
        lock.unlock()
        XCTAssertTrue(
            afterClearUpdates.isEmpty,
            "stale onVideoSizeChanged must be suppressed after clearRetainedFrame: \(afterClearUpdates)"
        )

        // Verify a fresh generation delivers its video-size update normally.
        renderer.onVideoSizeChanged = { width, height in
            lock.lock()
            sizeUpdates.append((width, height))
            lock.unlock()
            nextSize.fulfill()
        }
        renderer.enqueueFrame(frameId: 2, width: 64, height: 64, iosurface: surface)
        wait(for: [nextSize], timeout: 2.0)
        renderer.waitForIdleForTesting()

        lock.lock()
        let finalUpdates = sizeUpdates
        lock.unlock()
        XCTAssertEqual(finalUpdates.count, 1)
        XCTAssertEqual(finalUpdates.first?.0, 64)
        XCTAssertEqual(finalUpdates.first?.1, 64)
    }

    func testAttachCapsSwapchainDepthAtDoubleBuffering() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.maximumDrawableCount = 3
        renderer.attach(layer: layer)
        XCTAssertEqual(
            layer.maximumDrawableCount,
            2,
            "Swapchain depth must be capped at 2 drawables to prevent triple-buffer queueing latency"
        )
    }

    func testNewerFrameArrivingDuringNextDrawableSupersedesStaleFrame() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let surface = try makeNv12TestIOSurface()

        let lock = NSLock()
        var presentedIds: [UInt32] = []
        var overwrittenIds: [UInt32] = []
        var videoDrawCount = 0
        var injectedNewer = false
        let newerPresented = expectation(description: "newer frame 11 presented in single draw")
        newerPresented.assertForOverFulfill = false

        renderer.onFramePresented = { frameId, _ in
            lock.lock()
            presentedIds.append(frameId)
            lock.unlock()
            if frameId == 11 {
                newerPresented.fulfill()
            }
        }
        renderer.onFrameOverwritten = { frameId in
            lock.lock()
            overwrittenIds.append(frameId)
            lock.unlock()
        }
        renderer.onDrawCompletedForTesting = { isStaticRedraw in
            guard !isStaticRedraw else { return }
            lock.lock()
            videoDrawCount += 1
            lock.unlock()
        }
        renderer.onAfterNextDrawableForTesting = { frameId in
            lock.lock()
            let shouldInject = !injectedNewer && frameId == 10
            if shouldInject {
                injectedNewer = true
            }
            lock.unlock()
            if shouldInject {
                renderer.enqueueFrame(frameId: 11, width: 64, height: 64, iosurface: surface)
            }
        }

        renderer.enqueueFrame(frameId: 10, width: 64, height: 64, iosurface: surface)
        wait(for: [newerPresented], timeout: 2.0)
        renderer.waitForIdleForTesting()
        Thread.sleep(forTimeInterval: 0.05)

        lock.lock()
        let finalPresented = presentedIds
        let finalOverwritten = overwrittenIds
        let finalDraws = videoDrawCount
        lock.unlock()

        XCTAssertEqual(finalDraws, 1, "expected a single draw presenting the newer frame directly")
        XCTAssertEqual(finalPresented, [11], "stale frame 10 must be superseded by frame 11")
        XCTAssertEqual(finalOverwritten, [10], "superseded frame 10 must be reported as overwritten")
    }

    @MainActor
    func testCollapsedHudPollsWanHudAt1HzWithoutMixingWaterfallHistory() {
        // Collapsed HUD polls WAN HUD + stats at 1 Hz (every 10th 10 Hz tick) so the carrier tier
        // and `Relayed · Low-Bandwidth` pill stay live even when `hudExpanded == false`.
        let collapsedTicks = (0..<20).filter {
            PluggedInViewerSession.shouldFetchStatsAndWanHud(hudExpanded: false, pollTick: UInt64($0))
        }
        XCTAssertEqual(collapsedTicks, [0, 10])
        XCTAssertFalse(PluggedInViewerSession.shouldAppendWaterfallHistory(hudExpanded: false))

        // Expanded HUD polls every tick (10 Hz) and records waterfall history samples.
        let expandedTicks = (0..<10).filter {
            PluggedInViewerSession.shouldFetchStatsAndWanHud(hudExpanded: true, pollTick: UInt64($0))
        }
        XCTAssertEqual(expandedTicks, Array(0..<10))
        XCTAssertTrue(PluggedInViewerSession.shouldAppendWaterfallHistory(hudExpanded: true))
    }

    func testStaticRedrawYieldsDrawableToNewerPrimaryFrameArrivingDuringNextDrawable() throws {
        guard let renderer = PluggedInMetalRenderer() else {
            throw XCTSkip("Metal device unavailable in test environment")
        }
        let layer = CAMetalLayer()
        layer.drawableSize = CGSize(width: 64, height: 64)
        renderer.attach(layer: layer)

        let surface = try makeNv12TestIOSurface()

        let lock = NSLock()
        var presentedIds: [UInt32] = []
        var overwrittenIds: [UInt32] = []
        var staticDrawCount = 0
        var injectedDuringStatic = false
        let firstPresented = expectation(description: "frame 20 presented")
        firstPresented.assertForOverFulfill = false
        let secondPresented = expectation(description: "frame 21 superseded static redraw")
        secondPresented.assertForOverFulfill = false

        renderer.onFramePresented = { frameId, _ in
            lock.lock()
            presentedIds.append(frameId)
            lock.unlock()
            if frameId == 20 { firstPresented.fulfill() }
            if frameId == 21 { secondPresented.fulfill() }
        }
        renderer.onFrameOverwritten = { frameId in
            lock.lock()
            overwrittenIds.append(frameId)
            lock.unlock()
        }
        renderer.onDrawCompletedForTesting = { isStaticRedraw in
            if isStaticRedraw {
                lock.lock()
                staticDrawCount += 1
                lock.unlock()
            }
        }

        renderer.enqueueFrame(frameId: 20, width: 64, height: 64, iosurface: surface)
        wait(for: [firstPresented], timeout: 2.0)
        renderer.waitForIdleForTesting()

        renderer.onAfterNextDrawableForTesting = { frameId in
            lock.lock()
            let shouldInject = !injectedDuringStatic && frameId == 0
            if shouldInject {
                injectedDuringStatic = true
            }
            lock.unlock()
            if shouldInject {
                renderer.enqueueFrame(frameId: 21, width: 64, height: 64, iosurface: surface)
            }
        }
        renderer.requestStaticRedraw()
        wait(for: [secondPresented], timeout: 2.0)
        renderer.waitForIdleForTesting()
        Thread.sleep(forTimeInterval: 0.05)

        lock.lock()
        let finalPresented = presentedIds
        let finalOverwritten = overwrittenIds
        let finalStaticDraws = staticDrawCount
        lock.unlock()

        XCTAssertEqual(finalStaticDraws, 0, "static redraw must yield its drawable directly to frame 21")
        XCTAssertEqual(finalPresented, [20, 21], "frame 21 must present on the yielded drawable")
        XCTAssertEqual(finalOverwritten, [], "yielding from a static redraw must not emit a bogus overwrite")
    }
}
