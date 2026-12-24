// SPDX-License-Identifier: Apache-2.0
// Clean-room Phase 3C dual hardware VideoToolbox Portal decoder and input focus hit-tester.

import CoreFoundation
import CoreMedia
import CoreVideo
import Foundation
import IOSurface
import VideoToolbox

/// Errors thrown by `PluggedInPortalDecoder`.
public enum PluggedInPortalDecoderError: Error, Equatable, Sendable {
    case invalidStreamId(UInt8)
    case invalidParameterSets
    case invalidAccessUnit
    case decoderInvalidated
    case missingFormatDescription
    case hardwareDecoderUnavailable
    case osStatus(context: String, status: OSStatus)
}

/// Logical input routing target for Portal focus arbitration.
public enum PluggedInInputTarget: Equatable, Sendable {
    case primary
    case portal(streamId: UInt8)
}

/// Result of routing a normalized primary viewport coordinate through `PluggedInPortalInputHitTester`.
public struct PluggedInPortalHitResult: Equatable, Sendable {
    public let target: PluggedInInputTarget
    /// Normalized coordinates inside `target` (`[0.0, 1.0]`).
    public let normX: Float
    public let normY: Float
    public let previousTarget: PluggedInInputTarget
    /// `true` whenever focus crosses a boundary so callers emit `ReleaseAll` with zero stuck keys.
    public let needsReleaseAll: Bool
}

/// Pure hit-tester mapping normalized primary viewport coordinates against active Portal rectangles
/// sorted by `zOrder` descending and tracking focus boundaries across `primary` and `portal(id)`.
public struct PluggedInPortalInputHitTester: Sendable {
    public private(set) var activeTarget: PluggedInInputTarget
    public private(set) var portals: [PluggedInPortalRect]

    public init(
        portals: [PluggedInPortalRect] = [],
        initialTarget: PluggedInInputTarget = .primary
    ) {
        self.portals = Self.normalizedPortals(portals)
        self.activeTarget = initialTarget
    }

    private static func normalizedPortals(_ input: [PluggedInPortalRect]) -> [PluggedInPortalRect] {
        input
            .filter { $0.isValid && $0.visible }
            .sorted { lhs, rhs in
                if lhs.zOrder != rhs.zOrder {
                    return lhs.zOrder > rhs.zOrder
                }
                return lhs.streamId > rhs.streamId
            }
    }

    private static func clamp01(_ value: Float) -> Float {
        guard value.isFinite else { return 0.0 }
        return min(Float(1.0), max(Float(0.0), value))
    }

    /// Replace the active Portal rectangle set. Returns `true` if the currently focused portal
    /// disappeared or became hidden, resetting focus to `.primary` so the caller emits `ReleaseAll`.
    @discardableResult
    public mutating func updatePortals(_ newPortals: [PluggedInPortalRect]) -> Bool {
        portals = Self.normalizedPortals(newPortals)
        if case let .portal(focusedStreamId) = activeTarget,
           !portals.contains(where: { $0.streamId == focusedStreamId })
        {
            activeTarget = .primary
            return true
        }
        return false
    }

    /// Pure hit-test without mutating `activeTarget`. Evaluates bounds in IEEE-754 `Float` to match
    /// Rust `PortalRect::contains_and_remap` bit-for-bit at portal edges (e.g. `0.1 + 0.9 == 1.0`,
    /// R48 L12).
    public func hitTest(
        normX: Float,
        normY: Float
    ) -> (target: PluggedInInputTarget, normX: Float, normY: Float) {
        guard normX.isFinite, normY.isFinite else {
            return (.primary, 0.0, 0.0)
        }

        for portal in portals {
            guard portal.visible, portal.isValid else { continue }
            let x0 = portal.normX
            let y0 = portal.normY
            let maxX = x0 + portal.normW
            let maxY = y0 + portal.normH
            if normX >= x0 && normX <= maxX && normY >= y0 && normY <= maxY {
                let localX = Self.clamp01((normX - x0) / portal.normW)
                let localY = Self.clamp01((normY - y0) / portal.normH)
                return (.portal(streamId: portal.streamId), localX, localY)
            }
        }

        return (.primary, Self.clamp01(normX), Self.clamp01(normY))
    }

    /// Hit-test `(normX, normY)` and update `activeTarget`, setting `needsReleaseAll = true` on
    /// every boundary transition (`primary -> portal`, `portal -> primary`, `portal(a) -> portal(b)`).
    public mutating func routePointer(normX: Float, normY: Float) -> PluggedInPortalHitResult {
        let previous = activeTarget
        let hit = hitTest(normX: normX, normY: normY)
        activeTarget = hit.target
        return PluggedInPortalHitResult(
            target: hit.target,
            normX: hit.normX,
            normY: hit.normY,
            previousTarget: previous,
            needsReleaseAll: hit.target != previous
        )
    }

    /// Reset focus back to `.primary`. Returns `true` if a portal previously held focus.
    @discardableResult
    public mutating func resetFocus() -> Bool {
        let hadPortalFocus = activeTarget != .primary
        activeTarget = .primary
        return hadPortalFocus
    }
}

/// Standalone hardware-accelerated VideoToolbox HEVC `VTDecompressionSession` wrapper for a
/// secondary Portal stream. Outputs `IOSurface`-backed Metal-compatible `CVPixelBuffer`s and
/// delivers zero-copy `IOSurfaceRef` frames directly to the renderer or caller callback.
public final class PluggedInPortalDecoder: @unchecked Sendable {
    public typealias DecodedSurfaceHandler = @Sendable (UInt8, UInt32, Int, Int, UseCountedIOSurface) -> Void

    public let streamId: UInt8
    public let pixelFormat: OSType

    private let onDecodedSurface: DecodedSurfaceHandler
    private let lock = NSLock()
    private var _onDecodeError: ((UInt8, UInt32, OSStatus) -> Void)?
    private var _usingHardwareDecoder = false
    private var invalidated = false
    private var session: VTDecompressionSession?
    private var formatDescription: CMFormatDescription?
    private var lastVps: Data?
    private var lastSps: Data?
    private var lastPps: Data?
    private var sessionCreateCount = 0

    /// Optional error callback `(streamId, frameId, osStatus)` invoked whenever
    /// `VTDecompressionSessionDecodeFrame` or its output callback fails or yields no usable
    /// `IOSurface`-backed pixel buffer.
    public var onDecodeError: ((UInt8, UInt32, OSStatus) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _onDecodeError
        }
        set {
            lock.lock()
            _onDecodeError = newValue
            lock.unlock()
        }
    }

    /// `true` once a live `VTDecompressionSession` has confirmed hardware-accelerated HEVC
    /// decoding via `kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder`.
    public var usingHardwareDecoder: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _usingHardwareDecoder
    }

    /// Creates a standalone Portal HEVC decoder invoking `onDecodedSurface` with a balanced
    /// `UseCountedIOSurface` for every decoded frame.
    public init(
        streamId: UInt8,
        pixelFormat: OSType = kCVPixelFormatType_420YpCbCr8BiPlanarFullRange,
        onDecodedSurface: @escaping DecodedSurfaceHandler
    ) throws {
        guard streamId >= 1, streamId <= 15 else {
            throw PluggedInPortalDecoderError.invalidStreamId(streamId)
        }
        self.streamId = streamId
        self.pixelFormat = pixelFormat
        self.onDecodedSurface = onDecodedSurface
    }

    /// Creates a Portal HEVC decoder wired directly into `PluggedInMetalRenderer.enqueuePortalFrame`.
    convenience init(
        streamId: UInt8,
        renderer: PluggedInMetalRenderer,
        pixelFormat: OSType = kCVPixelFormatType_420YpCbCr8BiPlanarFullRange,
        expectedRendererGeneration: UInt64? = nil,
        onDecodedFrame: (@Sendable (UInt8, UInt32) -> Void)? = nil
    ) throws {
        try self.init(streamId: streamId, pixelFormat: pixelFormat) { [weak renderer] streamId, frameId, width, height, counted in
            guard let renderer else { return }
            renderer.enqueuePortalFrame(
                streamId: streamId,
                frameId: frameId,
                width: width,
                height: height,
                iosurface: counted.surface,
                expectedRendererGeneration: expectedRendererGeneration
            )
            onDecodedFrame?(streamId, frameId)
        }
    }

    deinit {
        invalidate()
    }

    public var isInvalidated: Bool {
        lock.lock()
        let value = invalidated
        lock.unlock()
        return value
    }

    var sessionCreateCountForTesting: Int {
        lock.lock()
        let count = sessionCreateCount
        lock.unlock()
        return count
    }

    /// Configure or refresh HEVC VPS/SPS/PPS parameter sets (HVCC 4-byte length framing).
    /// Reuses the live `VTDecompressionSession` whenever the new format description is compatible.
    public func configureParameterSets(vps: Data, sps: Data, pps: Data) throws {
        guard !vps.isEmpty, !sps.isEmpty, !pps.isEmpty else {
            throw PluggedInPortalDecoderError.invalidParameterSets
        }

        lock.lock()
        guard !invalidated else {
            lock.unlock()
            throw PluggedInPortalDecoderError.decoderInvalidated
        }
        if lastVps == vps, lastSps == sps, lastPps == pps, session != nil, formatDescription != nil {
            lock.unlock()
            return
        }
        let existingSession = session
        lock.unlock()

        let newFormatDesc = try Self.makeHevcFormatDescription(vps: vps, sps: sps, pps: pps)

        if let existingSession,
           VTDecompressionSessionCanAcceptFormatDescription(existingSession, formatDescription: newFormatDesc)
        {
            lock.lock()
            guard !invalidated else {
                lock.unlock()
                return
            }
            if session === existingSession {
                formatDescription = newFormatDesc
                lastVps = vps
                lastSps = sps
                lastPps = pps
                lock.unlock()
                return
            }
            lock.unlock()
        }

        let newSession = try Self.createDecompressionSession(
            formatDescription: newFormatDesc,
            pixelFormat: pixelFormat
        )

        var sessionToTearDown: VTDecompressionSession?
        lock.lock()
        if invalidated {
            lock.unlock()
            VTDecompressionSessionInvalidate(newSession)
            throw PluggedInPortalDecoderError.decoderInvalidated
        }
        sessionToTearDown = session
        session = newSession
        formatDescription = newFormatDesc
        lastVps = vps
        lastSps = sps
        lastPps = pps
        _usingHardwareDecoder = true
        sessionCreateCount += 1
        lock.unlock()

        if let sessionToTearDown {
            VTDecompressionSessionWaitForAsynchronousFrames(sessionToTearDown)
            VTDecompressionSessionInvalidate(sessionToTearDown)
        }
    }

    /// Decode a 4-byte HVCC length-prefixed HEVC access unit into an `IOSurface`-backed frame.
    /// Optionally updates VPS/SPS/PPS before submitting the access unit.
    public func decodeAccessUnit(
        _ hvccData: Data,
        frameId: UInt32,
        vps: Data? = nil,
        sps: Data? = nil,
        pps: Data? = nil,
        presentationTimeUs: Int64 = 0,
        synchronous: Bool = false
    ) throws {
        if vps != nil || sps != nil || pps != nil {
            guard let vps, let sps, let pps else {
                throw PluggedInPortalDecoderError.invalidParameterSets
            }
            try configureParameterSets(vps: vps, sps: sps, pps: pps)
        }

        guard Self.isValidHvccAccessUnit(hvccData) else {
            throw PluggedInPortalDecoderError.invalidAccessUnit
        }

        lock.lock()
        guard !invalidated else {
            lock.unlock()
            throw PluggedInPortalDecoderError.decoderInvalidated
        }
        guard let activeSession = session, let activeFormat = formatDescription else {
            lock.unlock()
            throw PluggedInPortalDecoderError.missingFormatDescription
        }
        let errorHandler = _onDecodeError
        lock.unlock()

        let sampleBuffer = try Self.makeSampleBuffer(
            hvccData: hvccData,
            formatDescription: activeFormat,
            presentationTimeUs: presentationTimeUs
        )

        var flags: VTDecodeFrameFlags = [._1xRealTimePlayback]
        if !synchronous {
            flags.insert(._EnableAsynchronousDecompression)
        }
        var infoFlagsOut = VTDecodeInfoFlags()
        let streamId = self.streamId
        let handler = self.onDecodedSurface

        let status = VTDecompressionSessionDecodeFrame(
            activeSession,
            sampleBuffer: sampleBuffer,
            flags: flags,
            infoFlagsOut: &infoFlagsOut
        ) { [weak self] decodeStatus, _, imageBuffer, _, _ in
            guard let self, !self.isInvalidated else {
                return
            }
            if decodeStatus != noErr {
                errorHandler?(streamId, frameId, decodeStatus)
                return
            }
            guard let imageBuffer else {
                errorHandler?(streamId, frameId, kVTVideoDecoderBadDataErr)
                return
            }
            guard let ioSurfaceRef = CVPixelBufferGetIOSurface(imageBuffer)?.takeUnretainedValue() else {
                errorHandler?(streamId, frameId, kVTVideoDecoderBadDataErr)
                return
            }
            let width = CVPixelBufferGetWidth(imageBuffer)
            let height = CVPixelBufferGetHeight(imageBuffer)
            guard width >= 2, height >= 2 else {
                errorHandler?(streamId, frameId, kVTVideoDecoderBadDataErr)
                return
            }
            let counted = UseCountedIOSurface(ioSurfaceRef)
            handler(streamId, frameId, width, height, counted)
        }

        if status != noErr {
            throw PluggedInPortalDecoderError.osStatus(
                context: "VTDecompressionSessionDecodeFrame",
                status: status
            )
        }
    }

    /// Wait for any asynchronous VideoToolbox decode callbacks still in flight.
    public func flush() {
        lock.lock()
        let activeSession = invalidated ? nil : session
        lock.unlock()
        if let activeSession {
            VTDecompressionSessionWaitForAsynchronousFrames(activeSession)
        }
    }

    private struct SendableVTSession: @unchecked Sendable {
        let value: VTDecompressionSession
    }

    /// Idempotently wait for pending frames and invalidate the underlying `VTDecompressionSession`.
    public func invalidate() {
        invalidate(waitForAsyncFrames: true)
    }

    /// Idempotently detach and invalidate this decoder immediately without blocking the caller's
    /// thread, draining and invalidating the underlying `VTDecompressionSession` on a utility
    /// dispatch queue so VideoToolbox decode callbacks never deadlock (R44 H1).
    public func invalidateAsync() {
        invalidate(waitForAsyncFrames: false)
    }

    /// Idempotently mark this decoder invalidated and tear down the underlying
    /// `VTDecompressionSession` synchronously (`waitForAsyncFrames == true`) or asynchronously on
    /// a background utility queue (`waitForAsyncFrames == false`).
    public func invalidate(waitForAsyncFrames: Bool) {
        lock.lock()
        if invalidated {
            lock.unlock()
            return
        }
        invalidated = true
        let sessionToTearDown = session
        session = nil
        formatDescription = nil
        lastVps = nil
        lastSps = nil
        lastPps = nil
        _usingHardwareDecoder = false
        lock.unlock()

        if let sessionToTearDown {
            if waitForAsyncFrames {
                VTDecompressionSessionWaitForAsynchronousFrames(sessionToTearDown)
                VTDecompressionSessionInvalidate(sessionToTearDown)
            } else {
                let boxed = SendableVTSession(value: sessionToTearDown)
                DispatchQueue.global(qos: .utility).async {
                    VTDecompressionSessionWaitForAsynchronousFrames(boxed.value)
                    VTDecompressionSessionInvalidate(boxed.value)
                }
            }
        }
    }

    /// Validates that `data` consists of one or more complete 4-byte big-endian HVCC NAL units.
    static func isValidHvccAccessUnit(_ data: Data) -> Bool {
        guard data.count >= 5 else { return false }
        var offset = data.startIndex
        let end = data.endIndex
        var nalCount = 0

        while offset < end {
            guard end - offset >= 4 else { return false }
            let b0 = Int(data[offset])
            let b1 = Int(data[offset + 1])
            let b2 = Int(data[offset + 2])
            let b3 = Int(data[offset + 3])
            let nalLength = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
            offset += 4
            guard nalLength > 0, nalLength <= end - offset else { return false }
            offset += nalLength
            nalCount += 1
        }
        return nalCount > 0 && offset == end
    }

    private static func makeHevcFormatDescription(
        vps: Data,
        sps: Data,
        pps: Data
    ) throws -> CMFormatDescription {
        var formatDescOut: CMFormatDescription?
        let status: OSStatus = vps.withUnsafeBytes { vpsRaw in
            sps.withUnsafeBytes { spsRaw in
                pps.withUnsafeBytes { ppsRaw in
                    guard let vpsPtr = vpsRaw.bindMemory(to: UInt8.self).baseAddress,
                          let spsPtr = spsRaw.bindMemory(to: UInt8.self).baseAddress,
                          let ppsPtr = ppsRaw.bindMemory(to: UInt8.self).baseAddress
                    else {
                        return kCMFormatDescriptionError_InvalidParameter
                    }
                    let pointers: [UnsafePointer<UInt8>] = [vpsPtr, spsPtr, ppsPtr]
                    let sizes: [Int] = [vps.count, sps.count, pps.count]
                    return CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                        allocator: kCFAllocatorDefault,
                        parameterSetCount: 3,
                        parameterSetPointers: pointers,
                        parameterSetSizes: sizes,
                        nalUnitHeaderLength: 4,
                        extensions: nil,
                        formatDescriptionOut: &formatDescOut
                    )
                }
            }
        }
        guard status == noErr, let formatDescOut else {
            throw PluggedInPortalDecoderError.osStatus(
                context: "CMVideoFormatDescriptionCreateFromHEVCParameterSets",
                status: status
            )
        }
        return formatDescOut
    }

    private static func createDecompressionSession(
        formatDescription: CMFormatDescription,
        pixelFormat: OSType
    ) throws -> VTDecompressionSession {
        let enableHwKey: CFString
        let requireHwKey: CFString
        let usingHwKey: CFString
        if #available(iOS 17.0, macOS 10.9, *) {
            enableHwKey = kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder
            requireHwKey = kVTVideoDecoderSpecification_RequireHardwareAcceleratedVideoDecoder
            usingHwKey = kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder
        } else {
            enableHwKey = "EnableHardwareAcceleratedVideoDecoder" as CFString
            requireHwKey = "RequireHardwareAcceleratedVideoDecoder" as CFString
            usingHwKey = "UsingHardwareAcceleratedVideoDecoder" as CFString
        }
        let decoderSpec: [CFString: Any] = [
            enableHwKey: kCFBooleanTrue as Any,
            requireHwKey: kCFBooleanTrue as Any,
        ]
        let destinationAttrs: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: pixelFormat as NSNumber,
            kCVPixelBufferIOSurfacePropertiesKey: [:] as [CFString: Any],
            kCVPixelBufferMetalCompatibilityKey: kCFBooleanTrue as Any,
        ]

        var sessionOut: VTDecompressionSession?
        let status = VTDecompressionSessionCreate(
            allocator: kCFAllocatorDefault,
            formatDescription: formatDescription,
            decoderSpecification: decoderSpec as CFDictionary,
            imageBufferAttributes: destinationAttrs as CFDictionary,
            outputCallback: nil,
            decompressionSessionOut: &sessionOut
        )
        guard status == noErr, let sessionOut else {
            throw PluggedInPortalDecoderError.osStatus(
                context: "VTDecompressionSessionCreate",
                status: status
            )
        }

        // Fail closed if VideoToolbox did not confirm active hardware-accelerated decoding.
        var usingHwUnmanaged: Unmanaged<CFTypeRef>?
        let propStatus = withUnsafeMutablePointer(to: &usingHwUnmanaged) { ptr in
            VTSessionCopyProperty(
                sessionOut,
                key: usingHwKey,
                allocator: kCFAllocatorDefault,
                valueOut: ptr
            )
        }
        let isUsingHardware: Bool
        if propStatus == noErr, let cfValue = usingHwUnmanaged?.takeRetainedValue() {
            if let boolVal = cfValue as? Bool {
                isUsingHardware = boolVal
            } else if let num = cfValue as? NSNumber {
                isUsingHardware = num.boolValue
            } else {
                isUsingHardware = false
            }
        } else {
            _ = usingHwUnmanaged?.takeRetainedValue()
            isUsingHardware = false
        }
        guard isUsingHardware else {
            VTDecompressionSessionInvalidate(sessionOut)
            throw PluggedInPortalDecoderError.hardwareDecoderUnavailable
        }

        _ = VTSessionSetProperty(
            sessionOut,
            key: kVTDecompressionPropertyKey_RealTime,
            value: kCFBooleanTrue
        )
        _ = VTSessionSetProperty(
            sessionOut,
            key: "MaximizePowerEfficiency" as CFString,
            value: kCFBooleanFalse
        )
        return sessionOut
    }

    private static func makeSampleBuffer(
        hvccData: Data,
        formatDescription: CMFormatDescription,
        presentationTimeUs: Int64
    ) throws -> CMSampleBuffer {
        var blockBufferOut: CMBlockBuffer?
        var status = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault,
            memoryBlock: nil,
            blockLength: hvccData.count,
            blockAllocator: kCFAllocatorDefault,
            customBlockSource: nil,
            offsetToData: 0,
            dataLength: hvccData.count,
            flags: kCMBlockBufferAssureMemoryNowFlag,
            blockBufferOut: &blockBufferOut
        )
        guard status == kCMBlockBufferNoErr, let blockBuffer = blockBufferOut else {
            throw PluggedInPortalDecoderError.osStatus(
                context: "CMBlockBufferCreateWithMemoryBlock",
                status: status
            )
        }

        status = hvccData.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else {
                return kCMBlockBufferBadLengthParameterErr
            }
            return CMBlockBufferReplaceDataBytes(
                with: baseAddress,
                blockBuffer: blockBuffer,
                offsetIntoDestination: 0,
                dataLength: hvccData.count
            )
        }
        guard status == kCMBlockBufferNoErr else {
            throw PluggedInPortalDecoderError.osStatus(
                context: "CMBlockBufferReplaceDataBytes",
                status: status
            )
        }

        var timing = CMSampleTimingInfo(
            duration: .invalid,
            presentationTimeStamp: CMTime(value: presentationTimeUs, timescale: 1_000_000),
            decodeTimeStamp: .invalid
        )
        var sampleSize = hvccData.count
        var sampleBufferOut: CMSampleBuffer?
        status = CMSampleBufferCreateReady(
            allocator: kCFAllocatorDefault,
            dataBuffer: blockBuffer,
            formatDescription: formatDescription,
            sampleCount: 1,
            sampleTimingEntryCount: 1,
            sampleTimingArray: &timing,
            sampleSizeEntryCount: 1,
            sampleSizeArray: &sampleSize,
            sampleBufferOut: &sampleBufferOut
        )
        guard status == noErr, let sampleBuffer = sampleBufferOut else {
            throw PluggedInPortalDecoderError.osStatus(
                context: "CMSampleBufferCreateReady",
                status: status
            )
        }
        return sampleBuffer
    }
}
