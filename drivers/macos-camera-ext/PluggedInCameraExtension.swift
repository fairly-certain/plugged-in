// Plugged-In Camera — macOS CoreMediaIO System Extension (`CMIOExtension`)
//
// Exposes virtual camera device "Plugged-In Camera" (NV12 BT.709 video range,
// 1280x720@30fps and 1920x1080@30fps) with:
//   - Source stream (direction = .source): consumed by FaceTime, Zoom, browsers, etc.
//   - Sink stream (direction = .sink): fed zero-copy IOSurface-backed CMSampleBuffers
//     by Plugged-In Agent.
//
// Privacy / Security invariants:
//   - Strict sink client authorisation via Security.framework SecCode inspection.
//     Requires matching non-empty Team ID, valid code signature, and allowed
//     signing identifier. Fails closed on any SecCode inspection error or missing
//     Team ID (ad-hoc builds are compile-only because Apple runs CMIO extensions
//     under `_cmiodalassistants`).
//   - Hard <= 250 ms privacy deadman enforced on the shared host uptime clock
//     (`clock_gettime_nsec_np(CLOCK_UPTIME_RAW)` / `CMClockGetHostTimeClock()`).
//     Each incoming sink sample's PTS encodes original ingress host-uptime
//     nanoseconds; stale frames (>= 250 ms) are dropped immediately, and a
//     dedicated one-shot deadline DispatchSourceTimer fires at
//     `originNs + 250 ms` to emit BT.709 video-range black NV12 (Y=16, UV=128)
//     and drop any retained live sample reference. A 30 fps keepalive timer
//     continues emitting black frames while blanked.
//   - Out-of-band invalidation via custom CMIOExtensionProperty `"4cc_picl_glob_0000"`
//     clears live state and emits BT.709 black immediately even when the sink
//     CMSimpleQueue is full.

import CoreMedia
import CoreMediaIO
import CoreVideo
import Darwin
import Foundation
import Security

private enum CameraConstants {
    static let providerName = "Fairly Certain"
    static let manufacturer = "Fairly Certain"
    static let deviceName = "Plugged-In Camera"
    static let deviceModel = "Plugged-In Virtual Camera"
    static let deviceUID = "dev.fairlycertain.plugged-in.camera"
    static let deviceUUID = UUID(uuidString: "A5E14B9C-3F20-4D7E-9B18-6C0A2D4F8E11")!
    static let sourceStreamUUID = UUID(uuidString: "A5E14B9C-3F20-4D7E-9B18-6C0A2D4F8E12")!
    static let sinkStreamUUID = UUID(uuidString: "A5E14B9C-3F20-4D7E-9B18-6C0A2D4F8E13")!
    static let extensionBundleID = "dev.fairlycertain.plugged-in-agent.camera-extension"
    static let allowedAgentSigningIDs: Set<String> = [
        "dev.fairlycertain.plugged-in-agent",
        "dev.fairlycertain.plugged-in-agent.camera-extension",
    ]
    static let fps: Int32 = 30
    // Custom CoreMediaIO 4CC property ('picl', global scope, main element) for
    // out-of-band clear/invalidation even when the sink CMSimpleQueue is full.
    static let clearGenerationProperty = CMIOExtensionProperty(rawValue: "4cc_picl_glob_0000")
    static let deadmanNanoseconds: UInt64 = 250_000_000
    static let timerIntervalNanoseconds: UInt64 = 33_333_333
    static let initialConsumeRetryMs = 15
    static let maxConsumeRetryMs = 120
    static let bt709BlackY: UInt8 = 16
    static let bt709BlackUV: UInt8 = 128
    static let sinkQueueDepth = 3
    static let sinkBuffersForStartup = 1
    // kIOAudioDeviceTransportTypeVirtual = 'virt' (IOKit/audio/IOAudioTypes.h).
    static let virtualTransportType: UInt32 = 0x7669_7274
}

private struct VideoMode {
    let width: Int32
    let height: Int32
    let fps: Int32
}

private let supportedModes: [VideoMode] = [
    VideoMode(width: 1280, height: 720, fps: CameraConstants.fps),
    VideoMode(width: 1920, height: 1080, fps: CameraConstants.fps),
]

private func makeStreamFormats() -> [CMIOExtensionStreamFormat] {
    var result: [CMIOExtensionStreamFormat] = []
    for mode in supportedModes {
        var formatDescription: CMFormatDescription?
        let extensions: [CFString: Any] = [
            kCMFormatDescriptionExtension_ColorPrimaries:
                kCMFormatDescriptionColorPrimaries_ITU_R_709_2,
            kCMFormatDescriptionExtension_TransferFunction:
                kCMFormatDescriptionTransferFunction_ITU_R_709_2,
            kCMFormatDescriptionExtension_YCbCrMatrix:
                kCMFormatDescriptionYCbCrMatrix_ITU_R_709_2,
            kCMFormatDescriptionExtension_FullRangeVideo: kCFBooleanFalse as Any,
        ]
        let status = CMVideoFormatDescriptionCreate(
            allocator: kCFAllocatorDefault,
            codecType: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
            width: mode.width,
            height: mode.height,
            extensions: extensions as CFDictionary,
            formatDescriptionOut: &formatDescription
        )
        guard status == noErr, let desc = formatDescription else {
            continue
        }
        let duration = CMTime(value: 1, timescale: mode.fps)
        let format = CMIOExtensionStreamFormat(
            formatDescription: desc,
            maxFrameDuration: duration,
            minFrameDuration: duration,
            validFrameDurations: nil
        )
        result.append(format)
    }
    return result
}

private func makeBlackNV12PixelBuffer(width: Int, height: Int) -> CVPixelBuffer? {
    let attrs: [CFString: Any] = [
        kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
        kCVPixelBufferWidthKey: width,
        kCVPixelBufferHeightKey: height,
        kCVPixelBufferIOSurfacePropertiesKey: [:] as CFDictionary,
        kCVPixelBufferMetalCompatibilityKey: kCFBooleanTrue as Any,
    ]
    var pixelBuffer: CVPixelBuffer?
    let status = CVPixelBufferCreate(
        kCFAllocatorDefault,
        width,
        height,
        kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
        attrs as CFDictionary,
        &pixelBuffer
    )
    guard status == kCVReturnSuccess, let pb = pixelBuffer else {
        return nil
    }

    CVBufferSetAttachment(
        pb,
        kCVImageBufferColorPrimariesKey,
        kCVImageBufferColorPrimaries_ITU_R_709_2,
        .shouldPropagate
    )
    CVBufferSetAttachment(
        pb,
        kCVImageBufferTransferFunctionKey,
        kCVImageBufferTransferFunction_ITU_R_709_2,
        .shouldPropagate
    )
    CVBufferSetAttachment(
        pb,
        kCVImageBufferYCbCrMatrixKey,
        kCVImageBufferYCbCrMatrix_ITU_R_709_2,
        .shouldPropagate
    )

    guard CVPixelBufferLockBaseAddress(pb, []) == kCVReturnSuccess else {
        return nil
    }
    defer { CVPixelBufferUnlockBaseAddress(pb, []) }

    if let yBase = CVPixelBufferGetBaseAddressOfPlane(pb, 0) {
        let yBpr = CVPixelBufferGetBytesPerRowOfPlane(pb, 0)
        for row in 0..<height {
            let rowPtr = yBase.advanced(by: row * yBpr)
            memset(rowPtr, Int32(CameraConstants.bt709BlackY), width)
        }
    }
    if let uvBase = CVPixelBufferGetBaseAddressOfPlane(pb, 1) {
        let uvBpr = CVPixelBufferGetBytesPerRowOfPlane(pb, 1)
        let uvHeight = height / 2
        for row in 0..<uvHeight {
            let rowPtr = uvBase.advanced(by: row * uvBpr)
            memset(rowPtr, Int32(CameraConstants.bt709BlackUV), width)
        }
    }
    return pb
}

private func makeNV12PixelBufferPool(width: Int, height: Int) -> CVPixelBufferPool? {
    let pbAttrs: [String: Any] = [
        kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
        kCVPixelBufferWidthKey as String: width,
        kCVPixelBufferHeightKey as String: height,
        kCVPixelBufferIOSurfacePropertiesKey as String: [:] as [String: Any],
    ]
    var pool: CVPixelBufferPool?
    let st = CVPixelBufferPoolCreate(kCFAllocatorDefault, nil, pbAttrs as CFDictionary, &pool)
    guard st == kCVReturnSuccess else {
        return nil
    }
    return pool
}

/// Center-fit a 2-plane 8-bit 4:2:0 NV12 pixel buffer into an `IOSurface`-backed BT.709
/// video-range NV12 pixel buffer of exact `(dstWidth, dstHeight)` with BT.709 black borders
/// (`Y=16, UV=128`), keeping even-aligned chroma offsets.
private func centerFitNV12(
    srcPb: CVPixelBuffer,
    dstWidth: Int,
    dstHeight: Int,
    pool: CVPixelBufferPool
) -> CVPixelBuffer? {
    let fmt = CVPixelBufferGetPixelFormatType(srcPb)
    guard fmt == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        || fmt == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
    else {
        return nil
    }
    guard CVPixelBufferGetPlaneCount(srcPb) == 2 else {
        return nil
    }
    let srcWidth = CVPixelBufferGetWidth(srcPb)
    let srcHeight = CVPixelBufferGetHeight(srcPb)
    let copyW = min(srcWidth, dstWidth) & ~1
    let copyH = min(srcHeight, dstHeight) & ~1
    guard copyW > 0, copyH > 0, dstWidth > 0, dstHeight > 0, (dstWidth & 1) == 0, (dstHeight & 1) == 0 else {
        return nil
    }

    var outPbOpt: CVPixelBuffer?
    guard CVPixelBufferPoolCreatePixelBuffer(kCFAllocatorDefault, pool, &outPbOpt) == kCVReturnSuccess,
          let dstPb = outPbOpt
    else {
        return nil
    }

    CVBufferSetAttachment(
        dstPb,
        kCVImageBufferColorPrimariesKey,
        kCVImageBufferColorPrimaries_ITU_R_709_2,
        .shouldPropagate
    )
    CVBufferSetAttachment(
        dstPb,
        kCVImageBufferTransferFunctionKey,
        kCVImageBufferTransferFunction_ITU_R_709_2,
        .shouldPropagate
    )
    CVBufferSetAttachment(
        dstPb,
        kCVImageBufferYCbCrMatrixKey,
        kCVImageBufferYCbCrMatrix_ITU_R_709_2,
        .shouldPropagate
    )

    guard CVPixelBufferLockBaseAddress(srcPb, .readOnly) == kCVReturnSuccess else {
        return nil
    }
    defer { CVPixelBufferUnlockBaseAddress(srcPb, .readOnly) }
    guard CVPixelBufferLockBaseAddress(dstPb, []) == kCVReturnSuccess else {
        return nil
    }
    defer { CVPixelBufferUnlockBaseAddress(dstPb, []) }

    guard let srcY = CVPixelBufferGetBaseAddressOfPlane(srcPb, 0),
          let srcUV = CVPixelBufferGetBaseAddressOfPlane(srcPb, 1),
          let dstY = CVPixelBufferGetBaseAddressOfPlane(dstPb, 0),
          let dstUV = CVPixelBufferGetBaseAddressOfPlane(dstPb, 1)
    else {
        return nil
    }

    let srcYBpr = CVPixelBufferGetBytesPerRowOfPlane(srcPb, 0)
    let srcUVBpr = CVPixelBufferGetBytesPerRowOfPlane(srcPb, 1)
    let dstYBpr = CVPixelBufferGetBytesPerRowOfPlane(dstPb, 0)
    let dstUVBpr = CVPixelBufferGetBytesPerRowOfPlane(dstPb, 1)

    // Fill BT.709 black borders first.
    for row in 0..<dstHeight {
        memset(dstY.advanced(by: row * dstYBpr), Int32(CameraConstants.bt709BlackY), dstWidth)
    }
    for row in 0..<(dstHeight / 2) {
        memset(dstUV.advanced(by: row * dstUVBpr), Int32(CameraConstants.bt709BlackUV), dstWidth)
    }

    let srcX = ((srcWidth - copyW) / 2) & ~1
    let srcYOff = ((srcHeight - copyH) / 2) & ~1
    let dstX = ((dstWidth - copyW) / 2) & ~1
    let dstYOff = ((dstHeight - copyH) / 2) & ~1

    for row in 0..<copyH {
        memcpy(
            dstY.advanced(by: (dstYOff + row) * dstYBpr + dstX),
            srcY.advanced(by: (srcYOff + row) * srcYBpr + srcX),
            copyW
        )
    }
    for row in 0..<(copyH / 2) {
        memcpy(
            dstUV.advanced(by: (dstYOff / 2 + row) * dstUVBpr + dstX),
            srcUV.advanced(by: (srcYOff / 2 + row) * srcUVBpr + srcX),
            copyW
        )
    }
    return dstPb
}

private func makeSampleBuffer(from pixelBuffer: CVPixelBuffer, hostTimeNs: UInt64) -> CMSampleBuffer? {
    var formatDescription: CMFormatDescription?
    let fmtStatus = CMVideoFormatDescriptionCreateForImageBuffer(
        allocator: kCFAllocatorDefault,
        imageBuffer: pixelBuffer,
        formatDescriptionOut: &formatDescription
    )
    guard fmtStatus == noErr, let desc = formatDescription else {
        return nil
    }
    let pts = CMTime(value: Int64(bitPattern: hostTimeNs), timescale: 1_000_000_000)
    let duration = CMTime(value: 1, timescale: CameraConstants.fps)
    var timing = CMSampleTimingInfo(
        duration: duration,
        presentationTimeStamp: pts,
        decodeTimeStamp: .invalid
    )
    var sampleBuffer: CMSampleBuffer?
    let sbStatus = CMSampleBufferCreateReadyWithImageBuffer(
        allocator: kCFAllocatorDefault,
        imageBuffer: pixelBuffer,
        formatDescription: desc,
        sampleTiming: &timing,
        sampleBufferOut: &sampleBuffer
    )
    guard sbStatus == noErr else {
        return nil
    }
    return sampleBuffer
}

private func monotonicHostTimeNs() -> UInt64 {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
}

/// Convert a `CMTime` on the host uptime clock (`CMClockGetHostTimeClock()` /
/// `CLOCK_UPTIME_RAW`) to nanoseconds. Returns `nil` if non-numeric or negative.
private func hostTimeNs(from time: CMTime) -> UInt64? {
    guard time.isNumeric else {
        return nil
    }
    if time.timescale == 1_000_000_000 {
        return time.value >= 0 ? UInt64(time.value) : nil
    }
    let converted = CMTimeConvertScale(time, timescale: 1_000_000_000, method: .default)
    guard converted.isNumeric, converted.value >= 0 else {
        return nil
    }
    return UInt64(converted.value)
}

private func decodeClearGeneration(from value: Any?) -> UInt64? {
    if let number = value as? NSNumber {
        let v = number.int64Value
        return v >= 0 ? UInt64(v) : number.uint64Value
    }
    if let data = value as? Data {
        if data.count == 8 {
            return data.withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) }
        }
        if data.count == 4 {
            return UInt64(data.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) })
        }
    }
    if let str = value as? String, let parsed = UInt64(str) {
        return parsed
    }
    return nil
}

private enum SinkClientAuthorizer {
    private static func copySigningInfo(for code: SecCode) -> [String: Any]? {
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
              let resolved = staticCode
        else {
            return nil
        }
        var rawInfo: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(resolved, flags, &rawInfo) == errSecSuccess,
              let dict = rawInfo as? [String: Any]
        else {
            return nil
        }
        return dict
    }

    /// Strict fail-closed sink client verification.
    ///
    /// Requires a matching non-empty Team ID, valid code signature, and allowed
    /// signing identifier. Ad-hoc builds without a Team ID always fail closed
    /// (compile-only) because Apple runs `CMIOExtension`s under `_cmiodalassistants`.
    static func isAuthorized(client: CMIOExtensionClient) -> Bool {
        guard client.pid > 0 else {
            return false
        }

        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess,
              let ownCode = selfCode,
              let ownInfo = copySigningInfo(for: ownCode),
              let ownTeam = ownInfo[kSecCodeInfoTeamIdentifier as String] as? String,
              !ownTeam.isEmpty
        else {
            return false
        }

        let guestAttrs: [CFString: Any] = [
            kSecGuestAttributePid: NSNumber(value: client.pid),
        ]
        var guestCodeRef: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, guestAttrs as CFDictionary, [], &guestCodeRef)
            == errSecSuccess,
              let guestCode = guestCodeRef
        else {
            return false
        }

        guard SecCodeCheckValidity(guestCode, [], nil) == errSecSuccess,
              let guestInfo = copySigningInfo(for: guestCode)
        else {
            return false
        }

        let guestSigningID = guestInfo[kSecCodeInfoIdentifier as String] as? String
        if let reportedID = client.signingID, let signingID = guestSigningID, reportedID != signingID {
            return false
        }

        guard let guestTeam = guestInfo[kSecCodeInfoTeamIdentifier as String] as? String,
              !guestTeam.isEmpty,
              guestTeam == ownTeam,
              let signingID = guestSigningID,
              CameraConstants.allowedAgentSigningIDs.contains(signingID)
        else {
            return false
        }
        return true
    }
}

private final class PluggedInCameraSourceStreamSource: NSObject, CMIOExtensionStreamSource {
    private(set) var stream: CMIOExtensionStream!
    let formats: [CMIOExtensionStreamFormat]
    private let stateLock = NSLock()
    private var activeFormatIndex: Int = 0
    private var streamingClientCount: Int = 0
    private let onStreamingStateChange: (Bool) -> Void

    init(
        localizedName: String,
        streamID: UUID,
        formats: [CMIOExtensionStreamFormat],
        onStreamingStateChange: @escaping (Bool) -> Void
    ) {
        self.formats = formats
        self.onStreamingStateChange = onStreamingStateChange
        super.init()
        self.stream = CMIOExtensionStream(
            localizedName: localizedName,
            streamID: streamID,
            direction: .source,
            clockType: .hostTime,
            source: self
        )
    }

    var availableProperties: Set<CMIOExtensionProperty> {
        return [
            .streamActiveFormatIndex,
            .streamFrameDuration,
            .streamMaxFrameDuration,
        ]
    }

    func currentFormatIndex() -> Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activeFormatIndex
    }

    func currentDimensions() -> (width: Int, height: Int)? {
        let idx = currentFormatIndex()
        guard idx >= 0 && idx < formats.count else { return nil }
        let dims = CMVideoFormatDescriptionGetDimensions(formats[idx].formatDescription)
        guard dims.width > 0 && dims.height > 0 else { return nil }
        return (width: Int(dims.width), height: Int(dims.height))
    }

    func isStreaming() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return streamingClientCount > 0
    }

    func streamProperties(forProperties properties: Set<CMIOExtensionProperty>) throws -> CMIOExtensionStreamProperties {
        let streamProperties = CMIOExtensionStreamProperties(dictionary: [:])
        let idx = currentFormatIndex()
        let frameDuration = CMTime(value: 1, timescale: CameraConstants.fps)
        let durationDict = CMTimeCopyAsDictionary(frameDuration, allocator: kCFAllocatorDefault) as NSDictionary?

        if properties.contains(.streamActiveFormatIndex) {
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: NSNumber(value: idx)),
                forProperty: .streamActiveFormatIndex
            )
        }
        if properties.contains(.streamFrameDuration), let dict = durationDict {
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: dict),
                forProperty: .streamFrameDuration
            )
        }
        if properties.contains(.streamMaxFrameDuration), let dict = durationDict {
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: dict),
                forProperty: .streamMaxFrameDuration
            )
        }
        return streamProperties
    }

    func setStreamProperties(_ streamProperties: CMIOExtensionStreamProperties) throws {
        if let state = streamProperties.propertiesDictionary[.streamActiveFormatIndex],
           let number = state.value as? NSNumber
        {
            let nextIndex = number.intValue
            guard nextIndex >= 0 && nextIndex < formats.count else {
                throw NSError(
                    domain: NSOSStatusErrorDomain,
                    code: Int(kCMIOHardwareIllegalOperationError),
                    userInfo: [NSLocalizedDescriptionKey: "Unsupported format index \(nextIndex)"]
                )
            }
            stateLock.lock()
            activeFormatIndex = nextIndex
            stateLock.unlock()
        }
    }

    func authorizedToStartStream(for client: CMIOExtensionClient) -> Bool {
        // Any macOS camera client may consume the virtual camera source stream.
        return true
    }

    func startStream() throws {
        let becameActive: Bool
        stateLock.lock()
        streamingClientCount += 1
        becameActive = streamingClientCount == 1
        stateLock.unlock()
        if becameActive {
            onStreamingStateChange(true)
        }
    }

    func stopStream() throws {
        let becameIdle: Bool
        stateLock.lock()
        streamingClientCount = max(0, streamingClientCount - 1)
        becameIdle = streamingClientCount == 0
        stateLock.unlock()
        if becameIdle {
            onStreamingStateChange(false)
        }
    }

    func send(sampleBuffer: CMSampleBuffer, discontinuity: CMIOExtensionStream.DiscontinuityFlags, hostTimeNs: UInt64) {
        stream.send(
            sampleBuffer,
            discontinuity: discontinuity,
            hostTimeInNanoseconds: hostTimeNs
        )
    }
}

private final class PluggedInCameraSinkStreamSource: NSObject, CMIOExtensionStreamSource {
    private(set) var stream: CMIOExtensionStream!
    let formats: [CMIOExtensionStreamFormat]
    private let stateLock = NSLock()
    private var activeFormatIndex: Int = 0
    private var activeSinkClient: CMIOExtensionClient?
    private var clearGeneration: UInt64 = 0
    private let onSinkStarted: (CMIOExtensionClient) -> Void
    private let onSinkStopped: () -> Void
    private let onClearRequested: (UInt64) -> Void

    init(
        localizedName: String,
        streamID: UUID,
        formats: [CMIOExtensionStreamFormat],
        onSinkStarted: @escaping (CMIOExtensionClient) -> Void,
        onSinkStopped: @escaping () -> Void,
        onClearRequested: @escaping (UInt64) -> Void
    ) {
        self.formats = formats
        self.onSinkStarted = onSinkStarted
        self.onSinkStopped = onSinkStopped
        self.onClearRequested = onClearRequested
        super.init()
        self.stream = CMIOExtensionStream(
            localizedName: localizedName,
            streamID: streamID,
            direction: .sink,
            clockType: .hostTime,
            source: self
        )
    }

    var availableProperties: Set<CMIOExtensionProperty> {
        return [
            .streamActiveFormatIndex,
            .streamFrameDuration,
            .streamMaxFrameDuration,
            .streamSinkBufferQueueSize,
            .streamSinkBuffersRequiredForStartup,
            .streamSinkBufferUnderrunCount,
            .streamSinkEndOfData,
            CameraConstants.clearGenerationProperty,
        ]
    }

    func currentFormatIndex() -> Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activeFormatIndex
    }

    func currentDimensions() -> (width: Int, height: Int)? {
        let idx = currentFormatIndex()
        guard idx >= 0 && idx < formats.count else { return nil }
        let dims = CMVideoFormatDescriptionGetDimensions(formats[idx].formatDescription)
        guard dims.width > 0 && dims.height > 0 else { return nil }
        return (width: Int(dims.width), height: Int(dims.height))
    }

    func streamProperties(forProperties properties: Set<CMIOExtensionProperty>) throws -> CMIOExtensionStreamProperties {
        let streamProperties = CMIOExtensionStreamProperties(dictionary: [:])
        let idx = currentFormatIndex()
        let frameDuration = CMTime(value: 1, timescale: CameraConstants.fps)
        let durationDict = CMTimeCopyAsDictionary(frameDuration, allocator: kCFAllocatorDefault) as NSDictionary?

        if properties.contains(.streamActiveFormatIndex) {
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: NSNumber(value: idx)),
                forProperty: .streamActiveFormatIndex
            )
        }
        if properties.contains(.streamFrameDuration), let dict = durationDict {
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: dict),
                forProperty: .streamFrameDuration
            )
        }
        if properties.contains(.streamMaxFrameDuration), let dict = durationDict {
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: dict),
                forProperty: .streamMaxFrameDuration
            )
        }
        if properties.contains(.streamSinkBufferQueueSize) {
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: NSNumber(value: CameraConstants.sinkQueueDepth)),
                forProperty: .streamSinkBufferQueueSize
            )
        }
        if properties.contains(.streamSinkBuffersRequiredForStartup) {
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: NSNumber(value: CameraConstants.sinkBuffersForStartup)),
                forProperty: .streamSinkBuffersRequiredForStartup
            )
        }
        if properties.contains(.streamSinkBufferUnderrunCount) {
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: NSNumber(value: 0)),
                forProperty: .streamSinkBufferUnderrunCount
            )
        }
        if properties.contains(.streamSinkEndOfData) {
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: NSNumber(value: 0)),
                forProperty: .streamSinkEndOfData
            )
        }
        if properties.contains(CameraConstants.clearGenerationProperty) {
            stateLock.lock()
            let gen = clearGeneration
            stateLock.unlock()
            streamProperties.setPropertyState(
                CMIOExtensionPropertyState(value: NSNumber(value: gen)),
                forProperty: CameraConstants.clearGenerationProperty
            )
        }
        return streamProperties
    }

    func setStreamProperties(_ streamProperties: CMIOExtensionStreamProperties) throws {
        if let state = streamProperties.propertiesDictionary[.streamActiveFormatIndex],
           let number = state.value as? NSNumber
        {
            let nextIndex = number.intValue
            guard nextIndex >= 0 && nextIndex < formats.count else {
                throw NSError(
                    domain: NSOSStatusErrorDomain,
                    code: Int(kCMIOHardwareIllegalOperationError),
                    userInfo: [NSLocalizedDescriptionKey: "Unsupported sink format index \(nextIndex)"]
                )
            }
            stateLock.lock()
            activeFormatIndex = nextIndex
            stateLock.unlock()
        }
        if let state = streamProperties.propertiesDictionary[CameraConstants.clearGenerationProperty],
           let nextGen = decodeClearGeneration(from: state.value)
        {
            stateLock.lock()
            clearGeneration = max(clearGeneration, nextGen)
            stateLock.unlock()
            onClearRequested(nextGen)
        }
    }

    func authorizedToStartStream(for client: CMIOExtensionClient) -> Bool {
        guard SinkClientAuthorizer.isAuthorized(client: client) else {
            return false
        }
        stateLock.lock()
        defer { stateLock.unlock() }
        if let current = activeSinkClient, current.clientID != client.clientID {
            return false
        }
        activeSinkClient = client
        return true
    }

    func startStream() throws {
        stateLock.lock()
        let client = activeSinkClient
        stateLock.unlock()
        guard let sinkClient = client else {
            throw NSError(
                domain: NSOSStatusErrorDomain,
                code: Int(kCMIOHardwareIllegalOperationError),
                userInfo: [NSLocalizedDescriptionKey: "Sink client not authorized"]
            )
        }
        onSinkStarted(sinkClient)
    }

    func stopStream() throws {
        stateLock.lock()
        activeSinkClient = nil
        stateLock.unlock()
        onSinkStopped()
    }

    func disconnect(client: CMIOExtensionClient) {
        let shouldStop: Bool
        stateLock.lock()
        if activeSinkClient?.clientID == client.clientID {
            activeSinkClient = nil
            shouldStop = true
        } else {
            shouldStop = false
        }
        stateLock.unlock()
        if shouldStop {
            onSinkStopped()
        }
    }

    func consumeNext(
        from client: CMIOExtensionClient,
        completion: @escaping (CMSampleBuffer?, UInt64, CMIOExtensionStream.DiscontinuityFlags, Bool, Error?) -> Void
    ) {
        stream.consumeSampleBuffer(from: client, completionHandler: completion)
    }
}

private final class PluggedInCameraDeviceSource: NSObject, CMIOExtensionDeviceSource {
    private(set) var device: CMIOExtensionDevice!
    private let frameQueue = DispatchQueue(
        label: "dev.fairlycertain.plugged-in.camera.frames",
        qos: .userInteractive
    )
    private var deadmanTimer: DispatchSourceTimer?
    private var blankDeadlineTimer: DispatchSourceTimer?
    private var sourceStreamSource: PluggedInCameraSourceStreamSource!
    private var sinkStreamSource: PluggedInCameraSinkStreamSource!
    private var blackPixelBuffers: [Int: CVPixelBuffer] = [:]
    private var fitPool: CVPixelBufferPool?
    private var fitPoolDims: (width: Int, height: Int) = (0, 0)

    // All fields below are strictly accessed on `frameQueue`.
    private var sourceStreaming = false
    private var sinkClient: CMIOExtensionClient?
    private var sinkStreamGeneration: UInt64 = 0
    private var sinkConsumeErrorCount: Int = 0
    private var consumeInFlight = false
    private var lastSinkOriginHostNs: UInt64 = 0
    private var lastInvalidationHostNs: UInt64 = 0
    private var lastClearGeneration: UInt64 = 0
    private var liveSampleBuffer: CMSampleBuffer?
    private var needsDiscontinuity = true

    init(localizedName: String) {
        super.init()
        let formats = makeStreamFormats()
        for (index, mode) in supportedModes.enumerated() {
            if let black = makeBlackNV12PixelBuffer(width: Int(mode.width), height: Int(mode.height)) {
                blackPixelBuffers[index] = black
            }
        }

        device = CMIOExtensionDevice(
            localizedName: localizedName,
            deviceID: CameraConstants.deviceUUID,
            legacyDeviceID: CameraConstants.deviceUID,
            source: self
        )

        sourceStreamSource = PluggedInCameraSourceStreamSource(
            localizedName: "Plugged-In Camera",
            streamID: CameraConstants.sourceStreamUUID,
            formats: formats,
            onStreamingStateChange: { [weak self] active in
                self?.frameQueue.async {
                    self?.handleSourceStreamingChange(active: active)
                }
            }
        )

        sinkStreamSource = PluggedInCameraSinkStreamSource(
            localizedName: "Plugged-In Camera Sink",
            streamID: CameraConstants.sinkStreamUUID,
            formats: formats,
            onSinkStarted: { [weak self] client in
                self?.frameQueue.async {
                    self?.handleSinkStarted(client: client)
                }
            },
            onSinkStopped: { [weak self] in
                self?.frameQueue.sync {
                    self?.handleSinkStopped()
                }
            },
            onClearRequested: { [weak self] gen in
                self?.frameQueue.sync {
                    self?.handleClearRequested(gen: gen)
                }
            }
        )

        do {
            try device.addStream(sourceStreamSource.stream)
            try device.addStream(sinkStreamSource.stream)
        } catch {
            fatalError("Failed to register Plugged-In Camera streams: \(error)")
        }
    }

    var availableProperties: Set<CMIOExtensionProperty> {
        return [
            .deviceTransportType,
            .deviceModel,
        ]
    }

    func deviceProperties(forProperties properties: Set<CMIOExtensionProperty>) throws -> CMIOExtensionDeviceProperties {
        let deviceProperties = CMIOExtensionDeviceProperties(dictionary: [:])
        if properties.contains(.deviceTransportType) {
            deviceProperties.setPropertyState(
                CMIOExtensionPropertyState(value: NSNumber(value: CameraConstants.virtualTransportType)),
                forProperty: .deviceTransportType
            )
        }
        if properties.contains(.deviceModel) {
            deviceProperties.setPropertyState(
                CMIOExtensionPropertyState(value: CameraConstants.deviceModel as NSString),
                forProperty: .deviceModel
            )
        }
        return deviceProperties
    }

    func setDeviceProperties(_ deviceProperties: CMIOExtensionDeviceProperties) throws {
        // No settable device properties.
    }

    func handleClientDisconnected(_ client: CMIOExtensionClient) {
        sinkStreamSource.disconnect(client: client)
    }

    private func handleSourceStreamingChange(active: Bool) {
        sourceStreaming = active
        if active {
            needsDiscontinuity = true
            startDeadmanTimerIfNeeded()
            emitBlackFrame(discontinuity: [.time])
        } else {
            cancelBlankDeadlineTimer()
            stopDeadmanTimer()
            liveSampleBuffer = nil
        }
    }

    private func handleSinkStarted(client: CMIOExtensionClient) {
        sinkStreamGeneration &+= 1
        sinkConsumeErrorCount = 0
        consumeInFlight = false
        sinkClient = client
        lastSinkOriginHostNs = 0
        cancelBlankDeadlineTimer()
        needsDiscontinuity = true
        consumeFromSinkIfPossible()
    }

    private func handleSinkStopped() {
        sinkStreamGeneration &+= 1
        sinkConsumeErrorCount = 0
        sinkClient = nil
        consumeInFlight = false
        lastInvalidationHostNs = monotonicHostTimeNs()
        lastSinkOriginHostNs = 0
        cancelBlankDeadlineTimer()
        // Immediately drop any retained live sample buffer and blank the source output.
        liveSampleBuffer = nil
        needsDiscontinuity = true
        if sourceStreaming {
            emitBlackFrame(discontinuity: [.time])
        }
    }

    private func handleClearRequested(gen: UInt64) {
        if gen > lastClearGeneration {
            lastClearGeneration = gen
        }
        lastInvalidationHostNs = monotonicHostTimeNs()
        lastSinkOriginHostNs = 0
        cancelBlankDeadlineTimer()
        liveSampleBuffer = nil
        needsDiscontinuity = true
        if sourceStreaming {
            emitBlackFrame(discontinuity: [.time])
        }
    }

    private func cancelBlankDeadlineTimer() {
        blankDeadlineTimer?.cancel()
        blankDeadlineTimer = nil
    }

    private func scheduleBlankDeadlineTimer(originNs: UInt64) {
        cancelBlankDeadlineTimer()
        let (deadlineNs, overflowed) = originNs.addingReportingOverflow(CameraConstants.deadmanNanoseconds)
        let targetDeadlineNs = overflowed ? UInt64.max : deadlineNs
        let timer = DispatchSource.makeTimerSource(flags: .strict, queue: frameQueue)
        // Schedule against the absolute host uptime deadline so preemption between receipt and
        // timer setup cannot extend the 250 ms privacy window.
        timer.schedule(
            deadline: DispatchTime(uptimeNanoseconds: targetDeadlineNs),
            repeating: .never,
            leeway: .milliseconds(1)
        )
        timer.setEventHandler { [weak self] in
            guard let strongSelf = self else { return }
            strongSelf.blankDeadlineTimer = nil
            let fireNowNs = monotonicHostTimeNs()
            let activeOrigin = strongSelf.lastSinkOriginHostNs
            if strongSelf.sinkClient != nil && activeOrigin > 0 {
                let (curDeadline, curOverflow) = activeOrigin.addingReportingOverflow(CameraConstants.deadmanNanoseconds)
                let effectiveDeadline = curOverflow ? UInt64.max : curDeadline
                if fireNowNs < effectiveDeadline {
                    // Timer woke early; rearm for the exact remaining absolute deadline.
                    strongSelf.scheduleBlankDeadlineTimer(originNs: activeOrigin)
                    return
                }
            }
            strongSelf.lastSinkOriginHostNs = 0
            strongSelf.liveSampleBuffer = nil
            strongSelf.needsDiscontinuity = true
            if strongSelf.sourceStreaming {
                strongSelf.emitBlackFrame(discontinuity: [.time])
            }
        }
        blankDeadlineTimer = timer
        timer.resume()
    }

    private func ensureFitPool(width: Int, height: Int) -> CVPixelBufferPool? {
        if fitPool == nil || fitPoolDims.width != width || fitPoolDims.height != height {
            fitPool = makeNV12PixelBufferPool(width: width, height: height)
            fitPoolDims = (width, height)
        }
        return fitPool
    }

    private func startDeadmanTimerIfNeeded() {
        guard deadmanTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(flags: .strict, queue: frameQueue)
        timer.schedule(
            deadline: .now(),
            repeating: .nanoseconds(Int(CameraConstants.timerIntervalNanoseconds)),
            leeway: .milliseconds(2)
        )
        timer.setEventHandler { [weak self] in
            self?.onDeadmanTick()
        }
        deadmanTimer = timer
        timer.resume()
    }

    private func stopDeadmanTimer() {
        deadmanTimer?.cancel()
        deadmanTimer = nil
    }

    private func onDeadmanTick() {
        guard sourceStreaming else { return }
        let nowNs = monotonicHostTimeNs()
        let fresh = sinkClient != nil
            && lastSinkOriginHostNs > 0
            && nowNs >= lastSinkOriginHostNs
            && (nowNs - lastSinkOriginHostNs) < CameraConstants.deadmanNanoseconds
        if !fresh {
            // 30 fps keepalive while blanked: drop live buffer reference and output BT.709 black.
            lastSinkOriginHostNs = 0
            liveSampleBuffer = nil
            emitBlackFrame(discontinuity: needsDiscontinuity ? [.time] : [])
            needsDiscontinuity = false
        }
    }

    private func consumeFromSinkIfPossible() {
        guard let client = sinkClient, !consumeInFlight else {
            return
        }
        consumeInFlight = true
        let gen = sinkStreamGeneration
        sinkStreamSource.consumeNext(from: client) { [weak self] sampleBuffer, _, discontinuity, hasMore, error in
            guard let frameQueue = self?.frameQueue else { return }
            frameQueue.async { [weak self] in
                guard let strongSelf = self else { return }
                // Fence completions by sink stream generation so stale callbacks never corrupt state.
                guard strongSelf.sinkStreamGeneration == gen else {
                    return
                }
                strongSelf.consumeInFlight = false
                guard strongSelf.sinkClient?.clientID == client.clientID else {
                    strongSelf.liveSampleBuffer = nil
                    return
                }
                if error != nil {
                    strongSelf.liveSampleBuffer = nil
                    strongSelf.lastSinkOriginHostNs = 0
                    strongSelf.cancelBlankDeadlineTimer()
                    if strongSelf.sourceStreaming {
                        strongSelf.emitBlackFrame(discontinuity: [.sampleDropped])
                    }
                    strongSelf.needsDiscontinuity = true
                    strongSelf.sinkConsumeErrorCount = min(strongSelf.sinkConsumeErrorCount + 1, 8)
                    let shift = min(strongSelf.sinkConsumeErrorCount - 1, 3)
                    let delayMs = min(CameraConstants.initialConsumeRetryMs << shift, CameraConstants.maxConsumeRetryMs)
                    strongSelf.frameQueue.asyncAfter(deadline: .now() + .milliseconds(delayMs)) { [weak self] in
                        guard let retrySelf = self,
                              retrySelf.sinkStreamGeneration == gen,
                              retrySelf.sinkClient != nil
                        else {
                            return
                        }
                        retrySelf.consumeFromSinkIfPossible()
                    }
                    return
                }
                strongSelf.sinkConsumeErrorCount = 0
                if let sample = sampleBuffer {
                    let nowNs = monotonicHostTimeNs()
                    if let pb = CMSampleBufferGetImageBuffer(sample),
                       let expectedDims = strongSelf.sourceStreamSource.currentDimensions(),
                       let rawOriginNs = hostTimeNs(from: CMSampleBufferGetPresentationTimeStamp(sample))
                    {
                        let originNs = min(rawOriginNs, nowNs)
                        let ageNs = nowNs - originNs
                        if originNs > strongSelf.lastInvalidationHostNs
                            && ageNs < CameraConstants.deadmanNanoseconds
                        {
                            let srcW = CVPixelBufferGetWidth(pb)
                            let srcH = CVPixelBufferGetHeight(pb)
                            let outSample: CMSampleBuffer?
                            if srcW == expectedDims.width && srcH == expectedDims.height {
                                // Zero-copy IOSurface-backed CMSampleBuffer forwarding straight to source.
                                outSample = sample
                            } else if let pool = strongSelf.ensureFitPool(
                                width: expectedDims.width,
                                height: expectedDims.height
                            ),
                                let fittedPb = centerFitNV12(
                                    srcPb: pb,
                                    dstWidth: expectedDims.width,
                                    dstHeight: expectedDims.height,
                                    pool: pool
                                )
                            {
                                // Preserve the original host-uptime origin timestamp after center-fit.
                                outSample = makeSampleBuffer(from: fittedPb, hostTimeNs: originNs)
                            } else {
                                outSample = nil
                            }

                            if let forwardSample = outSample {
                                // Recheck deadline immediately before `send` with zero timer
                                // allocation in between, then arm the absolute deadline timer.
                                let sendNowNs = monotonicHostTimeNs()
                                if originNs > strongSelf.lastInvalidationHostNs
                                    && sendNowNs >= originNs
                                    && (sendNowNs - originNs) < CameraConstants.deadmanNanoseconds
                                {
                                    if strongSelf.sourceStreaming {
                                        var flags = discontinuity
                                        if strongSelf.needsDiscontinuity {
                                            flags.insert(.time)
                                            strongSelf.needsDiscontinuity = false
                                        }
                                        strongSelf.sourceStreamSource.send(
                                            sampleBuffer: forwardSample,
                                            discontinuity: flags,
                                            hostTimeNs: sendNowNs
                                        )
                                    }
                                    strongSelf.lastSinkOriginHostNs = originNs
                                    strongSelf.scheduleBlankDeadlineTimer(originNs: originNs)
                                }
                            }
                        }
                    }
                    // Never retain live pixels past forwarding or rejection.
                    strongSelf.liveSampleBuffer = nil
                }
                if hasMore {
                    strongSelf.consumeFromSinkIfPossible()
                } else if strongSelf.sinkClient != nil {
                    strongSelf.frameQueue.asyncAfter(deadline: .now() + .milliseconds(4)) { [weak self] in
                        guard let nextSelf = self,
                              nextSelf.sinkStreamGeneration == gen,
                              nextSelf.sinkClient != nil
                        else {
                            return
                        }
                        nextSelf.consumeFromSinkIfPossible()
                    }
                }
            }
        }
    }

    private func emitBlackFrame(discontinuity: CMIOExtensionStream.DiscontinuityFlags) {
        let formatIndex = sourceStreamSource.currentFormatIndex()
        guard let blackPB = blackPixelBuffers[formatIndex] ?? blackPixelBuffers[0] else {
            return
        }
        let nowNs = monotonicHostTimeNs()
        guard let sample = makeSampleBuffer(from: blackPB, hostTimeNs: nowNs) else {
            return
        }
        sourceStreamSource.send(
            sampleBuffer: sample,
            discontinuity: discontinuity,
            hostTimeNs: nowNs
        )
    }
}

private final class PluggedInCameraProviderSource: NSObject, CMIOExtensionProviderSource {
    private(set) var provider: CMIOExtensionProvider!
    private var deviceSource: PluggedInCameraDeviceSource!

    init(clientQueue: DispatchQueue?) {
        super.init()
        provider = CMIOExtensionProvider(source: self, clientQueue: clientQueue)
        deviceSource = PluggedInCameraDeviceSource(localizedName: CameraConstants.deviceName)
        do {
            try provider.addDevice(deviceSource.device)
        } catch {
            fatalError("Failed to add Plugged-In Camera device: \(error)")
        }
    }

    var availableProperties: Set<CMIOExtensionProperty> {
        return [.providerManufacturer]
    }

    func connect(to client: CMIOExtensionClient) throws {
        // Authorization is enforced per-stream on the sink stream.
    }

    func disconnect(from client: CMIOExtensionClient) {
        deviceSource.handleClientDisconnected(client)
    }

    func providerProperties(forProperties properties: Set<CMIOExtensionProperty>) throws -> CMIOExtensionProviderProperties {
        let providerProperties = CMIOExtensionProviderProperties(dictionary: [:])
        if properties.contains(.providerManufacturer) {
            providerProperties.setPropertyState(
                CMIOExtensionPropertyState(value: CameraConstants.manufacturer as NSString),
                forProperty: .providerManufacturer
            )
        }
        return providerProperties
    }

    func setProviderProperties(_ providerProperties: CMIOExtensionProviderProperties) throws {
        // No settable provider properties.
    }
}

@main
struct PluggedInCameraExtensionMain {
    static func main() {
        let providerSource = PluggedInCameraProviderSource(clientQueue: nil)
        CMIOExtensionProvider.startService(provider: providerSource.provider)
        withExtendedLifetime(providerSource) {
            CFRunLoopRun()
        }
    }
}
