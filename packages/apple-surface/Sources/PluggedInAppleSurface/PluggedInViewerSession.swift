import AVFAudio
import Combine
import Foundation
import IOSurface
import PluggedInFFI
import QuartzCore
import SwiftUI
import UIKit

/// Per-session FFI callback box tagging incoming frame and cursor callbacks with their owning
/// `PluggedInSessionCore.sessionGeneration` so delayed callbacks from a stopped session can never
/// leak into a newly started session.
private final class PluggedInSessionCallbackContext: @unchecked Sendable {
    weak var core: PluggedInSessionCore?
    let generation: UInt64
    let rendererGeneration: UInt64

    init(core: PluggedInSessionCore, generation: UInt64, rendererGeneration: UInt64) {
        self.core = core
        self.generation = generation
        self.rendererGeneration = rendererGeneration
    }
}

/// C-compatible trampoline invoked from Rust's hardware decode thread on every decoded frame
/// carrying its active primary `stream_gen`.
private func pluggedInSurfaceFrameWithGenTrampoline(
    ctx: UnsafeMutableRawPointer?,
    frameId: UInt32,
    streamGen: UInt32,
    width: UInt32,
    height: UInt32,
    iosurfaceRetained: UnsafeMutableRawPointer?
) {
    guard let iosurfaceRetained else { return }
    let surface: IOSurfaceRef = Unmanaged<IOSurfaceRef>.fromOpaque(iosurfaceRetained).takeRetainedValue()
    guard let ctx else { return }
    let cbCtx = Unmanaged<PluggedInSessionCallbackContext>.fromOpaque(ctx).takeUnretainedValue()
    cbCtx.core?.handleDecodedFrame(
        frameId: frameId,
        width: Int(width),
        height: Int(height),
        iosurface: surface,
        generation: cbCtx.generation,
        rendererGeneration: cbCtx.rendererGeneration,
        streamGen: streamGen
    )
}

/// C-compatible trampoline invoked from Rust's hardware decode thread on every decoded frame.
private func pluggedInSurfaceFrameTrampoline(
    ctx: UnsafeMutableRawPointer?,
    frameId: UInt32,
    width: UInt32,
    height: UInt32,
    iosurfaceRetained: UnsafeMutableRawPointer?
) {
    guard let iosurfaceRetained else { return }
    // Take ownership of the +1 CFRetain immediately so ARC releases it even if `ctx` is nil.
    let surface: IOSurfaceRef = Unmanaged<IOSurfaceRef>.fromOpaque(iosurfaceRetained).takeRetainedValue()
    guard let ctx else { return }
    let cbCtx = Unmanaged<PluggedInSessionCallbackContext>.fromOpaque(ctx).takeUnretainedValue()
    cbCtx.core?.handleDecodedFrame(
        frameId: frameId,
        width: Int(width),
        height: Int(height),
        iosurface: surface,
        generation: cbCtx.generation,
        rendererGeneration: cbCtx.rendererGeneration
    )
}

/// C-compatible trampoline invoked from Rust's `VO` control leg on every separated `PICR` update.
private func pluggedInSurfaceCursorTrampoline(
    ctx: UnsafeMutableRawPointer?,
    visible: UInt8,
    normX: Float,
    normY: Float,
    shapeKind: UInt16,
    hotspotX: Float,
    hotspotY: Float,
    scale: Float
) {
    guard let ctx else { return }
    let cbCtx = Unmanaged<PluggedInSessionCallbackContext>.fromOpaque(ctx).takeUnretainedValue()
    cbCtx.core?.handleCursorUpdate(
        PluggedInCursorSnapshot(
            visible: visible != 0,
            normX: normX,
            normY: normY,
            shapeKind: shapeKind,
            hotspotX: hotspotX,
            hotspotY: hotspotY,
            scale: scale
        ),
        generation: cbCtx.generation
    )
}

struct PluggedInDisplayGeometryEvent: Sendable {
    let displayId: UInt32
    let displayGeneration: UInt32
    let logicalW: UInt32
    let logicalH: UInt32
    let scaleMilli: UInt32
    let encodedW: UInt32
    let encodedH: UInt32
}

/// C-compatible trampoline invoked from Rust's `VO` control leg on explicit display geometry updates.
private func pluggedInSurfaceDisplayGeometryTrampoline(
    ctx: UnsafeMutableRawPointer?,
    displayId: UInt32,
    generation: UInt32,
    logicalW: UInt32,
    logicalH: UInt32,
    scaleMilli: UInt32,
    encodedW: UInt32,
    encodedH: UInt32
) {
    guard let ctx else { return }
    let cbCtx = Unmanaged<PluggedInSessionCallbackContext>.fromOpaque(ctx).takeUnretainedValue()
    cbCtx.core?.handleDisplayGeometryUpdate(
        PluggedInDisplayGeometryEvent(
            displayId: displayId,
            displayGeneration: generation,
            logicalW: logicalW,
            logicalH: logicalH,
            scaleMilli: scaleMilli,
            encodedW: encodedW,
            encodedH: encodedH
        ),
        generation: cbCtx.generation
    )
}

/// C-compatible trampoline invoked from Rust's `VO` control leg on validated `MAGIC_PRCT` updates.
/// Returns `1` iff the live session accepted the layout update, `0` otherwise.
private func pluggedInSurfacePortalRectTrampoline(
    ctx: UnsafeMutableRawPointer?,
    streamId: UInt8,
    normX: Float,
    normY: Float,
    normW: Float,
    normH: Float,
    zOrder: Int32,
    visible: UInt8,
    generation: UInt32
) -> Int32 {
    guard let ctx else { return 0 }
    let cbCtx = Unmanaged<PluggedInSessionCallbackContext>.fromOpaque(ctx).takeUnretainedValue()
    let rect = PluggedInPortalRect(
        streamId: streamId,
        normX: normX,
        normY: normY,
        normW: normW,
        normH: normH,
        zOrder: zOrder,
        visible: visible != 0
    )
    let accepted = cbCtx.core?.handlePortalRectUpdate(
        rect,
        rectGeneration: generation,
        sessionGeneration: cbCtx.generation,
        rendererGeneration: cbCtx.rendererGeneration
    ) ?? false
    return accepted ? 1 : 0
}

/// C-compatible trampoline invoked from Rust's `VI` media leg on reassembled `MAGIC_PVID` frames.
private func pluggedInSurfacePortalFrameTrampoline(
    ctx: UnsafeMutableRawPointer?,
    streamId: UInt8,
    frameId: UInt32,
    width: UInt32,
    height: UInt32,
    isKeyframe: UInt8,
    vpsPtr: UnsafePointer<UInt8>?,
    vpsLen: UInt,
    spsPtr: UnsafePointer<UInt8>?,
    spsLen: UInt,
    ppsPtr: UnsafePointer<UInt8>?,
    ppsLen: UInt,
    hvccPtr: UnsafePointer<UInt8>?,
    hvccLen: UInt
) {
    guard let ctx, let hvccPtr, hvccLen > 0 else { return }
    let cbCtx = Unmanaged<PluggedInSessionCallbackContext>.fromOpaque(ctx).takeUnretainedValue()
    let vps = (vpsPtr != nil && vpsLen > 0) ? Data(bytes: vpsPtr!, count: Int(vpsLen)) : nil
    let sps = (spsPtr != nil && spsLen > 0) ? Data(bytes: spsPtr!, count: Int(spsLen)) : nil
    let pps = (ppsPtr != nil && ppsLen > 0) ? Data(bytes: ppsPtr!, count: Int(ppsLen)) : nil
    let hvcc = Data(bytes: hvccPtr, count: Int(hvccLen))
    cbCtx.core?.handlePortalEncodedFrame(
        streamId: streamId,
        frameId: frameId,
        width: Int(width),
        height: Int(height),
        isKeyframe: isKeyframe != 0,
        vps: vps,
        sps: sps,
        pps: pps,
        hvccData: hvcc,
        sessionGeneration: cbCtx.generation,
        rendererGeneration: cbCtx.rendererGeneration
    )
}

/// C-compatible trampoline invoked from Rust's `VI` bulk lane on decoded `MAGIC_RTIL` tiles.
private func pluggedInSurfaceStaticTileTrampoline(
    ctx: UnsafeMutableRawPointer?,
    frameId: UInt32,
    streamGen: UInt32,
    tileX: UInt16,
    tileY: UInt16,
    tileW: UInt16,
    tileH: UInt16,
    rgbaPtr: UnsafePointer<UInt8>?,
    rgbaLen: Int
) {
    guard let ctx, let rgbaPtr, rgbaLen > 0 else { return }
    let cbCtx = Unmanaged<PluggedInSessionCallbackContext>.fromOpaque(ctx).takeUnretainedValue()
    let data = Data(bytes: rgbaPtr, count: rgbaLen)
    cbCtx.core?.handleStaticTile(
        frameId: frameId,
        streamGen: streamGen,
        tileX: tileX,
        tileY: tileY,
        tileW: tileW,
        tileH: tileH,
        rgbaBytes: data,
        sessionGeneration: cbCtx.generation,
        rendererGeneration: cbCtx.rendererGeneration
    )
}

/// Thread-safe FFI & Metal bridge owned by `PluggedInViewerSession` so Rust decode / `VO` threads
/// and GPU `addPresentedHandler` closures never hop onto `@MainActor` on the video hot path.
final class PluggedInSessionCore: @unchecked Sendable {
    let renderer: PluggedInMetalRenderer?
    var onCursorUpdate: ((PluggedInCursorSnapshot, UInt64) -> Void)?
    var onDisplayGeometryUpdate: ((PluggedInDisplayGeometryEvent, UInt64) -> Void)?

    private enum AudioSessionMode {
        case inactive
        case playback
        case voiceChat
    }

    private let condition = NSCondition()
    private let portalLock = NSLock()
    private var portalDecoders: [UInt8: PluggedInPortalDecoder] = [:]
    private var portalRectGenerations: [UInt8: UInt32] = [:]
    private var portalActivationTokens: [UInt8: UInt64] = [:]
    private var nextPortalActivationToken: UInt64 = 0
    private var portalDecodedStreams: Set<UInt8> = []
    private var portalDecodeFailedStreams: Set<UInt8> = []
    private var portalConsecutiveDecodeErrors: [UInt8: Int] = [:]
    private var activePortalRect: PluggedInPortalRect?
    private var activePortalSessionGeneration: UInt64?
    private static let maxConsecutivePortalDecodeErrors = 3
    private let audioSessionLock = NSLock()
    private var audioSessionGeneration: UInt64?
    private var audioSessionMode: AudioSessionMode = .inactive
    private var audioSessionNeedsReconcile: Bool = false

    #if os(iOS)
    private static var bluetoothHfpOption: AVAudioSession.CategoryOptions {
        #if compiler(>=6.2)
        return .allowBluetoothHFP
        #else
        return .allowBluetooth
        #endif
    }
    #endif
    private var micSessionEnabled: Bool = false
    private var preparedHandle: UnsafeMutableRawPointer?
    private var preparedId: UInt64 = 0
    private var nextPreparationId: UInt64 = 0
    private var viewerHandle: UnsafeMutableRawPointer?
    private var activeCallbackContext: Unmanaged<PluggedInSessionCallbackContext>?
    private var sessionGeneration: UInt64 = 0
    private var startingGeneration: UInt64?
    private var inFlightCount: Int = 0
    private var isStopping: Bool = true
    private var currentTouchMode: PluggedInTouchMode = .direct

    @discardableResult
    private func withActiveHandle<T>(
        expectedGeneration: UInt64? = nil,
        _ body: (UnsafeMutableRawPointer) -> T,
        fallback: () -> T
    ) -> T {
        condition.lock()
        guard !isStopping,
              let handle = viewerHandle,
              (expectedGeneration == nil || sessionGeneration == expectedGeneration)
        else {
            condition.unlock()
            return fallback()
        }
        inFlightCount += 1
        condition.unlock()

        defer {
            condition.lock()
            inFlightCount -= 1
            if inFlightCount == 0 {
                condition.broadcast()
            }
            condition.unlock()
        }
        return body(handle)
    }

    private func withActiveHandle(
        expectedGeneration: UInt64? = nil,
        _ body: (UnsafeMutableRawPointer) -> Void
    ) {
        withActiveHandle(expectedGeneration: expectedGeneration, body, fallback: {})
    }

    private func acceptsCallback(forGeneration generation: UInt64) -> Bool {
        condition.lock()
        let accepted = (sessionGeneration == generation)
            && ((!isStopping && viewerHandle != nil) || startingGeneration == generation)
        condition.unlock()
        return accepted
    }

    /// Invoke `body` with the live viewer handle (or `nil` when stopped/disconnected) while holding
    /// the active-handle teardown gate so the handle cannot be freed mid-call.
    func withOptionalActiveHandle<T>(_ body: (UnsafeMutableRawPointer?) -> T) -> T {
        condition.lock()
        let activeHandle: UnsafeMutableRawPointer?
        if !isStopping, let handle = viewerHandle {
            inFlightCount += 1
            activeHandle = handle
        } else {
            activeHandle = nil
        }
        condition.unlock()

        defer {
            if activeHandle != nil {
                condition.lock()
                inFlightCount -= 1
                if inFlightCount == 0 {
                    condition.broadcast()
                }
                condition.unlock()
            }
        }
        return body(activeHandle)
    }

    func hasActiveHandle() -> Bool {
        condition.lock()
        let active = !isStopping && viewerHandle != nil
        condition.unlock()
        return active
    }

    func currentGeneration() -> UInt64 {
        condition.lock()
        let gen = sessionGeneration
        condition.unlock()
        return gen
    }

    func activeSessionGeneration() -> UInt64? {
        condition.lock()
        let gen: UInt64? = (!isStopping && viewerHandle != nil) ? sessionGeneration : nil
        condition.unlock()
        return gen
    }

    func isAudioSessionActive() -> Bool {
        audioSessionLock.lock()
        let active = audioSessionGeneration != nil
        audioSessionLock.unlock()
        return active
    }

    func isAudioSessionModeVoiceChat() -> Bool {
        audioSessionLock.lock()
        let voice = audioSessionMode == .voiceChat
        audioSessionLock.unlock()
        return voice
    }

    func needsAudioSessionReconcile() -> Bool {
        audioSessionLock.lock()
        let needs = audioSessionNeedsReconcile
        audioSessionLock.unlock()
        return needs
    }

    func setAudioSessionNeedsReconcile(_ value: Bool) {
        audioSessionLock.lock()
        audioSessionNeedsReconcile = value
        audioSessionLock.unlock()
    }

    init() {
        self.renderer = PluggedInMetalRenderer()
        self.renderer?.onFramePresentedWithSession = { [weak self] expectedGeneration, frameId, presentedTime in
            guard let self, let expectedGeneration else { return }
            self.notifyFramePresented(
                frameId: frameId,
                presentedTime: presentedTime,
                expectedGeneration: expectedGeneration
            )
        }
        self.renderer?.onFrameOverwrittenWithSession = { [weak self] expectedGeneration, frameId in
            guard let self, let expectedGeneration else { return }
            self.notifyFrameOverwritten(
                frameId: frameId,
                expectedGeneration: expectedGeneration
            )
        }
    }

    deinit {
        _ = stopViewer()
        cancelPreparedPinnedViewer()
    }

    func preparePinnedViewer(direction: PluggedInDialDirection) -> PinnedReadyAdvertisement? {
        cancelPreparedPinnedViewer()
        var readyPtr: UnsafeMutablePointer<CChar>? = nil
        guard let prepared = plugged_in_ios_prepare_pinned_viewer_for_direction(direction.rawValue, &readyPtr),
              let readyCStr = readyPtr
        else {
            return nil
        }
        let rawJson = String(cString: readyCStr)
        plugged_in_ios_free_string(readyCStr)

        guard PinnedReadyAdvertisement(rawJson: rawJson) != nil else {
            plugged_in_ios_cancel_prepared_pinned_viewer(prepared)
            return nil
        }

        condition.lock()
        nextPreparationId &+= 1
        if nextPreparationId == 0 {
            nextPreparationId = 1
        }
        let assignedPreparationId = nextPreparationId
        let stale = preparedHandle
        preparedHandle = prepared
        preparedId = assignedPreparationId
        condition.unlock()

        if let stale {
            plugged_in_ios_cancel_prepared_pinned_viewer(stale)
        }
        return PinnedReadyAdvertisement(rawJson: rawJson, preparationId: assignedPreparationId)
    }

    func cancelPreparedPinnedViewer(preparationId: UInt64? = nil) {
        condition.lock()
        if let preparationId, preparedId != preparationId {
            condition.unlock()
            return
        }
        let old = preparedHandle
        preparedHandle = nil
        preparedId = 0
        condition.unlock()

        if let old {
            plugged_in_ios_cancel_prepared_pinned_viewer(old)
        }
    }

    func startPinnedViewer(
        grantJson: String,
        tracePath: String?,
        flightPath: String?,
        preparationId: UInt64? = nil
    ) -> (started: Bool, deactivationNotice: String?) {
        if let preparationId {
            condition.lock()
            let matches = (preparedHandle != nil && preparedId == preparationId)
            condition.unlock()
            if !matches {
                return (false, nil)
            }
        }

        let (_, _, deactivationNotice) = stopViewer()

        condition.lock()
        if let preparationId, preparedId != preparationId {
            condition.unlock()
            return (false, deactivationNotice)
        }
        sessionGeneration &+= 1
        let startGeneration = sessionGeneration
        startingGeneration = startGeneration
        let prepared = preparedHandle
        preparedHandle = nil
        preparedId = 0
        let mode = currentTouchMode
        let rendererGeneration: UInt64
        if prepared != nil {
            // Advance renderer generation under `condition.lock()` so a concurrent `stopViewer()`
            // cannot invalidate this new session's generation after releasing the lock.
            rendererGeneration = renderer?.clearRetainedFrame() ?? 0
        } else {
            rendererGeneration = 0
        }
        condition.unlock()

        guard let prepared else {
            condition.lock()
            if startingGeneration == startGeneration {
                startingGeneration = nil
            }
            condition.unlock()
            return (false, deactivationNotice)
        }

        let cbContext = PluggedInSessionCallbackContext(
            core: self,
            generation: startGeneration,
            rendererGeneration: rendererGeneration
        )
        let cbRetained = Unmanaged.passRetained(cbContext)
        let cbPtr = cbRetained.toOpaque()
        let traceStr = tracePath ?? ""
        let flightStr = flightPath ?? ""
        let rawHandle: UnsafeMutableRawPointer? = grantJson.withCString { grantCStr in
            traceStr.withCString { traceCStr in
                flightStr.withCString { flightCStr in
                    plugged_in_ios_start_pinned_viewer(
                        prepared,
                        grantCStr,
                        traceStr.isEmpty ? nil : traceCStr,
                        flightStr.isEmpty ? nil : flightCStr,
                        pluggedInSurfaceFrameTrampoline,
                        cbPtr
                    )
                }
            }
        }

        var staleDecoders: [PluggedInPortalDecoder] = []
        var registeredNewHandle = false
        var supersededHandle: UnsafeMutableRawPointer?
        condition.lock()
        if startingGeneration == startGeneration {
            startingGeneration = nil
        }
        if let rawHandle, sessionGeneration == startGeneration {
            activeCallbackContext = cbRetained
            viewerHandle = rawHandle
            isStopping = false
            // Lock order is strictly `condition` -> `portalLock`.
            portalLock.lock()
            staleDecoders = Array(portalDecoders.values)
            portalDecoders.removeAll()
            portalRectGenerations.removeAll()
            portalActivationTokens.removeAll()
            portalDecodedStreams.removeAll()
            portalDecodeFailedStreams.removeAll()
            portalConsecutiveDecodeErrors.removeAll()
            activePortalRect = nil
            activePortalSessionGeneration = startGeneration
            portalLock.unlock()
            // Hold `inFlightCount` while registering native callbacks so a concurrent
            // `stopViewer()` waits before freeing `rawHandle`.
            inFlightCount += 1
            registeredNewHandle = true
        } else {
            supersededHandle = rawHandle
            if sessionGeneration == startGeneration {
                isStopping = true
            }
        }
        condition.unlock()

        for decoder in staleDecoders {
            decoder.invalidate()
        }

        if registeredNewHandle, let rawHandle {
            plugged_in_ios_set_frame_with_gen_callback(
                rawHandle,
                pluggedInSurfaceFrameWithGenTrampoline,
                cbPtr
            )
            plugged_in_ios_set_cursor_callback(rawHandle, pluggedInSurfaceCursorTrampoline, cbPtr)
            plugged_in_ios_set_display_geometry_callback(rawHandle, pluggedInSurfaceDisplayGeometryTrampoline, cbPtr)
            plugged_in_ios_set_portal_rect_callback(rawHandle, pluggedInSurfacePortalRectTrampoline, cbPtr)
            plugged_in_ios_set_portal_frame_callback(rawHandle, pluggedInSurfacePortalFrameTrampoline, cbPtr)
            plugged_in_ios_set_static_tile_callback(rawHandle, pluggedInSurfaceStaticTileTrampoline, cbPtr)
            plugged_in_ios_set_touch_mode(rawHandle, mode.rawValue)

            condition.lock()
            inFlightCount -= 1
            if inFlightCount == 0 {
                condition.broadcast()
            }
            condition.unlock()
        }

        if let supersededHandle {
            plugged_in_ios_stop_viewer(supersededHandle)
            cbRetained.release()
            return (false, deactivationNotice)
        }
        if rawHandle == nil {
            cbRetained.release()
        }

        return (rawHandle != nil, deactivationNotice)
    }

    func startUnpinnedViewer(dialHost: String?, listenPort: UInt16, tracePath: String?) -> (started: Bool, deactivationNotice: String?) {
        let (_, _, deactivationNotice) = stopViewer()

        condition.lock()
        sessionGeneration &+= 1
        let startGeneration = sessionGeneration
        startingGeneration = startGeneration
        let mode = currentTouchMode
        let rendererGeneration = renderer?.clearRetainedFrame() ?? 0
        condition.unlock()

        let cbContext = PluggedInSessionCallbackContext(
            core: self,
            generation: startGeneration,
            rendererGeneration: rendererGeneration
        )
        let cbRetained = Unmanaged.passRetained(cbContext)
        let cbPtr = cbRetained.toOpaque()
        let trimmedDial = (dialHost ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let traceStr = tracePath ?? ""
        let rawHandle: UnsafeMutableRawPointer? = trimmedDial.withCString { dialCStr in
            traceStr.withCString { traceCStr in
                plugged_in_ios_start_viewer(
                    listenPort,
                    trimmedDial.isEmpty ? nil : dialCStr,
                    traceStr.isEmpty ? nil : traceCStr,
                    pluggedInSurfaceFrameTrampoline,
                    cbPtr
                )
            }
        }

        if let rawHandle {
            plugged_in_ios_set_cursor_callback(rawHandle, pluggedInSurfaceCursorTrampoline, cbPtr)
            plugged_in_ios_set_display_geometry_callback(rawHandle, pluggedInSurfaceDisplayGeometryTrampoline, cbPtr)
            plugged_in_ios_set_touch_mode(rawHandle, mode.rawValue)
        }

        var supersededHandle: UnsafeMutableRawPointer?
        condition.lock()
        if startingGeneration == startGeneration {
            startingGeneration = nil
        }
        if let rawHandle, sessionGeneration == startGeneration {
            activeCallbackContext = cbRetained
            viewerHandle = rawHandle
            isStopping = false
        } else {
            supersededHandle = rawHandle
            if sessionGeneration == startGeneration {
                isStopping = true
            }
        }
        condition.unlock()

        if let supersededHandle {
            plugged_in_ios_stop_viewer(supersededHandle)
            cbRetained.release()
            return (false, deactivationNotice)
        }
        if rawHandle == nil {
            cbRetained.release()
        }

        return (rawHandle != nil, deactivationNotice)
    }

    @discardableResult
    func stopViewer(expectedGeneration: UInt64? = nil) -> (stopped: Bool, postStopGeneration: UInt64, deactivationNotice: String?) {
        condition.lock()
        if let expected = expectedGeneration, sessionGeneration != expected {
            let current = sessionGeneration
            condition.unlock()
            return (false, current, nil)
        }
        let stoppedGeneration = sessionGeneration
        isStopping = true
        startingGeneration = nil
        while inFlightCount > 0 {
            condition.wait()
        }
        if let expected = expectedGeneration, sessionGeneration != expected {
            let current = sessionGeneration
            condition.unlock()
            return (false, current, nil)
        }
        let oldHandle = viewerHandle
        let oldCbContext = activeCallbackContext
        viewerHandle = nil
        activeCallbackContext = nil
        // Atomically detach ONLY `stoppedGeneration`'s portal state under `condition` -> `portalLock`.
        var detachedPortalDecoders: [PluggedInPortalDecoder] = []
        portalLock.lock()
        if activePortalSessionGeneration == stoppedGeneration {
            activePortalSessionGeneration = nil
            activePortalRect = nil
            portalRectGenerations.removeAll()
            portalActivationTokens.removeAll()
            portalDecodedStreams.removeAll()
            portalDecodeFailedStreams.removeAll()
            portalConsecutiveDecodeErrors.removeAll()
            detachedPortalDecoders = Array(portalDecoders.values)
            portalDecoders.removeAll()
        }
        portalLock.unlock()
        sessionGeneration &+= 1
        let postStopGeneration = sessionGeneration
        // Serialise renderer generation bump with `sessionGeneration` under `condition.lock()`
        // so an asynchronous stop can never invalidate a newer session's renderer generation.
        renderer?.clearRetainedFrame()
        condition.unlock()

        audioSessionLock.lock()
        micSessionEnabled = false
        audioSessionLock.unlock()

        if let oldHandle {
            plugged_in_ios_set_frame_with_gen_callback(oldHandle, nil, nil)
            plugged_in_ios_set_static_tile_callback(oldHandle, nil, nil)
            plugged_in_ios_stop_viewer(oldHandle)
        }
        for decoder in detachedPortalDecoders {
            decoder.invalidate()
        }
        oldCbContext?.release()
        let notice = deactivateAudioSessionIfNeeded(forGeneration: expectedGeneration != nil ? stoppedGeneration : nil)
        return (true, postStopGeneration, notice)
    }

    func activateAudioSessionIfNeeded(
        forGeneration generation: UInt64,
        voiceChat: Bool = false
    ) -> Result<Bool, Error> {
        #if os(iOS)
        audioSessionLock.lock()
        defer { audioSessionLock.unlock() }
        let targetMode: AudioSessionMode = voiceChat ? .voiceChat : .playback
        if audioSessionGeneration == generation
            && audioSessionMode == targetMode
            && !audioSessionNeedsReconcile {
            return .success(false)
        }
        let session = AVAudioSession.sharedInstance()
        do {
            if voiceChat {
                try session.setCategory(
                    .playAndRecord,
                    mode: .voiceChat,
                    options: [.defaultToSpeaker, Self.bluetoothHfpOption]
                )
            } else {
                try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            }
            try session.setActive(true)
            audioSessionGeneration = generation
            audioSessionMode = targetMode
            audioSessionNeedsReconcile = false
            return .success(true)
        } catch {
            audioSessionNeedsReconcile = true
            return .failure(error)
        }
        #else
        return .success(false)
        #endif
    }

    @discardableResult
    func reconcileAudioSession(
        forGeneration generation: UInt64?,
        soundNeedsPlayback: Bool
    ) -> String? {
        #if os(iOS)
        audioSessionLock.lock()
        defer { audioSessionLock.unlock() }
        let session = AVAudioSession.sharedInstance()
        let wantVoiceChat = micSessionEnabled && generation != nil
        let wantPlayback = !wantVoiceChat && soundNeedsPlayback && generation != nil

        if wantVoiceChat, let generation {
            if audioSessionGeneration == generation
                && audioSessionMode == .voiceChat
                && !audioSessionNeedsReconcile {
                return nil
            }
            do {
                try session.setCategory(
                    .playAndRecord,
                    mode: .voiceChat,
                    options: [.defaultToSpeaker, Self.bluetoothHfpOption]
                )
                try session.setActive(true)
                audioSessionGeneration = generation
                audioSessionMode = .voiceChat
                audioSessionNeedsReconcile = false
                return nil
            } catch {
                audioSessionNeedsReconcile = true
                let message = "voice chat audio session failed: \(error.localizedDescription)"
                NSLog("[PluggedInAppleSurface] %@", message)
                return message
            }
        }

        if wantPlayback, let generation {
            if audioSessionGeneration == generation
                && audioSessionMode == .playback
                && !audioSessionNeedsReconcile {
                return nil
            }
            do {
                try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
                try session.setActive(true)
                audioSessionGeneration = generation
                audioSessionMode = .playback
                audioSessionNeedsReconcile = false
                return nil
            } catch {
                audioSessionNeedsReconcile = true
                let message = "audio session switch failed: \(error.localizedDescription)"
                NSLog("[PluggedInAppleSurface] %@", message)
                return message
            }
        }

        guard audioSessionGeneration != nil
            || audioSessionMode != .inactive
            || audioSessionNeedsReconcile else {
            return nil
        }
        do {
            try session.setActive(false, options: .notifyOthersOnDeactivation)
            audioSessionGeneration = nil
            audioSessionMode = .inactive
            audioSessionNeedsReconcile = false
            return nil
        } catch {
            audioSessionNeedsReconcile = true
            let message = "audio session deactivation failed: \(error.localizedDescription)"
            NSLog("[PluggedInAppleSurface] %@", message)
            return message
        }
        #else
        return nil
        #endif
    }

    func setMicSessionEnabled(_ enabled: Bool) {
        audioSessionLock.lock()
        micSessionEnabled = enabled
        audioSessionLock.unlock()
    }

    func isMicSessionEnabled() -> Bool {
        audioSessionLock.lock()
        let enabled = micSessionEnabled
        audioSessionLock.unlock()
        return enabled
    }

    @discardableResult
    func deactivateAudioSessionIfNeeded(forGeneration expectedGeneration: UInt64? = nil) -> String? {
        #if os(iOS)
        audioSessionLock.lock()
        defer { audioSessionLock.unlock() }
        guard let activeGen = audioSessionGeneration else { return nil }
        if let expectedGeneration, activeGen != expectedGeneration {
            return nil
        }
        do {
            try AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
            audioSessionGeneration = nil
            audioSessionMode = .inactive
            audioSessionNeedsReconcile = false
            return nil
        } catch {
            audioSessionNeedsReconcile = true
            let message = "audio session deactivation failed: \(error.localizedDescription)"
            NSLog("[PluggedInAppleSurface] %@", message)
            return message
        }
        #else
        return nil
        #endif
    }

    func handleDecodedFrame(
        frameId: UInt32,
        width: Int,
        height: Int,
        iosurface: IOSurfaceRef,
        generation: UInt64,
        rendererGeneration: UInt64,
        streamGen: UInt32 = 0
    ) {
        guard acceptsCallback(forGeneration: generation) else { return }
        renderer?.enqueueFrame(
            frameId: frameId,
            width: width,
            height: height,
            iosurface: iosurface,
            sessionGeneration: generation,
            expectedRendererGeneration: rendererGeneration,
            streamGen: streamGen
        )
    }

    func handleCursorUpdate(_ snapshot: PluggedInCursorSnapshot, generation: UInt64) {
        guard acceptsCallback(forGeneration: generation) else { return }
        onCursorUpdate?(snapshot, generation)
    }

    func handleDisplayGeometryUpdate(_ event: PluggedInDisplayGeometryEvent, generation: UInt64) {
        guard acceptsCallback(forGeneration: generation) else { return }
        onDisplayGeometryUpdate?(event, generation)
    }

    @discardableResult
    func handlePortalRectUpdate(
        _ rect: PluggedInPortalRect,
        rectGeneration: UInt32,
        sessionGeneration: UInt64,
        rendererGeneration: UInt64 = 0
    ) -> Bool {
        guard let renderer, rect.isValid, acceptsCallback(forGeneration: sessionGeneration) else {
            return false
        }
        var decoderToInvalidate: PluggedInPortalDecoder?
        var displacedDecoderToInvalidate: PluggedInPortalDecoder?
        var displacedStreamToReset: UInt8?
        var shouldResetOwnPending = false
        var shouldSetRect: PluggedInPortalRect??
        var prevGen: UInt32?
        var prevActive: PluggedInPortalRect?
        var appliedActive: PluggedInPortalRect?
        portalLock.lock()
        guard activePortalSessionGeneration == sessionGeneration else {
            portalLock.unlock()
            return false
        }
        if let prev = portalRectGenerations[rect.streamId], rectGeneration < prev {
            portalLock.unlock()
            return false
        }
        prevActive = activePortalRect
        if let prev = portalRectGenerations[rect.streamId], rectGeneration == prev {
            if !rect.visible {
                let isFailed = portalDecodeFailedStreams.contains(rect.streamId)
                decoderToInvalidate = portalDecoders.removeValue(forKey: rect.streamId)
                portalDecodedStreams.remove(rect.streamId)
                portalActivationTokens.removeValue(forKey: rect.streamId)
                // Keep `portalDecodeFailedStreams` latched for the full session lifetime so local
                // hide or host `PRSP(true)` hide never resets `FAILED_REVOKE` back to pending (R46 M6).
                portalConsecutiveDecodeErrors.removeValue(forKey: rect.streamId)
                if activePortalRect?.streamId == rect.streamId {
                    activePortalRect = nil
                    shouldSetRect = .some(nil)
                }
                portalLock.unlock()
                decoderToInvalidate?.invalidate()
                if let nextRect = shouldSetRect {
                    let expectedGen: UInt64? = rendererGeneration > 0 ? rendererGeneration : nil
                    if !renderer.setPortalRect(nextRect, expectedRendererGeneration: expectedGen) {
                        portalLock.lock()
                        if activePortalSessionGeneration == sessionGeneration
                            && portalRectGenerations[rect.streamId] == rectGeneration
                            && activePortalRect == nil
                        {
                            activePortalRect = prevActive
                        }
                        portalLock.unlock()
                        return false
                    }
                }
                if !isFailed {
                    portalLock.lock()
                    let canResetToPending = activePortalSessionGeneration == sessionGeneration
                        && !portalDecodeFailedStreams.contains(rect.streamId)
                        && activePortalRect?.streamId != rect.streamId
                    portalLock.unlock()
                    if canResetToPending {
                        notifyPortalDecodeState(
                            streamId: rect.streamId,
                            state: 0,
                            expectedGeneration: sessionGeneration
                        )
                    }
                }
                return true
            }
            let accepted = !portalDecodeFailedStreams.contains(rect.streamId)
                && activePortalRect?.streamId == rect.streamId
                && activePortalRect == rect
            portalLock.unlock()
            return accepted
        }
        if rect.visible && portalDecodeFailedStreams.contains(rect.streamId) {
            // Stream hit persistent decode failure (e.g., unsupported chroma profile): refuse
            // visible layout so host never activates blind portal input routing (R42 #5, R43 H2).
            portalLock.unlock()
            return false
        }
        prevGen = portalRectGenerations[rect.streamId]
        portalRectGenerations[rect.streamId] = rectGeneration
        var isFailed = false
        if rect.visible {
            let switchingActiveStream = prevActive?.streamId != rect.streamId
            if switchingActiveStream {
                // R48 H4: Replacing one visible portal stream with another discards the previous
                // stream's Metal surface and requires a fresh decode before either the displaced
                // stream or the newly activated stream can become input-ready again.
                if let displaced = prevActive, displaced.streamId != rect.streamId {
                    portalDecodedStreams.remove(displaced.streamId)
                    portalActivationTokens.removeValue(forKey: displaced.streamId)
                    portalConsecutiveDecodeErrors.removeValue(forKey: displaced.streamId)
                    displacedDecoderToInvalidate = portalDecoders.removeValue(forKey: displaced.streamId)
                    if !portalDecodeFailedStreams.contains(displaced.streamId) {
                        displacedStreamToReset = displaced.streamId
                    }
                }
                portalDecodedStreams.remove(rect.streamId)
                decoderToInvalidate = portalDecoders.removeValue(forKey: rect.streamId)
                nextPortalActivationToken &+= 1
                portalActivationTokens[rect.streamId] = nextPortalActivationToken
                shouldResetOwnPending = true
            }
            activePortalRect = rect
            appliedActive = rect
            shouldSetRect = .some(rect)
        } else {
            isFailed = portalDecodeFailedStreams.contains(rect.streamId)
            decoderToInvalidate = portalDecoders.removeValue(forKey: rect.streamId)
            portalDecodedStreams.remove(rect.streamId)
            portalActivationTokens.removeValue(forKey: rect.streamId)
            // Keep `portalDecodeFailedStreams` latched for the full session lifetime so local hide
            // or host `PRSP(true)` hide never resets `FAILED_REVOKE` back to pending (R46 M6).
            portalConsecutiveDecodeErrors.removeValue(forKey: rect.streamId)
            if activePortalRect?.streamId == rect.streamId {
                activePortalRect = nil
                appliedActive = nil
                shouldSetRect = .some(nil)
            }
        }
        portalLock.unlock()

        displacedDecoderToInvalidate?.invalidate()
        decoderToInvalidate?.invalidate()
        if let nextRect = shouldSetRect {
            let expectedGen: UInt64? = rendererGeneration > 0 ? rendererGeneration : nil
            if !renderer.setPortalRect(nextRect, expectedRendererGeneration: expectedGen) {
                portalLock.lock()
                if activePortalSessionGeneration == sessionGeneration
                    && portalRectGenerations[rect.streamId] == rectGeneration
                {
                    portalRectGenerations[rect.streamId] = prevGen
                    if activePortalRect == appliedActive {
                        activePortalRect = prevActive
                    }
                }
                portalLock.unlock()
                return false
            }
        }
        if let displaced = displacedStreamToReset {
            notifyPortalDecodeState(
                streamId: displaced,
                state: 0,
                expectedGeneration: sessionGeneration
            )
        }
        if shouldResetOwnPending {
            notifyPortalDecodeState(
                streamId: rect.streamId,
                state: 0,
                expectedGeneration: sessionGeneration
            )
        }
        if !rect.visible && !isFailed {
            portalLock.lock()
            let canResetToPending = activePortalSessionGeneration == sessionGeneration
                && !portalDecodeFailedStreams.contains(rect.streamId)
                && activePortalRect?.streamId != rect.streamId
            portalLock.unlock()
            if canResetToPending {
                notifyPortalDecodeState(
                    streamId: rect.streamId,
                    state: 0,
                    expectedGeneration: sessionGeneration
                )
            }
        }
        // Accept visible layout immediately so Rust enables `MAGIC_PVID` video reception and
        // `MAGIC_PKFR` recovery, while `portal_input_ready` defers `MAGIC_PRCA` until the first
        // frame decodes cleanly (R43 H1).
        return true
    }

    private func recordPortalDecodeSuccess(
        streamId: UInt8,
        sessionGeneration: UInt64,
        expectedActivationToken: UInt64
    ) {
        var shouldNotifyReady = false
        portalLock.lock()
        guard activePortalSessionGeneration == sessionGeneration,
              activePortalRect?.streamId == streamId,
              activePortalRect?.visible == true,
              portalActivationTokens[streamId] == expectedActivationToken,
              !portalDecodeFailedStreams.contains(streamId)
        else {
            portalLock.unlock()
            return
        }
        portalConsecutiveDecodeErrors[streamId] = 0
        shouldNotifyReady = portalDecodedStreams.insert(streamId).inserted
        portalLock.unlock()

        if shouldNotifyReady {
            notifyPortalDecodeState(
                streamId: streamId,
                state: 1,
                expectedGeneration: sessionGeneration
            )
        }
    }

    private func recordPortalDecodeFailure(
        streamId: UInt8,
        sessionGeneration: UInt64,
        rendererGeneration: UInt64
    ) {
        var decoderToInvalidate: PluggedInPortalDecoder?
        var shouldClearRenderer = false
        var shouldNotifyFailed = false
        var shouldRequestKeyframe = false
        portalLock.lock()
        guard activePortalSessionGeneration == sessionGeneration,
              activePortalRect?.streamId == streamId,
              activePortalRect?.visible == true
        else {
            portalLock.unlock()
            return
        }
        let failures = (portalConsecutiveDecodeErrors[streamId] ?? 0) + 1
        portalConsecutiveDecodeErrors[streamId] = failures
        if failures >= Self.maxConsecutivePortalDecodeErrors {
            portalDecodeFailedStreams.insert(streamId)
            portalDecodedStreams.remove(streamId)
            portalActivationTokens.removeValue(forKey: streamId)
            decoderToInvalidate = portalDecoders.removeValue(forKey: streamId)
            if activePortalRect?.streamId == streamId {
                activePortalRect = nil
                shouldClearRenderer = true
            }
            shouldNotifyFailed = true
        } else {
            shouldRequestKeyframe = true
        }
        portalLock.unlock()

        // Notify Rust FIRST so host input routing is revoked immediately before renderer cleanup
        // and asynchronous VideoToolbox teardown (R44 H1).
        if shouldNotifyFailed {
            notifyPortalDecodeState(
                streamId: streamId,
                state: 2,
                expectedGeneration: sessionGeneration
            )
        }
        if shouldClearRenderer, let renderer {
            let expectedGen: UInt64? = rendererGeneration > 0 ? rendererGeneration : nil
            _ = renderer.setPortalRect(nil, expectedRendererGeneration: expectedGen)
        }
        // Tear down VideoToolbox off-thread so calling this from `VTDecompressionSessionDecodeFrame`'s
        // async callback never deadlocks on `VTDecompressionSessionWaitForAsynchronousFrames` (R44 H1).
        decoderToInvalidate?.invalidateAsync()
        if shouldRequestKeyframe {
            requestPortalKeyframe(
                streamId: streamId,
                streamGen: 0,
                expectedGeneration: sessionGeneration
            )
        }
    }

    func handlePortalEncodedFrame(
        streamId: UInt8,
        frameId: UInt32,
        width _: Int,
        height _: Int,
        isKeyframe _: Bool,
        vps: Data?,
        sps: Data?,
        pps: Data?,
        hvccData: Data,
        sessionGeneration: UInt64,
        rendererGeneration: UInt64
    ) {
        guard streamId >= 1,
              streamId <= 15,
              acceptsCallback(forGeneration: sessionGeneration),
              let renderer
        else {
            return
        }

        portalLock.lock()
        guard activePortalSessionGeneration == sessionGeneration,
              activePortalRect?.streamId == streamId,
              activePortalRect?.visible == true,
              let activationToken = portalActivationTokens[streamId],
              !portalDecodeFailedStreams.contains(streamId)
        else {
            portalLock.unlock()
            return
        }
        var decoder = portalDecoders[streamId]
        portalLock.unlock()

        if decoder == nil {
            let created: PluggedInPortalDecoder
            do {
                created = try PluggedInPortalDecoder(
                    streamId: streamId,
                    renderer: renderer,
                    expectedRendererGeneration: rendererGeneration,
                    onDecodedFrame: { [weak self] decodedStreamId, _ in
                        self?.recordPortalDecodeSuccess(
                            streamId: decodedStreamId,
                            sessionGeneration: sessionGeneration,
                            expectedActivationToken: activationToken
                        )
                    }
                )
            } catch {
                recordPortalDecodeFailure(
                    streamId: streamId,
                    sessionGeneration: sessionGeneration,
                    rendererGeneration: rendererGeneration
                )
                return
            }
            created.onDecodeError = { [weak self] errStreamId, _errFrameId, _status in
                self?.recordPortalDecodeFailure(
                    streamId: errStreamId,
                    sessionGeneration: sessionGeneration,
                    rendererGeneration: rendererGeneration
                )
            }
            var discardCreated = false
            portalLock.lock()
            if activePortalSessionGeneration != sessionGeneration
                || activePortalRect?.streamId != streamId
                || activePortalRect?.visible != true
                || portalDecodeFailedStreams.contains(streamId)
            {
                discardCreated = true
            } else if let existing = portalDecoders[streamId] {
                decoder = existing
                discardCreated = true
            } else {
                portalDecoders[streamId] = created
                decoder = created
            }
            portalLock.unlock()
            if discardCreated {
                created.invalidate()
            }
        }

        guard let activeDecoder = decoder else { return }
        do {
            try activeDecoder.decodeAccessUnit(
                hvccData,
                frameId: frameId,
                vps: vps,
                sps: sps,
                pps: pps
            )
        } catch {
            recordPortalDecodeFailure(
                streamId: streamId,
                sessionGeneration: sessionGeneration,
                rendererGeneration: rendererGeneration
            )
        }
    }

    func handleStaticTile(
        frameId: UInt32,
        streamGen: UInt32,
        tileX: UInt16,
        tileY: UInt16,
        tileW: UInt16,
        tileH: UInt16,
        rgbaBytes: Data,
        sessionGeneration: UInt64,
        rendererGeneration: UInt64
    ) {
        guard acceptsCallback(forGeneration: sessionGeneration),
              let renderer
        else {
            return
        }
        _ = renderer.applyStaticTilePatch(
            PluggedInStaticTilePatch(
                frameId: frameId,
                streamGen: streamGen,
                x: Int(tileX),
                y: Int(tileY),
                width: Int(tileW),
                height: Int(tileH),
                rgbaBytes: rgbaBytes
            ),
            expectedRendererGeneration: rendererGeneration
        )
    }

    func requestPortalKeyframe(streamId: UInt8, streamGen: UInt32, expectedGeneration: UInt64) {
        withActiveHandle(expectedGeneration: expectedGeneration) { handle in
            _ = plugged_in_ios_request_portal_keyframe(handle, streamId, streamGen)
        }
    }

    func notifyPortalDecodeState(streamId: UInt8, state: UInt8, expectedGeneration: UInt64) {
        withActiveHandle(expectedGeneration: expectedGeneration) { handle in
            plugged_in_ios_notify_portal_decode_state(handle, streamId, state)
        }
    }

    func notifyFramePresented(
        frameId: UInt32,
        presentedTime: Double,
        expectedGeneration: UInt64
    ) {
        withActiveHandle(expectedGeneration: expectedGeneration) { handle in
            plugged_in_ios_frame_presented(handle, frameId, presentedTime)
        }
    }

    func notifyFrameOverwritten(frameId: UInt32, expectedGeneration: UInt64) {
        withActiveHandle(expectedGeneration: expectedGeneration) { handle in
            plugged_in_ios_frame_overwritten(handle, frameId)
        }
    }

    func setTouchMode(_ mode: PluggedInTouchMode) {
        condition.lock()
        currentTouchMode = mode
        condition.unlock()
        withActiveHandle { handle in
            plugged_in_ios_set_touch_mode(handle, mode.rawValue)
        }
    }

    func sendTouch(action: Int32, normX: Float, normY: Float) {
        withActiveHandle { handle in
            plugged_in_ios_send_touch(handle, action, normX, normY, 0)
        }
    }

    func sendPointerMove(normX: Float, normY: Float) {
        withActiveHandle { handle in
            plugged_in_ios_send_pointer_move(handle, normX, normY, 0)
        }
    }

    func sendMouseButton(button: UInt16, pressed: Bool) {
        withActiveHandle { handle in
            plugged_in_ios_send_mouse_button(handle, button, pressed ? 1 : 0, 0)
        }
    }

    func sendScroll(dxPx: Float, dyPx: Float, phase: Int32) {
        withActiveHandle { handle in
            plugged_in_ios_send_scroll(handle, dxPx, dyPx, phase, 0)
        }
    }

    func sendKey(hidUsage: UInt16, pressed: Bool) {
        withActiveHandle { handle in
            plugged_in_ios_send_key(handle, hidUsage, pressed ? 1 : 0, 0)
        }
    }

    func supportsTextCommit() -> Bool {
        withActiveHandle({ handle in
            plugged_in_ios_supports_text_commit(handle) != 0
        }, fallback: { false })
    }

    func sendTextCommit(_ text: String) -> Bool {
        withActiveHandle({ handle in
            let bytes = Array(text.utf8)
            return bytes.withUnsafeBufferPointer { buf in
                plugged_in_ios_send_text_commit(handle, buf.baseAddress, UInt(buf.count)) != 0
            }
        }, fallback: { false })
    }

    func cancelPendingTextCommits() {
        withActiveHandle { handle in
            plugged_in_ios_cancel_text_commits(handle)
        }
    }

    func forceKeyframe() {
        withActiveHandle { handle in
            plugged_in_ios_force_keyframe(handle)
        }
    }

    func releaseAllInputs() {
        withActiveHandle { handle in
            plugged_in_ios_release_all_keys(handle)
        }
    }

    func dumpFlightRecorder(to path: String, reason: String) {
        withActiveHandle { handle in
            path.withCString { pathCStr in
                reason.withCString { reasonCStr in
                    plugged_in_ios_dump_flight_recorder(handle, pathCStr, reasonCStr)
                }
            }
        }
    }

    func currentStatsJson() -> String {
        withActiveHandle({ handle in
            guard let rawJson = plugged_in_ios_get_stats_json(handle) else {
                return "{\"status\":\"stopped\"}"
            }
            defer { plugged_in_ios_free_string(rawJson) }
            return String(cString: rawJson)
        }, fallback: { "{\"status\":\"stopped\"}" })
    }

    func currentWanHudJson() -> String {
        withActiveHandle({ handle in
            guard let rawJson = plugged_in_ios_get_wan_hud_json(handle) else { return "{}" }
            defer { plugged_in_ios_free_string(rawJson) }
            return String(cString: rawJson)
        }, fallback: { "{}" })
    }

    func notifyNetworkChange(kind: Int32, interfaceName: String?) {
        withActiveHandle { handle in
            if let interfaceName {
                interfaceName.withCString { plugged_in_ios_notify_network_change(handle, kind, $0) }
            } else {
                plugged_in_ios_notify_network_change(handle, kind, nil)
            }
        }
    }

    func carrierTierCode() -> UInt8 {
        withActiveHandle({ handle in
            plugged_in_ios_get_carrier_tier(handle)
        }, fallback: { 6 })
    }

    func startStress(_ preset: PluggedInStressPreset) -> Bool {
        withActiveHandle({ handle in
            preset.rawValue.withCString { plugged_in_ios_stress_start(handle, $0) } != 0
        }, fallback: { false })
    }

    func stopStress() {
        withActiveHandle { handle in
            plugged_in_ios_stress_stop(handle)
        }
    }

    func exportFlightRecorderBundleJson() -> String {
        withActiveHandle({ handle in
            guard let rawJson = plugged_in_ios_export_flight_recorder_bundle_json(handle) else {
                return "{}"
            }
            defer { plugged_in_ios_free_string(rawJson) }
            return String(cString: rawJson)
        }, fallback: { "{}" })
    }

    func soundStateCode() -> Int32 {
        withActiveHandle({ handle in
            plugged_in_ios_get_sound_state(handle)
        }, fallback: { PluggedInSoundState.unavailable.rawValue })
    }

    func setAudioMuted(_ muted: Bool) -> Bool {
        withActiveHandle({ handle in
            plugged_in_ios_set_audio_muted(handle, muted ? 1 : 0) != 0
        }, fallback: { false })
    }

    func cancelSoundRequest() -> Bool {
        withActiveHandle({ handle in
            plugged_in_ios_cancel_sound_request(handle) != 0
        }, fallback: { false })
    }

    func qualityPresetCode() -> Int32 {
        withActiveHandle({ handle in
            plugged_in_ios_get_quality_preset(handle)
        }, fallback: { PluggedInQualityPreset.auto.rawValue })
    }

    func setQualityPreset(_ preset: PluggedInQualityPreset) -> Bool {
        withActiveHandle({ handle in
            plugged_in_ios_set_quality_preset(handle, preset.rawValue) != 0
        }, fallback: { false })
    }

    func micStateCode() -> Int32 {
        withActiveHandle({ handle in
            plugged_in_ios_get_mic_state(handle)
        }, fallback: { PluggedInMicState.unavailable.rawValue })
    }

    func setMicEnabled(_ enabled: Bool) -> Bool {
        withActiveHandle({ handle in
            plugged_in_ios_set_mic_enabled(handle, enabled ? 1 : 0) != 0
        }, fallback: { false })
    }

    func cameraStateCode() -> Int32 {
        withActiveHandle({ handle in
            plugged_in_ios_get_camera_state(handle)
        }, fallback: { PluggedInCameraState.unavailable.rawValue })
    }

    func cameraCaptureWanted() -> Bool {
        withActiveHandle({ handle in
            plugged_in_ios_camera_capture_wanted(handle) != 0
        }, fallback: { false })
    }

    func cameraFacingCode() -> Int32 {
        withActiveHandle({ handle in
            plugged_in_ios_get_camera_facing(handle)
        }, fallback: { PluggedInCameraFacing.front.rawValue })
    }

    func setCameraEnabled(_ enabled: Bool) -> Bool {
        withActiveHandle({ handle in
            plugged_in_ios_set_camera_enabled(handle, enabled ? 1 : 0) != 0
        }, fallback: { false })
    }

    func flipCamera() -> Bool {
        withActiveHandle({ handle in
            plugged_in_ios_flip_camera(handle) != 0
        }, fallback: { false })
    }

    func pushCameraNv12(
        y: UnsafePointer<UInt8>,
        yLen: Int,
        uv: UnsafePointer<UInt8>,
        uvLen: Int,
        width: Int32,
        height: Int32,
        yStride: Int32,
        uvStride: Int32,
        facing: PluggedInCameraFacing,
        rotationDeg: Int32,
        captureTsUs: UInt64
    ) -> Bool {
        withActiveHandle({ handle in
            plugged_in_ios_push_camera_nv12(
                handle,
                y,
                UInt(max(0, yLen)),
                uv,
                UInt(max(0, uvLen)),
                width,
                height,
                yStride,
                uvStride,
                facing.rawValue,
                rotationDeg,
                captureTsUs
            ) != 0
        }, fallback: { false })
    }
}

/// High-level `@MainActor` viewer session controller for embedding a zero-copy VideoToolbox +
/// Metal Plugged-In remote display inside any iOS/iPadOS SwiftUI or UIKit app.
@MainActor
public final class PluggedInViewerSession: ObservableObject {
    @Published public private(set) var stats = PluggedInViewerStats()
    @Published public private(set) var soundState: PluggedInSoundState = .unavailable
    @Published public private(set) var qualityPreset: PluggedInQualityPreset = .auto
    @Published public private(set) var micState: PluggedInMicState = .unavailable
    @Published public private(set) var cameraState: PluggedInCameraState = .unavailable
    @Published public private(set) var cameraFacing: PluggedInCameraFacing = .front
    /// Latest separated 120 Hz `PICR` cursor snapshot. Intentionally non-`@Published` so high-rate
    /// cursor moves update `PluggedInMetalVideoView` directly without invalidating SwiftUI bodies.
    public private(set) var cursorSnapshot = PluggedInCursorSnapshot.hidden
    @Published public private(set) var isRunning = false
    /// 3-tier WAN HUD state (carrier tier, `Relayed · Low-Bandwidth` pill, stress counters).
    @Published public private(set) var wanHud = PluggedInWanHud()
    /// Rolling 10 Hz waterfall history (last ~10 s) for HUD overlays.
    @Published public private(set) var waterfallHistory: [PluggedInWaterfallSample] = []
    /// Current local viewport zoom factor (`1.0` = aspect-fit). Intentionally non-`@Published`
    /// so pinch deltas do not invalidate SwiftUI bodies every frame.
    public private(set) var viewportZoom: Float = 1.0
    /// Formatted viewport zoom label (`"Fit"` or `"%.1f×"`), published only when the text changes.
    @Published public private(set) var viewportZoomLabel: String = "Fit"
    /// Whether the viewport is zoomed past aspect-fit (`viewportZoom > 1.001`).
    @Published public private(set) var isZoomed = false
    /// Whether the user is actively pinching (drives transient zoom badge).
    @Published public private(set) var isPinching = false
    /// Invoked on the main actor whenever a remote pointer click/button press is emitted
    /// (mouse/Pencil/touch click, never local pinch or pan) so software keyboards can cancel
    /// pending bulk pastes cleanly.
    public var onRemotePointerAction: (() -> Void)?
    /// Controls telemetry polling cadence: when `false`, full stats and WAN HUD JSON are polled
    /// at 1 Hz (keeping the collapsed carrier tier and `Relayed · Low-Bandwidth` pill live) while
    /// lightweight media-state C getters reconcile at 10 Hz. When `true`, both stats and WAN HUD
    /// JSON are polled at 10 Hz and waterfall history is recorded.
    public var hudExpanded: Bool = false {
        didSet {
            if hudExpanded && !oldValue && isRunning {
                refreshStats(fetchFullStats: true, fetchWanHud: true)
            }
        }
    }
    @Published public var touchMode: PluggedInTouchMode = .direct {
        didSet {
            core.setTouchMode(touchMode)
            applyViewportMode(touchMode)
        }
    }

    private let core = PluggedInSessionCore()
    private let decoder = JSONDecoder()
    private weak var metalView: PluggedInMetalVideoView?
    private var pollTimer: Timer?
    private var pollTickCount: UInt64 = 0
    private var viewportHandle: UnsafeMutableRawPointer?
    private var lastViewSize: CGSize = .zero
    private var lastDisplayScale: CGFloat = 0
    private var viewportInsets = UIEdgeInsets.zero

    private struct UnpinnedConfig {
        let dialHost: String?
        let listenPort: UInt16
        let tracePath: String?
        let flightPath: String?
    }
    private var lastUnpinnedConfig: UnpinnedConfig?
    private var shouldAutoResumeUnpinned = false
    private var defaultFlightPath: String?
    private var audioSessionNotice: String?

    public init() {
        self.viewportHandle = plugged_in_ios_viewport_create(PluggedInTouchMode.direct.rawValue)
        core.renderer?.onVideoSizeChangedWithSession = { [weak self] sessionGen, width, height in
            DispatchQueue.main.async { [weak self] in
                guard let self, let sessionGen else { return }
                guard self.core.activeSessionGeneration() == sessionGen else { return }
                self.handleVideoSizeChanged(width: width, height: height)
            }
        }
        core.onCursorUpdate = { [weak self] snapshot, generation in
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                guard self.core.activeSessionGeneration() == generation else { return }
                self.applyCursorUpdate(snapshot)
            }
        }
        core.onDisplayGeometryUpdate = { [weak self] event, generation in
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                guard self.core.activeSessionGeneration() == generation else { return }
                self.applyDisplayGeometry(event)
            }
        }
    }

    private func resetDisplaySession() {
        if let vp = viewportHandle {
            plugged_in_ios_viewport_reset_display_session(vp)
        }
    }

    private func applyDisplayGeometry(_ event: PluggedInDisplayGeometryEvent) {
        guard let vp = viewportHandle else { return }
        var state = PluggedInViewportState()
        plugged_in_ios_viewport_set_display_geometry(
            vp,
            event.displayId,
            event.displayGeneration,
            event.logicalW,
            event.logicalH,
            event.scaleMilli,
            event.encodedW,
            event.encodedH,
            &state
        )
        publishViewportState(state)
    }

    private func applyCursorUpdate(_ snapshot: PluggedInCursorSnapshot) {
        cursorSnapshot = snapshot
        if snapshot.visible, let vp = viewportHandle {
            var state = PluggedInViewportState()
            plugged_in_ios_viewport_sync_cursor(vp, snapshot.normX, snapshot.normY, &state)
            publishViewportState(state, cursor: snapshot)
        } else {
            metalView?.updateCursor(snapshot)
        }
    }

    deinit {
        if let vp = viewportHandle {
            plugged_in_ios_viewport_reset_display_session(vp)
            plugged_in_ios_viewport_destroy(vp)
        }
        _ = core.stopViewer()
        core.cancelPreparedPinnedViewer()
    }

    /// Attach a `PluggedInMetalVideoView` to receive zero-copy `IOSurface` frames, separated `PICR`
    /// cursor updates, and forward unified viewport zoom/pan + touch/Pencil/trackpad/keyboard input.
    public func attach(view: PluggedInMetalVideoView) {
        if self.metalView === view {
            return
        }
        self.metalView = view
        if let renderer = core.renderer {
            renderer.attach(layer: view.metalLayer)
            view.renderer = renderer
        }
        view.updateCursor(cursorSnapshot)
        let sessionCore = self.core
        view.onLayoutChanged = { [weak self] size, scale in
            self?.handleViewLayoutChanged(size: size, scale: scale)
        }
        view.onTouchFrame = { [weak self] points, tsUs in
            self?.handleTouchFrame(points: points, tsUs: tsUs)
        }
        view.onCoalescedTouchBatch = { [weak self] samples in
            self?.handleCoalescedTouchBatch(samples)
        }
        view.onViewportTick = { [weak self] tsUs in
            self?.handleViewportTick(tsUs: tsUs)
        }
        view.onPointerMove = { nx, ny in
            sessionCore.sendPointerMove(normX: nx, normY: ny)
        }
        view.onMouseButton = { [weak self] button, pressed in
            if pressed {
                self?.onRemotePointerAction?()
            }
            sessionCore.sendMouseButton(button: button, pressed: pressed)
        }
        view.onScroll = { dx, dy, phase in
            sessionCore.sendScroll(dxPx: dx, dyPx: dy, phase: phase)
        }
        view.onKey = { hidUsage, pressed in
            sessionCore.sendKey(hidUsage: hidUsage, pressed: pressed)
        }
        if view.bounds.width > 0, view.bounds.height > 0 {
            let scale = view.window?.screen.scale ?? view.contentScaleFactor
            handleViewLayoutChanged(size: view.bounds.size, scale: scale > 0 ? scale : 1.0)
        }
    }

    /// Report safe-area, toolbar, Code Keys, and keyboard insets in logical points so the viewport
    /// clamp always lets the user reach every edge of the remote desktop above overlay bars.
    public func setViewportInsets(top: CGFloat, bottom: CGFloat, left: CGFloat, right: CGFloat) {
        let next = UIEdgeInsets(top: max(0, top), left: max(0, left), bottom: max(0, bottom), right: max(0, right))
        guard next != viewportInsets else { return }
        viewportInsets = next
        pushLayoutToViewport()
    }

    /// Update Reduce Motion preference (disables snap and zoom-toggle animations).
    public func setReduceMotion(_ enabled: Bool) {
        guard let vp = viewportHandle else { return }
        var state = PluggedInViewportState()
        plugged_in_ios_viewport_set_reduce_motion(vp, enabled ? 1 : 0, &state)
        publishViewportState(state)
    }

    /// Toggle cleanly between aspect-fit (`1.0x`) and the user's last zoom level (default `2.0x`).
    public func toggleZoom() {
        guard let vp = viewportHandle else { return }
        var state = PluggedInViewportState()
        plugged_in_ios_viewport_toggle_zoom(vp, Self.viewportNowUs(), &state)
        publishViewportState(state)
    }

    /// Reset zoom cleanly to aspect-fit (`1.0x`).
    public func resetZoom() {
        guard let vp = viewportHandle else { return }
        var state = PluggedInViewportState()
        plugged_in_ios_viewport_reset_fit(vp, Self.viewportNowUs(), &state)
        publishViewportState(state)
    }

    /// Programmatic multiplicative zoom (for example VoiceOver accessibility actions).
    public func zoomBy(_ factor: Float) {
        guard let vp = viewportHandle else { return }
        var state = PluggedInViewportState()
        plugged_in_ios_viewport_zoom_by(vp, factor, Self.viewportNowUs(), &state)
        publishViewportState(state)
    }

    /// Programmatic pan in logical points (for accessibility actions).
    public func panBy(dx: CGFloat, dy: CGFloat) {
        guard let vp = viewportHandle else { return }
        var state = PluggedInViewportState()
        plugged_in_ios_viewport_pan_by(vp, Float(dx), Float(dy), &state)
        publishViewportState(state)
    }

    /// Cancel any active multi-touch gesture and release held buttons/scroll cleanly.
    public func cancelViewportGesture() {
        guard let vp = viewportHandle else { return }
        let tsUs = Self.viewportNowUs()
        var state = PluggedInViewportState()
        core.withOptionalActiveHandle { sessionHandle in
            plugged_in_ios_viewport_cancel(vp, sessionHandle, tsUs, &state)
        }
        publishViewportState(state)
    }

    /// Monotonic viewport timestamp in `CACurrentMediaTime()` microseconds (matching
    /// `UITouch.timestamp` and `CADisplayLink.timestamp`).
    private static func viewportNowUs() -> UInt64 {
        let now = CACurrentMediaTime()
        guard now.isFinite, now > 0 else { return 0 }
        return UInt64(now * 1_000_000.0)
    }

    private func applyViewportMode(_ mode: PluggedInTouchMode) {
        guard let vp = viewportHandle else { return }
        let tsUs = Self.viewportNowUs()
        var state = PluggedInViewportState()
        core.withOptionalActiveHandle { sessionHandle in
            plugged_in_ios_viewport_set_mode(vp, sessionHandle, mode.rawValue, tsUs, &state)
        }
        publishViewportState(state)
    }

    private func handleViewLayoutChanged(size: CGSize, scale: CGFloat) {
        let scaleChanged = scale > 0 && scale != lastDisplayScale
        let sizeChanged = size != lastViewSize
        lastViewSize = size
        if scale > 0 {
            lastDisplayScale = scale
        }
        guard sizeChanged || scaleChanged else { return }
        if scaleChanged {
            core.renderer?.setViewportContentsScale(scale)
        }
        pushLayoutToViewport()
    }

    private func pushLayoutToViewport() {
        guard let vp = viewportHandle, lastViewSize.width > 0, lastViewSize.height > 0 else { return }
        var state = PluggedInViewportState()
        plugged_in_ios_viewport_set_layout(
            vp,
            Float(lastViewSize.width),
            Float(lastViewSize.height),
            Float(viewportInsets.top),
            Float(viewportInsets.bottom),
            Float(viewportInsets.left),
            Float(viewportInsets.right),
            &state
        )
        publishViewportState(state)
    }

    private func handleVideoSizeChanged(width: Int, height: Int) {
        guard let vp = viewportHandle, width > 0, height > 0 else { return }
        var state = PluggedInViewportState()
        plugged_in_ios_viewport_set_video_size(vp, UInt32(width), UInt32(height), &state)
        publishViewportState(state)
    }

    private func handleTouchFrame(points: [PluggedInTouchFramePoint], tsUs: UInt64) {
        guard let vp = viewportHandle else { return }
        var state = PluggedInViewportState()
        let effectiveTs = tsUs > 0 ? tsUs : Self.viewportNowUs()
        points.withUnsafeBufferPointer { buf in
            core.withOptionalActiveHandle { sessionHandle in
                plugged_in_ios_viewport_touch_frame(
                    vp,
                    sessionHandle,
                    buf.baseAddress,
                    UInt32(buf.count),
                    effectiveTs,
                    &state
                )
            }
        }
        publishViewportState(state)
    }

    private func handleCoalescedTouchBatch(
        _ samples: [(point: PluggedInTouchFramePoint, tsUs: UInt64)]
    ) {
        guard let vp = viewportHandle, !samples.isEmpty else { return }
        let oneShotMask = UInt32(PLUGGED_IN_VIEWPORT_FLAG_HAPTIC)
            | UInt32(PLUGGED_IN_VIEWPORT_FLAG_TRANSFORM_CHANGED)
            | UInt32(PLUGGED_IN_VIEWPORT_FLAG_REMOTE_POINTER_CLICK)
        var preservedOneShotFlags: UInt32 = 0
        var finalState = PluggedInViewportState()
        let fallbackTs = Self.viewportNowUs()

        core.withOptionalActiveHandle { sessionHandle in
            for sample in samples {
                var point = sample.point
                var sampleState = PluggedInViewportState()
                let effectiveTs = sample.tsUs > 0 ? sample.tsUs : fallbackTs
                withUnsafePointer(to: &point) { ptr in
                    plugged_in_ios_viewport_touch_frame(
                        vp,
                        sessionHandle,
                        ptr,
                        1,
                        effectiveTs,
                        &sampleState
                    )
                }
                preservedOneShotFlags |= sampleState.flags & oneShotMask
                finalState = sampleState
            }
        }
        finalState.flags |= preservedOneShotFlags
        publishViewportState(finalState)
    }

    private func handleViewportTick(tsUs: UInt64) {
        guard let vp = viewportHandle else { return }
        var state = PluggedInViewportState()
        let effectiveTs = tsUs > 0 ? tsUs : Self.viewportNowUs()
        core.withOptionalActiveHandle { sessionHandle in
            plugged_in_ios_viewport_tick(vp, sessionHandle, effectiveTs, &state)
        }
        publishViewportState(state)
    }

    private static func formatViewportZoomLabel(zoom: Float, isZoomed: Bool) -> String {
        if !isZoomed || zoom < 1.05 {
            return "Fit"
        }
        return String(format: "%.1f×", zoom)
    }

    private func publishViewportState(
        _ state: PluggedInViewportState,
        cursor: PluggedInCursorSnapshot? = nil
    ) {
        metalView?.applyViewportState(state, cursor: cursor)
        let nextZoom = max(1.0, state.zoom)
        if abs(viewportZoom - nextZoom) > 0.005 {
            viewportZoom = nextZoom
        }
        let nextZoomed = (state.flags & UInt32(PLUGGED_IN_VIEWPORT_FLAG_ZOOMED)) != 0
        if isZoomed != nextZoomed {
            isZoomed = nextZoomed
        }
        let nextZoomLabel = Self.formatViewportZoomLabel(zoom: nextZoom, isZoomed: nextZoomed)
        if viewportZoomLabel != nextZoomLabel {
            viewportZoomLabel = nextZoomLabel
        }
        let nextPinching = (state.flags & UInt32(PLUGGED_IN_VIEWPORT_FLAG_PINCH_ACTIVE)) != 0
        if isPinching != nextPinching {
            isPinching = nextPinching
        }
        if (state.flags & UInt32(PLUGGED_IN_VIEWPORT_FLAG_REMOTE_POINTER_CLICK)) != 0 {
            onRemotePointerAction?()
        }
    }

    /// Bind dual-channel (`VO` + `VI`) Seat v2 mutually-pinned viewer endpoints and return the
    /// `PINNED_READY` advertisement to exchange with the control plane / host.
    public func preparePinnedViewer(
        direction: PluggedInDialDirection = .viewerDialsHost
    ) -> PinnedReadyAdvertisement? {
        core.preparePinnedViewer(direction: direction)
    }

    /// Cancel a previously prepared pinned viewer without starting a session.
    /// When `preparationId` is supplied, only cancels if it matches the currently prepared attempt.
    public func cancelPreparedPinnedViewer(preparationId: UInt64? = nil) {
        core.cancelPreparedPinnedViewer(preparationId: preparationId)
    }

    /// Consume the prepared pinned viewer and launch a Seat v2 mutually-pinned session using
    /// `grantJson` (`ViewerSessionGrant`).
    /// When `preparationId` is supplied and does not match the currently prepared attempt, returns
    /// `false` without touching the newer prepared handle.
    @discardableResult
    public func startPinnedViewer(
        grantJson: String,
        tracePath: String? = nil,
        flightPath: String? = nil,
        preparationId: UInt64? = nil
    ) -> Bool {
        let (started, deactivationNotice) = core.startPinnedViewer(
            grantJson: grantJson,
            tracePath: tracePath,
            flightPath: flightPath,
            preparationId: preparationId
        )
        if !started && preparationId != nil && isRunning {
            return false
        }
        resetDisplaySession()
        shouldAutoResumeUnpinned = false
        lastUnpinnedConfig = nil
        defaultFlightPath = flightPath
        audioSessionNotice = deactivationNotice
        isRunning = started
        if started {
            if let deactivationNotice {
                stats.notice = deactivationNotice
            }
            startPolling()
        } else {
            stopPolling()
            stats.status = "error"
            stats.notice = deactivationNotice ?? "failed to start pinned viewer"
        }
        return started
    }

    /// Start a legacy unpinned viewer session (for LAN probes and diagnostics).
    @discardableResult
    public func startUnpinnedViewer(
        dialHost: String? = nil,
        listenPort: UInt16 = 24940,
        tracePath: String? = nil,
        flightPath: String? = nil
    ) -> Bool {
        lastUnpinnedConfig = UnpinnedConfig(
            dialHost: dialHost,
            listenPort: listenPort,
            tracePath: tracePath,
            flightPath: flightPath
        )
        defaultFlightPath = flightPath
        let (started, deactivationNotice) = core.startUnpinnedViewer(
            dialHost: dialHost,
            listenPort: listenPort,
            tracePath: tracePath
        )
        resetDisplaySession()
        audioSessionNotice = deactivationNotice
        shouldAutoResumeUnpinned = started
        isRunning = started
        if started {
            if let deactivationNotice {
                stats.notice = deactivationNotice
            }
            startPolling()
        } else {
            stopPolling()
            stats.status = "error"
            if let deactivationNotice {
                stats.notice = deactivationNotice
            }
        }
        return started
    }

    /// Synchronously stop the active viewer session and flush traces/telemetry to disk.
    public func stop(preserveAutoResume: Bool = false) {
        cancelViewportGesture()
        core.renderer?.clearRetainedFrame()
        if !preserveAutoResume {
            shouldAutoResumeUnpinned = false
        }
        stopPolling()
        let (_, _, deactivationNotice) = core.stopViewer()
        resetDisplaySession()
        core.renderer?.clearRetainedFrame()
        audioSessionNotice = deactivationNotice
        isRunning = false
        stats.status = "stopped"
        if let deactivationNotice {
            stats.notice = deactivationNotice
        }
        soundState = .unavailable
        qualityPreset = .auto
        micState = .unavailable
        cameraState = .unavailable
        cameraFacing = .front
        cursorSnapshot = .hidden
        metalView?.updateCursor(.hidden)
    }

    /// Asynchronously stop the active viewer session on a background queue so joining the Rust
    /// session thread and flushing traces never blocks the UI thread.
    public func stopAsync(preserveAutoResume: Bool = false) async {
        cancelViewportGesture()
        core.renderer?.clearRetainedFrame()
        if !preserveAutoResume {
            shouldAutoResumeUnpinned = false
        }
        stopPolling()
        let targetGeneration = core.currentGeneration()
        let sessionCore = self.core
        let (stopped, postStopGeneration, deactivationNotice) = await withCheckedContinuation { (continuation: CheckedContinuation<(Bool, UInt64, String?), Never>) in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: sessionCore.stopViewer(expectedGeneration: targetGeneration))
            }
        }
        guard stopped, core.currentGeneration() == postStopGeneration else {
            return
        }
        resetDisplaySession()
        core.renderer?.clearRetainedFrame()
        audioSessionNotice = deactivationNotice
        isRunning = false
        stats.status = "stopped"
        if let deactivationNotice {
            stats.notice = deactivationNotice
        }
        soundState = .unavailable
        qualityPreset = .auto
        micState = .unavailable
        cameraState = .unavailable
        cameraFacing = .front
        cursorSnapshot = .hidden
        metalView?.updateCursor(.hidden)
    }

    /// Send an ungated 3x redundant `ReleaseAll` burst to clear any held remote keys/buttons.
    public func releaseAllInputs() {
        core.releaseAllInputs()
    }

    /// Forward a USB HID Usage Page `0x07` key press or release directly to the active session.
    public func sendKey(hidUsage: UInt16, pressed: Bool) {
        core.sendKey(hidUsage: hidUsage, pressed: pressed)
    }

    /// Whether the active pinned session supports reliable UTF-8 text commits (`TextCommit`).
    public var supportsTextCommit: Bool {
        core.supportsTextCommit()
    }

    /// Queue a reliable UTF-8 text commit over the active pinned session's control channel.
    @discardableResult
    public func sendTextCommit(_ text: String) -> Bool {
        core.sendTextCommit(text)
    }

    /// Cancel any queued, not-yet-sent UTF-8 text commits on the active pinned session.
    public func cancelPendingTextCommits() {
        core.cancelPendingTextCommits()
    }

    /// Request an immediate recovery IDR keyframe from the remote host.
    public func forceKeyframe() {
        core.forceKeyframe()
    }

    /// Handle SwiftUI `ScenePhase` transitions (releases held inputs on background/inactive and
    /// optionally suspends/rebinds unpinned UDP sockets across iOS background transitions).
    public func handleScenePhase(_ phase: ScenePhase, autoManageConnection: Bool = true) {
        switch phase {
        case .active:
            if autoManageConnection, shouldAutoResumeUnpinned, !isRunning, let cfg = lastUnpinnedConfig {
                _ = startUnpinnedViewer(
                    dialHost: cfg.dialHost,
                    listenPort: cfg.listenPort,
                    tracePath: cfg.tracePath,
                    flightPath: cfg.flightPath
                )
            } else if isRunning {
                forceKeyframe()
            }
        case .inactive:
            cancelViewportGesture()
            releaseAllInputs()
        case .background:
            cancelViewportGesture()
            releaseAllInputs()
            if autoManageConnection, isRunning, lastUnpinnedConfig != nil {
                stop(preserveAutoResume: true)
            }
        @unknown default:
            break
        }
    }

    /// Dump the always-on ~1 MiB `rtrb` flight-recorder ring to `path` (or the configured default).
    public func dumpFlightRecorder(to path: String? = nil, reason: String = "ios_manual_dump") {
        let target = path ?? defaultFlightPath ?? ""
        guard !target.isEmpty else { return }
        core.dumpFlightRecorder(to: target, reason: reason)
    }

    /// Forward an `NWPathMonitor.pathUpdateHandler` transition so the pinned viewer rebinds its
    /// QUIC endpoints and, when Tier 3 is active, its `iroh` rig (Wi-Fi <-> 5G) at once.
    public func notifyNetworkChange(_ kind: PluggedInNetworkKind, interfaceName: String? = nil) {
        core.notifyNetworkChange(kind: kind.rawValue, interfaceName: interfaceName)
    }

    /// Live companion carrier tier (`IrohDirect` vs `IrohRelay` etc).
    public var carrierTier: PluggedInCarrierTier {
        PluggedInCarrierTier(code: core.carrierTierCode())
    }

    /// Start a live stress preset (armed locally and sent to the host as an authorized `STRS`
    /// directive; the host applies it only with the `diagnostics_stress` permission).
    @discardableResult
    public func startStress(_ preset: PluggedInStressPreset) -> Bool {
        core.startStress(preset)
    }

    /// Stop any running stress preset locally and on the host.
    public func stopStress() {
        core.stopStress()
    }

    /// Export the ratchet-compatible flight-recorder bundle (`benchmarks/SCHEMA.md` JSON).
    public func exportFlightRecorderBundleJson() -> String {
        core.exportFlightRecorderBundleJson()
    }

    /// States where the user cannot unmute audio without reconnecting.
    private static func isUnmuteBlockedSoundState(_ state: PluggedInSoundState) -> Bool {
        switch state {
        case .stopped, .unavailable, .outputFailed, .captureFailed, .interrupted:
            return true
        case .off, .waiting, .receiving, .muted, .awaitingHost, .timedOut:
            return false
        }
    }

    /// States where an active playback `AVAudioSession` is warranted. All other states
    /// (including `.off`, `.muted`, `.timedOut`, and terminal states) release the audio session
    /// and retry deactivation if a prior attempt failed.
    private static func needsAudioSessionActive(_ state: PluggedInSoundState) -> Bool {
        switch state {
        case .waiting, .receiving, .awaitingHost:
            return true
        case .off, .muted, .timedOut, .stopped, .unavailable, .outputFailed, .captureFailed, .interrupted:
            return false
        }
    }

    /// Mic states that must release `.playAndRecord` / `.voiceChat` immediately.
    private static func isInactiveMicState(_ state: PluggedInMicState) -> Bool {
        switch state {
        case .off, .muted, .unavailable, .captureFailed:
            return true
        case .awaitingHost, .live:
            return false
        }
    }

    /// Mute or unmute viewer audio playback. On unmute, verifies session eligibility and
    /// configures `AVAudioSession` for playback-only (`mixWithOthers`) unless the uplink mic is
    /// active (in which case `.playAndRecord` / `.voiceChat` is retained for hardware AEC).
    @discardableResult
    public func setAudioMuted(_ muted: Bool) -> Bool {
        if muted {
            let ok = core.setAudioMuted(true)
            soundState = PluggedInSoundState(code: core.soundStateCode())
            if !core.isMicSessionEnabled() {
                let notice = core.reconcileAudioSession(
                    forGeneration: core.activeSessionGeneration(),
                    soundNeedsPlayback: false
                )
                audioSessionNotice = notice
                if let notice {
                    stats.notice = notice
                }
            }
            return ok
        }

        guard let activeGeneration = core.activeSessionGeneration() else {
            soundState = .unavailable
            if !core.isMicSessionEnabled() {
                let notice = core.reconcileAudioSession(
                    forGeneration: nil,
                    soundNeedsPlayback: false
                )
                audioSessionNotice = notice
                if let notice {
                    stats.notice = notice
                }
            }
            return false
        }
        let current = PluggedInSoundState(code: core.soundStateCode())
        soundState = current
        if Self.isUnmuteBlockedSoundState(current) {
            if !core.isMicSessionEnabled() {
                let notice = core.reconcileAudioSession(
                    forGeneration: activeGeneration,
                    soundNeedsPlayback: false
                )
                audioSessionNotice = notice
                if let notice {
                    stats.notice = notice
                }
            }
            return false
        }

        let voiceChat = core.isMicSessionEnabled()
        let activatedHere: Bool
        switch core.activateAudioSessionIfNeeded(forGeneration: activeGeneration, voiceChat: voiceChat) {
        case .success(let didActivate):
            activatedHere = didActivate
            audioSessionNotice = nil
        case .failure(let error):
            let message = "audio session activation failed: \(error.localizedDescription)"
            audioSessionNotice = message
            stats.notice = message
            return false
        }

        let ok = core.setAudioMuted(false)
        soundState = PluggedInSoundState(code: core.soundStateCode())
        if !ok && !voiceChat && (activatedHere || !Self.needsAudioSessionActive(soundState)) {
            let notice = core.reconcileAudioSession(
                forGeneration: activeGeneration,
                soundNeedsPlayback: false
            )
            audioSessionNotice = notice
            if let notice {
                stats.notice = notice
            }
        }
        return ok
    }

    /// Cancel a pending viewer sound request and deactivate `AVAudioSession` if neither sound nor
    /// uplink mic remains active.
    @discardableResult
    public func cancelSoundRequest() -> Bool {
        let ok = core.cancelSoundRequest()
        soundState = PluggedInSoundState(code: core.soundStateCode())
        if !core.isMicSessionEnabled() {
            let notice = core.reconcileAudioSession(
                forGeneration: core.activeSessionGeneration(),
                soundNeedsPlayback: false
            )
            audioSessionNotice = notice
            if let notice {
                stats.notice = notice
            }
        }
        return ok
    }

    /// Update the live quality preset (`auto`, `crispText`, `lowLatencyMotion`).
    @discardableResult
    public func setQualityPreset(_ preset: PluggedInQualityPreset) -> Bool {
        let ok = core.setQualityPreset(preset)
        qualityPreset = PluggedInQualityPreset(code: core.qualityPresetCode())
        return ok
    }

    /// Enable or disable local viewer microphone uplink.
    /// Enabling switches `AVAudioSession` to `.playAndRecord` / `.voiceChat` for hardware AEC;
    /// disabling restores `.playback` while downlink sound is active or deactivates cleanly.
    @discardableResult
    public func setMicEnabled(_ enabled: Bool) -> Bool {
        if !enabled {
            let ok = core.setMicEnabled(false)
            core.setMicSessionEnabled(false)
            micState = PluggedInMicState(code: core.micStateCode())
            let notice = core.reconcileAudioSession(
                forGeneration: core.activeSessionGeneration(),
                soundNeedsPlayback: Self.needsAudioSessionActive(soundState)
            )
            audioSessionNotice = notice
            if let notice {
                stats.notice = notice
            }
            return ok
        }

        guard let activeGeneration = core.activeSessionGeneration() else {
            micState = .unavailable
            core.setMicSessionEnabled(false)
            audioSessionNotice = core.reconcileAudioSession(
                forGeneration: nil,
                soundNeedsPlayback: false
            )
            return false
        }
        switch core.activateAudioSessionIfNeeded(forGeneration: activeGeneration, voiceChat: true) {
        case .success:
            audioSessionNotice = nil
        case .failure(let error):
            let message = "voice chat audio session failed: \(error.localizedDescription)"
            audioSessionNotice = message
            stats.notice = message
            return false
        }
        let ok = core.setMicEnabled(true)
        core.setMicSessionEnabled(ok)
        micState = PluggedInMicState(code: core.micStateCode())
        if !ok {
            let notice = core.reconcileAudioSession(
                forGeneration: activeGeneration,
                soundNeedsPlayback: Self.needsAudioSessionActive(soundState)
            )
            audioSessionNotice = notice
            if let notice {
                stats.notice = notice
            }
        }
        return ok
    }

    /// Current process-monotonic timestamp in microseconds (matches `pushCameraNv12` clock domain).
    public static func monotonicUs() -> UInt64 {
        plugged_in_ios_monotonic_us()
    }

    /// Enable or disable local viewer camera uplink.
    @discardableResult
    public func setCameraEnabled(_ enabled: Bool) -> Bool {
        let ok = core.setCameraEnabled(enabled)
        cameraState = PluggedInCameraState(code: core.cameraStateCode())
        cameraFacing = PluggedInCameraFacing(code: core.cameraFacingCode())
        return ok
    }

    /// Returns `true` ONLY when local camera is enabled and an active host grant exists (`live`).
    /// Gate `AVCaptureSession` start/stop on this rather than local toggle state alone.
    public func cameraCaptureWanted() -> Bool {
        core.cameraCaptureWanted()
    }

    /// Flip local uplink camera lens facing (`front <-> back`) and drop any active encoder.
    @discardableResult
    public func flipCamera() -> Bool {
        let ok = core.flipCamera()
        cameraFacing = PluggedInCameraFacing(code: core.cameraFacingCode())
        cameraState = PluggedInCameraState(code: core.cameraStateCode())
        return ok
    }

    /// Submit one bi-planar NV12 camera frame for hardware H.264 uplink encoding.
    /// Callers MUST pass a non-zero monotonic `captureTsUs` from `PluggedInViewerSession.monotonicUs()`.
    @discardableResult
    public func pushCameraNv12(
        y: UnsafePointer<UInt8>,
        yLen: Int,
        uv: UnsafePointer<UInt8>,
        uvLen: Int,
        width: Int32,
        height: Int32,
        yStride: Int32,
        uvStride: Int32,
        facing: PluggedInCameraFacing,
        rotationDeg: Int32,
        captureTsUs: UInt64
    ) -> Bool {
        core.pushCameraNv12(
            y: y,
            yLen: yLen,
            uv: uv,
            uvLen: uvLen,
            width: width,
            height: height,
            yStride: yStride,
            uvStride: uvStride,
            facing: facing,
            rotationDeg: rotationDeg,
            captureTsUs: captureTsUs
        )
    }

    /// Return the latest raw `ProbeStatsSnapshot` JSON string directly from the native layer.
    public func currentStatsJson() -> String {
        core.currentStatsJson()
    }

    /// Update the published notice message (useful for consumer apps reporting rendezvous errors).
    public func setNotice(_ message: String?, status: String? = nil) {
        if let status {
            stats.status = status
        }
        stats.notice = message
    }

    private func startPolling() {
        stopPolling()
        pollTickCount = 1
        // 10 Hz tick: reconciles lightweight media C getters on every tick. Full stats and WAN
        // HUD JSON poll at 1 Hz when `hudExpanded == false` (so collapsed carrier/relay pills stay
        // current), and at 10 Hz when `hudExpanded == true`.
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.handlePollTick()
            }
        }
        refreshStats(fetchFullStats: true, fetchWanHud: true)
    }

    private func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
        pollTickCount = 0
    }

    /// Returns whether full stats + WAN HUD JSON should be polled on this 10 Hz tick:
    /// every tick (10 Hz) when `hudExpanded` is `true`, and every 10th tick (1 Hz) when collapsed
    /// so the collapsed carrier tier and `Relayed · Low-Bandwidth` pill stay current.
    static func shouldFetchStatsAndWanHud(hudExpanded: Bool, pollTick: UInt64) -> Bool {
        hudExpanded || (pollTick % 10 == 0)
    }

    /// Waterfall history is sampled only at 10 Hz while the HUD is expanded so the uniform-width
    /// bar chart never mixes 1 Hz collapsed samples with 10 Hz expanded samples.
    static func shouldAppendWaterfallHistory(hudExpanded: Bool) -> Bool {
        hudExpanded
    }

    private func handlePollTick() {
        let tick = pollTickCount
        pollTickCount &+= 1
        let fetchFull = Self.shouldFetchStatsAndWanHud(hudExpanded: hudExpanded, pollTick: tick)
        refreshStats(fetchFullStats: fetchFull, fetchWanHud: fetchFull)
    }

    private func refreshStats(fetchFullStats: Bool, fetchWanHud: Bool) {
        if fetchFullStats {
            let jsonString = core.currentStatsJson()
            if let data = jsonString.data(using: .utf8),
               let decoded = try? decoder.decode(PluggedInViewerStats.self, from: data) {
                var updated = decoded
                if let notice = audioSessionNotice {
                    updated.notice = notice
                }
                if stats != updated {
                    stats = updated
                }
                let nextSound = decoded.typedSoundState
                if soundState != nextSound { soundState = nextSound }
                let nextQuality = decoded.typedQualityPreset
                if qualityPreset != nextQuality { qualityPreset = nextQuality }
                let nextMic = decoded.typedMicState
                if micState != nextMic { micState = nextMic }
                let nextCamera = decoded.typedCameraState
                if cameraState != nextCamera { cameraState = nextCamera }
                let nextFacing = decoded.typedCameraFacing
                if cameraFacing != nextFacing { cameraFacing = nextFacing }
            }
        } else {
            let nextSound = PluggedInSoundState(code: core.soundStateCode())
            if soundState != nextSound { soundState = nextSound }
            let nextMic = PluggedInMicState(code: core.micStateCode())
            if micState != nextMic { micState = nextMic }
            let nextCamera = PluggedInCameraState(code: core.cameraStateCode())
            if cameraState != nextCamera { cameraState = nextCamera }
            let nextFacing = PluggedInCameraFacing(code: core.cameraFacingCode())
            if cameraFacing != nextFacing { cameraFacing = nextFacing }
        }

        reconcileAudioSessionIfNeeded()

        if fetchWanHud,
           let hudData = core.currentWanHudJson().data(using: .utf8),
           let hud = try? decoder.decode(PluggedInWanHud.self, from: hudData) {
            if wanHud != hud {
                wanHud = hud
            }
            if Self.shouldAppendWaterfallHistory(hudExpanded: hudExpanded),
               let sample = hud.waterfall,
               sample.tsUs != waterfallHistory.last?.tsUs {
                waterfallHistory.append(sample)
                if waterfallHistory.count > 100 {
                    waterfallHistory.removeFirst(waterfallHistory.count - 100)
                }
            }
        }
    }

    private func reconcileAudioSessionIfNeeded() {
        if core.isMicSessionEnabled(), Self.isInactiveMicState(micState) {
            core.setMicSessionEnabled(false)
            core.setAudioSessionNeedsReconcile(true)
        }
        let soundNeedsPlayback = Self.needsAudioSessionActive(soundState)
        if core.needsAudioSessionReconcile()
            || (core.isAudioSessionModeVoiceChat() && !core.isMicSessionEnabled())
            || ((soundNeedsPlayback || core.isMicSessionEnabled()) && !core.isAudioSessionActive())
            || (!soundNeedsPlayback
                && !core.isMicSessionEnabled()
                && core.isAudioSessionActive()) {
            audioSessionNotice = core.reconcileAudioSession(
                forGeneration: core.activeSessionGeneration(),
                soundNeedsPlayback: soundNeedsPlayback
            )
            if let notice = audioSessionNotice, stats.notice != notice {
                stats.notice = notice
            }
        }
    }
}

/// Uplink kind reported by `NWPathMonitor` (matches `PLUGGED_IN_NETWORK_*`).
public enum PluggedInNetworkKind: Int32, Sendable {
    case wifi = 0
    case cellular = 1
    case ethernet = 2
    case offline = 3
}
