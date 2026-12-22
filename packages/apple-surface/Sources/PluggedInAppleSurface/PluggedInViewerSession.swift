import AVFAudio
import Combine
import Foundation
import IOSurface
import PluggedInFFI
import QuartzCore
import SwiftUI
import UIKit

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
    let core = Unmanaged<PluggedInSessionCore>.fromOpaque(ctx).takeUnretainedValue()
    core.handleDecodedFrame(
        frameId: frameId,
        width: Int(width),
        height: Int(height),
        iosurface: surface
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
    let core = Unmanaged<PluggedInSessionCore>.fromOpaque(ctx).takeUnretainedValue()
    core.handleCursorUpdate(
        PluggedInCursorSnapshot(
            visible: visible != 0,
            normX: normX,
            normY: normY,
            shapeKind: shapeKind,
            hotspotX: hotspotX,
            hotspotY: hotspotY,
            scale: scale
        )
    )
}

/// Thread-safe FFI & Metal bridge owned by `PluggedInViewerSession` so Rust decode / `VO` threads
/// and GPU `addPresentedHandler` closures never hop onto `@MainActor` on the video hot path.
final class PluggedInSessionCore: @unchecked Sendable {
    let renderer: PluggedInMetalRenderer?
    var onCursorUpdate: ((PluggedInCursorSnapshot) -> Void)?

    private enum AudioSessionMode {
        case inactive
        case playback
        case voiceChat
    }

    private let condition = NSCondition()
    private let audioSessionLock = NSLock()
    private var audioSessionGeneration: UInt64?
    private var audioSessionMode: AudioSessionMode = .inactive
    private var audioSessionNeedsReconcile: Bool = false
    private var micSessionEnabled: Bool = false
    private var preparedHandle: UnsafeMutableRawPointer?
    private var viewerHandle: UnsafeMutableRawPointer?
    private var sessionGeneration: UInt64 = 0
    private var inFlightCount: Int = 0
    private var isStopping: Bool = true
    private var currentTouchMode: PluggedInTouchMode = .direct

    @discardableResult
    private func withActiveHandle<T>(_ body: (UnsafeMutableRawPointer) -> T, fallback: () -> T) -> T {
        condition.lock()
        guard !isStopping, let handle = viewerHandle else {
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

    private func withActiveHandle(_ body: (UnsafeMutableRawPointer) -> Void) {
        withActiveHandle(body, fallback: {})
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
        self.renderer?.onFramePresented = { [weak self] frameId, presentedTime in
            self?.notifyFramePresented(frameId: frameId, presentedTime: presentedTime)
        }
        self.renderer?.onFrameOverwritten = { [weak self] frameId in
            self?.notifyFrameOverwritten(frameId: frameId)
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

        guard let advert = PinnedReadyAdvertisement(rawJson: rawJson) else {
            plugged_in_ios_cancel_prepared_pinned_viewer(prepared)
            return nil
        }

        condition.lock()
        let stale = preparedHandle
        preparedHandle = prepared
        condition.unlock()

        if let stale {
            plugged_in_ios_cancel_prepared_pinned_viewer(stale)
        }
        return advert
    }

    func cancelPreparedPinnedViewer() {
        condition.lock()
        let old = preparedHandle
        preparedHandle = nil
        condition.unlock()

        if let old {
            plugged_in_ios_cancel_prepared_pinned_viewer(old)
        }
    }

    func startPinnedViewer(grantJson: String, tracePath: String?, flightPath: String?) -> (started: Bool, deactivationNotice: String?) {
        let (_, _, deactivationNotice) = stopViewer()

        condition.lock()
        let prepared = preparedHandle
        preparedHandle = nil
        let mode = currentTouchMode
        condition.unlock()

        guard let prepared else { return (false, deactivationNotice) }

        let traceStr = tracePath ?? ""
        let flightStr = flightPath ?? ""
        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        let rawHandle: UnsafeMutableRawPointer? = grantJson.withCString { grantCStr in
            traceStr.withCString { traceCStr in
                flightStr.withCString { flightCStr in
                    plugged_in_ios_start_pinned_viewer(
                        prepared,
                        grantCStr,
                        traceStr.isEmpty ? nil : traceCStr,
                        flightStr.isEmpty ? nil : flightCStr,
                        pluggedInSurfaceFrameTrampoline,
                        selfPtr
                    )
                }
            }
        }

        if let rawHandle {
            plugged_in_ios_set_cursor_callback(rawHandle, pluggedInSurfaceCursorTrampoline, selfPtr)
            plugged_in_ios_set_touch_mode(rawHandle, mode.rawValue)
        }

        condition.lock()
        sessionGeneration &+= 1
        viewerHandle = rawHandle
        isStopping = (rawHandle == nil)
        condition.unlock()

        return (rawHandle != nil, deactivationNotice)
    }

    func startUnpinnedViewer(dialHost: String?, listenPort: UInt16, tracePath: String?) -> (started: Bool, deactivationNotice: String?) {
        let (_, _, deactivationNotice) = stopViewer()

        condition.lock()
        let mode = currentTouchMode
        condition.unlock()

        let trimmedDial = (dialHost ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let traceStr = tracePath ?? ""
        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        let rawHandle: UnsafeMutableRawPointer? = trimmedDial.withCString { dialCStr in
            traceStr.withCString { traceCStr in
                plugged_in_ios_start_viewer(
                    listenPort,
                    trimmedDial.isEmpty ? nil : dialCStr,
                    traceStr.isEmpty ? nil : traceCStr,
                    pluggedInSurfaceFrameTrampoline,
                    selfPtr
                )
            }
        }

        if let rawHandle {
            plugged_in_ios_set_cursor_callback(rawHandle, pluggedInSurfaceCursorTrampoline, selfPtr)
            plugged_in_ios_set_touch_mode(rawHandle, mode.rawValue)
        }

        condition.lock()
        sessionGeneration &+= 1
        viewerHandle = rawHandle
        isStopping = (rawHandle == nil)
        condition.unlock()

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
        while inFlightCount > 0 {
            condition.wait()
        }
        if let expected = expectedGeneration, sessionGeneration != expected {
            let current = sessionGeneration
            condition.unlock()
            return (false, current, nil)
        }
        let oldHandle = viewerHandle
        viewerHandle = nil
        sessionGeneration &+= 1
        let postStopGeneration = sessionGeneration
        condition.unlock()

        audioSessionLock.lock()
        micSessionEnabled = false
        audioSessionLock.unlock()

        if let oldHandle {
            plugged_in_ios_stop_viewer(oldHandle)
        }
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
                    options: [.defaultToSpeaker, .allowBluetoothHFP]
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
                    options: [.defaultToSpeaker, .allowBluetoothHFP]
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

    func handleDecodedFrame(frameId: UInt32, width: Int, height: Int, iosurface: IOSurfaceRef) {
        renderer?.enqueueFrame(
            frameId: frameId,
            width: width,
            height: height,
            iosurface: iosurface
        )
    }

    func handleCursorUpdate(_ snapshot: PluggedInCursorSnapshot) {
        onCursorUpdate?(snapshot)
    }

    func notifyFramePresented(frameId: UInt32, presentedTime: Double) {
        withActiveHandle { handle in
            plugged_in_ios_frame_presented(handle, frameId, presentedTime)
        }
    }

    func notifyFrameOverwritten(frameId: UInt32) {
        withActiveHandle { handle in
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
    @Published public private(set) var cursorSnapshot = PluggedInCursorSnapshot.hidden
    @Published public private(set) var isRunning = false
    /// 3-tier WAN HUD state (carrier tier, `Relayed · Low-Bandwidth` pill, stress counters).
    @Published public private(set) var wanHud = PluggedInWanHud()
    /// Rolling 10 Hz waterfall history (last ~10 s) for HUD overlays.
    @Published public private(set) var waterfallHistory: [PluggedInWaterfallSample] = []
    /// Current local viewport zoom factor (`1.0` = aspect-fit).
    @Published public private(set) var viewportZoom: Float = 1.0
    /// Whether the viewport is zoomed past aspect-fit (`viewportZoom > 1.001`).
    @Published public private(set) var isZoomed = false
    /// Whether the user is actively pinching (drives transient zoom badge).
    @Published public private(set) var isPinching = false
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
    private var viewportHandle: UnsafeMutableRawPointer?
    private var lastViewSize: CGSize = .zero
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
        core.renderer?.onVideoSizeChanged = { [weak self] width, height in
            DispatchQueue.main.async { [weak self] in
                self?.handleVideoSizeChanged(width: width, height: height)
            }
        }
        core.onCursorUpdate = { [weak self] snapshot in
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.cursorSnapshot = snapshot
                if snapshot.visible, let vp = self.viewportHandle {
                    var state = PluggedInViewportState()
                    plugged_in_ios_viewport_sync_cursor(vp, snapshot.normX, snapshot.normY, &state)
                    self.publishViewportState(state)
                }
                self.metalView?.updateCursor(snapshot)
            }
        }
    }

    deinit {
        if let vp = viewportHandle {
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
        view.onLayoutChanged = { [weak self] size, _ in
            self?.handleViewLayoutChanged(size: size)
        }
        view.onTouchFrame = { [weak self] points, tsUs in
            self?.handleTouchFrame(points: points, tsUs: tsUs)
        }
        view.onViewportTick = { [weak self] tsUs in
            self?.handleViewportTick(tsUs: tsUs)
        }
        view.onPointerMove = { nx, ny in
            sessionCore.sendPointerMove(normX: nx, normY: ny)
        }
        view.onMouseButton = { button, pressed in
            sessionCore.sendMouseButton(button: button, pressed: pressed)
        }
        view.onScroll = { dx, dy, phase in
            sessionCore.sendScroll(dxPx: dx, dyPx: dy, phase: phase)
        }
        view.onKey = { hidUsage, pressed in
            sessionCore.sendKey(hidUsage: hidUsage, pressed: pressed)
        }
        if view.bounds.width > 0, view.bounds.height > 0 {
            handleViewLayoutChanged(size: view.bounds.size)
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

    private func handleViewLayoutChanged(size: CGSize) {
        lastViewSize = size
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

    private func handleViewportTick(tsUs: UInt64) {
        guard let vp = viewportHandle else { return }
        var state = PluggedInViewportState()
        let effectiveTs = tsUs > 0 ? tsUs : Self.viewportNowUs()
        core.withOptionalActiveHandle { sessionHandle in
            plugged_in_ios_viewport_tick(vp, sessionHandle, effectiveTs, &state)
        }
        publishViewportState(state)
    }

    private func publishViewportState(_ state: PluggedInViewportState) {
        metalView?.applyViewportState(state)
        let nextZoom = max(1.0, state.zoom)
        if abs(viewportZoom - nextZoom) > 0.005 {
            viewportZoom = nextZoom
        }
        let nextZoomed = (state.flags & UInt32(PLUGGED_IN_VIEWPORT_FLAG_ZOOMED)) != 0
        if isZoomed != nextZoomed {
            isZoomed = nextZoomed
        }
        let nextPinching = (state.flags & UInt32(PLUGGED_IN_VIEWPORT_FLAG_PINCH_ACTIVE)) != 0
        if isPinching != nextPinching {
            isPinching = nextPinching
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
    public func cancelPreparedPinnedViewer() {
        core.cancelPreparedPinnedViewer()
    }

    /// Consume the prepared pinned viewer and launch a Seat v2 mutually-pinned session using
    /// `grantJson` (`ViewerSessionGrant`).
    @discardableResult
    public func startPinnedViewer(
        grantJson: String,
        tracePath: String? = nil,
        flightPath: String? = nil
    ) -> Bool {
        shouldAutoResumeUnpinned = false
        lastUnpinnedConfig = nil
        defaultFlightPath = flightPath
        let (started, deactivationNotice) = core.startPinnedViewer(
            grantJson: grantJson,
            tracePath: tracePath,
            flightPath: flightPath
        )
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
        // 10 Hz: drives the HUD waterfall cadence (each poll records one native sample).
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.refreshStats()
            }
        }
        refreshStats()
    }

    private func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
    }

    private func refreshStats() {
        let jsonString = core.currentStatsJson()
        guard let data = jsonString.data(using: .utf8),
              let decoded = try? decoder.decode(PluggedInViewerStats.self, from: data)
        else {
            return
        }
        stats = decoded
        soundState = decoded.typedSoundState
        qualityPreset = decoded.typedQualityPreset
        micState = decoded.typedMicState
        cameraState = decoded.typedCameraState
        cameraFacing = decoded.typedCameraFacing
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
        }
        if let notice = audioSessionNotice {
            stats.notice = notice
        }
        if let hudData = core.currentWanHudJson().data(using: .utf8),
           let hud = try? decoder.decode(PluggedInWanHud.self, from: hudData) {
            wanHud = hud
            if let sample = hud.waterfall, sample.tsUs != waterfallHistory.last?.tsUs {
                waterfallHistory.append(sample)
                if waterfallHistory.count > 100 {
                    waterfallHistory.removeFirst(waterfallHistory.count - 100)
                }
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
