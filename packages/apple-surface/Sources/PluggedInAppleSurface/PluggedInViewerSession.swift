import Combine
import Foundation
import IOSurface
import PluggedInFFI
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

    private let lock = NSLock()
    private var preparedHandle: UnsafeMutableRawPointer?
    private var viewerHandle: UnsafeMutableRawPointer?
    private var currentTouchMode: PluggedInTouchMode = .direct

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
        stopViewer()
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

        lock.lock()
        let stale = preparedHandle
        preparedHandle = prepared
        lock.unlock()

        if let stale {
            plugged_in_ios_cancel_prepared_pinned_viewer(stale)
        }
        return advert
    }

    func cancelPreparedPinnedViewer() {
        lock.lock()
        let old = preparedHandle
        preparedHandle = nil
        lock.unlock()

        if let old {
            plugged_in_ios_cancel_prepared_pinned_viewer(old)
        }
    }

    func startPinnedViewer(grantJson: String, tracePath: String?, flightPath: String?) -> Bool {
        stopViewer()

        lock.lock()
        let prepared = preparedHandle
        preparedHandle = nil
        let mode = currentTouchMode
        lock.unlock()

        guard let prepared else { return false }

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

        lock.lock()
        viewerHandle = rawHandle
        lock.unlock()

        return rawHandle != nil
    }

    func startUnpinnedViewer(dialHost: String?, listenPort: UInt16, tracePath: String?) -> Bool {
        stopViewer()

        lock.lock()
        let mode = currentTouchMode
        lock.unlock()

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

        lock.lock()
        viewerHandle = rawHandle
        lock.unlock()

        return rawHandle != nil
    }

    func stopViewer() {
        lock.lock()
        let oldHandle = viewerHandle
        viewerHandle = nil
        lock.unlock()

        if let oldHandle {
            plugged_in_ios_stop_viewer(oldHandle)
        }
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
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        plugged_in_ios_frame_presented(handle, frameId, presentedTime)
    }

    func notifyFrameOverwritten(frameId: UInt32) {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        plugged_in_ios_frame_overwritten(handle, frameId)
    }

    func setTouchMode(_ mode: PluggedInTouchMode) {
        lock.lock()
        currentTouchMode = mode
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        plugged_in_ios_set_touch_mode(handle, mode.rawValue)
    }

    func sendTouch(action: Int32, normX: Float, normY: Float) {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_touch(handle, action, normX, normY, 0)
    }

    func sendPointerMove(normX: Float, normY: Float) {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_pointer_move(handle, normX, normY, 0)
    }

    func sendMouseButton(button: UInt16, pressed: Bool) {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_mouse_button(handle, button, pressed ? 1 : 0, 0)
    }

    func sendScroll(dxPx: Float, dyPx: Float, phase: Int32) {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_scroll(handle, dxPx, dyPx, phase, 0)
    }

    func sendKey(hidUsage: UInt16, pressed: Bool) {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_key(handle, hidUsage, pressed ? 1 : 0, 0)
    }

    func forceKeyframe() {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        plugged_in_ios_force_keyframe(handle)
    }

    func releaseAllInputs() {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        plugged_in_ios_release_all_keys(handle)
    }

    func dumpFlightRecorder(to path: String, reason: String) {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let handle else { return }
        path.withCString { pathCStr in
            reason.withCString { reasonCStr in
                plugged_in_ios_dump_flight_recorder(handle, pathCStr, reasonCStr)
            }
        }
    }

    func currentStatsJson() -> String {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let rawJson = plugged_in_ios_get_stats_json(handle) else {
            return "{\"status\":\"stopped\"}"
        }
        defer { plugged_in_ios_free_string(rawJson) }
        return String(cString: rawJson)
    }

    func currentWanHudJson() -> String {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let rawJson = plugged_in_ios_get_wan_hud_json(handle) else { return "{}" }
        defer { plugged_in_ios_free_string(rawJson) }
        return String(cString: rawJson)
    }

    func notifyNetworkChange(kind: Int32, interfaceName: String?) {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        if let interfaceName {
            interfaceName.withCString { plugged_in_ios_notify_network_change(handle, kind, $0) }
        } else {
            plugged_in_ios_notify_network_change(handle, kind, nil)
        }
    }

    func carrierTierCode() -> UInt8 {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        return plugged_in_ios_get_carrier_tier(handle)
    }

    func startStress(_ preset: PluggedInStressPreset) -> Bool {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        return preset.rawValue.withCString { plugged_in_ios_stress_start(handle, $0) } != 0
    }

    func stopStress() {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        plugged_in_ios_stress_stop(handle)
    }

    func exportFlightRecorderBundleJson() -> String {
        lock.lock()
        let handle = viewerHandle
        lock.unlock()
        guard let rawJson = plugged_in_ios_export_flight_recorder_bundle_json(handle) else {
            return "{}"
        }
        defer { plugged_in_ios_free_string(rawJson) }
        return String(cString: rawJson)
    }
}

/// High-level `@MainActor` viewer session controller for embedding a zero-copy VideoToolbox +
/// Metal Plugged-In remote display inside any iOS/iPadOS SwiftUI or UIKit app.
@MainActor
public final class PluggedInViewerSession: ObservableObject {
    @Published public private(set) var stats = PluggedInViewerStats()
    @Published public private(set) var cursorSnapshot = PluggedInCursorSnapshot.hidden
    @Published public private(set) var isRunning = false
    /// 3-tier WAN HUD state (carrier tier, `Relayed · Low-Bandwidth` pill, stress counters).
    @Published public private(set) var wanHud = PluggedInWanHud()
    /// Rolling 10 Hz waterfall history (last ~10 s) for HUD overlays.
    @Published public private(set) var waterfallHistory: [PluggedInWaterfallSample] = []
    @Published public var touchMode: PluggedInTouchMode = .direct {
        didSet {
            core.setTouchMode(touchMode)
        }
    }

    private let core = PluggedInSessionCore()
    private let decoder = JSONDecoder()
    private weak var metalView: PluggedInMetalVideoView?
    private var pollTimer: Timer?

    private struct UnpinnedConfig {
        let dialHost: String?
        let listenPort: UInt16
        let tracePath: String?
        let flightPath: String?
    }
    private var lastUnpinnedConfig: UnpinnedConfig?
    private var shouldAutoResumeUnpinned = false
    private var defaultFlightPath: String?

    public init() {
        core.onCursorUpdate = { [weak self] snapshot in
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.cursorSnapshot = snapshot
                self.metalView?.updateCursor(snapshot)
            }
        }
    }

    deinit {
        core.stopViewer()
        core.cancelPreparedPinnedViewer()
    }

    /// Attach a `PluggedInMetalVideoView` to receive zero-copy `IOSurface` frames, separated `PICR`
    /// cursor updates, and forward touch/Pencil/trackpad/keyboard input.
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
        view.onTouch = { action, nx, ny in
            sessionCore.sendTouch(action: action, normX: nx, normY: ny)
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
        let started = core.startPinnedViewer(
            grantJson: grantJson,
            tracePath: tracePath,
            flightPath: flightPath
        )
        isRunning = started
        if started {
            startPolling()
        } else {
            stopPolling()
            stats.status = "error"
            stats.notice = "failed to start pinned viewer"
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
        let started = core.startUnpinnedViewer(
            dialHost: dialHost,
            listenPort: listenPort,
            tracePath: tracePath
        )
        shouldAutoResumeUnpinned = started
        isRunning = started
        if started {
            startPolling()
        } else {
            stopPolling()
            stats.status = "error"
        }
        return started
    }

    /// Synchronously stop the active viewer session and flush traces/telemetry to disk.
    public func stop(preserveAutoResume: Bool = false) {
        if !preserveAutoResume {
            shouldAutoResumeUnpinned = false
        }
        stopPolling()
        core.stopViewer()
        isRunning = false
        stats.status = "stopped"
        cursorSnapshot = .hidden
        metalView?.updateCursor(.hidden)
    }

    /// Asynchronously stop the active viewer session on a background queue so joining the Rust
    /// session thread and flushing traces never blocks the UI thread.
    public func stopAsync(preserveAutoResume: Bool = false) async {
        if !preserveAutoResume {
            shouldAutoResumeUnpinned = false
        }
        stopPolling()
        let sessionCore = self.core
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            DispatchQueue.global(qos: .userInitiated).async {
                sessionCore.stopViewer()
                continuation.resume()
            }
        }
        isRunning = false
        stats.status = "stopped"
        cursorSnapshot = .hidden
        metalView?.updateCursor(.hidden)
    }

    /// Send an ungated 3x redundant `ReleaseAll` burst to clear any held remote keys/buttons.
    public func releaseAllInputs() {
        core.releaseAllInputs()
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
            releaseAllInputs()
        case .background:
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
