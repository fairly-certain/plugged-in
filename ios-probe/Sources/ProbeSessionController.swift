import Combine
import Foundation
import IOSurface
import UIKit

/// Mirror of `plugged_in_ffi::ProbeStatsSnapshot` decoded from JSON at 4 Hz for the HUD.
struct ProbeStats: Codable {
    var status: String = "stopped"
    var fps: Double = 0.0
    var bitrate_mbps: Double = 0.0
    var decode_ms: Double = 0.0
    var rtt_ms: Double = 0.0
    var frames_rendered: UInt64 = 0
    var zero_copy: Bool = false
    var backend: String = "videotoolbox-hevc"
    var notice: String?
    var width: UInt32 = 0
    var height: UInt32 = 0
    var last_frame_id: UInt32 = 0
    var surface_attached: Bool = false
    var listen_port: UInt16 = 24940
    var dial_host: String?
    var peer_addr: String?
    var transport: String?
}

/// C-compatible trampoline called from Rust's hardware decode thread on every decoded frame.
private func pluggedInIosFrameTrampoline(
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
    let controller = Unmanaged<ProbeSessionController>.fromOpaque(ctx).takeUnretainedValue()
    controller.handleDecodedFrame(
        frameId: frameId,
        width: Int(width),
        height: Int(height),
        iosurface: surface
    )
}

/// Coordinates the Rust `plugged-in-session` viewer handle, zero-copy `MetalVideoRenderer`,
/// touch forwarding, 4 Hz HUD telemetry polling, and iPadOS foreground/background lifecycle.
final class ProbeSessionController: ObservableObject {
    @Published var stats = ProbeStats()
    @Published var dialHost: String = ""
    @Published var listenPortText: String = "24940"
    @Published var isRunning: Bool = false
    @Published var traceFileName: String = "viewer.trace.jsonl"
    @Published var lastFlightDumpMessage: String?

    let renderer: MetalVideoRenderer?

    private let handleLock = NSLock()
    private var viewerHandle: UnsafeMutableRawPointer?
    private var pollTimer: Timer?
    private var shouldAutoResume = false
    private let decoder = JSONDecoder()

    init() {
        self.renderer = MetalVideoRenderer()
        self.renderer?.onFramePresented = { [weak self] frameId, presentedTime in
            self?.notifyFramePresented(frameId: frameId, presentedTime: presentedTime)
        }
        parseLaunchConfiguration()
    }

    deinit {
        stopViewer()
    }

    private func parseLaunchConfiguration() {
        let env = ProcessInfo.processInfo.environment
        if let envDial = env["PLUGGED_IN_DIAL_HOST"], !envDial.isEmpty {
            dialHost = envDial
        }
        if let envPort = env["PLUGGED_IN_LISTEN_PORT"], !envPort.isEmpty {
            listenPortText = envPort
        }
        if let envTrace = env["PLUGGED_IN_TRACE_FILE"], !envTrace.isEmpty {
            traceFileName = envTrace
        }

        let args = ProcessInfo.processInfo.arguments
        var idx = 1
        while idx < args.count {
            let arg = args[idx]
            if arg == "--dial", idx + 1 < args.count {
                dialHost = args[idx + 1]
                idx += 2
            } else if arg == "--port", idx + 1 < args.count {
                listenPortText = args[idx + 1]
                idx += 2
            } else if arg == "--trace", idx + 1 < args.count {
                traceFileName = args[idx + 1]
                idx += 2
            } else {
                idx += 1
            }
        }
    }

    func documentsDirectory() -> URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
    }

    func attachMetalView(_ view: MetalVideoUIView) {
        if let renderer {
            renderer.attach(layer: view.metalLayer)
            view.renderer = renderer
        }
        view.onTouch = { [weak self] action, nx, ny in
            self?.sendTouch(action: action, normX: nx, normY: ny)
        }
    }

    func startViewer() {
        stopViewer()

        let port = UInt16(listenPortText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 24940
        let trimmedDial = dialHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let traceURL = documentsDirectory().appendingPathComponent(traceFileName)
        let tracePath = traceURL.path

        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        let rawHandle: UnsafeMutableRawPointer? = trimmedDial.withCString { dialCStr in
            tracePath.withCString { traceCStr in
                plugged_in_ios_start_viewer(
                    port,
                    trimmedDial.isEmpty ? nil : dialCStr,
                    traceCStr,
                    pluggedInIosFrameTrampoline,
                    selfPtr
                )
            }
        }

        handleLock.lock()
        viewerHandle = rawHandle
        handleLock.unlock()

        shouldAutoResume = true
        DispatchQueue.main.async {
            self.isRunning = (rawHandle != nil)
            self.startPolling()
        }
    }

    func stopViewer(preserveAutoResume: Bool = false) {
        if !preserveAutoResume {
            shouldAutoResume = false
        }

        handleLock.lock()
        let oldHandle = viewerHandle
        viewerHandle = nil
        handleLock.unlock()

        if let oldHandle {
            plugged_in_ios_stop_viewer(oldHandle)
        }

        if Thread.isMainThread {
            pollTimer?.invalidate()
            pollTimer = nil
            isRunning = false
            stats.status = "stopped"
        } else {
            DispatchQueue.main.async {
                self.pollTimer?.invalidate()
                self.pollTimer = nil
                self.isRunning = false
                self.stats.status = "stopped"
            }
        }
    }

    func handleScenePhaseChanged(isActive: Bool) {
        if isActive {
            UIApplication.shared.isIdleTimerDisabled = true
            if shouldAutoResume && !isRunning {
                // Rebind cleanly on resume because iOS reclaims suspended UDP sockets.
                startViewer()
            } else {
                forceKeyframe()
            }
        } else {
            UIApplication.shared.isIdleTimerDisabled = false
            releaseAllKeys()
            if isRunning {
                // Stop cleanly while backgrounded so we rebind fresh UDP sockets on foreground.
                stopViewer(preserveAutoResume: true)
            }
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

    func notifyFramePresented(frameId: UInt32, presentedTime: Double) {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_frame_presented(handle, frameId, presentedTime)
    }

    func sendTouch(action: Int32, normX: Float, normY: Float) {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_touch(handle, action, normX, normY, 0)
    }

    func forceKeyframe() {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_force_keyframe(handle)
    }

    func releaseAllKeys() {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_release_all_keys(handle)
    }

    func dumpFlightRecorder(reason: String = "ios_manual_dump") {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }

        let stamp = Int(Date().timeIntervalSince1970)
        let dumpURL = documentsDirectory().appendingPathComponent("flight-\(stamp).jsonl")
        let dumpPath = dumpURL.path
        dumpPath.withCString { pathCStr in
            reason.withCString { reasonCStr in
                plugged_in_ios_dump_flight_recorder(handle, pathCStr, reasonCStr)
            }
        }
        DispatchQueue.main.async {
            self.lastFlightDumpMessage = "Dumped \(dumpURL.lastPathComponent)"
        }
    }

    private func startPolling() {
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { [weak self] _ in
            self?.refreshStats()
        }
        refreshStats()
    }

    private func refreshStats() {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()

        guard let rawJson = plugged_in_ios_get_stats_json(handle) else { return }
        defer { plugged_in_ios_free_string(rawJson) }
        let jsonString = String(cString: rawJson)
        guard let data = jsonString.data(using: .utf8),
              let decoded = try? decoder.decode(ProbeStats.self, from: data)
        else {
            return
        }
        self.stats = decoded
    }
}
