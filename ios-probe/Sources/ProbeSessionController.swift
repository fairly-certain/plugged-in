import Combine
import Darwin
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
    var pinned: Bool?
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

/// Minimal POSIX TCP client for headless Seat v2 pinned benchmark rendezvous (`PINNED_READY` ->
/// `ViewerSessionGrant` -> `DONE`).
private final class RendezvousSocket {
    private var fd: Int32 = -1

    init?(host: String, port: UInt16) {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        let portStr = String(port)
        let rc = getaddrinfo(host, portStr, &hints, &res)
        guard rc == 0, let first = res else { return nil }
        defer { freeaddrinfo(first) }

        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur {
            let sock = Darwin.socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if sock >= 0 {
                var tv = timeval(tv_sec: 15, tv_usec: 0)
                setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                if Darwin.connect(sock, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 {
                    self.fd = sock
                    return
                }
                Darwin.close(sock)
            }
            cur = info.pointee.ai_next
        }
        return nil
    }

    deinit {
        close()
    }

    func sendLine(_ line: String) -> Bool {
        guard fd >= 0 else { return false }
        let bytes = Array((line + "\n").utf8)
        return bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return false }
            var sent = 0
            while sent < raw.count {
                let n = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
                if n <= 0 { return false }
                sent += n
            }
            return true
        }
    }

    func readLine(maxBytes: Int = 65536) -> String? {
        guard fd >= 0 else { return nil }
        var data = Data()
        var ch: UInt8 = 0
        while data.count < maxBytes {
            let n = Darwin.recv(fd, &ch, 1, 0)
            if n <= 0 { break }
            if ch == 0x0A { // '\n'
                break
            }
            if ch != 0x0D { // ignore '\r'
                data.append(ch)
            }
        }
        guard !data.isEmpty else { return nil }
        return String(data: data, encoding: .utf8)
    }

    func close() {
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }
}

/// C-compatible trampoline called from Rust's `VO` control leg on every separated `PICR` update.
private func pluggedInIosCursorTrampoline(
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
    let controller = Unmanaged<ProbeSessionController>.fromOpaque(ctx).takeUnretainedValue()
    controller.handleCursorUpdate(
        visible: visible != 0,
        normX: normX,
        normY: normY,
        shapeKind: shapeKind,
        hotspotX: hotspotX,
        hotspotY: hotspotY,
        scale: scale
    )
}

/// Coordinates the Rust `plugged-in-session` viewer handle (legacy unpinned + Seat v2 pinned),
/// zero-copy `MetalVideoRenderer`, separated `PICR` cursor overlay, headless agentic benchmark
/// mode, multi-touch/Pencil/trackpad/keyboard forwarding, and iPadOS lifecycle.
final class ProbeSessionController: ObservableObject {
    @Published var stats = ProbeStats()
    @Published var dialHost: String = ""
    @Published var listenPortText: String = "24940"
    @Published var isRunning: Bool = false
    @Published var traceFileName: String = "viewer.trace.jsonl"
    @Published var flightFileName: String = ""
    @Published var lastFlightDumpMessage: String?
    @Published var trackpadMode: Bool = false

    let renderer: MetalVideoRenderer?

    private let handleLock = NSLock()
    private var viewerHandle: UnsafeMutableRawPointer?
    private weak var metalView: MetalVideoUIView?
    private var pollTimer: Timer?
    private var benchTimer: Timer?
    private var shouldAutoResume = false
    private let decoder = JSONDecoder()

    // Headless agentic Seat v2 pinned benchmark configuration
    private var pinnedBenchMode = false
    private var pinnedDirection: String = "viewer-dials-host"
    private var rendezvousAddr: String = ""
    private var readyFileName: String = "pinned_ready.json"
    private var grantFileName: String = ""
    private var doneFileName: String = "final_stats.json"
    private var durationSecs: Int = 0
    private var benchSocket: RendezvousSocket?
    private var benchCompleted = false

    init() {
        self.renderer = MetalVideoRenderer()
        self.renderer?.onFramePresented = { [weak self] frameId, presentedTime in
            self?.notifyFramePresented(frameId: frameId, presentedTime: presentedTime)
        }
        self.renderer?.onFrameOverwritten = { [weak self] frameId in
            self?.notifyFrameOverwritten(frameId: frameId)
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
        if let envFlight = env["PLUGGED_IN_FLIGHT_FILE"], !envFlight.isEmpty {
            flightFileName = envFlight
        }
        if env["PLUGGED_IN_PINNED_BENCH"] == "1" {
            pinnedBenchMode = true
        }
        if let envRdv = env["PLUGGED_IN_RENDEZVOUS"], !envRdv.isEmpty {
            rendezvousAddr = envRdv
        }
        if let envGrant = env["PLUGGED_IN_GRANT_FILE"], !envGrant.isEmpty {
            grantFileName = envGrant
        }
        if let envDur = env["PLUGGED_IN_DURATION_S"], let d = Int(envDur), d > 0 {
            durationSecs = d
        }

        let args = ProcessInfo.processInfo.arguments
        var idx = 1
        while idx < args.count {
            let arg = args[idx]
            if (arg == "--dial" || arg == "--dial-host"), idx + 1 < args.count {
                dialHost = args[idx + 1]
                idx += 2
            } else if arg == "--port", idx + 1 < args.count {
                listenPortText = args[idx + 1]
                idx += 2
            } else if (arg == "--trace" || arg == "--trace-out"), idx + 1 < args.count {
                traceFileName = args[idx + 1]
                idx += 2
            } else if arg == "--flight-out", idx + 1 < args.count {
                flightFileName = args[idx + 1]
                idx += 2
            } else if arg == "--pinned-bench" {
                pinnedBenchMode = true
                idx += 1
            } else if arg == "--direction", idx + 1 < args.count {
                pinnedDirection = args[idx + 1]
                idx += 2
            } else if arg == "--rendezvous", idx + 1 < args.count {
                rendezvousAddr = args[idx + 1]
                idx += 2
            } else if arg == "--ready-file", idx + 1 < args.count {
                readyFileName = args[idx + 1]
                idx += 2
            } else if arg == "--grant-file", idx + 1 < args.count {
                grantFileName = args[idx + 1]
                idx += 2
            } else if arg == "--done-file", idx + 1 < args.count {
                doneFileName = args[idx + 1]
                idx += 2
            } else if arg == "--duration-s", idx + 1 < args.count {
                durationSecs = Int(args[idx + 1]) ?? 0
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

    private func resolveDocumentURL(_ nameOrPath: String) -> URL {
        if nameOrPath.hasPrefix("/") {
            return URL(fileURLWithPath: nameOrPath)
        }
        return documentsDirectory().appendingPathComponent(nameOrPath)
    }

    func attachMetalView(_ view: MetalVideoUIView) {
        self.metalView = view
        if let renderer {
            renderer.attach(layer: view.metalLayer)
            view.renderer = renderer
        }
        view.onTouch = { [weak self] action, nx, ny in
            self?.sendTouch(action: action, normX: nx, normY: ny)
        }
        view.onPointerMove = { [weak self] nx, ny in
            self?.sendPointerMove(normX: nx, normY: ny)
        }
        view.onMouseButton = { [weak self] button, pressed in
            self?.sendMouseButton(button: button, pressed: pressed)
        }
        view.onScroll = { [weak self] dx, dy, phase in
            self?.sendScroll(dxPx: dx, dyPx: dy, phase: phase)
        }
        view.onKey = { [weak self] hidUsage, pressed in
            self?.sendKey(hidUsage: hidUsage, pressed: pressed)
        }
    }

    func startFromLaunchConfiguration() {
        UIApplication.shared.isIdleTimerDisabled = true
        if pinnedBenchMode {
            startPinnedBenchmark()
        } else {
            startViewer()
        }
    }

    private static func splitHostPort(_ raw: String) -> (String, UInt16)? {
        guard let colon = raw.lastIndex(of: ":") else { return nil }
        let host = String(raw[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
        let portStr = String(raw[raw.index(after: colon)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, let port = UInt16(portStr), port > 0 else { return nil }
        return (host, port)
    }

    /// Headless Seat v2 pinned benchmark driver: binds VO+VI endpoints, sends `PINNED_READY`
    /// over TCP rendezvous (and writes `Documents/pinned_ready.json`), receives `ViewerSessionGrant`,
    /// runs `spawn_pinned_viewer` for `durationSecs`, flushes `viewer.trace.jsonl`, writes
    /// `Documents/final_stats.json`, and signals `DONE`.
    func startPinnedBenchmark() {
        stopViewer()
        benchCompleted = false

        let docs = documentsDirectory()
        let traceURL = resolveDocumentURL(traceFileName)
        let flightURL: URL? = flightFileName.isEmpty ? nil : resolveDocumentURL(flightFileName)
        let readyURL = resolveDocumentURL(readyFileName)
        let doneURL = resolveDocumentURL(doneFileName)
        try? FileManager.default.removeItem(at: traceURL)
        try? FileManager.default.removeItem(at: doneURL)
        try? FileManager.default.removeItem(at: readyURL)
        if !grantFileName.isEmpty {
            try? FileManager.default.removeItem(at: resolveDocumentURL(grantFileName))
        }
        try? FileManager.default.removeItem(at: docs.appendingPathComponent("final_stats.json"))
        try? FileManager.default.removeItem(at: docs.appendingPathComponent("pinned_ready.json"))

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            var readyPtr: UnsafeMutablePointer<CChar>? = nil
            let dirCode: Int32 = (self.pinnedDirection == "host-dials-viewer" || self.pinnedDirection == "host_dials_viewer") ? 1 : 0
            guard let prepared = plugged_in_ios_prepare_pinned_viewer_for_direction(dirCode, &readyPtr),
                  let readyCStr = readyPtr
            else {
                DispatchQueue.main.async {
                    self.stats.status = "error"
                    self.stats.notice = "prepare_pinned_viewer failed"
                }
                return
            }
            let readyJson = String(cString: readyCStr)
            plugged_in_ios_free_string(readyCStr)

            try? readyJson.write(to: readyURL, atomically: true, encoding: .utf8)
            if readyURL.lastPathComponent != "pinned_ready.json" {
                try? readyJson.write(
                    to: docs.appendingPathComponent("pinned_ready.json"),
                    atomically: true,
                    encoding: .utf8
                )
            }

            var grantJson: String? = nil
            var sock: RendezvousSocket? = nil

            if !self.rendezvousAddr.isEmpty, let (host, port) = Self.splitHostPort(self.rendezvousAddr) {
                for _ in 0..<20 {
                    if let s = RendezvousSocket(host: host, port: port) {
                        sock = s
                        break
                    }
                    Thread.sleep(forTimeInterval: 0.15)
                }
                if let s = sock, s.sendLine("PINNED_READY " + readyJson) {
                    grantJson = s.readLine()
                }
            } else if !self.grantFileName.isEmpty {
                let grantURL = self.resolveDocumentURL(self.grantFileName)
                let deadline = Date().addingTimeInterval(20.0)
                while Date() < deadline {
                    if let text = try? String(contentsOf: grantURL, encoding: .utf8),
                       !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    {
                        grantJson = text.trimmingCharacters(in: .whitespacesAndNewlines)
                        break
                    }
                    Thread.sleep(forTimeInterval: 0.1)
                }
            }

            guard let grant = grantJson, !grant.isEmpty else {
                plugged_in_ios_cancel_prepared_pinned_viewer(prepared)
                sock?.close()
                DispatchQueue.main.async {
                    self.stats.status = "error"
                    self.stats.notice = "pinned benchmark timed out waiting for grant"
                }
                return
            }

            let tracePath = traceURL.path
            let flightPath = flightURL?.path ?? ""
            let selfPtr = Unmanaged.passUnretained(self).toOpaque()
            let rawHandle: UnsafeMutableRawPointer? = grant.withCString { grantCStr in
                tracePath.withCString { traceCStr in
                    flightPath.withCString { flightCStr in
                        plugged_in_ios_start_pinned_viewer(
                            prepared,
                            grantCStr,
                            traceCStr,
                            flightPath.isEmpty ? nil : flightCStr,
                            pluggedInIosFrameTrampoline,
                            selfPtr
                        )
                    }
                }
            }

            if let rawHandle {
                plugged_in_ios_set_cursor_callback(rawHandle, pluggedInIosCursorTrampoline, selfPtr)
                plugged_in_ios_set_touch_mode(
                    rawHandle,
                    self.trackpadMode ? Int32(PLUGGED_IN_TOUCH_MODE_TRACKPAD) : Int32(PLUGGED_IN_TOUCH_MODE_DIRECT)
                )
            }

            self.handleLock.lock()
            self.viewerHandle = rawHandle
            self.benchSocket = sock
            self.handleLock.unlock()

            DispatchQueue.main.async {
                UIApplication.shared.isIdleTimerDisabled = true
                self.isRunning = (rawHandle != nil)
                self.startPolling()
                if rawHandle != nil && self.durationSecs > 0 {
                    self.benchTimer?.invalidate()
                    self.benchTimer = Timer.scheduledTimer(
                        withTimeInterval: TimeInterval(self.durationSecs),
                        repeats: false
                    ) { [weak self] _ in
                        self?.finishPinnedBenchmark()
                    }
                }
            }
        }
    }

    private func finishPinnedBenchmark() {
        guard !benchCompleted else { return }
        benchCompleted = true
        benchTimer?.invalidate()
        benchTimer = nil

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            self.handleLock.lock()
            let handle = self.viewerHandle
            let sock = self.benchSocket
            self.benchSocket = nil
            self.handleLock.unlock()

            var finalJson = "{\"status\":\"stopped\"}"
            if let handle, let rawJson = plugged_in_ios_get_stats_json(handle) {
                finalJson = String(cString: rawJson)
                plugged_in_ios_free_string(rawJson)
            }

            // Stop + join viewer thread and flush SessionMeta + viewer.trace.jsonl to disk!
            self.stopViewer(preserveAutoResume: false)

            let docs = self.documentsDirectory()
            let doneURL = self.resolveDocumentURL(self.doneFileName)
            try? finalJson.write(to: doneURL, atomically: true, encoding: .utf8)
            if doneURL.lastPathComponent != "final_stats.json" {
                try? finalJson.write(
                    to: docs.appendingPathComponent("final_stats.json"),
                    atomically: true,
                    encoding: .utf8
                )
            }
            if let sock {
                _ = sock.sendLine("DONE " + finalJson)
                sock.close()
            }
        }
    }

    func startViewer() {
        stopViewer()

        let port = UInt16(listenPortText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 24940
        let trimmedDial = dialHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let traceURL = resolveDocumentURL(traceFileName)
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

        if let rawHandle {
            plugged_in_ios_set_cursor_callback(rawHandle, pluggedInIosCursorTrampoline, selfPtr)
            plugged_in_ios_set_touch_mode(
                rawHandle,
                trackpadMode ? Int32(PLUGGED_IN_TOUCH_MODE_TRACKPAD) : Int32(PLUGGED_IN_TOUCH_MODE_DIRECT)
            )
        }

        handleLock.lock()
        viewerHandle = rawHandle
        handleLock.unlock()

        shouldAutoResume = true
        DispatchQueue.main.async {
            UIApplication.shared.isIdleTimerDisabled = true
            self.isRunning = (rawHandle != nil)
            self.startPolling()
            if rawHandle != nil && self.durationSecs > 0 {
                self.benchTimer?.invalidate()
                self.benchTimer = Timer.scheduledTimer(
                    withTimeInterval: TimeInterval(self.durationSecs),
                    repeats: false
                ) { [weak self] _ in
                    self?.stopViewer(preserveAutoResume: false)
                }
            }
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

        let uiCleanup = {
            self.pollTimer?.invalidate()
            self.pollTimer = nil
            self.benchTimer?.invalidate()
            self.benchTimer = nil
            self.isRunning = false
            self.stats.status = "stopped"
        }
        if Thread.isMainThread {
            uiCleanup()
        } else {
            DispatchQueue.main.async(execute: uiCleanup)
        }
    }

    func handleScenePhaseChanged(isActive: Bool) {
        if isActive {
            UIApplication.shared.isIdleTimerDisabled = true
            if shouldAutoResume && !isRunning && !pinnedBenchMode {
                // Rebind cleanly on resume because iOS reclaims suspended UDP sockets.
                startViewer()
            } else {
                forceKeyframe()
            }
        } else {
            releaseAllKeys()
            if isRunning && !pinnedBenchMode {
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

    func notifyFrameOverwritten(frameId: UInt32) {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_frame_overwritten(handle, frameId)
    }

    func handleCursorUpdate(
        visible: Bool,
        normX: Float,
        normY: Float,
        shapeKind: UInt16,
        hotspotX: Float,
        hotspotY: Float,
        scale: Float
    ) {
        DispatchQueue.main.async { [weak self] in
            self?.metalView?.updateCursor(
                visible: visible,
                normX: normX,
                normY: normY,
                shapeKind: shapeKind,
                hotspotX: hotspotX,
                hotspotY: hotspotY,
                scale: scale
            )
        }
    }

    func setTrackpadMode(_ enabled: Bool) {
        trackpadMode = enabled
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_set_touch_mode(
            handle,
            enabled ? Int32(PLUGGED_IN_TOUCH_MODE_TRACKPAD) : Int32(PLUGGED_IN_TOUCH_MODE_DIRECT)
        )
    }

    func sendTouch(action: Int32, normX: Float, normY: Float) {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_touch(handle, action, normX, normY, 0)
    }

    func sendPointerMove(normX: Float, normY: Float) {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_pointer_move(handle, normX, normY, 0)
    }

    func sendMouseButton(button: UInt16, pressed: Bool) {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_mouse_button(handle, button, pressed ? 1 : 0, 0)
    }

    func sendScroll(dxPx: Float, dyPx: Float, phase: Int32) {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_scroll(handle, dxPx, dyPx, phase, 0)
    }

    func sendKey(hidUsage: UInt16, pressed: Bool) {
        handleLock.lock()
        let handle = viewerHandle
        handleLock.unlock()
        guard let handle else { return }
        plugged_in_ios_send_key(handle, hidUsage, pressed ? 1 : 0, 0)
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
