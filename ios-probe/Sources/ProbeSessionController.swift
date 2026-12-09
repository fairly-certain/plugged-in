import Combine
import Darwin
import Foundation
import Network
import PluggedInAppleSurface
import SwiftUI
import UIKit

/// Minimal POSIX TCP client for headless Seat v2 pinned benchmark rendezvous (`PINNED_READY` ->
/// `ViewerSessionGrant` -> `DONE`).
private final class RendezvousSocket: @unchecked Sendable {
    private var fd: Int32 = -1

    init?(host: String, port: UInt16) {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        let rc = getaddrinfo(host, String(port), &hints, &res)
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
            if ch == 0x0A { break }
            if ch != 0x0D { data.append(ch) }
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

/// Thin probe app controller driving `PluggedInViewerSession` for interactive LAN testing and
/// headless `--pinned-bench` agentic benchmarks via CoreDevice (`xcrun devicectl`).
@MainActor
final class ProbeSessionController: ObservableObject {
    let session = PluggedInViewerSession()

    @Published var dialHost: String = ""
    @Published var listenPortText: String = "24940"
    @Published var traceFileName: String = "viewer.trace.jsonl"
    @Published var flightFileName: String = ""
    @Published var lastFlightDumpMessage: String?
    /// Active uplink as seen by `NWPathMonitor` (`wifi en0`, `cellular pdp_ip0`, `offline`).
    @Published private(set) var networkLabel: String = "unknown"
    /// Count of path transitions forwarded to `notifyNetworkChange` (rebinds).
    @Published private(set) var networkChangeCount: Int = 0

    /// Wi-Fi <-> cellular / ethernet transitions: forwarded to the native session so the Tier 1/2
    /// `quinn` endpoints and the Tier 3 `iroh` rig rebind at once instead of waiting for idle
    /// timeouts.
    private let pathMonitor = NWPathMonitor()
    private let pathQueue = DispatchQueue(label: "dev.pluggedin.probe.network-path", qos: .userInitiated)
    private var lastPathSignature: String?

    private var pinnedBenchMode = false
    private var pinnedDirection: String = "viewer-dials-host"
    private var rendezvousAddr: String = ""
    private var readyFileName: String = "pinned_ready.json"
    private var grantFileName: String = ""
    private var doneFileName: String = "final_stats.json"
    private var durationSecs: Int = 0
    private var benchTimer: Timer?
    private var benchSocket: RendezvousSocket?
    private var benchCompleted = false

    init() {
        parseLaunchConfiguration()
        startNetworkMonitor()
    }

    deinit {
        pathMonitor.cancel()
    }

    private func startNetworkMonitor() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            let (kind, interfaceName) = Self.classify(path)
            Task { @MainActor [weak self] in
                self?.handlePathUpdate(kind: kind, interfaceName: interfaceName)
            }
        }
        pathMonitor.start(queue: pathQueue)
    }

    /// Primary physical uplink of `path` (ignoring `utun` / Tailscale and loopback).
    nonisolated private static func classify(_ path: NWPath) -> (PluggedInNetworkKind, String?) {
        guard path.status == .satisfied else { return (.offline, nil) }
        let physical = path.availableInterfaces.first {
            $0.type == .wifi || $0.type == .cellular || $0.type == .wiredEthernet
        }
        switch physical?.type {
        case .cellular?:
            return (.cellular, physical?.name)
        case .wiredEthernet?:
            return (.ethernet, physical?.name)
        case .wifi?:
            return (.wifi, physical?.name)
        default:
            if path.usesInterfaceType(.cellular) { return (.cellular, nil) }
            if path.usesInterfaceType(.wiredEthernet) { return (.ethernet, nil) }
            return (.wifi, nil)
        }
    }

    private func handlePathUpdate(kind: PluggedInNetworkKind, interfaceName: String?) {
        let label = Self.label(kind) + (interfaceName.map { " \($0)" } ?? "")
        let signature = "\(kind.rawValue)|\(interfaceName ?? "-")"
        networkLabel = label
        defer { lastPathSignature = signature }
        // The first callback reports the launch path: nothing to rebind yet.
        guard let previous = lastPathSignature, previous != signature else { return }
        networkChangeCount += 1
        session.notifyNetworkChange(kind, interfaceName: interfaceName)
    }

    private static func label(_ kind: PluggedInNetworkKind) -> String {
        switch kind {
        case .wifi: return "wifi"
        case .cellular: return "cellular"
        case .ethernet: return "ethernet"
        case .offline: return "offline"
        }
    }

    private func parseLaunchConfiguration() {
        let env = ProcessInfo.processInfo.environment
        if let v = env["PLUGGED_IN_DIAL_HOST"], !v.isEmpty { dialHost = v }
        if let v = env["PLUGGED_IN_LISTEN_PORT"], !v.isEmpty { listenPortText = v }
        if let v = env["PLUGGED_IN_TRACE_FILE"], !v.isEmpty { traceFileName = v }
        if let v = env["PLUGGED_IN_FLIGHT_FILE"], !v.isEmpty { flightFileName = v }
        if env["PLUGGED_IN_PINNED_BENCH"] == "1" { pinnedBenchMode = true }
        if let v = env["PLUGGED_IN_RENDEZVOUS"], !v.isEmpty { rendezvousAddr = v }
        if let v = env["PLUGGED_IN_GRANT_FILE"], !v.isEmpty { grantFileName = v }
        if let v = env["PLUGGED_IN_DURATION_S"], let d = Int(v), d > 0 { durationSecs = d }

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

    nonisolated private static func splitHostPort(_ raw: String) -> (String, UInt16)? {
        guard let colon = raw.lastIndex(of: ":") else { return nil }
        let host = String(raw[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
        let portStr = String(raw[raw.index(after: colon)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, let port = UInt16(portStr), port > 0 else { return nil }
        return (host, port)
    }

    func startFromLaunchConfiguration() {
        UIApplication.shared.isIdleTimerDisabled = true
        if pinnedBenchMode {
            startPinnedBenchmark()
        } else {
            startViewer()
        }
    }

    func handleScenePhase(_ phase: ScenePhase) {
        if phase == .active {
            UIApplication.shared.isIdleTimerDisabled = true
        }
        session.handleScenePhase(phase, autoManageConnection: !pinnedBenchMode)
    }

    func startViewer() {
        stopViewer()
        let port = UInt16(listenPortText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 24940
        let tracePath = resolveDocumentURL(traceFileName).path
        let flightPath = flightFileName.isEmpty ? nil : resolveDocumentURL(flightFileName).path

        UIApplication.shared.isIdleTimerDisabled = true
        let started = session.startUnpinnedViewer(
            dialHost: dialHost,
            listenPort: port,
            tracePath: tracePath,
            flightPath: flightPath
        )
        if started && durationSecs > 0 {
            benchTimer?.invalidate()
            benchTimer = Timer.scheduledTimer(
                withTimeInterval: TimeInterval(durationSecs),
                repeats: false
            ) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.stopViewer()
                }
            }
        }
    }

    func stopViewer() {
        benchTimer?.invalidate()
        benchTimer = nil
        benchSocket?.close()
        benchSocket = nil
        session.stop()
    }

    func dumpFlightRecorder(reason: String = "ios_manual_dump") {
        let stamp = Int(Date().timeIntervalSince1970)
        let dumpURL = documentsDirectory().appendingPathComponent("flight-\(stamp).jsonl")
        session.dumpFlightRecorder(to: dumpURL.path, reason: reason)
        lastFlightDumpMessage = "Dumped \(dumpURL.lastPathComponent)"
    }

    /// Persist an exported flight-recorder bundle (`benchmarks/SCHEMA.md` JSON) to Documents.
    func saveFlightBundle(_ json: String) {
        let stamp = Int(Date().timeIntervalSince1970)
        let url = documentsDirectory().appendingPathComponent("flight-bundle-\(stamp).json")
        do {
            try json.write(to: url, atomically: true, encoding: .utf8)
            lastFlightDumpMessage = "Exported \(url.lastPathComponent)"
        } catch {
            lastFlightDumpMessage = "Bundle export failed: \(error.localizedDescription)"
        }
    }

    /// Headless Seat v2 pinned benchmark driver using `PluggedInViewerSession.preparePinnedViewer`
    /// and `startPinnedViewer`.
    func startPinnedBenchmark() {
        stopViewer()
        benchCompleted = false

        let docs = documentsDirectory()
        let traceURL = resolveDocumentURL(traceFileName)
        let flightURL: URL? = flightFileName.isEmpty ? nil : resolveDocumentURL(flightFileName)
        let readyURL = resolveDocumentURL(readyFileName)
        let doneURL = resolveDocumentURL(doneFileName)
        let grantURL: URL? = grantFileName.isEmpty ? nil : resolveDocumentURL(grantFileName)

        try? FileManager.default.removeItem(at: traceURL)
        try? FileManager.default.removeItem(at: doneURL)
        try? FileManager.default.removeItem(at: readyURL)
        if let grantURL { try? FileManager.default.removeItem(at: grantURL) }
        try? FileManager.default.removeItem(at: docs.appendingPathComponent("final_stats.json"))
        try? FileManager.default.removeItem(at: docs.appendingPathComponent("pinned_ready.json"))

        let direction = PluggedInDialDirection(slug: pinnedDirection)
        guard let advert = session.preparePinnedViewer(direction: direction) else {
            session.setNotice("preparePinnedViewer failed", status: "error")
            return
        }

        let readyJson = advert.rawJson
        try? readyJson.write(to: readyURL, atomically: true, encoding: .utf8)
        if readyURL.lastPathComponent != "pinned_ready.json" {
            try? readyJson.write(
                to: docs.appendingPathComponent("pinned_ready.json"),
                atomically: true,
                encoding: .utf8
            )
        }

        let rdvAddr = rendezvousAddr
        let duration = durationSecs

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var grantJson: String? = nil
            var sock: RendezvousSocket? = nil

            if !rdvAddr.isEmpty, let (host, port) = Self.splitHostPort(rdvAddr) {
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
            } else if let grantURL {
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

            Task { @MainActor [weak self] in
                guard let self else {
                    sock?.close()
                    return
                }
                guard let grant = grantJson, !grant.isEmpty else {
                    self.session.cancelPreparedPinnedViewer()
                    sock?.close()
                    self.session.setNotice("pinned benchmark timed out waiting for grant", status: "error")
                    return
                }

                UIApplication.shared.isIdleTimerDisabled = true
                self.benchSocket = sock
                let started = self.session.startPinnedViewer(
                    grantJson: grant,
                    tracePath: traceURL.path,
                    flightPath: flightURL?.path
                )
                if started && duration > 0 {
                    self.benchTimer?.invalidate()
                    self.benchTimer = Timer.scheduledTimer(
                        withTimeInterval: TimeInterval(duration),
                        repeats: false
                    ) { [weak self] _ in
                        Task { @MainActor [weak self] in
                            await self?.finishPinnedBenchmark()
                        }
                    }
                }
            }
        }
    }

    private func finishPinnedBenchmark() async {
        guard !benchCompleted else { return }
        benchCompleted = true
        benchTimer?.invalidate()
        benchTimer = nil

        let finalJson = session.currentStatsJson()
        let sock = benchSocket
        benchSocket = nil

        // Stop + join viewer thread and flush SessionMeta + viewer.trace.jsonl to disk!
        await session.stopAsync(preserveAutoResume: false)

        let docs = documentsDirectory()
        let doneURL = resolveDocumentURL(doneFileName)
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
