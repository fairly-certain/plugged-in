import PluggedInAppleSurface
import SwiftUI

struct ContentView: View {
    @ObservedObject var controller: ProbeSessionController
    @ObservedObject var session: PluggedInViewerSession
    @State private var showHud: Bool = true
    @State private var showControls: Bool = false
    @State private var showWaterfall: Bool = false

    private var statusColor: Color {
        switch session.stats.status {
        case "live":
            return .green
        case "idle_skipping":
            return .cyan
        case "degraded":
            return .orange
        case "waiting":
            return .yellow
        default:
            return .gray
        }
    }

    var body: some View {
        ZStack(alignment: .topLeading) {
            Color.black.ignoresSafeArea()

            PluggedInVideoSurface(session: session)
                .ignoresSafeArea()

            if showHud {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(statusColor)
                            .frame(width: 9, height: 9)
                        Text("Plugged-In iPadOS")
                            .font(.system(size: 13, weight: .semibold, design: .monospaced))
                        Text(session.stats.status.uppercased())
                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                            .foregroundColor(statusColor)
                        if session.stats.zeroCopy {
                            Text("IOSurface 0-COPY")
                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.green.opacity(0.25))
                                .foregroundColor(.green)
                                .cornerRadius(4)
                        }
                    }

                    Text(
                        String(
                            format: "%ux%u | %.1f fps | dec %.2f ms | %.2f Mbps | RTT %.1f ms",
                            session.stats.width,
                            session.stats.height,
                            session.stats.fps,
                            session.stats.decodeMs,
                            session.stats.bitrateMbps,
                            session.stats.rttMs
                        )
                    )
                    .font(.system(size: 12, design: .monospaced))

                    HStack(spacing: 10) {
                        Text(session.stats.transport ?? "Listen :\(session.stats.listenPort)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.white.opacity(0.8))
                        if let peer = session.stats.peerAddr {
                            Text("peer \(peer)")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.cyan)
                        }
                        Text("frames \(session.stats.framesRendered)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.white.opacity(0.75))
                        Text("net \(controller.networkLabel) (\(controller.networkChangeCount) rebinds)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.white.opacity(0.75))
                    }

                    if let notice = session.stats.notice, !notice.isEmpty {
                        Text(notice)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundColor(.white.opacity(0.7))
                            .lineLimit(1)
                    }

                    if let dumpMsg = controller.lastFlightDumpMessage {
                        Text(dumpMsg)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundColor(.mint)
                    }
                }
                .foregroundColor(.white)
                .padding(10)
                .background(Color.black.opacity(0.62))
                .cornerRadius(10)
                .padding(.top, 12)
                .padding(.leading, 12)
            }

            // Carrier tier + `Relayed · Low-Bandwidth` pill, toggleable 10 Hz waterfall,
            // stress presets and flight-recorder bundle export.
            PluggedInWaterfallHudOverlay(session: session, isExpanded: $showWaterfall) { json in
                controller.saveFlightBundle(json)
            }
            .frame(maxWidth: 420)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomLeading)
            .padding(.bottom, 12)
            .padding(.leading, 4)

            VStack(alignment: .trailing, spacing: 8) {
                HStack(spacing: 8) {
                    Button(session.touchMode == .trackpad ? "Trackpad" : "Direct") {
                        session.touchMode = (session.touchMode == .trackpad) ? .direct : .trackpad
                    }
                    .buttonStyle(HudPillButtonStyle(tint: session.touchMode == .trackpad ? .cyan : .white))

                    Button(showHud ? "Hide HUD" : "HUD") {
                        showHud.toggle()
                    }
                    .buttonStyle(HudPillButtonStyle())

                    Button(showControls ? "Close" : "Controls") {
                        showControls.toggle()
                    }
                    .buttonStyle(HudPillButtonStyle())
                }

                if showControls {
                    VStack(alignment: .leading, spacing: 8) {
                        TextField("Dial host (optional, e.g. 100.x.y.z:24940)", text: $controller.dialHost)
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .font(.system(size: 12, design: .monospaced))

                        TextField("Listen port (24940)", text: $controller.listenPortText)
                            .textFieldStyle(.roundedBorder)
                            .keyboardType(.numberPad)
                            .font(.system(size: 12, design: .monospaced))

                        HStack(spacing: 8) {
                            Button(session.isRunning ? "Restart" : "Start") {
                                controller.startViewer()
                            }
                            .buttonStyle(HudPillButtonStyle(tint: .green))

                            if session.isRunning {
                                Button("Stop") {
                                    controller.stopViewer()
                                }
                                .buttonStyle(HudPillButtonStyle(tint: .red))
                            }

                            Button("IDR") {
                                session.forceKeyframe()
                            }
                            .buttonStyle(HudPillButtonStyle(tint: .cyan))

                            Button("Flight Dump") {
                                controller.dumpFlightRecorder()
                            }
                            .buttonStyle(HudPillButtonStyle(tint: .orange))
                        }
                    }
                    .padding(10)
                    .frame(width: 340)
                    .background(Color.black.opacity(0.78))
                    .cornerRadius(10)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topTrailing)
            .padding(.top, 12)
            .padding(.trailing, 12)
        }
        .statusBarHidden(true)
    }
}

private struct HudPillButtonStyle: ButtonStyle {
    var tint: Color = .white

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 11, weight: .semibold, design: .monospaced))
            .foregroundColor(tint)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(Color.black.opacity(configuration.isPressed ? 0.85 : 0.65))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(tint.opacity(0.45), lineWidth: 1)
            )
            .cornerRadius(8)
    }
}
