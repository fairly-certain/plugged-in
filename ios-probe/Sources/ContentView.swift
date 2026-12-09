import SwiftUI

struct ContentView: View {
    @ObservedObject var controller: ProbeSessionController
    @State private var showHud: Bool = true
    @State private var showControls: Bool = false

    private var statusColor: Color {
        switch controller.stats.status {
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

            MetalVideoView(controller: controller)
                .ignoresSafeArea()

            if showHud {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(statusColor)
                            .frame(width: 9, height: 9)
                        Text("Plugged-In iPadOS")
                            .font(.system(size: 13, weight: .semibold, design: .monospaced))
                        Text(controller.stats.status.uppercased())
                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                            .foregroundColor(statusColor)
                        if controller.stats.zero_copy {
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
                            controller.stats.width,
                            controller.stats.height,
                            controller.stats.fps,
                            controller.stats.decode_ms,
                            controller.stats.bitrate_mbps,
                            controller.stats.rtt_ms
                        )
                    )
                    .font(.system(size: 12, design: .monospaced))

                    HStack(spacing: 10) {
                        Text(controller.stats.transport ?? "Listen :\(controller.stats.listen_port)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.white.opacity(0.8))
                        if let peer = controller.stats.peer_addr {
                            Text("peer \(peer)")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.cyan)
                        }
                        Text("frames \(controller.stats.frames_rendered)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.white.opacity(0.75))
                    }

                    if let notice = controller.stats.notice, !notice.isEmpty {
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

            VStack(alignment: .trailing, spacing: 8) {
                HStack(spacing: 8) {
                    Button(controller.trackpadMode ? "Trackpad" : "Direct") {
                        controller.setTrackpadMode(!controller.trackpadMode)
                    }
                    .buttonStyle(HudPillButtonStyle(tint: controller.trackpadMode ? .cyan : .white))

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
                            Button(controller.isRunning ? "Restart" : "Start") {
                                controller.startViewer()
                            }
                            .buttonStyle(HudPillButtonStyle(tint: .green))

                            if controller.isRunning {
                                Button("Stop") {
                                    controller.stopViewer()
                                }
                                .buttonStyle(HudPillButtonStyle(tint: .red))
                            }

                            Button("IDR") {
                                controller.forceKeyframe()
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
