import SwiftUI

/// Optional toggleable HUD overlay for a `PluggedInViewerSession`:
/// - carrier tier badge and the **`Relayed · Low-Bandwidth`** pill while relayed over
///   HTTPS/TCP (`CappedRecovery`: `<= 1.5 Mbps`, `<= 30 fps`);
/// - 10 Hz stacked latency waterfall (wire RTT / decode / present-to-vsync) for the last ~10 s;
/// - stress preset picker with run / stop and flight-recorder bundle export.
///
/// ```swift
/// ZStack(alignment: .topLeading) {
///     PluggedInVideoContainer(session: session)
///     PluggedInWaterfallHudOverlay(session: session, isExpanded: $showHud) { json in
///         // share or persist the SCHEMA.md bundle
///     }
/// }
/// ```
public struct PluggedInWaterfallHudOverlay: View {
    @ObservedObject private var session: PluggedInViewerSession
    @Binding private var isExpanded: Bool
    @State private var preset: PluggedInStressPreset = .pathRoam
    private let onExport: ((String) -> Void)?

    public init(
        session: PluggedInViewerSession,
        isExpanded: Binding<Bool>,
        onExport: ((String) -> Void)? = nil
    ) {
        self.session = session
        self._isExpanded = isExpanded
        self.onExport = onExport
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            header
            if isExpanded {
                waterfall
                    .frame(height: 64)
                metrics
                stressControls
            }
        }
        .padding(8)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .padding(8)
        .accessibilityElement(children: .contain)
    }

    private var header: some View {
        HStack(spacing: 6) {
            Text(session.wanHud.carrierTier.label)
                .font(.caption.weight(.semibold))
                .accessibilityLabel("Network path \(session.wanHud.carrierTier.label)")
            if let pill = session.wanHud.pillLabel, session.wanHud.isRelayedLowBandwidth {
                Text(pill)
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(Color.orange.opacity(0.85)))
                    .foregroundStyle(.white)
            }
            Spacer(minLength: 4)
            Button {
                isExpanded.toggle()
            } label: {
                Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                    .font(.caption)
                    .frame(minWidth: 28, minHeight: 28)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(isExpanded ? "Collapse HUD" : "Expand HUD")
        }
    }

    private var waterfall: some View {
        let samples = session.waterfallHistory
        return Canvas { ctx, size in
            guard !samples.isEmpty else { return }
            let maxUs = max(
                samples.map { Double($0.wireRttUs + $0.decodeUs + $0.presentToVsyncUs) }.max() ?? 1,
                16_667
            )
            let barWidth = size.width / CGFloat(max(samples.count, 1))
            for (i, s) in samples.enumerated() {
                let x = CGFloat(i) * barWidth
                var y = size.height
                let segments: [(UInt32, Color)] = [
                    (s.wireRttUs, .blue),
                    (s.decodeUs, .green),
                    (s.presentToVsyncUs, .purple),
                ]
                for (us, color) in segments where us > 0 {
                    let h = CGFloat(Double(us) / maxUs) * size.height
                    let rect = CGRect(x: x, y: y - h, width: max(barWidth - 1, 1), height: h)
                    ctx.fill(Path(rect), with: .color(s.relayedLowBandwidth ? color.opacity(0.55) : color))
                    y -= h
                }
            }
        }
        .accessibilityLabel("Latency waterfall")
    }

    private var metrics: some View {
        let last = session.waterfallHistory.last
        return HStack(spacing: 10) {
            Text(String(format: "%.0f fps", session.stats.fps))
            Text(String(format: "%.1f Mbps", session.stats.bitrateMbps))
            Text(String(format: "%.0f ms RTT", session.stats.rttMs))
            if let last, last.activeStressStage != "idle" {
                Text(last.activeStressStage)
                    .foregroundStyle(.orange)
            }
        }
        .font(.caption2.monospacedDigit())
    }

    private var stressControls: some View {
        HStack(spacing: 8) {
            Picker("Stress", selection: $preset) {
                ForEach(PluggedInStressPreset.allCases) { p in
                    Text(p.label).tag(p)
                }
            }
            .pickerStyle(.menu)
            .font(.caption)
            if session.wanHud.stress.armed {
                Button("Stop") { session.stopStress() }
                    .font(.caption.weight(.semibold))
            } else {
                Button("Run") { _ = session.startStress(preset) }
                    .font(.caption.weight(.semibold))
            }
            Button("Export") {
                onExport?(session.exportFlightRecorderBundleJson())
            }
            .font(.caption)
            .disabled(onExport == nil)
        }
    }
}
