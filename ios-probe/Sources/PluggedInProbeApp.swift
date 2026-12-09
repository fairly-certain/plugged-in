import SwiftUI
import UIKit

@main
struct PluggedInProbeApp: App {
    @StateObject private var controller = ProbeSessionController()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView(controller: controller)
                .onAppear {
                    UIApplication.shared.isIdleTimerDisabled = true
                    if !controller.isRunning {
                        controller.startFromLaunchConfiguration()
                    }
                }
                .onChange(of: scenePhase) { _, newPhase in
                    switch newPhase {
                    case .active:
                        UIApplication.shared.isIdleTimerDisabled = true
                        controller.handleScenePhaseChanged(isActive: true)
                    case .background:
                        controller.handleScenePhaseChanged(isActive: false)
                    case .inactive:
                        controller.releaseAllKeys()
                    @unknown default:
                        break
                    }
                }
        }
    }
}
