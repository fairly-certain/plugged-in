import PluggedInAppleSurface
import SwiftUI
import UIKit

@main
struct PluggedInProbeApp: App {
    @StateObject private var controller = ProbeSessionController()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView(controller: controller, session: controller.session)
                .onAppear {
                    UIApplication.shared.isIdleTimerDisabled = true
                    if !controller.session.isRunning {
                        controller.startFromLaunchConfiguration()
                    }
                }
                .onChange(of: scenePhase) { _, newPhase in
                    if newPhase == .active {
                        UIApplication.shared.isIdleTimerDisabled = true
                    }
                    controller.handleScenePhase(newPhase)
                }
        }
    }
}
