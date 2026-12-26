import SwiftUI
import UIKit
import UserNotifications
import ASBApproverKit

@main
struct ASBApproverApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            #if DEBUG
            if let expanded = Demo.expandedState() {
                ExpandedDemoView(state: expanded)       // screenshots of the expanded notification
            } else {
                RootView(model: AppModel.shared)
            }
            #else
            RootView(model: AppModel.shared)
            #endif
        }
        .onChange(of: scenePhase) { _, phase in
            AppModel.shared.scenePhaseChanged(phase)
        }
    }
}

/// Push registration and silent pushes. The notification delegate is set here, at launch, so a notification
/// button that launched the app in the background reaches the model.
@MainActor
final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        AppModel.shared.launch()
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        AppModel.shared.didRegisterForPush(token: deviceToken)
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        AppModel.shared.pushProblem = "This \(AppModel.deviceKind) could not register for notifications "
            + "(\(error.localizedDescription))."
    }

    /// A silent push: a prompt this device got was decided elsewhere or expired. Its notification is removed, with
    /// those of the other requests it lists as settled (`gone`: iOS may have dropped their own silent pushes).
    func application(_ application: UIApplication, didReceiveRemoteNotification userInfo: [AnyHashable: Any],
                     fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void) {
        guard case .resolved(let resolved) = PushPayload(userInfo: userInfo) else {
            completionHandler(.noData)
            return
        }
        PromptNotifications.removeDelivered(requestIDs: resolved.staleRequestIDs) {
            completionHandler(.newData)
        }
        AppModel.shared.forget(requestID: resolved.requestID)
    }
}
