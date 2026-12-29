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
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains(Self.testNotificationArgument) {
            Self.postTestNotification()
        }
        #endif
        return true
    }

    #if DEBUG
    /// The UI tests' launch argument: post a prompt notification a few seconds later, so the test can open it from
    /// the Home Screen and check that the expanded notification (the Content extension) shows.
    static let testNotificationArgument = "-asb-test-notification"
    /// Debug builds only: the request a UI test's notification carries (`NotificationViewController.testRequest`).
    static let testRequestKey = "asb-uitest-request"

    static func postTestNotification() {
        Task {
            let center = UNUserNotificationCenter.current()
            guard (try? await center.requestAuthorization(options: [.alert, .sound])) == true else { return }
            let content = UNMutableNotificationContent()
            content.title = "UI test prompt"
            content.body = "Waiting for your approval"
            content.categoryIdentifier = PromptCategory.review
            // The request itself, so the Content extension shows it ready (with its buttons) without a session.
            let r = Demo.execRequest
            let json = (try? JSONEncoder().encode(r)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
            content.userInfo = ["asb": ["v": 1, "id": r.id, "dev": "uitest-device", "rc": "uitest-nonce-0123456789"],
                                Self.testRequestKey: json]
            let trigger = UNTimeIntervalNotificationTrigger(timeInterval: 4, repeats: false)
            try? await center.add(UNNotificationRequest(identifier: "asb-uitest", content: content, trigger: trigger))
        }
    }
    #endif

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
