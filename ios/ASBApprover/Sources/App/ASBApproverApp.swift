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
    /// The UI tests' launch argument: post a prompt notification once the app is in the background (the test pressed
    /// Home), so the test can open it from the Home Screen and check that the expanded notification (the Content
    /// extension) shows.
    static let testNotificationArgument = "-asb-test-notification"
    /// Debug builds only: the request a UI test's notification carries (`NotificationViewController.testRequest`).
    static let testRequestKey = "asb-uitest-request"

    static func testRequest() -> (id: String, json: String) {
        let args = ProcessInfo.processInfo.arguments
        if let i = args.firstIndex(of: testNotificationArgument), i + 1 < args.count,
           args[i + 1].hasPrefix("exec-script"),
           var view = try? JSONSerialization.jsonObject(with: Data(execScriptView.utf8)) as? [String: Any] {
            let now = Date().timeIntervalSince1970
            view["created"] = now - 5
            view["expires"] = now + 600
            if args[i + 1] == "exec-script-long", var review = view["review"] as? [String: Any],
               let text = review["text"] as? String {
                // Taller than any screen: the card is cut to fit, with "More details shows all of it".
                let lines = (1...80).map { "| echo step \($0)" }.joined(separator: "\n")
                review["text"] = text.replacingOccurrences(of: "| echo done\n", with: lines + "\n| echo done\n")
                view["review"] = review
            }
            let data = (try? JSONSerialization.data(withJSONObject: view)) ?? Data()
            return (view["id"] as? String ?? "", String(data: data, encoding: .utf8) ?? "")
        }
        let r = Demo.execRequest
        // snake_case keys, as the broker sends them (the extension decodes with `JSONDecoder.approverAPI()`).
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        return (r.id, (try? encoder.encode(r)).flatMap { String(data: $0, encoding: .utf8) } ?? "")
    }

    /// The broker's view of an `asb exec --script` request (secret_broker/approver_api.py `request_view`, from its
    /// tests' fixtures): a reviewed kind, so its notification's category is ASB_REVIEW.
    static let execScriptView = #"""
{"id":"uitest-exec-script","mode":"exec","created":1798530453.036282,"expires":1798531353.036282,"credentials":["deploy"],"client":{"name":"exec-agent","id":"c-f1c8a330"},"summary":"Does a thing","summary_source":"model","risk":{"level":"high","reasons":["a script: only the risk model can rate it","no model verdict; treated as high"]},"target":"run on nas.example.com as ryan: a script","target_complete":false,"details":null,"notified":false,"banner_actions":[],"actions":["deny","approve","grant:exact:5","grant:exact:15","grant:exact:30","grant:exact:60","grant:host:15","grant:host:60","grant:host:240","grant:any:5","grant:any:15","grant:any:30","grant:any:60"],"browser_url":"https://secrets.example/a/lhyU0j-_GH4stMwDu6JFA6xWk47cZlSz","always_scope":null,"grant_labels":{"exact":"this exact request again on ryan@nas.example.com","host":"every remote command on ryan@nas.example.com with this credential, whatever the command or its risk rating","any":"anything with this credential on ryan@nas.example.com: remote commands, SSH logins"},"grant_confirm":{"host":"Approve every remote command on ryan@nas.example.com with this credential, whatever the command or its risk rating for the chosen time? Every command this machine sends there runs without asking until then, even one rated high. Each is still recorded in the audit log with its full command, and what it changes stays after the grant ends.","any":"Approve anything with this credential on ryan@nas.example.com: remote commands, SSH logins for the chosen time? Every matching request from this machine is approved without asking until then, whatever its risk rating. What it changes stays after the grant ends."},"prompt":{"credential":"deploy","description":"Does a thing","short":"Does a thing","ai":true,"risk":"high","machine":"exec-agent"},"default_minutes":30,"default_grant":"grant:exact:30","review":{"text":"Run on nas.example.com as ryan (port 22, timeout 60s) for 127.0.0.1:\n\nbash script, SHA-256 f448a2f04e7c24ccfddd67043adf082058c9ca6f321970f1b76798e9ef19f4cc, every line after `| `:\n\n| #!/bin/bash\n| set -euo pipefail\n| echo \"host: $(hostname)\"\n| uptime\n| df -h / | tail -n 1\n| free -m | awk 'NR==2{print \"mem used: \" $3 \" MB\"}'\n| echo done\n| \n\nAn agent asked the broker to run this on a remote host over SSH. The text shown is exactly what will run. Approve only a command you recognise and meant to allow.","approve_label":"Approve","confirm":null,"digest":"cc670637927891fe05d8725a6b0d828acb0432217998da3f1538c635ba963263"},"hold":null,"entry_url":null}
"""#

    static func postTestNotification() {
        Task {
            let center = UNUserNotificationCenter.current()
            center.removePendingNotificationRequests(withIdentifiers: ["asb-uitest"])
            center.removeDeliveredNotifications(withIdentifiers: ["asb-uitest"])
            guard (try? await center.requestAuthorization(options: [.alert, .sound])) == true else { return }
            // Shown on the Home Screen: only once the test has left the app.
            for await _ in NotificationCenter.default.notifications(named: UIApplication.didEnterBackgroundNotification) {
                break
            }
            let content = UNMutableNotificationContent()
            content.title = "UI test prompt"
            content.body = "Waiting for your approval"
            content.categoryIdentifier = PromptCategory.review
            // The request itself, so the Content extension shows it ready (with its buttons) without a session:
            // the demo's one-line remote command, or (`-asb-test-notification exec-script`) the broker's own view of
            // an `asb exec --script` request, as GET /pending sends it (ASB_REVIEW, a review with the whole script).
            let (id, json) = Self.testRequest()
            content.userInfo = ["asb": ["v": 1, "id": id, "dev": "uitest-device", "rc": "uitest-nonce-0123456789"],
                                Self.testRequestKey: json]
            let trigger = UNTimeIntervalNotificationTrigger(timeInterval: 1, repeats: false)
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
