import Foundation
import UserNotifications
import ASBApproverKit

/// The prompt notifications' buttons and what tapping them does. The broker picks each prompt's category
/// (`secret_broker/apns.py`) with the Mac app's banner rules; this registers the buttons for every category.
///
/// - Approve runs without opening the app, but only on an unlocked iPhone: from the Lock Screen iOS asks for Face ID
///   or the passcode first (`.authenticationRequired`). There is no extra check on an unlocked iPhone.
/// - "Allow N min" (design v2, ASB_GRANT_DENY_<N>) is Approve plus a timed approval for N minutes; it needs the same
///   unlock. Its action identifier carries N; the app sends the request's own offer for N (`notificationGrant`).
/// - Deny never asks.
@MainActor
final class PromptNotifications: NSObject, UNUserNotificationCenterDelegate {
    static let approveAction = Decision.approve.actionID
    static let denyAction = Decision.deny.actionID
    static let reviewAction = "asb.review"
    static let enterValueAction = "asb.enter_value"

    /// A button or the notification itself was tapped: (request id, action identifier, what a prompt's notification
    /// said).
    var onResponse: ((String, String, NotificationPreview?) async -> Void)?

    private var center: UNUserNotificationCenter { UNUserNotificationCenter.current() }

    func configure() {
        center.delegate = self
        center.setNotificationCategories(Self.categories())
    }

    static func categories() -> Set<UNNotificationCategory> {
        let approve = UNNotificationAction(identifier: approveAction, title: "Approve", options: [.authenticationRequired])
        let deny = UNNotificationAction(identifier: denyAction, title: "Deny", options: [.destructive])
        let review = UNNotificationAction(identifier: reviewAction, title: "Review…", options: [.foreground])
        let enter = UNNotificationAction(identifier: enterValueAction, title: "Open to enter value",
                                         options: [.foreground])
        // With Show Previews set to Always, a locked iPhone would show the credential names; this is shown instead
        // whenever iOS hides previews.
        func category(_ id: String, _ actions: [UNNotificationAction]) -> UNNotificationCategory {
            UNNotificationCategory(identifier: id, actions: actions, intentIdentifiers: [],
                                   hiddenPreviewsBodyPlaceholder: Self.hiddenPreviewsPlaceholder, options: [])
        }
        let grants = PromptCategory.grantMinutes.map { m in
            category(PromptCategory.grant(minutes: m),
                     [UNNotificationAction(identifier: PromptCategory.grantAction(minutes: m),
                                           title: "Allow " + ApprovalChoices.Duration.minutes(m).label,
                                           options: [.authenticationRequired]), deny])
        }
        return Set(grants).union([
            category(PromptCategory.approveDeny, [approve, deny]),
            category(PromptCategory.deny, [deny]),
            category(PromptCategory.none, []),
            category(PromptCategory.review, [review, deny]),
            category(PromptCategory.reviewOnly, [review]),
            category(PromptCategory.enterValue, [enter, deny]),
            category(PromptCategory.enterValueOnly, [enter]),
        ])
    }

    static let hiddenPreviewsPlaceholder = "Approval needed"

    static func requestAuthorization() async -> Bool {
        (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
    }

    /// Removes the notifications of these requests (a prompt's notification carries its request id in `asb.id`).
    nonisolated static func removeDelivered(requestIDs: Set<String>, then done: (@Sendable () -> Void)? = nil) {
        UNUserNotificationCenter.current().getDeliveredNotifications { delivered in
            let ids = delivered.filter { note in
                if case .prompt(let p) = PushPayload(userInfo: note.request.content.userInfo) {
                    return requestIDs.contains(p.requestID)
                }
                return requestIDs.contains(note.request.identifier)
            }.map { $0.request.identifier }
            UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ids)
            done?()
        }
    }

    /// Removes prompts whose request is no longer pending (decided elsewhere, expired).
    nonisolated static func removeDelivered(notIn pending: Set<String>) {
        UNUserNotificationCenter.current().getDeliveredNotifications { delivered in
            let stale = delivered.compactMap { note -> String? in
                guard case .prompt(let p) = PushPayload(userInfo: note.request.content.userInfo) else { return nil }
                return pending.contains(p.requestID) ? nil : note.request.identifier
            }
            if !stale.isEmpty {
                UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: stale)
            }
        }
    }

    /// A local notice that a decision from a notification could not be sent (the broker was unreachable).
    static func postFailure(requestID: String, _ text: String) {
        let content = UNMutableNotificationContent()
        content.title = "Not sent"
        content.body = text
        content.categoryIdentifier = PromptCategory.none
        content.userInfo = ["asb-failed": requestID]
        let note = UNNotificationRequest(identifier: "asb-failed-\(requestID)", content: content, trigger: nil)
        UNUserNotificationCenter.current().add(note) { _ in }
    }

    // MARK: - UNUserNotificationCenterDelegate

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                            withCompletionHandler completionHandler:
                                            @escaping (UNNotificationPresentationOptions) -> Void) {
        // The list is on screen and updates by itself, but a new prompt still deserves a banner.
        completionHandler([.banner, .list, .sound])
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                            didReceive response: UNNotificationResponse,
                                            withCompletionHandler completionHandler: @escaping () -> Void) {
        let action = response.actionIdentifier
        var requestID: String?
        var preview: NotificationPreview?
        let content = response.notification.request.content
        if case .prompt(let p) = PushPayload(userInfo: content.userInfo) {
            requestID = p.requestID
            preview = NotificationPreview(title: content.title, subtitle: content.subtitle, body: content.body)
        } else if let failed = response.notification.request.content.userInfo["asb-failed"] as? String {
            requestID = failed
        }
        // A notice (YOLO mode, an enrollment) names no request: tapping it just opens the app.
        guard let id = requestID else {
            completionHandler()
            return
        }
        let shown = preview
        // iOS keeps a background launch alive until the handler is called: decide first, then call it.
        Task { @MainActor [weak self] in
            await self?.onResponse?(id, action, shown)
            completionHandler()
        }
    }
}

/// What a prompt's notification said (the broker's APNs alert: the credential, risk and machine, and what the agent
/// is trying to do), shown on the request's screen while the request itself loads. The agent can influence the text:
/// it is shown with `Text(verbatim:)`, labelled as the notification's, and nothing can be decided from it.
struct NotificationPreview: Equatable, Sendable {
    var title: String
    var subtitle: String
    var body: String

    var isEmpty: Bool { title.isEmpty && subtitle.isEmpty && body.isEmpty }
}
