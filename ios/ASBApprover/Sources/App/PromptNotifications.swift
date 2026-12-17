import Foundation
import UserNotifications
import ASBApproverKit

/// The prompt notifications' buttons and what tapping them does. The broker picks each prompt's category
/// (`secret_broker/apns.py`) with the Mac app's banner rules; this registers the buttons for every category.
///
/// - Approve (`ASB_APPROVE_DENY`) runs without opening the app, but only on an unlocked iPhone: from the lock screen
///   iOS asks for Face ID or the passcode first.
/// - Approve… (`ASB_APPROVE_DENY_CONFIRM`, high risk or "every approval") opens the app, which asks for Face ID or
///   the passcode itself before it sends the approval.
/// - Deny never asks.
@MainActor
final class PromptNotifications: NSObject, UNUserNotificationCenterDelegate {
    static let approveAction = Decision.approve.actionID
    static let denyAction = Decision.deny.actionID
    static let approveConfirmAction = "asb.approve_confirm"
    static let reviewAction = "asb.review"
    static let enterValueAction = "asb.enter_value"

    /// A button or the notification itself was tapped: (request id, action identifier, risk level).
    var onResponse: ((String, String, String?) async -> Void)?

    private var center: UNUserNotificationCenter { UNUserNotificationCenter.current() }

    func configure() {
        center.delegate = self
        center.setNotificationCategories(Self.categories())
    }

    static func categories() -> Set<UNNotificationCategory> {
        let approve = UNNotificationAction(identifier: approveAction, title: "Approve", options: [.authenticationRequired])
        let approveConfirm = UNNotificationAction(identifier: approveConfirmAction, title: "Approve…",
                                                  options: [.foreground, .authenticationRequired])
        let deny = UNNotificationAction(identifier: denyAction, title: "Deny", options: [.destructive])
        let review = UNNotificationAction(identifier: reviewAction, title: "Review…", options: [.foreground])
        let enter = UNNotificationAction(identifier: enterValueAction, title: "Open to enter value",
                                         options: [.foreground])
        func category(_ id: String, _ actions: [UNNotificationAction]) -> UNNotificationCategory {
            UNNotificationCategory(identifier: id, actions: actions, intentIdentifiers: [], options: [])
        }
        return [
            category(PromptCategory.approveDeny, [approve, deny]),
            category(PromptCategory.approveDenyConfirm, [approveConfirm, deny]),
            category(PromptCategory.deny, [deny]),
            category(PromptCategory.none, []),
            category(PromptCategory.review, [review, deny]),
            category(PromptCategory.reviewOnly, [review]),
            category(PromptCategory.enterValue, [enter, deny]),
            category(PromptCategory.enterValueOnly, [enter]),
        ]
    }

    static func requestAuthorization() async -> Bool {
        (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
    }

    /// Removes the notifications of these requests (a prompt's notification carries its request id in `asb.id`).
    nonisolated static func removeDelivered(requestIDs: Set<String>, then done: (@Sendable () -> Void)? = nil) {
        let center = UNUserNotificationCenter.current()
        center.getDeliveredNotifications { delivered in
            let ids = delivered.filter { note in
                if case .prompt(let p) = PushPayload(userInfo: note.request.content.userInfo) {
                    return requestIDs.contains(p.requestID)
                }
                return requestIDs.contains(note.request.identifier)
            }.map { $0.request.identifier }
            center.removeDeliveredNotifications(withIdentifiers: ids)
            done?()
        }
    }

    /// Removes prompts whose request is no longer pending (decided elsewhere, expired).
    nonisolated static func removeDelivered(notIn pending: Set<String>) {
        let center = UNUserNotificationCenter.current()
        center.getDeliveredNotifications { delivered in
            let stale = delivered.compactMap { note -> String? in
                guard case .prompt(let p) = PushPayload(userInfo: note.request.content.userInfo) else { return nil }
                return pending.contains(p.requestID) ? nil : note.request.identifier
            }
            if !stale.isEmpty {
                center.removeDeliveredNotifications(withIdentifiers: stale)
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
        var requestID = response.notification.request.identifier
        var risk: String?
        if case .prompt(let p) = PushPayload(userInfo: response.notification.request.content.userInfo) {
            requestID = p.requestID
            risk = p.risk
        } else if let failed = response.notification.request.content.userInfo["asb-failed"] as? String {
            requestID = failed
        }
        let id = requestID
        let level = risk
        // iOS keeps a background launch alive until the handler is called: decide first, then call it.
        Task { @MainActor [weak self] in
            await self?.onResponse?(id, action, level)
            completionHandler()
        }
    }
}
