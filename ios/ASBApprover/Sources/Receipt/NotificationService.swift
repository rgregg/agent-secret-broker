import Foundation
import UserNotifications
import ASBApproverKit

/// Runs when an approval prompt arrives (the push has `mutable-content`), before iOS shows it. It posts the delivery
/// receipt (`POST /v1/approver/receipt`, the nonce from the push, no token) and, under the "every approval" Face ID
/// setting, swaps an Approve/Deny prompt for the category whose Approve opens the app first. It never changes the
/// text and never blocks the prompt: whatever happens, the content is delivered (at the latest when iOS says time is up).
final class NotificationService: UNNotificationServiceExtension {
    private let lock = NSLock()
    private var contentHandler: ((UNNotificationContent) -> Void)?
    private var content: UNNotificationContent?
    private var task: Task<Void, Never>?

    override func didReceive(_ request: UNNotificationRequest,
                             withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        let mutable = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        guard case .prompt(let prompt) = PushPayload(userInfo: request.content.userInfo) else {
            contentHandler(request.content)
            return
        }
        let settings = SharedSettings(bundle: .main)
        mutable.categoryIdentifier = PromptCategory.shown(broker: mutable.categoryIdentifier,
                                                          policy: settings?.faceIDPolicy ?? .highRisk)
        lock.lock()
        self.contentHandler = contentHandler
        self.content = mutable
        lock.unlock()
        guard let base = settings?.brokerURL, settings?.deviceID == nil || settings?.deviceID == prompt.deviceID else {
            finish()
            return
        }
        task = Task { [weak self] in
            let s = await UNUserNotificationCenter.current().notificationSettings()
            let authorized = s.authorizationStatus == .authorized || s.authorizationStatus == .provisional
            let alerts = s.alertSetting == .enabled || s.lockScreenSetting == .enabled
                || s.notificationCenterSetting == .enabled
            let alert = ReceiptAlert.classify(authorized: authorized, alertsEnabled: alerts,
                                              timeSensitiveEnabled: s.timeSensitiveSetting == .enabled)
            _ = try? await APIClient.postReceipt(baseURL: base, prompt: prompt, alert: alert)
            self?.finish()
        }
    }

    override func serviceExtensionTimeWillExpire() {
        task?.cancel()
        finish()
    }

    /// Hands the content to iOS exactly once.
    private func finish() {
        lock.lock()
        let handler = contentHandler
        let c = content
        contentHandler = nil
        lock.unlock()
        if let handler, let c {
            handler(c)
        }
    }
}
