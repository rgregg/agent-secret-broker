import Foundation
import UserNotifications
import ASBApproverKit

/// Runs when an approval prompt arrives (the push has `mutable-content`), before iOS shows it. It posts the delivery
/// receipt (`POST /v1/approver/receipt`, the nonce from the push, no token), best effort. It never changes the content
/// and never holds the prompt back for long: the banner is shown as soon as the receipt is posted, or after
/// `bannerWait` whatever happens to it (the broker is reachable only on the tailnet; without it the post just fails
/// later, and the broker stops expecting receipts from this iPhone after a few missed ones).
final class NotificationService: UNNotificationServiceExtension {
    /// The longest a banner waits for its receipt to be posted.
    static let bannerWait: Duration = .seconds(2)

    private let lock = NSLock()
    private var contentHandler: ((UNNotificationContent) -> Void)?
    private var content: UNNotificationContent?
    private var task: Task<Void, Never>?
    private var timer: Task<Void, Never>?

    override func didReceive(_ request: UNNotificationRequest,
                             withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        guard case .prompt(let prompt) = PushPayload(userInfo: request.content.userInfo) else {
            contentHandler(request.content)
            return
        }
        let settings = SharedSettings(bundle: .main)
        lock.lock()
        self.contentHandler = contentHandler
        self.content = request.content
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
            _ = try? await APIClient.postReceipt(baseURL: base, prompt: prompt, alert: alert, timeout: 10)
            self?.finish()
        }
        // The banner does not wait on the network: after bannerWait it is shown, and the post carries on as long as
        // the extension lives.
        timer = Task { [weak self] in
            try? await Task.sleep(for: Self.bannerWait)
            self?.finish()
        }
    }

    override func serviceExtensionTimeWillExpire() {
        task?.cancel()
        timer?.cancel()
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
