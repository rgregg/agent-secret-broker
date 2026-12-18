import Foundation
import Security
import UserNotifications
import ASBApproverKit

/// Local banners for requests that need a human. A banner's identifier is the request id; its
/// category (and so its buttons) comes from the request's `banner_actions`.
///
/// Banner text is design v2's four facts, as the iPhone's push shows them: title the credential, subtitle
/// "<Risk> risk · <machine>", body what the agent is trying to do ("AI: " first when a model wrote it). From an
/// older broker (no `prompt`): title "Secret request [RISK]", body "<credentials> from <client>". Never the
/// target or details.
///
/// "Allow N min" + Deny (ASB_GRANT_DENY_<N>) replaces Approve + Deny where the broker offers a default grant;
/// its button sends the request's own offer for N, checked against the current page like any banner action.
///
/// Every banner here is an approval prompt, someone waiting on an answer, so it is posted as
/// time-sensitive: it breaks through a Focus that allows time-sensitive notifications. That needs the
/// `com.apple.developer.usernotifications.time-sensitive` entitlement, which only a build signed with a
/// provisioning profile carries (see README, "Approval prompts and Focus"); without it macOS delivers the
/// banner at the normal level, and `displayAlert()` says so, so the broker does not hold the phone's push.
@MainActor
final class Notifications: NSObject, UNUserNotificationCenterDelegate {
    static let approveDenyCategory = "ASB_APPROVE_DENY"
    static let denyCategory = "ASB_DENY"
    static let noneCategory = "ASB_NONE"
    /// A request approved only after its review is read in the popover: Review… and Deny.
    static let reviewCategory = "ASB_REVIEW"
    /// A credential request whose value is typed on the approval page: Open to enter value and Deny.
    static let enterValueCategory = "ASB_ENTER_VALUE"
    /// The same two, without Deny: the broker's banner policy offers no Deny (`banner_actions` lacks it).
    static let reviewOnlyCategory = "ASB_REVIEW_ONLY"
    static let enterValueOnlyCategory = "ASB_ENTER_VALUE_ONLY"
    static let reviewAction = "asb.review"
    static let enterValueAction = "asb.enter_value"

    /// A banner button was pressed: (request id, what it picks).
    var onAction: ((String, BannerPick) -> Void)?
    /// The banner itself was clicked, or its Review… button: request id.
    var onOpen: ((String) -> Void)?
    /// The banner's Open to enter value button: request id.
    var onEnterValue: ((String) -> Void)?
    /// A banner was posted (or was already showing): request id. The model sends the display ack.
    var onPosted: ((String) -> Void)?

    private var center: UNUserNotificationCenter { UNUserNotificationCenter.current() }

    /// Sets the delegate and the categories. Call from `applicationWillFinishLaunching`, so a
    /// response that launched the app is delivered.
    func configure() {
        center.delegate = self
        let approve = UNNotificationAction(identifier: Decision.approve.actionID, title: "Approve", options: [])
        let deny = UNNotificationAction(identifier: Decision.deny.actionID, title: "Deny", options: [.destructive])
        let review = UNNotificationAction(identifier: Self.reviewAction, title: "Review…", options: [.foreground])
        let enter = UNNotificationAction(identifier: Self.enterValueAction, title: "Open to enter value",
                                         options: [.foreground])
        let grants = PromptCategory.grantMinutes.map { m in
            UNNotificationCategory(identifier: PromptCategory.grant(minutes: m),
                                   actions: [UNNotificationAction(identifier: PromptCategory.grantAction(minutes: m),
                                                                  title: "Allow " + ApprovalChoices.Duration.minutes(m).label,
                                                                  options: []), deny],
                                   intentIdentifiers: [], options: [])
        }
        center.setNotificationCategories(Set(grants).union([
            UNNotificationCategory(identifier: Self.approveDenyCategory, actions: [approve, deny],
                                   intentIdentifiers: [], options: []),
            UNNotificationCategory(identifier: Self.denyCategory, actions: [deny],
                                   intentIdentifiers: [], options: []),
            UNNotificationCategory(identifier: Self.noneCategory, actions: [],
                                   intentIdentifiers: [], options: []),
            UNNotificationCategory(identifier: Self.reviewCategory, actions: [review, deny],
                                   intentIdentifiers: [], options: []),
            UNNotificationCategory(identifier: Self.enterValueCategory, actions: [enter, deny],
                                   intentIdentifiers: [], options: []),
            UNNotificationCategory(identifier: Self.reviewOnlyCategory, actions: [review],
                                   intentIdentifiers: [], options: []),
            UNNotificationCategory(identifier: Self.enterValueOnlyCategory, actions: [enter],
                                   intentIdentifiers: [], options: []),
        ]))
    }

    /// Asks once for permission to show banners. False when the user said no.
    static func requestAuthorization() async -> Bool {
        do {
            return try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
        } catch {
            return false
        }
    }

    /// Whether banners can be shown right now: authorization `.authorized` or `.provisional`.
    /// Focus / Do Not Disturb is not visible here and still counts as allowed.
    nonisolated static func bannersAllowed() async -> Bool {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        switch settings.authorizationStatus {
        case .authorized, .provisional:
            return true
        default:
            return false
        }
    }

    /// The display ack for a banner posted now (`DisplayAlert.forMacBanner`).
    nonisolated static func displayAlert() async -> DisplayAlert {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        return DisplayAlert.forMacBanner(authorized: settings.authorizationStatus == .authorized,
                                         alertsOn: settings.alertSetting == .enabled && settings.alertStyle != .none,
                                         entitled: hasTimeSensitiveEntitlement,
                                         timeSensitive: settings.timeSensitiveSetting == .enabled)
    }

    /// Whether this build's signature carries the time-sensitive entitlement (only a build signed with the
    /// provisioning profile does). Read once from the running process's own code signature.
    nonisolated static let hasTimeSensitiveEntitlement: Bool = {
        guard let task = SecTaskCreateFromSelf(nil) else { return false }
        let value = SecTaskCopyValueForEntitlement(
            task, "com.apple.developer.usernotifications.time-sensitive" as CFString, nil)
        return (value as? Bool) == true
    }()

    // MARK: - Content

    /// The banner's category: `PendingRequest.bannerButtons` (Deny only when the broker offers one on banners).
    static func category(for request: PendingRequest) -> String {
        switch request.bannerButtons {
        case .enterValue(let deny):
            return deny ? enterValueCategory : enterValueOnlyCategory
        case .review(let deny):
            return deny ? reviewCategory : reviewOnlyCategory
        case .approveDeny:
            // design v2: "Allow N min" in place of Approve when the broker offers a timed approval by default
            if let g = request.defaultGrant, case .grant(_, let m) = g, PromptCategory.grantMinutes.contains(m) {
                return PromptCategory.grant(minutes: m)
            }
            return approveDenyCategory
        case .deny:
            return denyCategory
        case .empty:
            return noneCategory
        }
    }

    static func title(for request: PendingRequest) -> String {
        if let p = request.prompt, !p.credential.isEmpty {
            return p.credential
        }
        if let level = request.risk?.level, !level.isEmpty {
            return "Secret request [\(level.uppercased())]"
        }
        return "Secret request"
    }

    /// "<Risk> risk · <machine>" (design v2), or nothing from an older broker.
    static func subtitle(for request: PendingRequest) -> String {
        guard let p = request.prompt else { return "" }
        let risk: String
        switch p.risk?.lowercased() {
        case "low": risk = "Low risk"
        case "medium": risk = "Medium risk"
        case "high", "critical": risk = "High risk"
        default: risk = "Unrated"
        }
        return p.machine.isEmpty ? risk : risk + " · " + p.machine
    }

    static func body(for request: PendingRequest) -> String {
        if let p = request.prompt, !p.description.isEmpty {
            return (p.ai ? "AI: " : "") + p.description
        }
        let names = request.credentials.isEmpty ? request.mode : request.credentials.joined(separator: ", ")
        let client = request.client.name ?? request.client.id ?? "an unknown client"
        return "\(names) from \(client)"
    }

    // MARK: - Posting and removing

    func post(_ request: PendingRequest) {
        let content = UNMutableNotificationContent()
        content.title = Self.title(for: request)
        content.subtitle = Self.subtitle(for: request)
        content.body = Self.body(for: request)
        content.categoryIdentifier = Self.category(for: request)
        content.sound = .default
        // An approval prompt: break through Focus where allowed (see the type's comment).
        content.interruptionLevel = .timeSensitive
        content.relevanceScore = 1
        let id = request.id
        let note = UNNotificationRequest(identifier: id, content: content, trigger: nil)
        // After a relaunch every notified request is "new" to the feed: do not alert twice for a
        // banner that is still on screen.
        center.getDeliveredNotifications { delivered in
            let shown = delivered.contains { $0.request.identifier == id }
            Task { @MainActor [weak self] in
                guard let self else { return }
                if shown {
                    // still on screen (a relaunch): re-ack with the settings as they are now
                    if DisplayAckReporter.shouldAck(alreadyShown: true, addFailed: false) { self.onPosted?(id) }
                    return
                }
                self.center.add(note) { error in
                    if let error {
                        appLog.error("banner for \(id, privacy: .public) not posted: \(error.localizedDescription, privacy: .public)")
                    }
                    // not posted: no ack, so the broker sends the push
                    guard DisplayAckReporter.shouldAck(alreadyShown: false, addFailed: error != nil) else { return }
                    Task { @MainActor [weak self] in
                        self?.onPosted?(id)
                    }
                }
            }
        }
    }

    /// Replaces the banner of a request that settled without a decision from this app with one saying how it
    /// ended ("Expired: ...", "Approved elsewhere: ..."): no buttons, no sound, not time-sensitive. Clicking it
    /// opens the popover, where an expired one is listed under Missed.
    func postSettled(_ banner: SettledBanner) {
        let content = UNMutableNotificationContent()
        content.title = banner.title
        content.body = banner.body
        content.categoryIdentifier = Self.noneCategory
        content.interruptionLevel = .passive
        let note = UNNotificationRequest(identifier: banner.id, content: content, trigger: nil)
        center.add(note) { error in
            if let error {
                appLog.error("settled banner for \(banner.id, privacy: .public) not posted: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    func removeDelivered(_ ids: [String]) {
        guard !ids.isEmpty else { return }
        center.removeDeliveredNotifications(withIdentifiers: ids)
        center.removePendingNotificationRequests(withIdentifiers: ids)
    }

    /// Removes delivered banners whose request is no longer pending.
    func removeDelivered(notIn pending: Set<String>) {
        center.getDeliveredNotifications { delivered in
            let stale = delivered.map { $0.request.identifier }.filter { !pending.contains($0) }
            guard !stale.isEmpty else { return }
            Task { @MainActor [weak self] in
                self?.removeDelivered(stale)
            }
        }
    }

    func removeAllDelivered() {
        center.removeAllDeliveredNotifications()
        center.removeAllPendingNotificationRequests()
    }

    // MARK: - UNUserNotificationCenterDelegate

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                            willPresent notification: UNNotification,
                                            withCompletionHandler completionHandler:
                                            @escaping (UNNotificationPresentationOptions) -> Void) {
        // Show the banner even while the popover (and so the app) is active.
        completionHandler([.banner, .list, .sound])
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                            didReceive response: UNNotificationResponse,
                                            withCompletionHandler completionHandler: @escaping () -> Void) {
        let id = response.notification.request.identifier
        let action = response.actionIdentifier
        Task { @MainActor [weak self] in
            self?.handleResponse(id: id, action: action)
        }
        completionHandler()
    }

    private func handleResponse(id: String, action: String) {
        switch action {
        case UNNotificationDefaultActionIdentifier:
            onOpen?(id)
        case UNNotificationDismissActionIdentifier:
            break
        case Self.reviewAction:
            onOpen?(id)
        case Self.enterValueAction:
            onEnterValue?(id)
        default:
            // Only the buttons the categories define; anything else is ignored.
            if let minutes = PromptCategory.grantMinutes(fromAction: action) {
                onAction?(id, .grant(minutes: minutes))
                return
            }
            guard let decision = Decision(actionID: action), decision == .approve || decision == .deny else { return }
            onAction?(id, .decision(decision))
        }
    }
}

/// What a banner button picks: a decision, or "Allow N min" (resolved against the request as listed when sent).
enum BannerPick: Equatable {
    case decision(Decision)
    case grant(minutes: Int)

    /// The decision for `request`, or nil when it no longer offers it from a banner (no Approve on its banner, a
    /// review to read, or no timed approval for N).
    func resolve(_ request: PendingRequest) -> Decision? {
        let d: Decision?
        switch self {
        case .decision(let decision):
            d = request.bannerActions.contains(decision) ? decision : nil
        case .grant(let minutes):
            d = request.bannerActions.contains(.approve) ? request.notificationGrant(minutes: minutes) : nil
        }
        guard let d, request.actions.contains(d) else { return nil }
        return d
    }
}
