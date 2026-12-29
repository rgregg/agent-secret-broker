import Foundation
import Security
import UserNotifications
import ASBApproverKit

/// Local banners for requests that need a human: the approval card, as the iPhone's expanded notification has it.
/// A banner's identifier is the request id; its buttons are the card's (`ExpandedPrompt.actions`): Approve (Touch ID
/// or the password first, in `AppModel`), Decline and More details (the popover, on the request). How long the
/// request is never takes Approve away: what the card cannot approve for what the request is (a value to type, a
/// broker hold, a target the broker cut) has Decline and More details only.
///
/// Banner text: title the credential, subtitle "<Risk> risk · <machine>", body the card's compact text
/// (`ExpandedPrompt.compactText`): what the agent is trying to do first ("AI: " in front when a model wrote it),
/// then a review's question, then what an approval is of. macOS shows as much of it as fits and cuts the rest; More
/// details has all of it. From an older broker (no `prompt`): title "Secret request [RISK]".
///
/// Every banner here is an approval prompt, someone waiting on an answer, so it is posted as
/// time-sensitive: it breaks through a Focus that allows time-sensitive notifications. That needs the
/// `com.apple.developer.usernotifications.time-sensitive` entitlement, which only a build signed with a
/// provisioning profile carries (see README, "Approval prompts and Focus"); without it macOS delivers the
/// banner at the normal level, and `displayAlert()` says so, so the broker does not hold the phone's push.
@MainActor
final class Notifications: NSObject, UNUserNotificationCenterDelegate {
    /// No buttons: a settled request's banner ("Expired: ...").
    static let noneCategory = "ASB_NONE"

    /// A card button that decides (Approve, Decline) was pressed: (request id, its action identifier).
    var onAction: ((String, String) -> Void)?
    /// The banner itself was clicked, or its Review… button: request id.
    var onOpen: ((String) -> Void)?
    /// The banner's Open to enter value button: request id.
    var onEnterValue: ((String) -> Void)?
    /// A banner was posted (or was already showing): request id. The model sends the display ack.
    var onPosted: ((String) -> Void)?

    private var center: UNUserNotificationCenter { UNUserNotificationCenter.current() }

    /// Each request as this process posted its banner: what the banner showed, checked again before an approval
    /// from it is sent (`ExpandedPrompt.resolve`). A banner from before a relaunch has none, so it approves nothing
    /// (More details does).
    private(set) var shown: [String: PendingRequest] = [:]

    /// Sets the delegate and the categories. Call from `applicationWillFinishLaunching`, so a
    /// response that launched the app is delivered.
    func configure() {
        center.delegate = self
        var categories = Set(ExpandedPrompt.actionSets.map { set in
            UNNotificationCategory(identifier: ExpandedPrompt.categoryID(for: set), actions: set.map(Self.action),
                                   intentIdentifiers: [], options: [])
        })
        categories.insert(UNNotificationCategory(identifier: Self.noneCategory, actions: [],
                                                 intentIdentifiers: [], options: []))
        center.setNotificationCategories(categories)
    }

    /// A card button as a banner button: Decline is destructive, More details and Open to enter value bring the app
    /// forward. Approve asks for nothing here: the app asks for Touch ID or the password before it sends anything.
    static func action(_ a: ExpandedAction) -> UNNotificationAction {
        var options: UNNotificationActionOptions = []
        if a.destructive {
            options.insert(.destructive)
        }
        if a.foreground {
            options.insert(.foreground)
        }
        return UNNotificationAction(identifier: a.id, title: a.title, options: options)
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

    /// The banner's category: the card's buttons for the request (`ExpandedPrompt.actions`).
    static func category(for request: PendingRequest) -> String {
        ExpandedPrompt.categoryID(for: ExpandedPrompt.actions(for: request))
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
        case "high": risk = "High risk"
        case "critical": risk = "Critical risk"
        default: risk = "Unrated"
        }
        return p.machine.isEmpty ? risk : risk + " · " + p.machine
    }

    /// The card's compact text, at most `bodyLimit` characters (macOS shows a few lines of it, more when the banner
    /// is expanded; More details has all of it).
    static func body(for request: PendingRequest) -> String {
        let text = ExpandedPrompt.compactText(request)
        return text.count > bodyLimit ? String(text.prefix(bodyLimit - 1)) + "…" : text
    }

    static let bodyLimit = 2000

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
                    // still on screen (a relaunch): re-ack with the settings as they are now. What that banner
                    // showed is not known here, so it approves nothing (`shown` stays empty for it).
                    if DisplayAckReporter.shouldAck(alreadyShown: true, addFailed: false) { self.onPosted?(id) }
                    return
                }
                self.shown[id] = request
                self.center.add(note) { error in
                    if let error {
                        Task { @MainActor [weak self] in
                            if self?.shown[id] == request { self?.shown[id] = nil }
                        }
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
        shown[banner.id] = nil          // nothing to approve from it any more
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
        for id in ids {
            shown[id] = nil
        }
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
        shown = [:]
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
        case ExpandedPrompt.openAction:
            onOpen?(id)                     // More details
        case ExpandedPrompt.enterValueAction:
            onEnterValue?(id)
        default:
            // Only the card's own decisions (Approve, Decline); anything else, a banner from an older version
            // included, is ignored.
            guard let d = ExpandedPrompt.decision(fromAction: action), d == .approve || d == .deny else { return }
            onAction?(id, action)
        }
    }
}
