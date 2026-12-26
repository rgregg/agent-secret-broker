import SwiftUI
import UIKit
import UserNotifications
import UserNotificationsUI
import ASBApproverKit

/// The expanded approval notification (a long press, or pulling the banner down): it fetches the request from the
/// broker, shows all of it (`ExpandedView`), and replaces the banner's buttons with the decisions the request offers
/// now (`ExpandedPrompt.actions`). A decision is sent from here, as the app sends it: the same session (the app
/// group's Keychain item), the same API call, the same `device` label, with the review that was shown. Every button
/// but Deny and Review needs the device unlocked first (`.authenticationRequired`), so nothing is approved from the
/// Lock Screen without Face ID, Touch ID or the passcode.
///
/// Until the request is known, and whenever loading fails, the banner's own buttons stay: they reach the app's
/// handler, which checks the request itself (and posts "Not sent" when the broker is out of reach). Tapping the
/// notification's body opens the app on the request, as before (the view takes no touches).
final class NotificationViewController: UIViewController, UNNotificationContentExtension {
    private let model = ExpandedModel()
    private var host: UIHostingController<ExpandedView>?
    private var requestID: String?
    /// The category's buttons, put back when the expanded ones cannot be offered.
    private var bannerActions: [UNNotificationAction] = []
    private var api: APIClient?
    /// The app's session the client was made for: a decision is sent only while it is still the app's.
    private var session: SharedSession?
    private var device = ""
    private var loadTask: Task<Void, Never>?
    private var lastWidth: CGFloat = 0

    override func viewDidLoad() {
        super.viewDidLoad()
        let host = UIHostingController(rootView: ExpandedView(model: model))
        host.view.backgroundColor = .clear
        host.view.translatesAutoresizingMaskIntoConstraints = false
        addChild(host)
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        host.didMove(toParent: self)
        self.host = host
        model.onChange = { [weak self] in self?.stateChanged() }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        if view.bounds.width != lastWidth {
            lastWidth = view.bounds.width
            resize()
        }
    }

    /// The notification's height follows its content.
    private func resize() {
        guard let host, view.bounds.width > 0 else { return }
        let fit = host.sizeThatFits(in: CGSize(width: view.bounds.width, height: .greatestFiniteMagnitude))
        let size = CGSize(width: view.bounds.width, height: ceil(fit.height))
        if size != preferredContentSize {
            preferredContentSize = size
        }
    }

    func didReceive(_ notification: UNNotification) {
        let content = notification.request.content
        model.header = .init(title: content.title, subtitle: content.subtitle, body: content.body)
        if bannerActions.isEmpty {
            bannerActions = extensionContext?.notificationActions ?? []
        }
        guard case .prompt(let prompt) = PushPayload(userInfo: content.userInfo) else {
            model.state = .failed(nil, "")      // not a prompt: just its text
            return
        }
        requestID = prompt.requestID
        load()
    }

    // MARK: - Loading

    /// The extension's own client for the app's session. It may refresh the token (under the shared lock, so the
    /// app and the extension never spend the same refresh token), but a refused refresh leaves the session for the
    /// app to end.
    private func client() -> (APIClient, String)? {
        guard let shared = SharedSettings(bundle: .main), let session = shared.session else { return nil }
        let oidc = OIDCClient(config: session.config, endpoints: session.endpoints, store: shared.sharedTokenStore(),
                              refreshLock: shared.refreshLock(), signOutOnRefusal: false)
        self.session = session
        return (APIClient(baseURL: session.brokerURL, tokens: oidc), shared.decisionDevice ?? "")
    }

    /// The app still holds the session this client was made for (it did not sign out, or in at another broker,
    /// while the notification was open): only then may its tokens go to this broker.
    private var sessionUnchanged: Bool {
        guard let session else { return false }
        return SharedSettings(bundle: .main)?.session == session
    }

    private func load() {
        guard let id = requestID else { return }
        loadTask?.cancel()
        if api == nil, let made = client() {
            api = made.0
            device = made.1
        }
        guard let api else {
            model.state = .signedOut
            return
        }
        if case .ready = model.state {} else { model.state = .loading }
        loadTask = Task { @MainActor [weak self] in
            do {
                let page = try await api.pending(since: nil, wait: 0)
                guard !Task.isCancelled else { return }
                self?.model.state = ExpandedPrompt.state(requestID: id, page: page)
            } catch {
                guard !Task.isCancelled, let self else { return }
                self.model.state = ExpandedPrompt.state(error: error, shown: self.model.shownRequest)
            }
        }
    }

    // MARK: - Buttons

    private func stateChanged() {
        setActions()
        resize()
    }

    /// The buttons for the state: the request's own once it is known, none once it is settled or being decided,
    /// the banner's otherwise (loading, failed, signed out).
    private func setActions() {
        guard let context = extensionContext else { return }
        let actions: [UNNotificationAction]
        switch model.state {
        case .ready(_, let offered):
            actions = offered.map(Self.notificationAction)
        case .settled, .sending, .sent:
            actions = []
        case .loading, .failed, .signedOut:
            actions = bannerActions
        }
        if context.notificationActions.map(\.identifier) != actions.map(\.identifier)
            || context.notificationActions.map(\.title) != actions.map(\.title) {
            context.notificationActions = actions
        }
    }

    static func notificationAction(_ a: ExpandedAction) -> UNNotificationAction {
        var options: UNNotificationActionOptions = []
        if a.needsUnlock {
            options.insert(.authenticationRequired)
        }
        if a.destructive {
            options.insert(.destructive)
        }
        if a.foreground {
            options.insert(.foreground)
        }
        return UNNotificationAction(identifier: a.id, title: a.title, options: options)
    }

    func didReceive(_ response: UNNotificationResponse,
                    completionHandler completion: @escaping (UNNotificationContentExtensionResponseOption) -> Void) {
        let actionID = response.actionIdentifier
        // The banner's buttons, Review, and the notification itself go to the app's handler, as without this view.
        guard ExpandedPrompt.decision(fromAction: actionID) != nil, let api, let id = requestID,
              case .ready(let shown, let offered) = model.state,
              let action = offered.first(where: { $0.id == actionID }) else {
            completion(.dismissAndForwardAction)
            return
        }
        guard sessionUnchanged else {
            model.state = .signedOut
            completion(.doNotDismiss)
            return
        }
        model.state = .sending(shown, action)
        let device = self.device
        loadTask?.cancel()
        loadTask = Task { @MainActor [weak self] in
            guard let self else {
                completion(.dismiss)
                return
            }
            do {
                // Checked again against the broker's list now, as the app does before a banner decision.
                let page = try await api.pending(since: nil, wait: 0)
                let fresh = page.requests.first(where: { $0.id == id })
                switch ExpandedPrompt.resolve(actionID: actionID, shown: shown, fresh: fresh) {
                case .send(let decision, let reviewed):
                    let result = try await api.decide(id: id, decision, device: device, reviewed: reviewed)
                    let outcome = ExpandedPrompt.outcome(result, action)
                    if outcome.sent {
                        self.model.state = .sent(outcome.text)
                        await Self.removeDelivered(requestID: id)
                        try? await Task.sleep(nanoseconds: 900_000_000)
                        completion(.dismiss)
                    } else {
                        self.model.state = .failed(shown, outcome.text)
                        completion(.doNotDismiss)
                    }
                case .settled:
                    self.model.state = ExpandedPrompt.state(requestID: id, page: page)
                    completion(.doNotDismiss)
                case .changed(let now):
                    self.model.state = .ready(now, ExpandedPrompt.actions(for: now))
                    self.model.notice = "This request changed after it was shown. Read it again."
                    completion(.doNotDismiss)
                case .forward:
                    completion(.dismissAndForwardAction)
                }
            } catch {
                self.model.state = ExpandedPrompt.state(error: error, shown: shown)
                completion(.doNotDismiss)
            }
        }
    }

    /// Its notification goes once it is decided (the broker's silent push would remove it too, later).
    static func removeDelivered(requestID: String) async {
        let center = UNUserNotificationCenter.current()
        let ids = await center.deliveredNotifications().compactMap { note -> String? in
            guard case .prompt(let p) = PushPayload(userInfo: note.request.content.userInfo),
                  p.requestID == requestID else { return nil }
            return note.request.identifier
        }
        if !ids.isEmpty {
            center.removeDeliveredNotifications(withIdentifiers: ids)
        }
    }
}
