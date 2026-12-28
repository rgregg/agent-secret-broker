import LocalAuthentication
import SwiftUI
import UIKit
import UserNotifications
import UserNotificationsUI
import ASBApproverKit

/// The expanded approval notification (a long press, or pulling the banner down): it fetches the request from the
/// broker, shows all of it (`ExpandedView`), and replaces the banner's buttons with the decisions the request offers
/// now (`ExpandedPrompt.actions`). A decision is sent from here, as the app sends it: the same session (the app
/// group's Keychain item), the same API call, the same `device` label, with the review that was shown. Every button
/// but Deny and Open needs the device unlocked first (`.authenticationRequired`), and then Face ID, Touch ID or the
/// passcode again for this approval (`confirmOwner`), which fails closed: nothing but Deny is sent unless the owner
/// confirmed it. That answers a review's question (shown on the card), as the app's dialog does. The card cannot
/// scroll, so an approval is offered only when the whole card with its buttons fits the screen (`fittedLayout`).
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
    /// The app's session the client was made for, and the sign-in its tokens are of: the client is used only while
    /// both are still the app's (it did not sign out, or in again, at this broker or another, meanwhile).
    private var session: SharedSession?
    private var sessionID: String?
    private var store: (any TokenStore)?
    private var device = ""
    private var loadTask: Task<Void, Never>?
    /// A decision being confirmed or sent (apart from loads, which never cancel it).
    private var decideTask: Task<Void, Never>?
    /// The action identifiers this view last set (to tell them from a new notification's category).
    private var installed: [String]?
    /// Requests whose approval could not be confirmed here (no Face ID or passcode in this view): offered Open in app.
    private var ownerUnavailable: Set<String> = []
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
        // A text size change while the card is open changes what fits (and the accessibility sizes approve nothing).
        registerForTraitChanges([UITraitPreferredContentSizeCategory.self]) { (self: Self, _: UITraitCollection) in
            self.relayout()
            self.scheduleResize()
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        if view.bounds.width != lastWidth {
            lastWidth = view.bounds.width
            relayout()
            resize()
        }
    }

    /// The notification's height follows its content: measured on the next turn of the run loop, once SwiftUI has
    /// drawn the new state (a change made in `ExpandedModel.state`'s `didSet` is not on screen yet).
    private func scheduleResize() {
        DispatchQueue.main.async { [weak self] in
            self?.host?.view.setNeedsLayout()
            self?.host?.view.layoutIfNeeded()
            self?.resize()
        }
    }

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
        loadTask?.cancel()
        model.header = .init(title: content.title, subtitle: content.subtitle, body: content.body)
        // This notification's category buttons, unless they are the ones this view set (iOS keeps those).
        let current = extensionContext?.notificationActions ?? []
        if installed == nil || current.map(\.identifier) != installed {
            bannerActions = current
            installed = nil
        }
        guard case .prompt(let prompt) = PushPayload(userInfo: content.userInfo) else {
            requestID = nil
            model.state = .failed(nil, "")      // not a prompt: just its text
            return
        }
        if prompt.requestID != requestID {
            requestID = prompt.requestID
            model.state = .loading              // never another request's card and buttons under this one's id
        }
        load()
    }

    // MARK: - Layout

    /// Points the system takes around the card: the notification's own header and margins, and each button.
    static let chromeHeight: CGFloat = 110
    static let buttonHeight: CGFloat = 56
    /// The least safe area counted above and below (a Dynamic Island iPhone's), whatever the window says.
    static let minTopInset: CGFloat = 59
    static let minBottomInset: CGFloat = 34

    /// The card's budget for `r`: its columns from the card's width and the approval font, and whether the whole
    /// card, laid out as it would be with Approve and its buttons, fits the screen with them (the notification
    /// cannot scroll). When it does not, `lines` is 0 and the request is the app's (`ExpandedPrompt.appReason`).
    /// Not laid out yet (no width): nothing fits, until `viewDidLayoutSubviews` measures again.
    private func fittedLayout(for r: PendingRequest?) -> CardLayout {
        let large = traitCollection.preferredContentSizeCategory.isAccessibilityCategory
        let width = view.bounds.width
        guard width > 0 else { return CardLayout(columns: CardLayout.minColumns, lines: 0, largeText: large) }
        let font = UIFont.monospacedSystemFont(ofSize: CGFloat(ExpandedPrompt.approvalFontSize), weight: .regular)
        let char = ("M" as NSString).size(withAttributes: [.font: font]).width
        var layout = CardLayout(columns: CardLayout.fittingColumns(width: Double(width), charWidth: Double(char)),
                                lines: CardLayout.unlimitedLines, largeText: large)
        guard let r, ExpandedPrompt.approvable(r, layout: layout) else { return layout }
        let buttons = ExpandedPrompt.actions(for: r, layout: layout)
        let probe = ExpandedModel()
        probe.layout = layout
        probe.state = .ready(r, buttons)
        let size = DynamicTypeSize(traitCollection.preferredContentSizeCategory) ?? .large
        let measure = UIHostingController(rootView: AnyView(ExpandedView(model: probe).environment(\.dynamicTypeSize, size)))
        let card = measure.sizeThatFits(in: CGSize(width: width, height: .greatestFiniteMagnitude)).height
        if card + CGFloat(buttons.count) * Self.buttonHeight > availableHeight() {
            layout.lines = 0
        }
        return layout
    }

    /// The screen's height less its safe areas and the notification's own chrome.
    private func availableHeight() -> CGFloat {
        let screen = view.window?.windowScene?.screen.bounds.size ?? UIScreen.main.bounds.size
        // The extension's own window often reports no safe area: never count less than a Face ID iPhone's.
        let insets = view.window?.safeAreaInsets ?? .zero
        return screen.height - max(insets.top, Self.minTopInset) - max(insets.bottom, Self.minBottomInset)
            - Self.chromeHeight
    }

    /// The buttons for `r`: Open in app in place of approving when the owner's check cannot run here.
    private func offered(for r: PendingRequest, layout: CardLayout) -> [ExpandedAction] {
        ownerUnavailable.contains(r.id) ? ExpandedPrompt.openInAppActions(for: r) : ExpandedPrompt.actions(for: r, layout: layout)
    }

    /// The state for a fresh page: `id`'s card, measured now, or settled.
    private func state(for id: String, page: PendingPage) -> ExpandedState {
        guard let r = page.requests.first(where: { $0.id == id }) else {
            return ExpandedPrompt.state(requestID: id, page: page)
        }
        let layout = fittedLayout(for: r)
        model.layout = layout
        return .ready(r, offered(for: r, layout: layout))
    }

    /// The width or text size changed (rotation, a split view, Dynamic Type): the card's budget, and so its
    /// buttons, follow.
    private func relayout() {
        guard case .ready(let r, _) = model.state else { return }
        let layout = fittedLayout(for: r)
        let buttons = offered(for: r, layout: layout)
        guard layout != model.layout || model.state != .ready(r, buttons) else { return }
        let notice = model.notice
        model.layout = layout
        model.state = .ready(r, buttons)
        model.notice = notice
    }

    // MARK: - Loading

    /// The extension's own client for the app's session (the app group's Keychain item, read as it is: the
    /// extension has no session of its own). It may refresh the token, coordinated with the app so the two never
    /// spend the same refresh token, but a refused refresh leaves the session for the app to end.
    private func makeClient() async -> Bool {
        guard let shared = SharedSettings(bundle: .main), let session = shared.session,
              let store = shared.extensionTokenStore() else { return false }
        let oidc = OIDCClient(config: session.config, endpoints: session.endpoints, store: store,
                              refreshLock: shared.refreshLock(), signOutOnRefusal: false)
        self.session = session
        self.store = store
        sessionID = await oidc.sessionID()
        device = shared.decisionDevice ?? ""
        api = APIClient(baseURL: session.brokerURL, tokens: oidc)
        return true
    }

    /// The app still holds the broker settings and the sign-in this client was made for: only then may its tokens
    /// go to this broker.
    private var sessionUnchanged: Bool {
        guard let session, let store, let current = store.load() else { return false }
        return SharedSettings(bundle: .main)?.session == session && current.sessionID == sessionID
    }

    private func load() {
        guard let id = requestID else { return }
        // A decision under way (or done) for this request keeps its state: the same notification delivered again
        // (a resend) must never put buttons back while Face ID is asked or the decision is sent.
        guard !model.state.decisionUnderway else { return }
        loadTask?.cancel()
        if case .ready = model.state {} else { model.state = .loading }
        loadTask = Task { @MainActor [weak self] in
            guard let self else { return }
            if self.api == nil || !self.sessionUnchanged {
                self.api = nil
                guard await self.makeClient(), self.sessionUnchanged else {
                    guard !Task.isCancelled, self.requestID == id else { return }
                    self.model.state = .signedOut
                    return
                }
            }
            guard let api = self.api else { return }
            do {
                let page = try await api.pending(since: nil, wait: 0)
                guard !Task.isCancelled, self.requestID == id else { return }
                // A decision under way keeps its own state.
                guard !self.model.state.decisionUnderway else { return }
                self.model.state = self.state(for: id, page: page)     // measured now, not before the fetch
            } catch {
                guard !Task.isCancelled, self.requestID == id else { return }
                self.model.state = ExpandedPrompt.state(error: error, shown: self.model.shownRequest)
            }
        }
    }

    // MARK: - Buttons

    private func stateChanged() {
        setActions()
        scheduleResize()
    }

    /// The buttons for the state: the request's own once it is known, none once it is settled or being decided,
    /// the banner's otherwise (loading, failed, signed out).
    private func setActions() {
        guard let context = extensionContext else { return }
        let actions: [UNNotificationAction]
        switch model.state {
        case .ready(_, let offered):
            actions = offered.map(Self.notificationAction)
        case .settled, .confirming, .sending, .sent:
            actions = []
        case .loading, .failed, .signedOut:
            actions = bannerActions
        }
        if context.notificationActions.map(\.identifier) != actions.map(\.identifier)
            || context.notificationActions.map(\.title) != actions.map(\.title) {
            context.notificationActions = actions
        }
        installed = actions.map(\.identifier)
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
        // The banner's buttons, Open, and the notification itself go to the app's handler, as without this view.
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
        let needsOwner = action.decision != .deny
        model.state = needsOwner ? .confirming(shown, action) : .sending(shown, action)
        let device = self.device
        loadTask?.cancel()
        decideTask = Task { @MainActor [weak self] in
            guard let self else {
                completion(.dismiss)
                return
            }
            var ownerConfirmed = false
            if needsOwner {
                // Face ID, Touch ID or the passcode first; anything but a confirmation sends nothing.
                let check = await Self.confirmOwner(reason: ExpandedPrompt.ownerReason(shown, action))
                guard self.requestID == id else {      // another notification is shown now
                    completion(.doNotDismiss)
                    return
                }
                if let refusal = ExpandedPrompt.ownerRefusal(check) {
                    if check == .unavailable {
                        self.ownerUnavailable.insert(id)
                    }
                    let layout = self.fittedLayout(for: shown)
                    self.model.layout = layout
                    self.model.state = .ready(shown, self.offered(for: shown, layout: layout))
                    self.model.notice = refusal
                    completion(.doNotDismiss)
                    return
                }
                ownerConfirmed = true
                self.model.state = .sending(shown, action)
            }
            do {
                // Checked again against the broker's list now, as the app does before a banner decision.
                let page = try await api.pending(since: nil, wait: 0)
                guard self.requestID == id else {
                    completion(.doNotDismiss)
                    return
                }
                let fresh = page.requests.first(where: { $0.id == id })
                let layout = self.fittedLayout(for: fresh)
                switch ExpandedPrompt.resolve(actionID: actionID, shown: shown, fresh: fresh, layout: layout,
                                              ownerConfirmed: ownerConfirmed) {
                case .send(let decision, let reviewed):
                    guard self.sessionUnchanged else {      // the app signed out or in again meanwhile
                        self.model.state = .signedOut
                        completion(.doNotDismiss)
                        return
                    }
                    let result = try await api.decide(id: id, decision, device: device, reviewed: reviewed)
                    guard self.requestID == id else {      // another notification is shown now: leave it be
                        completion(.doNotDismiss)
                        return
                    }
                    switch result {
                    case .ok:
                        self.model.state = .sent(ExpandedPrompt.outcome(result, action).text)
                        await Self.removeDelivered(requestID: id)
                        try? await Task.sleep(nanoseconds: 900_000_000)
                        completion(.dismiss)
                    case .alreadyDecided, .notFound:
                        self.model.state = .settled(status: nil)
                        await Self.removeDelivered(requestID: id)
                        completion(.doNotDismiss)
                    case .refused, .changed:
                        // Show the request as it is now (or that it is gone), never the old one with the banner's
                        // buttons back.
                        let text = ExpandedPrompt.outcome(result, action).text
                        let again = try await api.pending(since: nil, wait: 0)
                        guard self.requestID == id else {
                            completion(.doNotDismiss)
                            return
                        }
                        self.model.state = self.state(for: id, page: again)
                        if case .ready = self.model.state {
                            self.model.notice = text
                        }
                        completion(.doNotDismiss)
                    }
                case .settled:
                    self.model.state = self.state(for: id, page: page)
                    completion(.doNotDismiss)
                case .changed(let now):
                    self.model.layout = layout
                    self.model.state = .ready(now, self.offered(for: now, layout: layout))
                    self.model.notice = "This request changed after it was shown. Read it again."
                    completion(.doNotDismiss)
                case .unconfirmed:
                    self.model.state = self.state(for: id, page: page)
                    self.model.notice = ExpandedPrompt.ownerRefusal(.notConfirmed)
                    completion(.doNotDismiss)
                case .forward:
                    completion(.dismissAndForwardAction)
                }
            } catch {
                guard !(error is CancellationError), self.requestID == id else {
                    completion(.doNotDismiss)
                    return
                }
                self.model.state = ExpandedPrompt.state(error: error, shown: shown)
                completion(.doNotDismiss)
            }
        }
    }

    /// Face ID, Touch ID or the passcode for this approval. Fails closed: only a successful evaluation is
    /// `.confirmed`; a cancel or failed match is `.notConfirmed` (try again), and anything else (no passcode set,
    /// locked out, not available in this view, any other error) is `.unavailable` (the card offers Open in app).
    static func confirmOwner(reason: String) async -> OwnerCheck {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else { return .unavailable }
        do {
            let ok = try await context.evaluatePolicy(.deviceOwnerAuthentication,
                                                      localizedReason: reason.isEmpty ? "Approve this request" : reason)
            return ok ? .confirmed : .notConfirmed
        } catch let e as LAError {
            switch e.code {
            case .userCancel, .appCancel, .systemCancel, .userFallback, .authenticationFailed:
                return .notConfirmed
            default:
                return .unavailable
            }
        } catch {
            return .unavailable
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
