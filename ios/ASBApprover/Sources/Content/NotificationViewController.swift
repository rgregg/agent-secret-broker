import LocalAuthentication
import SwiftUI
import UIKit
import UserNotifications
import UserNotificationsUI
import ASBApproverKit
#if ASB_APP_TESTS
// Compiled into the app's tests too (ContentExtensionTests hosts it), where the card's view is the app's.
@testable import ASBApprover
#endif

/// The expanded approval notification (a long press, or pulling the banner down): it fetches the request from the
/// broker, shows as much of it as fits (`ExpandedView`, AI summary first), and replaces the banner's buttons with
/// Approve, Decline and More details (`ExpandedPrompt.actions`). A decision is sent from here, as the app sends it:
/// the same session (the app group's Keychain item), the same API call, the same `device` label, with the review that
/// was shown. Approve needs the device unlocked first (`.authenticationRequired`), and then Face ID, Touch ID or the
/// passcode again for this approval (`confirmOwner`), which fails closed: nothing but Decline is sent unless the owner
/// confirmed it. That answers a review's question (shown on the card), as the app's dialog does. The card cannot
/// scroll, so it is held to the height that leaves its buttons on screen (`CardFit`) and cuts what does not fit;
/// how long a request is never takes Approve away.
///
/// Until the request is known, and whenever loading fails, the banner's own buttons stay: they reach the app's
/// handler, which checks the request itself (and posts "Not sent" when the broker is out of reach). Tapping the
/// notification's body opens the app on the request, as before (the view takes no touches).
final class NotificationViewController: UIViewController, UNNotificationContentExtension {
    /// The view's state (internal: the app's tests host this controller and set it).
    let model = ExpandedModel()
    /// How many times the card was measured (`resize`): the app's tests check it settles.
    private(set) var resizes = 0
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
    /// Requests whose approval could not be confirmed here (no Face ID or passcode in this view): Approve goes.
    private var ownerUnavailable: Set<String> = []
    /// The width and screen size last measured for (a rotation keeps the notification's width but not the
    /// screen's height).
    private var lastGeometry: (width: CGFloat, screen: CGSize) = (0, .zero)
    #if DEBUG
    /// Debug builds only: the request a UI test's notification carries (as JSON under `asb-uitest-request`), shown
    /// as if the broker had sent it, so the test sees the card ready with its buttons without a session.
    private var testRequest: PendingRequest?
    #endif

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
        // A text size change or a rotation while the card is open changes how much of it fits.
        registerForTraitChanges([UITraitPreferredContentSizeCategory.self, UITraitVerticalSizeClass.self,
                                 UITraitHorizontalSizeClass.self]) { (self: Self, _: UITraitCollection) in
            self.scheduleResize()
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        let geometry = (width: view.bounds.width, screen: screenSize)
        if geometry.width != lastGeometry.width || geometry.screen != lastGeometry.screen {
            lastGeometry = geometry
            resize()
        }
    }

    override func viewWillTransition(to size: CGSize, with coordinator: any UIViewControllerTransitionCoordinator) {
        super.viewWillTransition(to: size, with: coordinator)
        // A rotation: the screen's height changes even where the notification's width does not.
        coordinator.animate(alongsideTransition: nil) { [weak self] _ in self?.scheduleResize() }
    }

    private var screenSize: CGSize {
        view.window?.windowScene?.screen.bounds.size ?? UIScreen.main.bounds.size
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

    /// The card's height: all of it when it fits the screen with its buttons, else the budget that leaves them on
    /// screen (`CardFit.cardBudget`), and the view cuts the rest (`ExpandedModel.maxHeight`).
    private func resize() {
        guard host != nil, view.bounds.width > 0 else { return }
        resizes += 1
        let width = view.bounds.width
        let contentSize = traitCollection.preferredContentSizeCategory
        let budget = cardBudget
        lastGeometry = (width, screenSize)
        // The question approving answers must be on screen whole while Approve is offered. Worked out for the
        // request shown now: another request (or none) starts from false.
        let shownWithQuestion = model.shownRequest.flatMap { ExpandedPrompt.questionLine($0) != nil ? $0 : nil }
        if shownWithQuestion == nil, model.questionTooTall {
            model.questionTooTall = false
        }
        if case .ready(let r, let buttons) = model.state {
            let tooTall = !CardFit.questionFits(r, width: width, contentSize: contentSize, budget: budget)
            if model.questionTooTall != tooTall {
                model.questionTooTall = tooTall
            }
            let now = offered(for: r)
            if now != buttons {
                let notice = model.notice
                model.state = .ready(r, now)        // its onChange measures again
                model.notice = notice
                return
            }
        }
        let natural = CardFit.height(of: model.state, notice: model.notice, header: model.header, width: width,
                                     contentSize: contentSize, questionTooTall: model.questionTooTall)
        let cap: CGFloat? = natural > budget ? budget : nil
        if model.maxHeight != cap {
            model.maxHeight = cap
        }
        let size = CGSize(width: width, height: ceil(min(natural, budget)))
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
        #if DEBUG
        testRequest = (content.userInfo["asb-uitest-request"] as? String).flatMap { $0.data(using: .utf8) }
            .flatMap { try? JSONDecoder.approverAPI().decode(PendingRequest.self, from: $0) }
        #endif
        if prompt.requestID != requestID {
            requestID = prompt.requestID
            model.questionTooTall = false       // worked out again for this request (`resize`)
            model.state = .loading              // never another request's card and buttons under this one's id
        }
        load()
    }

    // MARK: - Buttons for a request

    /// The card's height budget on this screen, leaving room for its three button rows (`CardFit`).
    var cardBudget: CGFloat {
        let available = CardFit.availableHeight(screen: screenSize, insets: view.window?.safeAreaInsets ?? .zero,
                                                idiom: traitCollection.userInterfaceIdiom)
        return CardFit.cardBudget(available: available, buttons: CardFit.buttonRows,
                                  contentSize: traitCollection.preferredContentSizeCategory)
    }

    /// The buttons for `r`: Decline and More details only when the owner's check cannot run here, or when this
    /// screen has no room for the review's question that approving answers (`CardFit.questionFits`; nothing
    /// measured yet counts as no room).
    private func offered(for r: PendingRequest) -> [ExpandedAction] {
        if ownerUnavailable.contains(r.id) {
            return ExpandedPrompt.openInAppActions(for: r)
        }
        if ExpandedPrompt.questionLine(r) != nil {
            let width = view.bounds.width
            guard width > 0, CardFit.questionFits(r, width: width,
                                                  contentSize: traitCollection.preferredContentSizeCategory,
                                                  budget: cardBudget) else {
                return ExpandedPrompt.openInAppActions(for: r)
            }
        }
        return ExpandedPrompt.actions(for: r)
    }

    /// The state for a fresh page: `id`'s card with its buttons, or settled.
    private func state(for id: String, page: PendingPage) -> ExpandedState {
        guard let r = page.requests.first(where: { $0.id == id }) else {
            return ExpandedPrompt.state(requestID: id, page: page)
        }
        return .ready(r, offered(for: r))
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
        #if DEBUG
        if let r = testRequest, r.id == id {
            model.state = .ready(r, offered(for: r))
            return
        }
        #endif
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
                self.model.state = self.state(for: id, page: page)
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
                    self.model.state = .ready(shown, self.offered(for: shown))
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
                switch ExpandedPrompt.resolve(actionID: actionID, shown: shown, fresh: fresh,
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
                    let notice = "This request changed after it was shown. Read it again."
                    self.model.state = .ready(now, self.offered(for: now))
                    self.model.notice = notice
                    completion(.doNotDismiss)
                case .unconfirmed:
                    let notice = ExpandedPrompt.ownerRefusal(.notConfirmed)
                    self.model.state = self.state(for: id, page: page)
                    self.model.notice = notice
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
    /// locked out, not available in this view, any other error) is `.unavailable` (the card drops Approve).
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
