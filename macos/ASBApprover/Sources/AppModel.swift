import AppKit
import AuthenticationServices
import Foundation
import LocalAuthentication
import Observation
import os
import ASBApproverKit

/// The app's log (Console.app, or `log show --predicate 'subsystem == "io.github.rgregg.asb-approver"'`): feed
/// state, sign-in state, banners posted or replaced and display acks that failed. Ids and outcomes only, never a
/// token or a request's details.
let appLog = Logger(subsystem: "io.github.rgregg.asb-approver", category: "approver")

/// The app's state: the broker session, the pending list, and the decisions sent from the popover
/// and from banners. One instance (`AppModel.shared`), on the main actor.
@MainActor
@Observable
final class AppModel {
    enum State: Equatable {
        /// No session (first run, signed out, or a refresh that failed: "Sign in again").
        case signedOut
        /// The feed is answering.
        case ready
        /// The broker could not be reached; the feed keeps retrying with backoff.
        case unreachable
    }

    static let shared = AppModel()

    var state: State = .signedOut
    /// Pending requests, oldest first, as the broker sent them.
    var requests: [PendingRequest] = []
    /// What the user typed as the broker's client URL (persisted in UserDefaults).
    var brokerURLText: String = ""
    var isSigningIn = false
    /// Sign-in is waiting for the client API, and Cancel can stop it (`cancelSignIn`).
    var canCancelSignIn = false
    @ObservationIgnored private var connectCancel: (() -> Void)?
    /// The user pressed Cancel during that wait: its error (cancelled) is not shown.
    @ObservationIgnored private var connectCancelled = false
    var signInError: String?
    /// The session existed and could not be refreshed.
    var needsSignInAgain = false
    /// The last decision that did not go through (shown at the top of the list).
    var decideError: String?
    var notificationsDenied = false
    /// Rows shown expanded.
    var expandedIDs: Set<String> = []
    /// A banner was tapped: the popover scrolls to this row.
    var focusedRequestID: String?
    /// Requests with a decision in flight (their buttons are disabled).
    var busyIDs: Set<String> = []
    /// The broker's web page for "Open broker" (`BrokerLink.webURL`); nil when it isn't known.
    var webURL: URL?
    /// Whether a broker has been set up (signed in at least once), for "Open broker"'s hint.
    var hasBroker = false
    /// Requests that expired with a banner up and nobody answering (shown under the list).
    var missed = MissedList()
    /// Banners replaced by "Expired: ..." / "Approved elsewhere: ..." (`SettledBanner`): kept on screen, not
    /// removed as stale.
    @ObservationIgnored private var settledBannerIDs: [String] = []
    /// When YOLO mode ends, while the broker reports it on: every request is approved without asking.
    var yoloUntil: Date?
    /// Active timed approvals the broker reports, soonest to end first; each can be revoked from the popover.
    var grants: [ActiveGrant] = []

    @ObservationIgnored private(set) var api: APIClient?
    @ObservationIgnored private(set) var oidc: OIDCClient?
    @ObservationIgnored private var feed: PendingFeed?
    @ObservationIgnored private var feedTask: Task<Void, Never>?
    @ObservationIgnored private var signInTask: Task<Void, Never>?
    private let webAuth = WebAuthSession()
    @ObservationIgnored private var workspaceObservers: [NSObjectProtocol] = []
    @ObservationIgnored private var launched = false
    /// False until the current feed delivers its first page. Banner actions that arrive before
    /// then (the app relaunched by a banner button, or any launch race) wait in
    /// `queuedBannerActions` and are checked against that page.
    @ObservationIgnored private var receivedFirstPage = false
    /// The popover's copy of `receivedFirstPage`: until the first page it says "Loading requests…", not "Nothing is
    /// waiting for you".
    var listLoaded = false
    /// A banner clicked before the first page (or before launch: it relaunched the app): its row is focused when
    /// that page has it, else its banner goes. `open`: the popover could not open yet (no status item before launch),
    /// so it opens then.
    @ObservationIgnored private var pendingFocus: (id: String, open: Bool)?
    @ObservationIgnored private var queuedBannerActions: [(id: String, action: String)] = []

    let notifications: Notifications
    let presence: PresenceReporter
    let loginItem: LoginItem
    /// The `device` label sent with decisions and presence: this Mac's name, sanitized.
    let device: String

    private init() {
        notifications = Notifications()
        presence = PresenceReporter()
        loginItem = LoginItem()
        device = Self.deviceLabel(Host.current().localizedName)
        brokerURLText = UserDefaults.standard.string(forKey: Self.brokerURLKey) ?? ""
        // Wired here rather than in `launch()`: the model is created in
        // `applicationWillFinishLaunching`, before any notification response can be delivered.
        notifications.onAction = { [weak self] id, action in
            self?.decideFromBanner(id: id, action)
        }
        notifications.onOpen = { [weak self] id in
            self?.focus(id)
        }
        notifications.onEnterValue = { [weak self] id in
            guard let self else { return }
            // The URL comes from the broker's page for a request this app still lists, never from the banner.
            if let request = self.requests.first(where: { $0.id == id }) {
                self.openEntry(request)
            } else {
                self.focus(id)
            }
        }
        notifications.onPosted = { [weak self] id in
            self?.sendDisplayed(id)
        }
    }

    // MARK: - Launch

    /// Called from `applicationDidFinishLaunching`. The notification delegate and the banner
    /// handlers are set earlier (`applicationWillFinishLaunching`), so a banner action that launched
    /// the app reaches the model; it is queued until the first page and validated against it.
    func launch() {
        guard !launched else { return }
        launched = true
        presence.send = { [weak self] active in
            await self?.sendPresence(active)
        }
        Task { [weak self] in
            _ = await Notifications.requestAuthorization()
            self?.refreshNotificationAuthorization()
        }
        observeSleep()
        observeActivation()

        if let saved = SavedBroker.load() {
            let client = install(saved)
            refreshWebURL(saved)
            // A banner click relaunched the app: open the popover now ("Loading requests…"), not when the first
            // page comes (which a slow or unreachable broker can hold up); the row is focused then.
            if pendingFocus?.open == true {
                pendingFocus?.open = false
                StatusBarController.shared.open()
            }
            Task { [weak self] in
                guard let self else { return }
                if await client.isSignedIn() {
                    appLog.info("session: signed in (stored session)")
                    self.state = .ready
                    self.startFeed()
                } else {
                    self.state = .signedOut
                    // No session: this feed never starts, so later banner actions are dropped
                    // at once (`feed == nil`) instead of queuing for a page that never comes.
                    self.feedTask?.cancel()
                    self.feedTask = nil
                    self.feed = nil
                    self.api = nil
                    self.dropQueuedBannerActions()
                }
            }
        } else {
            dropQueuedBannerActions()       // no session: nothing can decide them
        }
    }

    // MARK: - Sign-in

    func beginSignIn() {
        guard !isSigningIn else { return }
        signInTask = Task { [weak self] in
            await self?.signIn()
        }
    }

    /// Stops sign-in while it waits for the client API (the Local Network prompt, a network coming up).
    /// Only that wait can be stopped: the browser sheets have their own Cancel, and the steps after them
    /// end the old session, so they always run to the end.
    func cancelSignIn() {
        guard let cancel = connectCancel else { return }
        connectCancelled = true
        cancel()
    }

    /// One of sign-in's first connections, retried while the system holds it back (`FirstConnect`).
    /// It runs as its own task so `cancelSignIn` stops just this wait.
    private func connect<T: Sendable>(_ op: @escaping @Sendable () async throws -> T) async throws -> T {
        let task = Task { try await FirstConnect.retrying { try await op() } }
        connectCancelled = false
        connectCancel = { task.cancel() }
        canCancelSignIn = true
        defer {
            connectCancel = nil
            canCancelSignIn = false
        }
        let value = try await task.value
        // Cancel pressed after the wait had already succeeded: stop here all the same.
        if connectCancelled {
            throw CancellationError()
        }
        return value
    }

    private func signIn() async {
        signInError = nil
        connectCancelled = false
        var url: URL
        switch Self.parseBrokerURL(brokerURLText) {
        case .success(let parsed):
            url = parsed
        case .failure(.insecureHTTP):
            signInError = "Use https:// for the broker. Plain http:// is allowed only for this Mac "
                + "(127.0.0.1, ::1 or localhost), because every call carries your sign-in token."
            return
        case .failure(.invalid):
            signInError = "Enter the broker's address, for example https://broker.example."
            return
        case .failure(.userInfo):
            signInError = "Leave the user name and password out of the broker's address."
            return
        }
        isSigningIn = true
        defer { isSigningIn = false }
        let config: ApproverConfig
        // The typed address, when it turns out to be the approval site: "Open broker" opens it.
        var site: URL?
        do {
            // The typed address is tried as the client API first; anything that answers like the
            // approval site instead (a sign-in proxy's login page) is asked where the client API is.
            switch try await connect({ [url] in try await BrokerLink.probe(baseURL: url) }) {
            case .api(let c):
                config = c
            case .notAPI:
                // The link page sits behind the approval site's sign-in, so only the approver learns
                // the client API URL; the answer counts only with the state sent here.
                let linkState = PKCE.randomURLSafe()
                let answer = try await webAuth.authenticate(url: BrokerLink.linkURL(site: url, state: linkState),
                                                            callbackScheme: Self.callbackScheme)
                let apiURL = try BrokerLink.apiURL(from: answer, expectedState: linkState)
                // It must answer as the client API itself: no second lookup.
                // The app's first connection to the client API (often a LAN address): iOS and macOS fail it
                // while their Local Network prompt is up, so it is retried until the prompt is answered.
                config = try await connect { try await APIClient.fetchConfig(baseURL: apiURL) }
                site = url
                url = apiURL
                brokerURLText = apiURL.absoluteString
            }
        } catch {
            if let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin {
                return
            }
            if connectCancelled {
                return
            }
            signInError = Self.describeConfigError(error)
            return
        }
        do {
            let endpoints = try await OIDCClient.discover(issuer: config.issuer)
            let saved = SavedBroker(brokerURL: url, config: config, endpoints: endpoints, siteURL: site)
            // A client only to build the authorize URL; its token state is replaced on exchange.
            let pkce = PKCE.make()
            let stateParam = PKCE.randomURLSafe()
            let probe = OIDCClient(config: config, endpoints: endpoints, store: MemoryTokenStore())
            let callback = try await webAuth.authenticate(url: probe.authorizeURL(state: stateParam, pkce: pkce),
                                                          callbackScheme: Self.callbackScheme)
            let code = try OIDCClient.authorizationCode(from: callback, expectedState: stateParam)

            // Only now end the previous session: a cancelled sign-in leaves it alone.
            await endSession()
            let client = install(saved)
            try await client.exchange(code: code, pkce: pkce)
            saved.store()
            UserDefaults.standard.set(brokerURLText, forKey: Self.brokerURLKey)
            needsSignInAgain = false
            decideError = nil
            state = .ready
            appLog.info("session: signed in")
            startFeed()
        } catch {
            if let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin {
                return
            }
            signInError = Self.describe(error)
            appLog.error("session: sign-in failed: \(Self.describe(error), privacy: .public)")
        }
    }

    func signOut() {
        appLog.info("session: signed out by the user")
        Task { [weak self] in
            guard let self else { return }
            if self.state != .signedOut {
                await self.presence.stopSendingInactive()
            }
            await self.endSession()
            self.missed.clear()
            self.needsSignInAgain = false
            self.state = .signedOut
        }
    }

    /// Stops the feed and presence, forgets the tokens (Keychain item too), clears the list and banners.
    private func endSession() async {
        presence.stop()
        feedTask?.cancel()
        feedTask = nil
        if let feed {
            await feed.stop()
        }
        if let oidc {
            await oidc.signOut()
        }
        feed = nil
        api = nil
        oidc = nil
        dropQueuedBannerActions()
        listLoaded = false
        requests = []
        yoloUntil = nil
        grants = []
        expandedIDs = []
        busyIDs = []
        settledBannerIDs = []           // `missed` stays across a new sign-in; only signOut() clears it
        notifications.removeAllDelivered()
    }

    func clearMissed() {
        missed.clear()
    }

    /// Builds the clients for a broker. Tokens come from the Keychain item, if any.
    @discardableResult
    private func install(_ saved: SavedBroker) -> OIDCClient {
        let client = OIDCClient(config: saved.config, endpoints: saved.endpoints, store: KeychainTokenStore())
        let api = APIClient(baseURL: saved.brokerURL, tokens: client, device: device)
        let feed = PendingFeed(api: api)
        webURL = saved.webURL
        hasBroker = true
        self.oidc = client
        self.api = api
        self.feed = feed
        receivedFirstPage = false
        listLoaded = false
        // `pendingFocus` stays: a banner click that relaunched the app arrives before this, and waits for the page.
        feedTask?.cancel()
        feedTask = Task { [weak self] in
            for await event in feed.updates {
                self?.handle(event)
            }
        }
        return client
    }

    private func startFeed() {
        guard let feed else { return }
        Task { await feed.start() }
        presence.start()
    }

    // MARK: - Feed

    private func handle(_ event: FeedEvent) {
        switch event {
        case .page(let page):
            guard state != .signedOut else { return }
            if state == .unreachable {
                appLog.info("feed: broker reachable again")
            }
            let ids = Set(page.requests.map(\.id))
            // A banner whose request settled without a decision from here says how it ended instead of vanishing.
            let settled = SettledBanner.settled(previous: requests, page: page, deciding: busyIDs,
                                                now: Date().timeIntervalSince1970)
            let settledIDs = Set(settled.map(\.id))
            let gone = requests.map(\.id).filter { !ids.contains($0) && !settledIDs.contains($0) }
            requests = page.requests
            yoloUntil = page.yolo?.untilDate
            grants = page.grants
            expandedIDs.formIntersection(ids)
            busyIDs.formIntersection(ids)
            state = .ready
            if !gone.isEmpty {
                notifications.removeDelivered(gone)
            }
            for banner in settled {
                notifications.postSettled(banner)
                if !banner.outcome.missed {
                    // decided elsewhere: nothing left to do here, so the note does not stay on the lock screen
                    let id = banner.id
                    Task { @MainActor [weak self] in
                        try? await Task.sleep(for: .seconds(SettledBanner.decidedElsewhereSeconds))
                        guard let self, self.settledBannerIDs.contains(id) else { return }
                        self.settledBannerIDs.removeAll { $0 == id }
                        self.notifications.removeDelivered([id])
                    }
                }
                appLog.info("\(banner.id, privacy: .public) settled: \(banner.outcome.label, privacy: .public)")
            }
            missed.add(settled)
            settledBannerIDs = Array((settledBannerIDs.filter { !settledIDs.contains($0) } + settled.map(\.id))
                .suffix(100))
            // Also banners left over from an earlier run, or posted for rows that vanished meanwhile.
            notifications.removeDelivered(notIn: ids.union(settledBannerIDs))
            if !receivedFirstPage {
                receivedFirstPage = true
                listLoaded = true
                applyQueuedBannerActions()
                if let pending = pendingFocus {
                    pendingFocus = nil
                    focusRow(pending.id)
                    if pending.open {
                        StatusBarController.shared.open()
                    }
                }
            }
        case .newlyNotified(let notified):
            guard state != .signedOut else { return }
            for request in notified {
                notifications.post(request)
                appLog.info("banner posted for \(request.id, privacy: .public)")
            }
        case .unreachable:
            // Kept until the next `.page`; `PendingFeed.stop()`/`start()` (sleep and wake) do not
            // reset it, and neither does this model.
            if state == .ready {
                appLog.error("feed: cannot reach the broker; retrying")
            }
            if state != .signedOut {
                state = .unreachable
            }
        case .signInRequired:
            appLog.error("feed: the broker wants a new sign-in")
            presence.stop()
            if let feed {
                Task { await feed.stop() }      // already stopped when the feed reported it
            }
            needsSignInAgain = true
            state = .signedOut
            requests = []
            yoloUntil = nil
            grants = []
            expandedIDs = []
            busyIDs = []
            dropQueuedBannerActions()
            receivedFirstPage = true        // stopped feed: later banner actions find no row and are dropped
            // `missed` stays: a session that lapsed while you were away is when it matters most
            settledBannerIDs = []
            notifications.removeAllDelivered()
        }
    }

    // MARK: - Decisions

    /// Sends a decision from the popover. Only decisions the request offers are sent. An approval of
    /// a request with a review carries that review's digest; one whose review asks a `confirm` question is sent
    /// only by `approveConfirmed`.
    func decide(_ request: PendingRequest, _ decision: Decision) {
        guard request.actions.contains(decision) else { return }
        // A confirmed approval goes through approveConfirmed, with the digest the dialog showed.
        if decision != .deny, request.review?.confirm != nil { return }
        send(id: request.id, decision, fromPopover: true,
             reviewed: request.reviewed(for: decision, confirmed: false))
    }

    /// The user answered yes to a review's `confirm` question. `digest` is the review the dialog was opened on
    /// (pinned then): it is sent as is, so if the review changed while the dialog was open the broker answers
    /// 409 and nothing is approved under text the user did not see.
    func approveConfirmed(_ request: PendingRequest, digest: String) {
        decideConfirmed(request, .approve, digest: digest)
    }

    /// `approveConfirmed` for any approving decision the request offers: a timed grant on a request whose review
    /// asks a question (a root command's "every root command from this machine"), after the popover asked both.
    func decideConfirmed(_ request: PendingRequest, _ decision: Decision, digest: String) {
        guard decision != .deny, request.actions.contains(decision), request.review?.confirm != nil else { return }
        send(id: request.id, decision, fromPopover: true, reviewed: Reviewed(digest: digest, confirmed: true))
    }

    /// Closes the popover (StatusBarController sets it). Called when a popover decision settled the
    /// last pending request.
    @ObservationIgnored var closePopover: (@MainActor () -> Void)?

    /// A banner's Approve or Decline (the card's buttons, `ExpandedPrompt.actions`). Before the first page the list
    /// is not known yet, so the action is queued (never sent unchecked). Decline is sent if the request still offers
    /// it. Approve is sent only after Touch ID or the password confirms it (`confirmOwner`, failing closed), and only
    /// if the request is still as its banner showed it (`ExpandedPrompt.resolve`); otherwise the popover opens on it.
    private func decideFromBanner(id: String, _ action: String) {
        if launched && feed == nil {
            notifications.removeDelivered([id])     // signed out: no page will come
            return
        }
        guard receivedFirstPage else {
            queuedBannerActions.append((id: id, action: action))
            return
        }
        guard let decision = ExpandedPrompt.decision(fromAction: action) else { return }
        let fresh = requests.first(where: { $0.id == id })
        let shown = notifications.shown[id]
        // Declining needs nothing shown; an approval needs the banner this process posted.
        switch ExpandedPrompt.resolve(actionID: action, shown: decision == .deny ? (shown ?? fresh) : shown,
                                      fresh: fresh) {
        case .send(.deny, _):
            send(id: id, .deny)
        case .unconfirmed:
            if let shown {
                approveFromBanner(id: id, action: action, shown: shown)
            }
        case .settled:
            notifications.removeDelivered([id])     // decided elsewhere, expired: drop the stale banner
        case .changed, .send:
            // Not as its banner showed it (or posted before a relaunch): read it in the popover.
            focus(id)
        case .forward:
            break
        }
    }

    /// An Approve from a banner: Touch ID or the password first, then checked again against the broker's list
    /// fetched now (never the list this app last heard, which can be a poll behind), failing closed: no answer
    /// from the broker sends nothing and opens the popover.
    private func approveFromBanner(id: String, action: String, shown: PendingRequest) {
        guard !busyIDs.contains(id), let feed else { return }
        // macOS shows it as "ASB Approver is trying to <reason>."
        let reason = shown.review?.question.map { "approve this: " + $0 }
            ?? "approve " + ExpandedPrompt.subject(shown)
        Task { [weak self] in
            let check = await Self.confirmOwner(reason: reason)
            // Signed out, or signed in again (here or at another broker), while Touch ID was up: this approval
            // belonged to that session; never send it, or act on its errors, under the new one.
            guard let self, self.feed === feed else { return }
            let fresh: PendingRequest?
            if check == .confirmed {
                do {
                    fresh = try await feed.fetchNow().requests.first(where: { $0.id == id })
                    guard self.feed === feed else { return }
                } catch {
                    guard self.feed === feed else { return }
                    if (error as? OIDCError) == .signInRequired {
                        self.handle(.signInRequired)
                    } else {
                        self.decideError = "Not approved: the broker could not be asked whether the request is "
                            + "unchanged. " + Self.describe(error)
                        self.focus(id)
                    }
                    return
                }
            } else {
                fresh = self.requests.first(where: { $0.id == id })
            }
            switch ExpandedPrompt.resolve(actionID: action, shown: shown, fresh: fresh,
                                          ownerConfirmed: check == .confirmed) {
            case .send(let decision, let reviewed):
                self.send(id: id, decision, reviewed: reviewed)
            case .settled:
                self.notifications.removeDelivered([id])
            case .unconfirmed:
                self.decideError = check == .unavailable
                    ? "Not approved: Touch ID or your password could not be asked for. Approve it here instead."
                    : "Not approved: Touch ID or your password was not confirmed."
                self.focus(id)
            case .changed:
                self.decideError = "This request changed after its notification was shown. Read it again."
                self.focus(id)
            case .forward:
                break
            }
        }
    }

    /// Touch ID, or the Mac's password, for this approval. Fails closed: only a successful evaluation is
    /// `.confirmed`; a cancel or failed match is `.notConfirmed`, and anything else (no Touch ID and no password
    /// prompt possible, locked out, any other error) is `.unavailable`.
    static func confirmOwner(reason: String) async -> OwnerCheck {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else { return .unavailable }
        do {
            let ok = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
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

    /// The first page arrived: each queued action is checked against it as any banner action is
    /// (`decideFromBanner`); a request no longer in it has its banner removed and nothing is sent.
    private func applyQueuedBannerActions() {
        let queued = queuedBannerActions
        queuedBannerActions = []
        for action in queued {
            decideFromBanner(id: action.id, action.action)
        }
    }

    /// No session will deliver a page: forget queued actions and remove their banners.
    private func dropQueuedBannerActions() {
        var ids = queuedBannerActions.map { $0.id }
        queuedBannerActions = []
        if let pending = pendingFocus {
            ids.append(pending.id)
            pendingFocus = nil
        }
        notifications.removeDelivered(ids)
    }

    private func send(id: String, _ decision: Decision, fromPopover: Bool = false, reviewed: Reviewed? = nil) {
        guard let feed, !busyIDs.contains(id) else { return }
        busyIDs.insert(id)
        decideError = nil
        let device = self.device
        Task { [weak self] in
            do {
                let result = try await feed.decide(id: id, decision, device: device, reviewed: reviewed)
                guard let self else { return }
                self.busyIDs.remove(id)
                switch result {
                case .ok, .alreadyDecided, .notFound:
                    // Settled either way; the feed already dropped the row. No error for 410.
                    self.notifications.removeDelivered([id])
                    // That was the last one: close the popover. The feed's page without this row may
                    // not have reached `requests` yet, so it is ignored here. Another decision still in
                    // flight keeps it open (it might fail and show an error).
                    if fromPopover, self.busyIDs.isEmpty, self.decideError == nil,
                       self.requests.allSatisfy({ $0.id == id }) {
                        self.closePopover?()
                    }
                case .refused:
                    self.decideError = "The broker refused that decision (it no longer offers it)."
                    if !fromPopover { self.focus(id) }      // a banner's: show why, it is gone from the screen
                case .changed:
                    self.decideError = "This request changed after it was shown, or can no longer be approved "
                        + "here. Read it again."
                    if !fromPopover { self.focus(id) }
                }
            } catch {
                guard let self else { return }
                self.busyIDs.remove(id)
                appLog.error("decision on \(id, privacy: .public) failed: \(Self.describe(error), privacy: .public)")
                if (error as? OIDCError) == .signInRequired {
                    self.handle(.signInRequired)
                } else {
                    self.decideError = "The decision may not have reached the broker: " + Self.describe(error)
                    if !fromPopover { self.focus(id) }
                }
            }
        }
    }

    func toggleExpanded(_ id: String) {
        if expandedIDs.contains(id) {
            expandedIDs.remove(id)
        } else {
            expandedIDs.insert(id)
        }
    }

    /// A banner was tapped: open the popover on that request. Before the first page (the app just launched, a slow
    /// network) the popover says "Loading requests…" and the row is focused when the page comes; only a page
    /// without it means it is gone.
    func focus(_ id: String) {
        switch BannerFocus.when(launched: launched, hasFeed: feed != nil, receivedFirstPage: receivedFirstPage) {
        case .afterFirstPage:
            pendingFocus = (id: id, open: !launched)
        case .now:
            focusRow(id)
        }
        StatusBarController.shared.open()       // before launch a no-op: the queued focus opens it
    }

    private func focusRow(_ id: String) {
        if requests.contains(where: { $0.id == id }) {
            expandedIDs.insert(id)
            focusedRequestID = id
        } else {
            notifications.removeDelivered([id])
        }
    }

    /// Opens the approval page where a credential request's value is typed.
    func openEntry(_ request: PendingRequest) {
        guard let url = request.entryUrl, let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http" else { return }
        NSWorkspace.shared.open(url)
    }

    /// "Open broker": the broker's web page in the browser, whether or not anything is waiting.
    func openBroker() {
        guard let url = webURL else { return }
        closePopover?()
        NSWorkspace.shared.open(url)
    }

    /// "Turn YOLO mode off": asks the broker to end it now. Off only: nothing in the app can turn it on.
    func turnYoloOff() {
        guard let feed else { return }
        Task { [weak self] in
            do {
                try await feed.yoloOff()
                self?.decideError = nil
            } catch {
                self?.decideError = "Couldn't turn YOLO mode off. Turn it off on the broker's approval site (Settings)."
            }
        }
    }

    /// "Revoke" on a timed approval: asks the broker to end it now (audited as revoked by this app's user). One
    /// already gone (expired, or revoked elsewhere) just leaves the list.
    func revokeGrant(_ id: String) {
        guard let feed else { return }
        Task { [weak self] in
            do {
                try await feed.revokeGrant(id: id)
                self?.decideError = nil
            } catch {
                self?.decideError = "Couldn't revoke that timed approval. Revoke it on the broker's approval site "
                    + "(the credential's Policies page)."
            }
        }
    }

    /// YOLO mode's line while it is on, with the local time it ends.
    var yoloLine: String? {
        guard state != .signedOut, let until = yoloUntil else { return nil }
        let time = until.formatted(date: .omitted, time: .shortened)
        return "YOLO mode is ON until \(time): almost every request is approved without asking."
    }

    /// Why "Open broker" is off, or nil when it is on.
    var openBrokerHint: String? {
        guard webURL == nil else { return nil }
        return hasBroker
            ? "The broker didn't give its web address. Sign out, then sign in with the address you open in your browser."
            : "Sign in to open the broker from here."
    }

    /// Asks the broker for its config again, for a `web_url` it reports now but didn't at sign-in
    /// (a broker updated since). Best effort: only that field is taken, for the broker still saved.
    private func refreshWebURL(_ saved: SavedBroker) {
        Task { [weak self] in
            guard let config = try? await APIClient.fetchConfig(baseURL: saved.brokerURL),
                  var current = SavedBroker.load(), current.brokerURL == saved.brokerURL,
                  current.config.webUrl != config.webUrl else { return }
            current.config.webUrl = config.webUrl
            current.store()
            self?.webURL = current.webURL
        }
    }

    func openInBrowser(_ request: PendingRequest) {
        guard let url = request.browserUrl, let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http" else { return }
        NSWorkspace.shared.open(url)
    }

    // MARK: - Presence

    /// Re-reads the notification authorization (the user can change it in System Settings at any
    /// time). Presence is reported as active only while banners can be shown: a Mac whose banners
    /// are off must not hold back the push. Called at launch, when the popover opens and when
    /// the app becomes active.
    func refreshNotificationAuthorization() {
        Task { [weak self] in
            let allowed = await Notifications.bannersAllowed()
            guard let self else { return }
            self.notificationsDenied = !allowed
            self.presence.bannersAllowed = allowed
        }
    }

    private func observeActivation() {
        workspaceObservers.append(NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.refreshNotificationAuthorization()
            }
        })
    }

    /// Tells the broker the banner for `id` was posted (its display ack): with an alert that gets
    /// through Focus, the broker keeps the phone's notification back while this Mac is in use.
    func sendDisplayed(_ id: String) {
        guard let api else { return }
        let device = self.device
        let reporter = DisplayAckReporter(alert: { await Notifications.displayAlert() },
                                          send: { id, alert in try await api.displayed(id: id, device: device, alert: alert) })
        Task {
            // Best effort: without the ack the broker sends the push after a few seconds.
            if let alert = await reporter.posted(id) {
                appLog.info("display ack for \(id, privacy: .public): \(alert.rawValue, privacy: .public)")
            } else {
                appLog.error("display ack for \(id, privacy: .public) not delivered")
            }
        }
    }

    private func sendPresence(_ active: Bool) async {
        guard let api else { return }
        do {
            try await api.presence(active: active, device: device)
        } catch {
            // Best effort: a lapsed beat only means a push may be sent. The feed reports
            // sign-in and reachability problems.
        }
    }

    // MARK: - Sleep and wake

    private func observeSleep() {
        let nc = NSWorkspace.shared.notificationCenter
        workspaceObservers.append(nc.addObserver(forName: NSWorkspace.willSleepNotification, object: nil,
                                                 queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, let feed = self.feed else { return }
                Task { await feed.stop() }
            }
        })
        workspaceObservers.append(nc.addObserver(forName: NSWorkspace.didWakeNotification, object: nil,
                                                 queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                // Resume at once rather than waiting out a backoff from the dead connection.
                // `state` is left as it is: an outage shown before sleep stays shown until a page.
                guard let self, self.state != .signedOut, let feed = self.feed else { return }
                Task { await feed.start() }
            }
        })
    }

    // MARK: - Helpers

    static let callbackScheme = "asb-approver"
    static let brokerURLKey = "brokerURL"

    enum BrokerURLProblem: Error, Equatable {
        /// Empty, unparsable, no host, or a scheme other than http/https.
        case invalid
        /// `http://` to a host that is not this Mac: the bearer token would cross the network in clear.
        case insecureHTTP
        /// A user name or password in the address (`https://user@host`): it hides the real host.
        case userInfo
    }

    /// `https://` is assumed when no scheme is typed. `http://` is accepted only for a loopback
    /// host (`127.0.0.1`, `::1`, `localhost`), since every call carries the approver's token. User
    /// info is refused; a query or fragment (an address pasted from the browser) is dropped. The same
    /// rules as the Linux app's `parse_broker_url`.
    static func parseBrokerURL(_ text: String) -> Result<URL, BrokerURLProblem> {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return .failure(.invalid) }
        if !s.contains("://") {
            s = "https://" + s
        }
        guard let url = URL(string: s), let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http", let host = url.host, !host.isEmpty else {
            return .failure(.invalid)
        }
        if scheme == "http" && !isLoopbackHost(host) {
            return .failure(.insecureHTTP)
        }
        // `@` anywhere in the authority, even with empty user info (`https://@host`).
        let afterScheme = s.components(separatedBy: "://").dropFirst().joined(separator: "://")
        let authority = afterScheme.split(omittingEmptySubsequences: false,
                                          whereSeparator: { "/?#\\".contains($0) }).first ?? ""
        if authority.contains("@") || url.user != nil || url.password != nil {
            return .failure(.userInfo)
        }
        guard var comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return .failure(.invalid)
        }
        comps.query = nil
        comps.fragment = nil
        guard let clean = comps.url else { return .failure(.invalid) }
        return .success(clean)
    }

    /// `URL.host` gives an IPv6 literal without brackets on current macOS; both forms are accepted.
    static func isLoopbackHost(_ host: String) -> Bool {
        let h = host.lowercased()
        return h == "127.0.0.1" || h == "::1" || h == "[::1]" || h == "localhost"
    }

    /// `notify.DEVICE_RE`: 1-64 of `A-Za-z0-9_.:-`. Other characters become `-`.
    static func deviceLabel(_ name: String?) -> String {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:-")
        var out = String((name ?? "").map { allowed.contains($0) ? $0 : "-" })
        while out.contains("--") {
            out = out.replacingOccurrences(of: "--", with: "-")
        }
        out = out.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        if out.count > 64 {
            out = String(out.prefix(64))
        }
        return out.isEmpty ? "mac" : out
    }

    /// The first sign-in step, `GET /v1/approver/config`, explained in terms of what to fix. A broker
    /// from before the approver API asks for an agent client key on every path (401); a site behind a
    /// sign-in proxy (the approval site) redirects to an HTML login page, which does not decode.
    static func describeConfigError(_ error: Error) -> String {
        if let e = error as? APIError {
            switch e {
            case .http(let status) where status == 401 || status == 403:
                return "This broker is too old for the app, or this is not its client URL. Update the "
                    + "broker to a version with the approver API, then add approver_api to its config."
            case .invalidResponse:
                return "That address did not answer like the broker's client API. Enter the approval "
                    + "site's address or the client URL (the one agents use)."
            default:
                break
            }
        }
        return describe(error)
    }

    /// A fixed, short message for the user. Never includes response bodies.
    static func describe(_ error: Error) -> String {
        if let e = error as? APIError {
            switch e {
            case .http(let status) where status == 404:
                return "This broker has no approver API. Add approver_api to its config and restart it."
            case .http(let status):
                return "The broker answered HTTP \(status)."
            case .rateLimited:
                return "The broker is rate-limiting this app. Try again in a minute."
            case .unavailable:
                return "The broker can't reach its identity provider right now. Try again shortly."
            case .invalidResponse:
                return "The broker's answer was not what this app expects."
            }
        }
        if let e = error as? OIDCError {
            switch e {
            case .signInRequired:
                return "Sign in again."
            case .discoveryFailed:
                return "The identity provider's discovery document is missing or invalid."
            case .stateMismatch:
                return "The sign-in answer did not match this sign-in. Try again."
            case .authorizationFailed(let code):
                return "The identity provider refused the sign-in (" + String(code.prefix(64)) + ")."
            case .tokenRequestFailed(let status):
                return "The identity provider's token endpoint answered HTTP \(status)."
            case .invalidResponse:
                return "The identity provider's answer was not what this app expects."
            }
        }
        if let e = error as? LinkError {
            switch e {
            case .stateMismatch:
                return "The approval site's answer did not match this sign-in. Try again."
            case .invalid:
                return "The approval site did not give a usable client API URL. Enter the client URL "
                    + "(the one agents use) instead."
            }
        }
        if let advice = FirstConnect.localNetworkAdvice(for: error) {
            return advice
        }
        if error is URLError {
            return "Can't reach the server."
        }
        if error is ASWebAuthenticationSessionError {
            return "The sign-in window could not be shown."
        }
        return "Something went wrong."
    }
}

/// The broker and identity-provider settings kept between launches (no secrets: the tokens live
/// only in the Keychain).
struct SavedBroker: Codable {
    var brokerURL: URL
    var config: ApproverConfig
    var endpoints: OIDCEndpoints
    /// The address typed at sign-in when it turned out to be the approval site (the client API was
    /// looked up there). Absent in settings saved before it existed.
    var siteURL: URL?

    /// The broker's web page, for "Open broker".
    var webURL: URL? {
        BrokerLink.webURL(reported: config.webUrl, typedSite: siteURL)
    }

    static let key = "savedBroker"

    static func load() -> SavedBroker? {
        guard let data = UserDefaults.standard.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(SavedBroker.self, from: data)
    }

    func store() {
        if let data = try? JSONEncoder().encode(self) {
            UserDefaults.standard.set(data, forKey: Self.key)
        }
    }
}

/// `ASWebAuthenticationSession` as one async call. Not main-actor isolated as a whole so that the
/// presentation-context callback (an Objective-C protocol method) needs no isolation tricks;
/// `authenticate` itself runs on the main actor.
final class WebAuthSession: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?

    @MainActor
    func authenticate(url: URL, callbackScheme: String) async throws -> URL {
        session?.cancel()
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<URL, Error>) in
            let once = ResumeOnce(continuation)
            let s = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme) { callback, error in
                if let callback {
                    once.resume(.success(callback))
                } else {
                    once.resume(.failure(error ?? OIDCError.invalidResponse))
                }
            }
            s.presentationContextProvider = self
            // Share the browser's sign-in cookies with the identity provider (single sign-on).
            s.prefersEphemeralWebBrowserSession = false
            session = s
            if !s.start() {
                once.resume(.failure(ASWebAuthenticationSessionError(.presentationContextInvalid)))
            }
        }
    }

    /// Called on the main thread. A menu bar app may have no key window when the popover closed.
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        NSApplication.shared.keyWindow
            ?? NSApplication.shared.windows.first(where: { $0.isVisible })
            ?? ASPresentationAnchor()
    }
}

/// Resumes a continuation at most once (the session's handler and a failed `start()` could both try).
private final class ResumeOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<URL, Error>?

    init(_ continuation: CheckedContinuation<URL, Error>) {
        self.continuation = continuation
    }

    func resume(_ result: Result<URL, Error>) {
        lock.lock()
        let c = continuation
        continuation = nil
        lock.unlock()
        c?.resume(with: result)
    }
}
