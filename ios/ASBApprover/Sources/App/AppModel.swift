import AuthenticationServices
import Foundation
import Observation
import SwiftUI
import UIKit
import UserNotifications
import ASBApproverKit

/// A screen the navigation stack can show.
enum Route: Hashable {
    /// A pending request, to decide.
    case request(String)
    /// A finished request from the history.
    case history(String)
    /// The whole history list.
    case allHistory
}

/// The iPhone app's state: the broker session, push registration, the pending list, and decisions from the list and
/// from notification buttons. One instance (`AppModel.shared`), on the main actor.
///
/// Prompts arrive through APNs whether or not the broker is reachable. The list, its details and every decision need
/// the broker's client API, which is LAN-only today: away from home that means Tailscale (docs/proposals/
/// ios-approver.md, section 3). The long poll runs only while the app is on screen.
@MainActor
@Observable
final class AppModel {
    enum State: Equatable {
        case signedOut
        case ready
        /// The broker could not be reached; the feed keeps retrying with backoff.
        case unreachable
    }

    static let shared = AppModel()

    var state: State = .signedOut
    var requests: [PendingRequest] = []
    /// Active timed approvals the broker reports, soonest to end first; each can be revoked from the list.
    var grants: [ActiveGrant] = []
    /// When YOLO mode ends, while the broker reports it on: almost every request is approved without asking.
    var yoloUntil: Date?
    var brokerURLText: String = ""
    var isSigningIn = false
    /// Sign-in is waiting for the client API, and Cancel can stop it (`cancelSignIn`).
    var canCancelSignIn = false
    @ObservationIgnored private var connectCancel: (() -> Void)?
    /// The user pressed Cancel during that wait: its error (cancelled) is not shown.
    @ObservationIgnored private var connectCancelled = false
    var signInError: String?
    var needsSignInAgain = false
    /// The last decision that did not go through (shown at the top of the list).
    var decideError: String?
    /// Requests with a decision in flight.
    var busyIDs: Set<String> = []
    /// The navigation path: a tapped notification opens its request.
    var path: [Route] = []
    /// The version of the list shown (`requests`); nil until the first page since launch or sign-in, while the
    /// list says "Loading requests…" instead of "Nothing is waiting".
    var listVersion: Int?
    /// Fetches of the list running that the user is waiting on (back on screen, pull to refresh).
    private(set) var refreshesRunning = 0
    /// The list shows "Refreshing…" while this is true.
    var isRefreshing: Bool { refreshesRunning > 0 }
    /// Request screens opened from a notification, and the list fetch each waits on before it may say the request
    /// expired or was handled (`ListFetch`). A screen opened from the list is not here: that list is the one to go by.
    var lookups: [String: ListFetch] = [:]
    /// What a tapped prompt's notification said, shown on its screen while the request loads.
    var notificationPreviews: [String: NotificationPreview] = [:]
    @ObservationIgnored private var lookupTokens: [String: UUID] = [:]
    /// The newest finished requests (the approval site's History), newest first.
    var history: [HistoryEntry] = []
    /// Finished requests the broker's history holds in all.
    var historyTotal = 0
    /// Why the history could not be loaded, if it could not.
    var historyError: String?
    var historyLoaded = false
    /// The last load returned fewer rows than it asked for: there is nothing older to show (or the broker's cap).
    var historyExhausted = false
    var webURL: URL?
    /// Whether the broker sends APNs prompts (its config names the app's topic).
    var brokerSendsPush = false
    /// This iPhone's registration with the broker, when it has one.
    var deviceID: String?
    var devices: [RegisteredDevice] = []
    /// Why push registration failed, if it did.
    var pushProblem: String?
    var notificationsAllowed = true
    var timeSensitiveAllowed = true

    @ObservationIgnored private(set) var api: APIClient?
    @ObservationIgnored private var oidc: OIDCClient?
    @ObservationIgnored private var feed: PendingFeed?
    @ObservationIgnored private var feedTask: Task<Void, Never>?
    @ObservationIgnored private var launched = false
    @ObservationIgnored private var historyTask: Task<Void, Never>?
    /// How many history rows the last load asked for (the full list's "Show more" raises it).
    @ObservationIgnored private(set) var historyLimit = AppModel.recentHistory
    @ObservationIgnored private var foreground = false
    @ObservationIgnored private let webAuth = WebAuthSession()
    @ObservationIgnored let shared = SharedSettings(bundle: .main)

    let notifications = PromptNotifications()
    /// The `device` label sent with decisions.
    let device: String

    private init() {
        device = Self.deviceKind.lowercased() + ":" + Self.deviceLabel(Self.deviceName())
        brokerURLText = UserDefaults.standard.string(forKey: Self.brokerURLKey) ?? ""
        deviceID = shared?.deviceID
        shared?.decisionDevice = device         // the expanded notification's decisions carry it too
        notifications.onResponse = { [weak self] id, action, preview, quick in
            await self?.handleNotification(requestID: id, action: action, preview: preview, quick: quick)
        }
    }

    // MARK: - Launch and lifecycle

    func launch() {
        guard !launched else { return }
        launched = true
        #if DEBUG
        if Demo.start(self) { return }      // screenshots: fixed data, no broker
        #endif
        notifications.configure()
        guard let saved = SavedBroker.load() else { return }
        let client = install(saved)
        Task { [weak self] in
            guard let self else { return }
            if await client.isSignedIn() {
                self.state = .ready
                // A notification tap during this check fetched the list already (`lookUp`), and `handle` ignored
                // that page while signed out; the feed won't send it again until the list changes.
                if let page = await self.feed?.currentPage {
                    self.handle(.page(page))
                }
                self.registerForPush()
                if self.foreground {
                    await self.feed?.start()
                }
            } else {
                self.state = .signedOut
                self.shared?.session = nil      // nothing for the expanded notification to use
            }
        }
    }

    func scenePhaseChanged(_ phase: ScenePhase) {
        switch phase {
        case .active:
            foreground = true
            refreshNotificationStatus()
            guard state != .signedOut, let feed else { return }
            Task { await feed.start() }
            // The list may be minutes old: fetch it now (with "Refreshing…") rather than wait for the long poll.
            Task { [weak self] in await self?.refreshList() }
            refreshDevices()
            loadHistory()
        case .background:
            foreground = false
            if let feed {
                Task { await feed.stop() }
            }
        default:
            break
        }
    }

    // MARK: - Sign-in

    func beginSignIn() {
        guard !isSigningIn else { return }
        Task { [weak self] in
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
            signInError = "Use https:// for the broker: every call carries your sign-in token."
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
        var site: URL?
        do {
            switch try await connect({ [url] in try await BrokerLink.probe(baseURL: url) }) {
            case .api(let c):
                config = c
            case .notAPI:
                let linkState = PKCE.randomURLSafe()
                let answer = try await webAuth.authenticate(url: BrokerLink.linkURL(site: url, state: linkState),
                                                            callbackScheme: Self.callbackScheme)
                let apiURL = try BrokerLink.apiURL(from: answer, expectedState: linkState)
                // The app's first connection to the client API (often a LAN address): iOS and macOS fail it
                // while their Local Network prompt is up, so it is retried until the prompt is answered.
                config = try await connect { try await APIClient.fetchConfig(baseURL: apiURL) }
                site = url
                url = apiURL
                brokerURLText = apiURL.absoluteString
            }
        } catch {
            if let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin { return }
            if connectCancelled { return }
            signInError = Self.describe(error)
            return
        }
        do {
            let endpoints = try await OIDCClient.discover(issuer: config.issuer)
            let saved = SavedBroker(brokerURL: url, config: config, endpoints: endpoints, siteURL: site)
            let pkce = PKCE.make()
            let stateParam = PKCE.randomURLSafe()
            let probe = OIDCClient(config: config, endpoints: endpoints, store: MemoryTokenStore())
            let callback = try await webAuth.authenticate(url: probe.authorizeURL(state: stateParam, pkce: pkce),
                                                          callbackScheme: Self.callbackScheme)
            let code = try OIDCClient.authorizationCode(from: callback, expectedState: stateParam)
            // Signing in to another broker: the old one stops pushing to this iPhone (registerForPush registers
            // it with the new one).
            if let api, let id = deviceID, shared?.brokerURL != url {
                _ = try? await api.removeDevice(id: id)
                deviceID = nil
                shared?.deviceID = nil
            }
            await endSession(unregister: false)
            let client = install(saved)
            try await client.exchange(code: code, pkce: pkce)
            saved.store()
            shared?.brokerURL = url
            UserDefaults.standard.set(brokerURLText, forKey: Self.brokerURLKey)
            needsSignInAgain = false
            decideError = nil
            state = .ready
            _ = await PromptNotifications.requestAuthorization()
            refreshNotificationStatus()
            registerForPush()
            if foreground {
                await feed?.start()
            }
        } catch {
            if let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin { return }
            signInError = Self.describe(error)
        }
    }

    func signOut() {
        Task { [weak self] in
            guard let self else { return }
            await self.endSession(unregister: true)
            self.needsSignInAgain = false
            self.state = .signedOut
        }
    }

    /// Stops the feed, unregisters this iPhone (best effort), forgets the tokens.
    private func endSession(unregister: Bool) async {
        feedTask?.cancel()
        feedTask = nil
        if let feed {
            await feed.stop()
        }
        if unregister, let api, let id = deviceID {
            _ = try? await api.removeDevice(id: id)
        }
        if let oidc {
            await oidc.signOut()
        }
        if unregister {
            deviceID = nil
            shared?.deviceID = nil
            shared?.brokerURL = nil
            shared?.session = nil
            // Signed out for good: a later launch must not find the broker's settings and a session another
            // process may have left behind, and sign in by itself.
            UserDefaults.standard.removeObject(forKey: SavedBroker.key)
            UIApplication.shared.unregisterForRemoteNotifications()
        }
        feed = nil
        api = nil
        oidc = nil
        requests = []
        grants = []
        yoloUntil = nil
        busyIDs = []
        devices = []
        path = []
        resetListState()
        historyTask?.cancel()
        history = []
        historyTotal = 0
        historyError = nil
        historyLoaded = false
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    @discardableResult
    private func install(_ saved: SavedBroker) -> OIDCClient {
        // The session is shared with the expanded notification (the Content extension): the app group's Keychain
        // item (moved there from the app's own on first use), refreshed under a lock both hold.
        let client = OIDCClient(config: saved.config, endpoints: saved.endpoints,
                                store: shared?.sharedTokenStore() ?? KeychainTokenStore(),
                                refreshLock: shared?.refreshLock())
        let api = APIClient(baseURL: saved.brokerURL, tokens: client)
        let feed = PendingFeed(api: api)
        webURL = saved.webURL
        brokerSendsPush = saved.config.apnsTopic != nil
        shared?.brokerURL = saved.brokerURL
        shared?.session = SharedSession(brokerURL: saved.brokerURL, config: saved.config, endpoints: saved.endpoints)
        oidc = client
        self.api = api
        self.feed = feed
        feedTask?.cancel()
        feedTask = Task { [weak self] in
            for await event in feed.updates {
                self?.handle(event)
            }
        }
        return client
    }

    // MARK: - Push registration

    /// Asks iOS for this iPhone's APNs token; `didRegisterForPush` sends it to the broker. Only when the broker
    /// sends APNs prompts (otherwise the token would be registered nowhere).
    func registerForPush() {
        guard brokerSendsPush else { return }
        UIApplication.shared.registerForRemoteNotifications()
    }

    func didRegisterForPush(token: Data) {
        guard let api else { return }
        let env = Self.apsEnvironment()
        let name = Self.deviceName()
        Task { [weak self] in
            do {
                let id = try await Self.register(api, token: token, environment: env, name: name)
                guard let self else { return }
                self.deviceID = id
                self.shared?.deviceID = id
                self.pushProblem = nil
                self.refreshDevices()
            } catch {
                self?.pushProblem = "This \(Self.deviceKind) is not registered with the broker yet: " + Self.describe(error)
            }
        }
    }

    /// Registers with the `grant` and `quick` features (this app has the "Allow N min" and quick prompt
    /// categories). A broker older than API version 4 refuses the unknown key with 400: register again without it
    /// (Approve + Deny prompts).
    static func register(_ api: APIClient, token: Data, environment: APNsEnvironment, name: String) async throws
        -> String {
        do {
            return try await api.registerDevice(token: token, environment: environment, name: name,
                                                features: [DeviceFeatures.grant, DeviceFeatures.quick])
        } catch let error as APIError where error == .http(status: 400) {
            return try await api.registerDevice(token: token, environment: environment, name: name)
        }
    }

    static func apsEnvironment() -> APNsEnvironment {
        #if targetEnvironment(simulator)
        return .sandbox
        #else
        let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision")
        return APNsEnvironment.detect(provisioningProfile: url.flatMap { try? Data(contentsOf: $0) })
        #endif
    }

    func refreshDevices() {
        guard brokerSendsPush, let api else { return }
        Task { [weak self] in
            if let list = try? await api.devices() {
                self?.devices = list
            }
        }
    }

    func refreshNotificationStatus() {
        #if DEBUG
        if Demo.isOn { return }
        #endif
        Task { [weak self] in
            let s = await UNUserNotificationCenter.current().notificationSettings()
            self?.notificationsAllowed = s.authorizationStatus == .authorized || s.authorizationStatus == .provisional
            self?.timeSensitiveAllowed = s.timeSensitiveSetting != .disabled
        }
    }

    // MARK: - Feed

    /// Internal, not private, for the unit tests.
    func handle(_ event: FeedEvent) {
        switch event {
        case .page(let page):
            guard state != .signedOut else { return }
            let ids = Set(page.requests.map(\.id))
            let settled = !Set(requests.map(\.id)).isSubset(of: ids)
            requests = page.requests
            grants = page.grants
            yoloUntil = page.yolo?.untilDate
            // The feed orders its pages (and drops stale ones); a lower version is a broker restart, taken as is.
            listVersion = page.version
            for (id, fetch) in lookups {
                if ids.contains(id) {
                    // The list has it: that answers the screen's lookup. One still running or failed is dropped,
                    // so a late failure can't show "Couldn't load" once the request leaves the list.
                    lookupTokens[id] = nil
                    lookups[id] = .done(version: page.version)
                } else if case .failed = fetch, path.last == .request(id) {
                    // The broker answers again: the open request screen whose fetch failed tries again by itself.
                    startLookUp(id)
                }
            }
            if settled || !historyLoaded {
                loadHistory()           // a request left the list: it is in the history now
            }
            busyIDs.formIntersection(ids)
            state = .ready
            PromptNotifications.removeDelivered(notIn: ids)
        case .newlyNotified:
            break               // APNs already alerted (the app is on screen anyway)
        case .unreachable:
            if state != .signedOut {
                state = .unreachable
            }
        case .signInRequired:
            needsSignInAgain = true
            state = .signedOut
            requests = []
            grants = []
            yoloUntil = nil
            busyIDs = []
            path = []
            resetListState()
            history = []
            historyLoaded = false
        }
    }

    private func resetListState() {
        listVersion = nil
        refreshesRunning = 0
        lookups = [:]
        lookupTokens = [:]
        notificationPreviews = [:]
    }

    /// A request settled elsewhere (a silent push said so): drop its row now.
    func forget(requestID: String) {
        guard let feed else { return }
        Task { await feed.remove(id: requestID) }
    }

    // MARK: - Decisions

    /// A decision from the request's page (the app is open, so the iPhone is unlocked: nothing more is asked). An
    /// approval of a request with a review carries its digest; `confirmedDigest` is the review a confirmation
    /// dialog showed. `choices` (level 5) are the full view's picks, sent with an approval.
    func decide(_ request: PendingRequest, _ decision: Decision, confirmedDigest: String? = nil,
                choices: PickedChoices? = nil) {
        guard request.actions.contains(decision), !busyIDs.contains(request.id) else { return }
        let reviewed: Reviewed?
        if decision == .deny {
            reviewed = nil
        } else if let digest = confirmedDigest {
            // `confirmed` only when the review asks a question (the dialog asked it); a review without one (a
            // pinned remote command's For… or Always…) is sent with its digest alone.
            guard let review = request.review else { return }
            reviewed = Reviewed(digest: digest, confirmed: review.confirm != nil)
        } else {
            if request.review?.confirm != nil { return }        // only after its question was asked
            reviewed = request.reviewed(for: decision, confirmed: false)
        }
        // the page's choices go with Approve (once) only, and only picks that can be approved
        if decision == .approve, let choices, !choices.picks.valid(choices.offered) { return }
        let picked = decision == .approve ? choices : nil
        Task { [weak self] in
            await self?.send(id: request.id, decision, reviewed: reviewed, choices: picked)
        }
    }

    /// "Turn YOLO mode off": asks the broker to end it now. Off only: nothing in the app can turn it on.
    func turnYoloOff() {
        guard let feed else { return }
        Task { [weak self] in
            do {
                _ = try await feed.yoloOff()
                self?.decideError = nil
            } catch {
                if (error as? OIDCError) == .signInRequired {
                    self?.handle(.signInRequired)
                } else {
                    self?.decideError = "Couldn't turn YOLO mode off. Turn it off on the broker's approval site "
                        + "(Settings)."
                }
            }
        }
    }

    /// YOLO mode's line while it is on, with the local time it ends.
    var yoloLine: String? {
        guard state != .signedOut, let until = yoloUntil else { return nil }
        let time = until.formatted(date: .omitted, time: .shortened)
        return "YOLO mode is on until \(time): almost every request is approved without asking."
    }

    /// "Revoke" on a timed approval: asks the broker to end it now (audited as revoked by this app's user). One
    /// already gone (expired, or revoked elsewhere) just leaves the list.
    func revokeGrant(_ id: String) {
        guard let feed else { return }
        decideError = nil
        Task { [weak self] in
            do {
                try await feed.revokeGrant(id: id)
            } catch {
                if (error as? OIDCError) == .signInRequired {
                    self?.handle(.signInRequired)
                } else {
                    self?.decideError = "Couldn't revoke that timed approval: " + Self.describe(error)
                }
            }
        }
    }

    private func send(id: String, _ decision: Decision, reviewed: Reviewed? = nil,
                      choices: PickedChoices? = nil) async {
        guard let feed, !busyIDs.contains(id) else { return }
        busyIDs.insert(id)
        decideError = nil
        defer { busyIDs.remove(id) }
        do {
            let result = try await feed.decide(id: id, decision, device: device, reviewed: reviewed,
                                               choices: choices)
            switch result {
            case .ok, .alreadyDecided, .notFound:
                PromptNotifications.removeDelivered(requestIDs: [id])
                if path.last == .request(id) {
                    path.removeLast()
                }
            case .refused:
                decideError = "The broker refused that decision (it no longer offers it)."
            case .changed:
                decideError = "This request changed after it was shown, or can no longer be approved here. Read it again."
            }
        } catch {
            if (error as? OIDCError) == .signInRequired {
                handle(.signInRequired)
            } else {
                decideError = "The decision may not have reached the broker: " + Self.describe(error)
            }
        }
    }

    // MARK: - Notification buttons

    /// A prompt's notification was tapped or one of its buttons. Called with the app possibly launched in the
    /// background just for this: it checks the request against the broker's current list before deciding.
    func handleNotification(requestID id: String, action: String, preview: NotificationPreview? = nil,
                            quick: PushQuick? = nil) async {
        switch action {
        case PromptNotifications.denyAction:
            await decideFromNotification(id: id) { _ in .deny }
        case PromptNotifications.approveAction:
            await decideFromNotification(id: id) { _ in .approve }
        case PromptNotifications.quickAction:
            // The quick prompt's main button: what the push named (`asb.q`), sent only while the broker's quick
            // prompt for the request still names it, with the same review.
            guard let quick else {
                open(id, preview: preview)
                PromptNotifications.postFailure(requestID: id, "Open ASB Approver to decide this request.")
                return
            }
            await decideFromNotification(id: id, quick: quick) { request in
                Self.quickDecision(request, quick)
            }
        case _ where ExpandedPrompt.decision(fromAction: action) != nil:
            // A button of the expanded notification that reached the app (the extension sends its own decisions;
            // this is the fallback). The app cannot know what the view showed, so only Deny is sent from here; any
            // approval opens the request, to be read and decided in the app.
            if ExpandedPrompt.decision(fromAction: action) == .deny {
                await decideFromNotification(id: id, expanded: true) { request in
                    ExpandedPrompt.actions(for: request).contains(where: { $0.id == action }) ? .deny : nil
                }
            } else {
                // The button may not bring the app forward: say so, so the tap is never silently lost.
                open(id, preview: preview)
                PromptNotifications.postFailure(requestID: id, "Open ASB Approver to decide this request.")
            }
        case _ where PromptCategory.grantMinutes(fromAction: action) != nil:
            // "Allow N min" (also unlocked only): the request's own offer of a timed approval for N minutes.
            let minutes = PromptCategory.grantMinutes(fromAction: action) ?? 0
            await decideFromNotification(id: id) { $0.notificationGrant(minutes: minutes) }
        default:
            // The notification itself, More options, Open to enter value, or a "Not sent" notice: open the request.
            // Its screen says "Loading request…" until a list fetched now has come back (`lookUp`).
            let lookup = open(id, preview: preview)
            if action == PromptNotifications.enterValueAction {
                // Only if its screen is still the one shown (not backed out of, signed out, or another opened).
                let page = await lookup.value
                if let request = entryRequest(id, lookedUp: page) {
                    openEntry(request)
                }
            }
        }
    }

    /// The request "Open to enter value" opens, once its lookup answered: only while its screen is still the one
    /// shown (not backed out of, signed out, or another opened). From the lookup's page, else the list: the feed
    /// often applies that page first, which answers the lookup and leaves the fetch itself nothing to return.
    func entryRequest(_ id: String, lookedUp page: PendingPage?) -> PendingRequest? {
        guard state != .signedOut, path.last == .request(id) else { return nil }
        return (page?.requests ?? requests).first { $0.id == id }
    }

    /// Opens a request's screen from a notification and fetches the list for it; the task answers with that list.
    @discardableResult
    func open(_ id: String, preview: NotificationPreview? = nil) -> Task<PendingPage?, Never> {
        path = [.request(id)]
        // One screen at a time: an earlier one's lookup is no longer wanted (nor its answer, when it comes).
        lookups = lookups.filter { $0.key == id }
        lookupTokens = lookupTokens.filter { $0.key == id }
        notificationPreviews = notificationPreviews.filter { $0.key == id }
        if let preview {
            notificationPreviews[id] = preview
        }
        // "Loading request…" from now on, not once the task runs (until then an old list would say "gone").
        return startLookUp(id)
    }

    /// Marks request `id`'s screen loading now and fetches the list for it in a task.
    @discardableResult
    private func startLookUp(_ id: String) -> Task<PendingPage?, Never> {
        let token = beginLookUp(id)
        return Task { [weak self] in await self?.fetchLookUp(id, token: token) }
    }

    /// Request `id`'s screen says "Loading request…" from now on; the token marks the fetch that may answer it.
    private func beginLookUp(_ id: String) -> UUID {
        let token = UUID()
        lookupTokens[id] = token
        lookups[id] = .running(slow: false)
        return token
    }

    /// What request `id`'s screen shows: the request, "Loading request…", gone (expired or handled), or failed.
    func requestScreen(_ id: String) -> RequestScreen {
        (lookups[id] ?? .fromList).screen(for: id, requests: requests, shownVersion: listVersion)
    }

    /// Fetches the list for request `id`'s screen (opened from a notification, or Try again): the screen shows
    /// "Loading request…" (and after `ListFetch.slowAfter` that it is slow) until the answer, then the request, or
    /// that it expired or was handled; a failed fetch shows why, with Try again. A newer call for the same request
    /// replaces this one.
    @discardableResult
    func lookUp(_ id: String) async -> PendingPage? {
        await fetchLookUp(id, token: beginLookUp(id))
    }

    /// The fetch of a lookup: it answers the screen only while `token` is still the request's (nil otherwise).
    private func fetchLookUp(_ id: String, token: UUID) async -> PendingPage? {
        #if DEBUG
        if Demo.isOn {
            return await Demo.lookUp(self, id)
        }
        #endif
        guard let feed else {
            if lookupTokens[id] == token {
                lookups[id] = .failed("Sign in to ASB Approver to see this request.")
            }
            return nil
        }
        let slowTimer = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(ListFetch.slowAfter * 1_000_000_000))
            guard let self, !Task.isCancelled, self.lookupTokens[id] == token,
                  self.lookups[id] == .running(slow: false) else { return }
            self.lookups[id] = .running(slow: true)
        }
        defer { slowTimer.cancel() }
        do {
            let page = try await feed.fetchNow()
            guard lookupTokens[id] == token else { return nil }
            lookups[id] = .done(version: page.version)
            return page
        } catch {
            guard lookupTokens[id] == token else { return nil }
            if (error as? OIDCError) == .signInRequired {
                handle(.signInRequired)
                return nil
            }
            lookups[id] = .failed(Self.describeFetch(error))
            return nil
        }
    }

    /// Pull to refresh (it has its own spinner): the list fetched at once, and the history.
    func refresh() async {
        loadHistory()
        await refreshList(showProgress: false)
    }

    /// Fetches the list at once (back on screen: it may be minutes old), with "Refreshing…" while it runs.
    func refreshList(showProgress: Bool = true) async {
        #if DEBUG
        if Demo.isOn { return }
        #endif
        guard let feed, state != .signedOut else { return }
        if showProgress {
            refreshesRunning += 1
        }
        defer {
            // Only for the session it started in: signing out resets the count.
            if showProgress, self.feed === feed {
                refreshesRunning = max(refreshesRunning - 1, 0)
            }
        }
        do {
            try await feed.fetchNow()
        } catch {
            // A session that ended meanwhile (signed out, or signed in again) says nothing about this one.
            if (error as? OIDCError) == .signInRequired, self.feed === feed {
                handle(.signInRequired)
            }
            // Otherwise the long poll reports the outage (`.unreachable`) and keeps retrying.
        }
    }

    // MARK: - History

    /// Rows the list screen shows (the approval site shows 8 before "Search and filter all history").
    static let recentHistory = 8

    /// Reloads the history with `limit` rows (default: as many as last time). A load already running is replaced.
    func loadHistory(limit: Int? = nil) {
        if let limit {
            historyLimit = max(limit, 1)        // the broker caps it (LIST_MAX) and answers with fewer
        }
        #if DEBUG
        if Demo.isOn {
            history = Array(Demo.history.prefix(historyLimit))
            historyTotal = Demo.history.count
            historyExhausted = history.count < historyLimit
            historyLoaded = true
            return
        }
        #endif
        guard let api, state != .signedOut else { return }
        let want = historyLimit
        historyTask?.cancel()
        historyTask = Task { [weak self] in
            do {
                let page = try await api.history(limit: want)
                guard !Task.isCancelled, let self else { return }
                self.history = page.requests
                self.historyTotal = page.total
                self.historyExhausted = page.requests.count < want
                self.historyError = nil
                self.historyLoaded = true
            } catch {
                guard !Task.isCancelled, let self else { return }
                if (error as? OIDCError) == .signInRequired {
                    self.handle(.signInRequired)
                } else if (error as? APIError) == .http(status: 404) {
                    self.historyError = "This broker does not offer the history to the app yet. "
                        + "It is on the approval site."
                    self.historyLoaded = true
                } else {
                    self.historyError = "Couldn't load the history: " + Self.describe(error)
                }
            }
        }
    }

    /// One finished request in full, for its detail screen.
    func historyDetail(id: String) async throws -> HistoryDetail {
        #if DEBUG
        if Demo.isOn, let d = Demo.detail(id) {
            return d
        }
        #endif
        guard let api else { throw OIDCError.signInRequired }
        return try await api.historyDetail(id: id)
    }

    /// The decision a quick prompt's main button sends for `request` as the broker lists it now: the push's
    /// (`quick.action`) while the request's quick prompt still names it with the same review (Approve once also
    /// when it names a timed approval: the broker's iPhone category for a duration past 60 minutes is Approve);
    /// nil otherwise (it changed, or the broker no longer offers it: the request is opened instead). Never for a
    /// review that asks a second question: the banner cannot show it, so the tap cannot answer it (the broker
    /// leaves such a button off the push; the expanded card, which shows the question, sends its own).
    static func quickDecision(_ request: PendingRequest, _ quick: PushQuick) -> Decision? {
        guard !quick.confirmed, (request.quick?.primary?.confirm ?? "").isEmpty else { return nil }
        guard quick.action == .approve || quick.action.isQuickGrant,
              let p = request.quick?.primary, let named = Decision(actionID: p.action),
              named == .approve || named.isQuickGrant,
              p.reviewed == quick.reviewed, request.actions.contains(quick.action) else { return nil }
        return named == quick.action || quick.action == .approve ? quick.action : nil
    }

    /// A banner decision: sent only if the request is still listed and offers it on its banner.
    /// `pick` names the decision from the request as the broker lists it now (nil: it no longer offers one).
    /// `expanded`: a button of the expanded notification, which offers what `ExpandedPrompt.actions` lists rather
    /// than the banner's buttons (`pick` checks that). `quick`: the quick prompt's main button, which `pick` checks
    /// against the broker's quick prompt; it is sent with the review the push named.
    private func decideFromNotification(id: String, expanded: Bool = false, quick: PushQuick? = nil,
                                        _ pick: (PendingRequest) -> Decision?) async {
        guard let api else {
            PromptNotifications.postFailure(requestID: id, "Sign in to ASB Approver to decide.")
            return
        }
        do {
            let page = try await api.pending(since: nil, wait: 0)
            guard let request = page.requests.first(where: { $0.id == id }) else {
                PromptNotifications.removeDelivered(requestIDs: [id])       // settled already
                return
            }
            // The quick prompt's buttons are the broker's own: its main button checked by `pick`; a button without
            // a quick prompt (Deny, an older category's Approve or Allow for N min) only as the quick prompt offers it.
            guard let decision = pick(request), request.actions.contains(decision),
                  quick != nil || expanded || ExpandedPrompt.bannerOffers(request, decision),
                  quick != nil || decision == .deny || request.review == nil else {
                PromptNotifications.postFailure(requestID: id, "Open ASB Approver to decide this request.")
                return
            }
            let result = try await api.decide(id: id, decision, device: device, reviewed: quick?.review)
            if result == .refused || result == .changed {
                // still pending: it stays in the list, to be looked at again
                PromptNotifications.postFailure(requestID: id, "The broker refused that decision. Open the app to look again.")
                return
            }
            await feed?.remove(id: id)
        } catch {
            PromptNotifications.postFailure(requestID: id, "Couldn't reach the broker, so nothing was decided. "
                + "Away from home, connect Tailscale, then open ASB Approver to decide.")
        }
    }

    // MARK: - Links

    func openEntry(_ request: PendingRequest) {
        guard let url = request.entryUrl, url.scheme?.lowercased() == "https" else { return }
        UIApplication.shared.open(url)
    }

    func openInBrowser(_ request: PendingRequest) {
        guard let url = request.browserUrl, url.scheme?.lowercased() == "https" else { return }
        UIApplication.shared.open(url)
    }

    func openBroker() {
        guard let url = webURL else { return }
        UIApplication.shared.open(url)
    }

    // MARK: - Helpers

    static let callbackScheme = "asb-approver"
    static let brokerURLKey = "brokerURL"

    enum BrokerURLProblem: Error, Equatable {
        case invalid
        case insecureHTTP
        case userInfo
    }

    /// `https://` is assumed when no scheme is typed; `http://` is refused (there is no loopback broker on an
    /// iPhone). User info is refused; a query or fragment is dropped.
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
        if scheme == "http" {
            return .failure(.insecureHTTP)
        }
        let afterScheme = s.components(separatedBy: "://").dropFirst().joined(separator: "://")
        let authority = afterScheme.split(omittingEmptySubsequences: false,
                                          whereSeparator: { "/?#\\".contains($0) }).first ?? ""
        if authority.contains("@") || url.user != nil || url.password != nil {
            return .failure(.userInfo)
        }
        guard var comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return .failure(.invalid) }
        comps.query = nil
        comps.fragment = nil
        guard let clean = comps.url else { return .failure(.invalid) }
        return .success(clean)
    }

    /// "iPhone" or "iPad", for the app's wording and the `iphone:` / `ipad:` prefix of the `device` label.
    static let deviceKind = deviceKind(for: UIDevice.current.userInterfaceIdiom)

    static func deviceKind(for idiom: UIUserInterfaceIdiom) -> String {
        idiom == .pad ? "iPad" : "iPhone"
    }

    /// `notify.DEVICE_RE` (1-64 of `A-Za-z0-9_.:-`, with the `iphone:` or `ipad:` prefix): other characters become
    /// `-`. This device's name for the broker's device list and the `device` label of its decisions. iOS 16 and later
    /// give apps only the model ("iPhone") without a special entitlement, so a short id from this install's
    /// vendor identifier tells several apart.
    static func deviceName(name: String = UIDevice.current.name, model: String = UIDevice.current.model,
                           vendorID: UUID? = UIDevice.current.identifierForVendor) -> String {
        guard name == model || name.isEmpty, let vendorID else { return name.isEmpty ? model : name }
        return "\(model) \(vendorID.uuidString.prefix(4))"
    }

    /// `fallback` (the device kind, lowercased) when nothing of the name survives.
    static func deviceLabel(_ name: String?, fallback: String = deviceKind.lowercased()) -> String {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:-")
        var out = String((name ?? "").map { allowed.contains($0) ? $0 : "-" })
        while out.contains("--") {
            out = out.replacingOccurrences(of: "--", with: "-")
        }
        out = out.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        if out.count > 57 {
            out = String(out.prefix(57))
        }
        return out.isEmpty ? fallback : out
    }

    /// A fixed, short message. Unreachable gets the Tailscale advice: the client API is LAN-only today.
    static func describe(_ error: Error) -> String {
        if let e = error as? APIError {
            switch e {
            case .http(let status) where status == 404:
                return "This broker has no approver API. Add approver_api to its config and restart it."
            case .http(let status) where status == 401 || status == 403:
                return "This broker is too old for the app, or this is not its client URL."
            case .http(let status):
                return "The broker answered HTTP \(status)."
            case .rateLimited:
                return "The broker is rate-limiting this app. Try again in a minute."
            case .unavailable:
                return "The broker can't reach its identity provider right now. Try again shortly."
            case .invalidResponse:
                return "That address did not answer like the broker's client API. Enter the approval site's "
                    + "address or the client URL."
            }
        }
        if let e = error as? OIDCError {
            switch e {
            case .signInRequired: return "Sign in again."
            case .discoveryFailed: return "The identity provider's discovery document is missing or invalid."
            case .stateMismatch: return "The sign-in answer did not match this sign-in. Try again."
            case .authorizationFailed(let code): return "The identity provider refused the sign-in (\(code.prefix(64)))."
            case .tokenRequestFailed(let status): return "The identity provider's token endpoint answered HTTP \(status)."
            case .invalidResponse: return "The identity provider's answer was not what this app expects."
            }
        }
        if let e = error as? LinkError {
            switch e {
            case .stateMismatch: return "The approval site's answer did not match this sign-in. Try again."
            case .invalid: return "The approval site did not give a usable client API URL."
            }
        }
        if let advice = FirstConnect.localNetworkAdvice(for: error) {
            return advice
        }
        if error is URLError {
            return unreachableAdvice
        }
        if error is ASWebAuthenticationSessionError {
            return "The sign-in window could not be shown."
        }
        return "Something went wrong."
    }

    /// Why a fetch of the list failed: a timeout says so (a slow network, Tailscale still connecting), else `describe`.
    static func describeFetch(_ error: Error) -> String {
        if let e = error as? URLError, e.code == .timedOut {
            return "The broker took too long to answer. Away from home, check that Tailscale is connected."
        }
        return describe(error)
    }

    static let unreachableAdvice = "Can't reach the broker. Away from home, connect Tailscale (VPN On Demand keeps it "
        + "connected); approval prompts still arrive without it, but viewing and deciding need it."
}

/// The broker and identity-provider settings kept between launches (no secrets: the tokens are in the Keychain).
struct SavedBroker: Codable {
    var brokerURL: URL
    var config: ApproverConfig
    var endpoints: OIDCEndpoints
    var siteURL: URL?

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

/// `ASWebAuthenticationSession` as one async call.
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
            s.prefersEphemeralWebBrowserSession = false
            session = s
            if !s.start() {
                once.resume(.failure(ASWebAuthenticationSessionError(.presentationContextInvalid)))
            }
        }
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated {
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            return scenes.flatMap(\.windows).first(where: \.isKeyWindow) ?? scenes.first.map { UIWindow(windowScene: $0) }
                ?? ASPresentationAnchor()
        }
    }
}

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
