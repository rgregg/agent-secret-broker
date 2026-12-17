import AuthenticationServices
import Foundation
import LocalAuthentication
import Observation
import SwiftUI
import UIKit
import UserNotifications
import ASBApproverKit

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
    var brokerURLText: String = ""
    var isSigningIn = false
    var signInError: String?
    var needsSignInAgain = false
    /// The last decision that did not go through (shown at the top of the list).
    var decideError: String?
    /// Requests with a decision in flight.
    var busyIDs: Set<String> = []
    /// The navigation path: a tapped notification opens its request.
    var path: [String] = []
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
    /// When an approval asks for Face ID or the passcode first (`setFaceIDPolicy`; the extension reads it too).
    private(set) var faceIDPolicy: FaceIDPolicy = .highRisk

    @ObservationIgnored private(set) var api: APIClient?
    @ObservationIgnored private var oidc: OIDCClient?
    @ObservationIgnored private var feed: PendingFeed?
    @ObservationIgnored private var feedTask: Task<Void, Never>?
    @ObservationIgnored private var launched = false
    @ObservationIgnored private var foreground = false
    @ObservationIgnored private let webAuth = WebAuthSession()
    @ObservationIgnored let shared = SharedSettings(bundle: .main)

    let notifications = PromptNotifications()
    /// The `device` label sent with decisions.
    let device: String

    private init() {
        device = "iphone:" + Self.deviceLabel(UIDevice.current.name)
        brokerURLText = UserDefaults.standard.string(forKey: Self.brokerURLKey) ?? ""
        faceIDPolicy = shared?.faceIDPolicy ?? .highRisk
        deviceID = shared?.deviceID
        notifications.onResponse = { [weak self] id, action, risk in
            await self?.handleNotification(requestID: id, action: action, risk: risk)
        }
    }

    func setFaceIDPolicy(_ policy: FaceIDPolicy) {
        faceIDPolicy = policy
        shared?.faceIDPolicy = policy
    }

    // MARK: - Launch and lifecycle

    func launch() {
        guard !launched else { return }
        launched = true
        notifications.configure()
        guard let saved = SavedBroker.load() else { return }
        let client = install(saved)
        Task { [weak self] in
            guard let self else { return }
            if await client.isSignedIn() {
                self.state = .ready
                self.registerForPush()
                if self.foreground {
                    await self.feed?.start()
                }
            } else {
                self.state = .signedOut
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
            refreshDevices()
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

    private func signIn() async {
        signInError = nil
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
            switch try await BrokerLink.probe(baseURL: url) {
            case .api(let c):
                config = c
            case .notAPI:
                let linkState = PKCE.randomURLSafe()
                let answer = try await webAuth.authenticate(url: BrokerLink.linkURL(site: url, state: linkState),
                                                            callbackScheme: Self.callbackScheme)
                let apiURL = try BrokerLink.apiURL(from: answer, expectedState: linkState)
                config = try await APIClient.fetchConfig(baseURL: apiURL)
                site = url
                url = apiURL
                brokerURLText = apiURL.absoluteString
            }
        } catch {
            if let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin { return }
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
            UIApplication.shared.unregisterForRemoteNotifications()
        }
        feed = nil
        api = nil
        oidc = nil
        requests = []
        busyIDs = []
        devices = []
        path = []
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    @discardableResult
    private func install(_ saved: SavedBroker) -> OIDCClient {
        let client = OIDCClient(config: saved.config, endpoints: saved.endpoints, store: KeychainTokenStore())
        let api = APIClient(baseURL: saved.brokerURL, tokens: client)
        let feed = PendingFeed(api: api)
        webURL = saved.webURL
        brokerSendsPush = saved.config.apnsTopic != nil
        shared?.brokerURL = saved.brokerURL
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
        let name = UIDevice.current.name
        Task { [weak self] in
            do {
                let id = try await api.registerDevice(token: token, environment: env, name: name)
                guard let self else { return }
                self.deviceID = id
                self.shared?.deviceID = id
                self.pushProblem = nil
                self.refreshDevices()
            } catch {
                self?.pushProblem = "This iPhone is not registered with the broker yet: " + Self.describe(error)
            }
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
        Task { [weak self] in
            let s = await UNUserNotificationCenter.current().notificationSettings()
            self?.notificationsAllowed = s.authorizationStatus == .authorized || s.authorizationStatus == .provisional
            self?.timeSensitiveAllowed = s.timeSensitiveSetting != .disabled
        }
    }

    // MARK: - Feed

    private func handle(_ event: FeedEvent) {
        switch event {
        case .page(let page):
            guard state != .signedOut else { return }
            let ids = Set(page.requests.map(\.id))
            requests = page.requests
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
            busyIDs = []
            path = []
        }
    }

    /// A request settled elsewhere (a silent push said so): drop its row now.
    func forget(requestID: String) {
        guard let feed else { return }
        Task { await feed.remove(id: requestID) }
    }

    // MARK: - Decisions

    /// A decision from the request's page. Asks for Face ID or the passcode first when the policy wants it. An
    /// approval of a request with a review carries its digest; `confirmedDigest` is the review a confirmation
    /// dialog showed.
    func decide(_ request: PendingRequest, _ decision: Decision, confirmedDigest: String? = nil) {
        guard request.actions.contains(decision), !busyIDs.contains(request.id) else { return }
        let reviewed: Reviewed?
        if decision == .deny {
            reviewed = nil
        } else if let digest = confirmedDigest {
            reviewed = Reviewed(digest: digest, confirmed: true)
        } else {
            if request.review?.confirm != nil { return }        // only after its question was asked
            reviewed = request.reviewed(for: decision, confirmed: false)
        }
        Task { [weak self] in
            guard let self else { return }
            if self.faceIDPolicy.requiresOwner(for: decision, risk: request.risk?.level) {
                guard await self.confirmOwner(reason: Self.ownerReason(request)) else { return }
            }
            await self.send(id: request.id, decision, reviewed: reviewed)
        }
    }

    private func send(id: String, _ decision: Decision, reviewed: Reviewed? = nil) async {
        guard let feed, !busyIDs.contains(id) else { return }
        busyIDs.insert(id)
        decideError = nil
        defer { busyIDs.remove(id) }
        do {
            let result = try await feed.decide(id: id, decision, device: device, reviewed: reviewed)
            switch result {
            case .ok, .alreadyDecided, .notFound:
                PromptNotifications.removeDelivered(requestIDs: [id])
                if path.last == id {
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

    /// Face ID, Touch ID or the passcode. False when the user cancels or the iPhone has no passcode.
    func confirmOwner(reason: String) async -> Bool {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            decideError = "Set a passcode on this iPhone to approve from it."
            return false
        }
        do {
            return try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }

    static func ownerReason(_ r: PendingRequest) -> String {
        let what = r.credentials.isEmpty ? r.mode : r.credentials.joined(separator: ", ")
        return "Approve \(what) for \(r.client.name ?? r.client.id ?? "an unknown client")"
    }

    // MARK: - Notification buttons

    /// A prompt's notification was tapped or one of its buttons. Called with the app possibly launched in the
    /// background just for this: it checks the request against the broker's current list before deciding.
    func handleNotification(requestID id: String, action: String, risk: String?) async {
        switch action {
        case PromptNotifications.denyAction:
            await decideFromNotification(id: id, .deny)
        case PromptNotifications.approveAction:
            // Only on an unlocked iPhone (the button asks iOS for that). Should the policy want Face ID here too
            // (a broker that sent the plain category for a high-risk request), open the request instead.
            if faceIDPolicy.requiresOwner(for: .approve, risk: risk) {
                PromptNotifications.postFailure(requestID: id, "Open ASB Approver to approve this request with Face ID.")
                return
            }
            await decideFromNotification(id: id, .approve)
        case PromptNotifications.approveConfirmAction:
            open(id)
            await refresh()
            guard let request = requests.first(where: { $0.id == id }) else { return }
            decide(request, .approve)
        default:
            // The notification itself, Review…, Open to enter value, or a "Not sent" notice: open the request.
            open(id)
            if action == PromptNotifications.enterValueAction {
                await refresh()
                if let request = requests.first(where: { $0.id == id }) {
                    openEntry(request)
                }
            }
        }
    }

    func open(_ id: String) {
        path = [id]
    }

    /// Pull to refresh (and before acting on a notification): the list, at once.
    func refresh() async {
        guard let feed else { return }
        await feed.refreshNow()
    }

    /// A banner decision: sent only if the request is still listed and offers it on its banner.
    private func decideFromNotification(id: String, _ decision: Decision) async {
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
            guard request.bannerActions.contains(decision), request.actions.contains(decision),
                  decision == .deny || request.review == nil else {
                PromptNotifications.postFailure(requestID: id, "Open ASB Approver to decide this request.")
                return
            }
            let result = try await api.decide(id: id, decision, device: device)
            if result == .refused || result == .changed {
                PromptNotifications.postFailure(requestID: id, "The broker refused that decision. Open the app to look again.")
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

    /// `notify.DEVICE_RE` (1-64 of `A-Za-z0-9_.:-`, with the `iphone:` prefix): other characters become `-`.
    static func deviceLabel(_ name: String?) -> String {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:-")
        var out = String((name ?? "").map { allowed.contains($0) ? $0 : "-" })
        while out.contains("--") {
            out = out.replacingOccurrences(of: "--", with: "-")
        }
        out = out.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        if out.count > 57 {
            out = String(out.prefix(57))
        }
        return out.isEmpty ? "iphone" : out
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
        if error is URLError {
            return unreachableAdvice
        }
        if error is ASWebAuthenticationSessionError {
            return "The sign-in window could not be shown."
        }
        return "Something went wrong."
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
