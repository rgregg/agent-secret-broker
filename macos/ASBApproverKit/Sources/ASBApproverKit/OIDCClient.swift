import Foundation

public enum OIDCError: Error, Equatable, Sendable {
    /// No session, or the refresh token was refused: show "Sign in again" and stop polling.
    case signInRequired
    /// The discovery document failed, did not decode, named a different issuer, or a non-https endpoint.
    case discoveryFailed
    /// The callback's `state` is not the one this sign-in sent.
    case stateMismatch
    /// The provider answered the authorization with `error=<code>`.
    case authorizationFailed(String)
    /// The token endpoint answered a status that is not a refusal of the grant (for example 5xx).
    case tokenRequestFailed(status: Int)
    /// A response that is not what OAuth promises.
    case invalidResponse
}

/// The provider endpoints the app uses, from `<issuer>/.well-known/openid-configuration`.
public struct OIDCEndpoints: Codable, Equatable, Sendable {
    public var authorizationEndpoint: URL
    public var tokenEndpoint: URL
    public var endSessionEndpoint: URL?
    public var revocationEndpoint: URL?

    public init(authorizationEndpoint: URL, tokenEndpoint: URL, endSessionEndpoint: URL? = nil,
                revocationEndpoint: URL? = nil) {
        self.authorizationEndpoint = authorizationEndpoint
        self.tokenEndpoint = tokenEndpoint
        self.endSessionEndpoint = endSessionEndpoint
        self.revocationEndpoint = revocationEndpoint
    }
}

/// Authorization code + PKCE (S256) sign-in for a public client, and refresh with rotation.
/// The browser part (`ASWebAuthenticationSession`) lives in the app: it opens `authorizeURL`,
/// passes the callback to `authorizationCode(from:expectedState:)`, then calls `exchange`.
public final class OIDCClient: TokenProvider, Sendable {
    public static let defaultRedirectURI = URL(string: "asb-approver://callback")!
    /// Refresh proactively when the access token expires within this many seconds. A broker under
    /// an invalid-token flood answers 429 rather than 401, so waiting for a 401 is not enough.
    public static let refreshLeeway: TimeInterval = 60

    public let config: ApproverConfig
    public let endpoints: OIDCEndpoints
    public let redirectURI: URL
    private let session: URLSession
    private let state: TokenState
    private let now: @Sendable () -> Date

    /// `refreshLock`: the session is shared with another process (the iOS app and its notification extension):
    /// refreshes, sign-in and sign-out coordinate through it, and a refresh first reads the store, where the other
    /// may have left fresher tokens of the same sign-in (`TokenState`).
    /// `signOutOnRefusal` false (an extension): a refused refresh throws `signInRequired` but leaves the stored
    /// session for the app to deal with.
    public init(config: ApproverConfig, endpoints: OIDCEndpoints, store: any TokenStore,
                redirectURI: URL = OIDCClient.defaultRedirectURI, session: URLSession = .shared,
                now: @escaping @Sendable () -> Date = { Date() }, refreshLock: (any RefreshLock)? = nil,
                signOutOnRefusal: Bool = true) {
        self.config = config
        self.endpoints = endpoints
        self.redirectURI = redirectURI
        self.session = session
        let clock = now
        self.state = TokenState(store: store, lock: refreshLock, signOutOnRefusal: signOutOnRefusal,
                                usable: { t in
                                    guard let exp = t.expiresAt else { return true }
                                    return clock() < exp.addingTimeInterval(-OIDCClient.refreshLeeway)
                                })
        self.now = now
    }

    // MARK: - Discovery

    /// Fetches the discovery document. Its `issuer` must equal `issuer` exactly and the
    /// authorization and token endpoints must be https.
    public static func discover(issuer: URL, session: URLSession = .shared) async throws -> OIDCEndpoints {
        var base = issuer.absoluteString
        while base.hasSuffix("/") {
            base.removeLast()
        }
        guard let url = URL(string: base + "/.well-known/openid-configuration") else {
            throw OIDCError.discoveryFailed
        }
        var req = URLRequest(url: url)
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, resp) = try await session.data(for: req)     // network trouble stays a URLError
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
              let doc = try? JSONDecoder.approverAPI().decode(DiscoveryDocument.self, from: data),
              doc.issuer == issuer.absoluteString,
              doc.authorizationEndpoint.scheme?.lowercased() == "https",
              doc.tokenEndpoint.scheme?.lowercased() == "https" else {
            throw OIDCError.discoveryFailed
        }
        return OIDCEndpoints(authorizationEndpoint: doc.authorizationEndpoint, tokenEndpoint: doc.tokenEndpoint,
                             endSessionEndpoint: doc.endSessionEndpoint, revocationEndpoint: doc.revocationEndpoint)
    }

    // MARK: - Sign-in

    /// The URL to open in the browser session.
    public func authorizeURL(state: String, pkce: PKCE) -> URL {
        var comps = URLComponents(url: endpoints.authorizationEndpoint, resolvingAgainstBaseURL: false)
            ?? URLComponents()
        var items = comps.percentEncodedQueryItems ?? []
        let params: [(String, String)] = [
            ("response_type", "code"),
            ("client_id", config.clientId),
            ("redirect_uri", redirectURI.absoluteString),
            ("scope", config.scopes.joined(separator: " ")),
            ("state", state),
            ("code_challenge", pkce.challenge),
            ("code_challenge_method", pkce.method),
        ]
        for (k, v) in params {
            items.append(URLQueryItem(name: Self.formEscape(k), value: Self.formEscape(v)))
        }
        comps.percentEncodedQueryItems = items
        return comps.url ?? endpoints.authorizationEndpoint
    }

    /// The authorization code from the redirect, after checking `state`.
    public static func authorizationCode(from callback: URL, expectedState: String) throws -> String {
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String? { items.first(where: { $0.name == name })?.value }
        if let err = value("error") {
            throw OIDCError.authorizationFailed(err)
        }
        guard let got = value("state"), got == expectedState else { throw OIDCError.stateMismatch }
        guard let code = value("code"), !code.isEmpty else { throw OIDCError.invalidResponse }
        return code
    }

    /// Exchanges the authorization code (with the PKCE verifier) and stores the tokens.
    public func exchange(code: String, pkce: PKCE) async throws {
        let response = try await tokenRequest([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirectURI.absoluteString),
            ("client_id", config.clientId),
            ("code_verifier", pkce.verifier),
        ])
        var fresh = tokens(from: response, previousRefreshToken: nil)
        fresh.sessionID = UUID().uuidString
        await state.signIn(fresh)
    }

    /// Forgets the session (the Keychain item too).
    public func signOut() async {
        await state.signOut()
    }

    public func isSignedIn() async -> Bool {
        await state.current() != nil
    }

    /// The sign-in this client holds (`Tokens.sessionID`), to compare with the store's.
    public func sessionID() async -> String? {
        await state.current()?.sessionID
    }

    // MARK: - TokenProvider

    public func accessToken() async throws -> String {
        guard let t = await state.current() else { throw OIDCError.signInRequired }
        guard let exp = t.expiresAt, now() >= exp.addingTimeInterval(-Self.refreshLeeway) else {
            return t.accessToken
        }
        guard t.refreshToken != nil else {
            if now() < exp { return t.accessToken }
            throw OIDCError.signInRequired
        }
        do {
            return try await refresh().accessToken
        } catch {
            // A transient failure (network, 5xx) while the token is still valid: use it for now.
            if (error as? OIDCError) == .signInRequired || now() >= exp {
                throw error
            }
            return t.accessToken
        }
    }

    public func refreshAfter401() async throws -> String {
        try await refresh().accessToken
    }

    // MARK: - Internals

    /// One refresh at a time: concurrent callers share the in-flight one (with rotation, a second
    /// refresh using the same refresh token would be refused).
    private func refresh() async throws -> Tokens {
        try await state.refresh { [self] refreshToken in
            let response: TokenResponse
            do {
                response = try await tokenRequest([
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refreshToken),
                    ("client_id", config.clientId),
                ])
            } catch OIDCError.tokenRequestFailed(let status) where status == 400 || status == 401 {
                throw OIDCError.signInRequired      // invalid_grant: revoked, expired or reused
            }
            return tokens(from: response, previousRefreshToken: refreshToken)
        }
    }

    private func tokens(from r: TokenResponse, previousRefreshToken: String?) -> Tokens {
        Tokens(accessToken: r.accessToken,
               refreshToken: r.refreshToken ?? previousRefreshToken,
               expiresAt: r.expiresIn.map { now().addingTimeInterval($0) },
               idToken: r.idToken)
    }

    private func tokenRequest(_ form: [(String, String)]) async throws -> TokenResponse {
        var req = URLRequest(url: endpoints.tokenEndpoint)
        req.httpMethod = "POST"
        // Well under the refresh lease (`TokenState.leaseSeconds`), so a lease never runs out mid-request.
        req.timeoutInterval = Self.tokenTimeout
        req.cachePolicy = .reloadIgnoringLocalCacheData
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.httpBody = Data(form.map { "\(Self.formEscape($0.0))=\(Self.formEscape($0.1))" }
            .joined(separator: "&").utf8)
        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else { throw OIDCError.invalidResponse }
        guard (200..<300).contains(http.statusCode) else {
            throw OIDCError.tokenRequestFailed(status: http.statusCode)
        }
        guard let r = try? JSONDecoder.approverAPI().decode(TokenResponse.self, from: data),
              !r.accessToken.isEmpty else {
            throw OIDCError.invalidResponse
        }
        return r
    }

    /// How long a token request may take.
    public static let tokenTimeout: TimeInterval = 15

    private static let unreserved = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    /// Percent-encodes everything but RFC 3986 unreserved characters (form and query values).
    static func formEscape(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: unreserved) ?? ""
    }
}

struct TokenResponse: Decodable, Sendable {
    var accessToken: String
    var tokenType: String?
    var expiresIn: TimeInterval?
    var refreshToken: String?
    var idToken: String?
}

struct DiscoveryDocument: Decodable, Sendable {
    var issuer: String
    var authorizationEndpoint: URL
    var tokenEndpoint: URL
    var endSessionEndpoint: URL?
    var revocationEndpoint: URL?
}

/// The token state, its persistence, and the single in-flight refresh.
///
/// `epoch` counts sessions: sign-in and sign-out each start a new one. A refresh records the epoch
/// it started in and its result is applied only if that is still the current one, so a refresh
/// that finishes after a sign-out (or a new sign-in) can never bring the old session back.
///
/// With a `RefreshLock` the stored session is shared with another process. Then every store write happens inside
/// `lock.critical`, sign-in and sign-out included, and a refresh (`sharedRefresh`) checks the stored session is
/// still this one (`Tokens.sessionID`) before it adopts anything and again before it stores its result.
actor TokenState {
    /// How long a refresh lease lasts: longer than a token request may take (`OIDCClient.tokenTimeout`).
    static let leaseSeconds: TimeInterval = 30

    private let store: any TokenStore
    private let lock: (any RefreshLock)?
    private let signOutOnRefusal: Bool
    /// Tokens another process stored that need no refresh yet.
    private let usable: @Sendable (Tokens) -> Bool
    private var tokens: Tokens?
    private var epoch = 0
    private var inFlight: (epoch: Int, task: Task<Tokens, Error>)?

    init(store: any TokenStore, lock: (any RefreshLock)? = nil, signOutOnRefusal: Bool = true,
         usable: @escaping @Sendable (Tokens) -> Bool = { _ in false }) {
        self.store = store
        self.lock = lock
        self.signOutOnRefusal = signOutOnRefusal
        self.usable = usable
        self.tokens = store.load()
    }

    func current() -> Tokens? {
        tokens
    }

    /// A store write, inside the lock when the session is shared (best effort if the lock cannot be had: the
    /// write still happens, so a sign-out is never skipped).
    private func write(_ change: () -> Void) {
        guard let lock else { return change() }
        do {
            try lock.critical(change)
        } catch {
            change()
        }
    }

    /// A new session (code exchange): replaces the tokens and abandons any refresh in flight.
    func signIn(_ t: Tokens) {
        epoch += 1
        inFlight?.task.cancel()
        inFlight = nil
        tokens = t
        write {
            store.save(t)
            lock?.setLease(nil, until: 0)      // an old session's refresh lease no longer stands in the way
        }
    }

    /// Ends the session: forgets the tokens and abandons any refresh in flight.
    func signOut() {
        epoch += 1
        inFlight?.task.cancel()
        inFlight = nil
        tokens = nil
        write {
            store.clear()
            lock?.setLease(nil, until: 0)
        }
    }

    func refresh(_ perform: @escaping @Sendable (String) async throws -> Tokens) async throws -> Tokens {
        let started: Int
        let task: Task<Tokens, Error>
        if let running = inFlight {
            started = running.epoch
            task = running.task
        } else {
            guard let known = tokens, let refreshToken = known.refreshToken else {
                if signOutOnRefusal {
                    signOut()
                }
                throw OIDCError.signInRequired
            }
            started = epoch
            if let lock {
                task = Task<Tokens, Error> { [store, usable] in
                    try await Self.sharedRefresh(store: store, lock: lock, known: known, usable: usable,
                                                 perform: perform)
                }
            } else {
                task = Task<Tokens, Error> {
                    var fresh = try await perform(refreshToken)
                    fresh.sessionID = known.sessionID
                    return fresh
                }
            }
            inFlight = (started, task)
        }
        do {
            let fresh = try await task.value
            if epoch != started {
                return try afterSessionChange()
            }
            if inFlight?.task == task {         // the first waiter to resume applies it
                inFlight = nil
                tokens = fresh
                if lock == nil {
                    store.save(fresh)           // a shared refresh stored it in its critical section
                }
            }
            return fresh
        } catch {
            if epoch != started {
                return try afterSessionChange()
            }
            if inFlight?.task == task {
                inFlight = nil
                if (error as? OIDCError) == .signInRequired && signOutOnRefusal {
                    signOut()
                }
            }
            throw error
        }
    }

    enum Step {
        case use(Tokens)
        case wait
        case send(String, base: Tokens)
    }

    /// A refresh of a session another process shares. In a short critical section: the stored session must still
    /// be this sign-in (else "sign in again": never another sign-in's tokens, perhaps another broker's); fresher
    /// tokens the other process stored are used as they are; a live lease of the other process means it is
    /// refreshing now, so this one waits for its result; otherwise this one takes the lease and sends the stored
    /// refresh token with no lock held. Its result is stored, in another critical section, only if the stored
    /// session is still the one it refreshed (a sign-out or a new sign-in meanwhile wins).
    static func sharedRefresh(store: any TokenStore, lock: any RefreshLock, known: Tokens,
                              usable: @escaping @Sendable (Tokens) -> Bool,
                              perform: @Sendable (String) async throws -> Tokens,
                              holder: String = UUID().uuidString) async throws -> Tokens {
        let giveUp = lock.now() + leaseSeconds + OIDCClient.tokenTimeout
        var step: Step = .wait
        while true {
            step = try lock.critical { () throws -> Step in
                guard let latest = store.load(), latest.sessionID == known.sessionID else {
                    throw OIDCError.signInRequired
                }
                if latest != known && usable(latest) {
                    return .use(latest)
                }
                let now = lock.now()
                if let other = lock.leaseHolder(now: now), other != holder {
                    return .wait
                }
                guard let token = latest.refreshToken else { throw OIDCError.signInRequired }
                lock.setLease(holder, until: now + leaseSeconds)
                return .send(token, base: latest)
            }
            switch step {
            case .use(let t):
                return t
            case .wait:
                guard lock.now() < giveUp else { throw URLError(.timedOut) }
                try await Task.sleep(nanoseconds: 200_000_000)
                continue
            case .send:
                break
            }
            break
        }
        guard case .send(let token, let base) = step else { throw OIDCError.signInRequired }
        let result: Tokens
        do {
            result = try await perform(token)
        } catch {
            try? lock.critical { lock.releaseLease(holder) }
            throw error
        }
        var fresh = result
        fresh.sessionID = base.sessionID
        return try lock.critical { () throws -> Tokens in
            defer { lock.releaseLease(holder) }
            guard let now = store.load(), now.sessionID == base.sessionID, now.refreshToken == token else {
                throw OIDCError.signInRequired
            }
            store.save(fresh)
            return fresh
        }
    }

    /// The session changed while a refresh ran: its result is discarded (a shared refresh never stored it, since
    /// the change happened under the same lock). The waiter gets the new session's tokens if there is one, else
    /// "sign in again".
    private func afterSessionChange() throws -> Tokens {
        if let t = tokens {
            return t
        }
        throw OIDCError.signInRequired
    }
}
