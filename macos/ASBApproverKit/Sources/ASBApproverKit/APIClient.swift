import Foundation

/// Supplies the bearer token for the approver API. `OIDCClient` is the real one.
public protocol TokenProvider: Sendable {
    /// A token to send now (refreshed first when it is about to expire).
    func accessToken() async throws -> String
    /// The broker answered 401: refresh once and return the new token, or throw
    /// `OIDCError.signInRequired` when the session cannot be refreshed.
    func refreshAfter401() async throws -> String
}

public enum APIError: Error, Equatable, Sendable {
    /// Any other non-success status.
    case http(status: Int)
    /// 429; the broker sends `Retry-After: 60`.
    case rateLimited(retryAfter: TimeInterval)
    /// 503: the identity provider's keys are unavailable (`Retry-After: 30`).
    case unavailable(retryAfter: TimeInterval)
    /// Not HTTP, or a body that does not decode.
    case invalidResponse

    public var retryAfter: TimeInterval? {
        switch self {
        case .rateLimited(let s), .unavailable(let s): return s
        case .http, .invalidResponse: return nil
        }
    }
}

/// What a display ack says about the banner just posted (the broker's `presence.ALERTS`). Only `.shown`
/// and `.breaksFocus` let the broker keep the other notifications (the phone's) back.
public enum DisplayAlert: String, Sendable, Equatable {
    /// Posted, and nothing (a Focus, Do Not Disturb) is known to hide it.
    case shown
    /// Posted at a level that gets through Focus (time-sensitive, allowed in System Settings).
    case breaksFocus = "breaks_focus"
    /// Posted, but a Focus or the notification settings hide it.
    case silenced
    /// Posted, and whether a Focus hides it is not known.
    case unknown

    /// The ack for a banner the Mac app just posted as time-sensitive. `authorized`: notifications are allowed
    /// (not provisional, which delivers quietly); `alertsOn`: their style is not "None"; `entitled`: this build
    /// carries the time-sensitive entitlement (read from its own signature, so an unentitled build never claims
    /// it, whatever its settings say); `timeSensitive`: the app's Time Sensitive Notifications switch is on.
    /// `.breaksFocus` is still a best case: macOS does not tell an app whether a Focus is on, nor whether that
    /// Focus allows time-sensitive banners, so the broker holds the push on it only briefly (`app_hold_s`).
    /// Anything less is `.unknown` or `.silenced`, and the push is sent.
    public static func forMacBanner(authorized: Bool, alertsOn: Bool, entitled: Bool,
                                    timeSensitive: Bool) -> DisplayAlert {
        guard authorized, alertsOn else { return .silenced }
        return entitled && timeSensitive ? .breaksFocus : .unknown
    }
}

/// After a banner is posted (or found still on screen after a relaunch), tells the broker: works out the
/// alert at that moment and sends the display ack. Best effort: a failure means no ack, so the broker sends
/// the push after a few seconds.
public struct DisplayAckReporter: Sendable {
    private let alert: @Sendable () async -> DisplayAlert
    private let send: @Sendable (String, DisplayAlert) async throws -> Bool

    public init(alert: @escaping @Sendable () async -> DisplayAlert,
                send: @escaping @Sendable (String, DisplayAlert) async throws -> Bool) {
        self.alert = alert
        self.send = send
    }

    /// Whether a banner post should be acked: it was added, or it was already showing.
    public static func shouldAck(alreadyShown: Bool, addFailed: Bool) -> Bool {
        alreadyShown || !addFailed
    }

    /// Sends the ack for `id`. Returns the alert sent, or nil when sending failed.
    @discardableResult
    public func posted(_ id: String) async -> DisplayAlert? {
        let a = await alert()
        do {
            _ = try await send(id, a)
            return a
        } catch {
            return nil
        }
    }
}

/// The broker's `/v1/approver/*` API on its client listener.
public actor APIClient {
    public nonisolated let baseURL: URL
    private let tokens: any TokenProvider
    let session: URLSession
    /// Sent as `device=` on every long poll when it is a valid label, so the broker knows this device is
    /// polling: only then can its presence keep the phone's notification back.
    private let device: String?

    public init(baseURL: URL, tokens: any TokenProvider, session: URLSession = .shared, device: String? = nil) {
        self.baseURL = baseURL
        self.tokens = tokens
        self.session = session
        self.device = device.flatMap { Self.isValidDevice($0) ? $0 : nil }
    }

    /// `GET /v1/approver/config` (no auth), before any token exists.
    public static func fetchConfig(baseURL: URL, session: URLSession = .shared) async throws -> ApproverConfig {
        let req = makeRequest(baseURL: baseURL, method: "GET", path: "/v1/approver/config")
        let (data, resp) = try await send(req, session: session)
        guard (200..<300).contains(resp.statusCode) else { throw failure(resp) }
        return try decode(ApproverConfig.self, from: data)
    }

    public func config() async throws -> ApproverConfig {
        try await Self.fetchConfig(baseURL: baseURL, session: session)
    }

    /// `GET /v1/approver/pending?since=&wait=`. Returns at once when `since` is nil or not the
    /// broker's current version; otherwise blocks up to `wait` seconds (the broker caps it at 25).
    /// A `Retry-After` on the answer (waiter cap) is passed on as `PendingPage.retryAfter`.
    public func pending(since: Int?, wait: Int) async throws -> PendingPage {
        let w = max(0, wait)
        var query = [URLQueryItem]()
        if let since {
            query.append(URLQueryItem(name: "since", value: String(max(0, since))))
        }
        query.append(URLQueryItem(name: "wait", value: String(w)))
        query.append(URLQueryItem(name: "api", value: String(Self.apiLevel)))
        if let device {
            query.append(URLQueryItem(name: "device", value: device))
        }
        let items = query
        let base = baseURL
        let (data, resp) = try await authorized { token in
            Self.makeRequest(baseURL: base, method: "GET", path: "/v1/approver/pending", query: items,
                             token: token, timeout: TimeInterval(w) + 15)
        }
        guard (200..<300).contains(resp.statusCode) else { throw Self.failure(resp) }
        var page = try Self.decode(PendingPage.self, from: data)
        page.retryAfter = Self.retryAfter(resp)
        return page
    }

    /// The approver API level this app speaks: 2 shows reviews (`PendingRequest.review`) and sends `reviewed`;
    /// 3 offers timed approvals (`grant:<kind>:<minutes>`, `PendingRequest.grantOptions`); 4 the model of
    /// 2026-12-30 (kinds `risk` and `any`, Always as `always:<kind>`, the quick prompt `PendingRequest.quick`).
    public static let apiLevel = 5

    /// `POST /v1/approver/decide`. 200 `.ok`, 410 `.alreadyDecided`, 404 `.notFound`, 400 `.refused`,
    /// 409 `.changed`; anything else throws. `device` is sent only when it is a valid label (1-64 of
    /// `A-Za-z0-9_.:-`); the broker refuses the whole decision otherwise. `reviewed` is the review the
    /// user was shown (API level 2).
    public func decide(id: String, _ d: Decision, device: String, reviewed: Reviewed? = nil,
                       choices: PickedChoices? = nil) async throws -> DecideResult {
        let body = try JSONSerialization.data(withJSONObject: Self.decideBody(id: id, d, device: device,
                                                                             reviewed: reviewed,
                                                                             choices: choices?.wire ?? [:]))
        let base = baseURL
        let (_, resp) = try await authorized { token in
            Self.makeRequest(baseURL: base, method: "POST", path: "/v1/approver/decide", token: token, body: body)
        }
        switch resp.statusCode {
        case 200..<300: return .ok
        case 410: return .alreadyDecided
        case 404: return .notFound
        case 400: return .refused
        case 409: return .changed
        default: throw Self.failure(resp)
        }
    }

    /// `POST /v1/approver/yolo/off` with `{}`: turns YOLO mode off. True when it was on. There is no way to
    /// turn it on from the app: that is the approval site's alone.
    public func yoloOff() async throws -> Bool {
        let body = Data("{}".utf8)
        let base = baseURL
        let (data, resp) = try await authorized { token in
            Self.makeRequest(baseURL: base, method: "POST", path: "/v1/approver/yolo/off", token: token, body: body)
        }
        guard (200..<300).contains(resp.statusCode) else { throw Self.failure(resp) }
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        return (obj?["was_on"] as? Bool) ?? false
    }

    /// `POST /v1/approver/grants/revoke` with `{"id"}`: ends an active timed approval early. True when it ended,
    /// false when it was no longer active (expired, or revoked elsewhere).
    public func revokeGrant(id: String) async throws -> Bool {
        let body = try JSONSerialization.data(withJSONObject: ["id": id])
        let base = baseURL
        let (_, resp) = try await authorized { token in
            Self.makeRequest(baseURL: base, method: "POST", path: "/v1/approver/grants/revoke", token: token,
                             body: body)
        }
        switch resp.statusCode {
        case 200..<300: return true
        case 404: return false
        default: throw Self.failure(resp)
        }
    }

    /// `POST /v1/approver/presence` with `{"active", "device"?}`. 429 throws `.rateLimited`.
    public func presence(active: Bool, device: String) async throws {
        var obj: [String: Any] = ["active": active]
        if Self.isValidDevice(device) {
            obj["device"] = device
        }
        let body = try JSONSerialization.data(withJSONObject: obj)
        let base = baseURL
        let (_, resp) = try await authorized { token in
            Self.makeRequest(baseURL: base, method: "POST", path: "/v1/approver/presence", token: token, body: body)
        }
        guard (200..<300).contains(resp.statusCode) else { throw Self.failure(resp) }
    }

    /// `POST /v1/approver/displayed` with `{"id", "device", "alert"}`: the banner for `id` was posted.
    /// Returns whether the broker now holds the other notifications for this device. Sends nothing (and
    /// returns false) without a valid device label.
    @discardableResult
    public func displayed(id: String, device: String, alert: DisplayAlert) async throws -> Bool {
        guard Self.isValidDevice(device) else { return false }
        let body = try JSONSerialization.data(withJSONObject: ["id": id, "device": device, "alert": alert.rawValue])
        let base = baseURL
        let (data, resp) = try await authorized { token in
            Self.makeRequest(baseURL: base, method: "POST", path: "/v1/approver/displayed", token: token, body: body)
        }
        guard (200..<300).contains(resp.statusCode) else { throw Self.failure(resp) }
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        return obj?["held"] as? Bool ?? false
    }

    // MARK: - Internals

    /// Sends with the current token; on 401 refreshes once and retries once. A second 401 means
    /// the broker refuses this identity even with a fresh token: sign in again.
    func authorized(_ make: @Sendable (String) -> URLRequest) async throws -> (Data, HTTPURLResponse) {
        let token = try await tokens.accessToken()
        let first = try await Self.send(make(token), session: session)
        guard first.1.statusCode == 401 else { return first }
        let fresh = try await tokens.refreshAfter401()
        let second = try await Self.send(make(fresh), session: session)
        if second.1.statusCode == 401 {
            throw OIDCError.signInRequired
        }
        return second
    }

    /// `choices` (level 5, `ChoicePicks.wire`) go with Approve (once) only: never a deny, a timed grant or an
    /// Always.
    static func decideBody(id: String, _ d: Decision, device: String, reviewed: Reviewed? = nil,
                           choices: [String: Any] = [:]) -> [String: Any] {
        var body: [String: Any] = ["id": id]
        switch d {
        case .deny:
            body["decision"] = "deny"
        case .approve:
            body["decision"] = "approve"
        case .grant(let kind, let minutes):
            body["decision"] = "approve"
            body["grant_minutes"] = minutes
            if let k = kind {
                body["grant_kind"] = k.rawValue
            }
        case .always(let kind):
            body["decision"] = "approve"
            body["always"] = true
            body["grant_kind"] = kind.rawValue
        }
        if isValidDevice(device) {
            body["device"] = device
        }
        if let reviewed, d != .deny {
            body["reviewed"] = reviewed.digest
            if reviewed.confirmed {
                body["confirmed"] = true
            }
        }
        if !choices.isEmpty, d == .approve {
            body["choices"] = choices
        }
        return body
    }

    /// `notify.DEVICE_RE` on the broker: `^[A-Za-z0-9_.:-]{1,64}$`.
    public static func isValidDevice(_ s: String) -> Bool {
        guard (1...64).contains(s.utf8.count) else { return false }
        return s.utf8.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A)
                || b == 0x5F || b == 0x2E || b == 0x3A || b == 0x2D
        }
    }

    static func makeRequest(baseURL: URL, method: String, path: String, query: [URLQueryItem] = [],
                            token: String? = nil, body: Data? = nil, timeout: TimeInterval = 30) -> URLRequest {
        var comps = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) ?? URLComponents()
        var basePath = comps.path
        while basePath.hasSuffix("/") {
            basePath.removeLast()
        }
        comps.path = basePath + path
        comps.queryItems = query.isEmpty ? nil : query
        comps.fragment = nil
        var req = URLRequest(url: comps.url ?? baseURL)
        req.httpMethod = method
        req.timeoutInterval = timeout
        req.cachePolicy = .reloadIgnoringLocalCacheData
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return req
    }

    static func send(_ req: URLRequest, session: URLSession) async throws -> (Data, HTTPURLResponse) {
        // A stopped feed's loop may resume here after its session was invalidated; starting a task on
        // an invalidated session raises an Objective-C exception, so a cancelled caller stops first.
        try Task.checkCancellation()
        // Redirects are never followed, as on Linux (`UreqTransport`): the caller sees the 3xx. A
        // redirect would send the request (and its token) somewhere the user never typed.
        let (data, resp) = try await session.data(for: req, delegate: NoRedirects.shared)
        guard let http = resp as? HTTPURLResponse else { throw APIError.invalidResponse }
        return (data, http)
    }

    static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do {
            return try JSONDecoder.approverAPI().decode(type, from: data)
        } catch {
            throw APIError.invalidResponse
        }
    }

    static func retryAfter(_ resp: HTTPURLResponse) -> TimeInterval? {
        guard let raw = resp.value(forHTTPHeaderField: "Retry-After"),
              let s = TimeInterval(raw.trimmingCharacters(in: .whitespaces)), s >= 0 else { return nil }
        return s
    }

    static func failure(_ resp: HTTPURLResponse) -> APIError {
        switch resp.statusCode {
        case 429: return .rateLimited(retryAfter: retryAfter(resp) ?? 60)
        case 503: return .unavailable(retryAfter: retryAfter(resp) ?? 30)
        // A redirect: a sign-in proxy's login page, not the client API (as Linux maps it).
        case 300..<400: return .invalidResponse
        default: return .http(status: resp.statusCode)
        }
    }
}

/// Refuses every HTTP redirect, so the 3xx itself is the answer (`APIClient.send`).
final class NoRedirects: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    static let shared = NoRedirects()

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
