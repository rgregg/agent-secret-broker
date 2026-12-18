import Foundation

// APNs, for the iOS app: registering the iPhone with the broker (`/v1/approver/devices`), reading the prompt a push
// carries, and the delivery receipt its Notification Service Extension posts (`/v1/approver/receipt`). Foundation
// only, so the macOS tests cover it too.

/// Which APNs service a device token belongs to: a development-signed build gets sandbox tokens, a TestFlight or
/// App Store build production ones. The broker sends each device's pushes to its own service.
public enum APNsEnvironment: String, Codable, Sendable, CaseIterable {
    case production
    case sandbox

    /// From the app's `embedded.mobileprovision` (a signed plist; its `aps-environment` entitlement is read as
    /// plain text). No profile (a TestFlight or App Store install) means production.
    public static func detect(provisioningProfile data: Data?) -> APNsEnvironment {
        guard let data, let text = String(data: data, encoding: .isoLatin1) else { return .production }
        guard let key = text.range(of: "<key>aps-environment</key>") else { return .production }
        let rest = text[key.upperBound...]
        guard let open = rest.range(of: "<string>"), let close = rest.range(of: "</string>"),
              open.upperBound <= close.lowerBound else { return .production }
        let value = rest[open.upperBound..<close.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
        return value == "development" ? .sandbox : .production
    }
}

/// One registered iPhone, as `GET /v1/approver/devices` shows it (never its token).
public struct RegisteredDevice: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var environment: String
    public var created: Double?
    public var lastOk: Double?
    public var lastError: String?
    public var lastReceipt: Double?

    public init(id: String, name: String, environment: String, created: Double? = nil, lastOk: Double? = nil,
                lastError: String? = nil, lastReceipt: Double? = nil) {
        self.id = id
        self.name = name
        self.environment = environment
        self.created = created
        self.lastOk = lastOk
        self.lastError = lastError
        self.lastReceipt = lastReceipt
    }
}

/// What a device can do with the prompt it just received (the broker's display-ack vocabulary).
public enum ReceiptAlert: String, Sendable, CaseIterable {
    /// Shown with no Focus in the way (not used by the extension: it cannot see Focus).
    case shown
    /// Notifications are allowed and Time Sensitive is on: the prompt gets through Focus.
    case breaksFocus = "breaks_focus"
    /// Notifications are off for the app: nothing is shown.
    case silenced
    /// Allowed, but Time Sensitive is off (or not known): a Focus may hide it.
    case unknown

    /// From the notification settings the extension can read.
    public static func classify(authorized: Bool, alertsEnabled: Bool, timeSensitiveEnabled: Bool?) -> ReceiptAlert {
        guard authorized, alertsEnabled else { return .silenced }
        return timeSensitiveEnabled == true ? .breaksFocus : .unknown
    }
}

/// A prompt as a push carries it (the `asb` object): the request id, which registered device it was sent to, the
/// receipt nonce and the risk level. Everything else the app shows comes from the broker, not from the push.
public struct PushPrompt: Equatable, Sendable {
    public var requestID: String
    public var deviceID: String
    public var receipt: String
    public var risk: String?
}

/// A request that settled after its prompt was pushed (a silent background push): remove its notification.
public struct PushResolved: Equatable, Sendable {
    public var requestID: String
    public var status: String
}

public enum PushPayload: Equatable, Sendable {
    case prompt(PushPrompt)
    case resolved(PushResolved)
    /// Not ours, or malformed: ignore it.
    case other

    /// Parses a remote notification's `userInfo`. Every field is checked; anything odd is `.other`.
    public init(userInfo: [AnyHashable: Any]) {
        guard let asb = userInfo["asb"] as? [String: Any], (asb["v"] as? Int) == 1,
              let id = asb["id"] as? String, Self.isRequestID(id) else {
            self = .other
            return
        }
        if let status = asb["resolved"] as? String {
            self = ["approved", "denied", "expired", "failed"].contains(status)
                ? .resolved(PushResolved(requestID: id, status: status)) : .other
            return
        }
        guard let dev = asb["dev"] as? String, Self.matches(dev, min: 8, max: 32),
              let rc = asb["rc"] as? String, Self.matches(rc, min: 16, max: 64) else {
            self = .other
            return
        }
        let risk = asb["risk"] as? String
        self = .prompt(PushPrompt(requestID: id, deviceID: dev, receipt: rc,
                                  risk: ["low", "medium", "high"].contains(risk ?? "") ? risk : nil))
    }

    static func isRequestID(_ s: String) -> Bool { matches(s, min: 1, max: 64) }

    /// 1-64 (or `min`-`max`) of `A-Za-z0-9_-`.
    static func matches(_ s: String, min: Int, max: Int) -> Bool {
        guard (min...max).contains(s.utf8.count) else { return false }
        return s.utf8.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) || b == 0x5F || b == 0x2D
        }
    }
}

/// The notification categories the broker picks (`secret_broker/apns.py`, CATEGORIES): the Mac app's banner categories.
public enum PromptCategory {
    public static let approveDeny = "ASB_APPROVE_DENY"
    public static let deny = "ASB_DENY"
    public static let none = "ASB_NONE"
    public static let review = "ASB_REVIEW"
    public static let reviewOnly = "ASB_REVIEW_ONLY"
    public static let enterValue = "ASB_ENTER_VALUE"
    public static let enterValueOnly = "ASB_ENTER_VALUE_ONLY"
    public static let all = [approveDeny, deny, none, review, reviewOnly, enterValue, enterValueOnly]

    /// Design v2: "Allow N min" + Deny (`apns.grant_category`), one category per duration because a category's
    /// button titles are fixed. Sent only to a device that registered the `grant` feature.
    public static let grantPrefix = "ASB_GRANT_DENY_"
    public static let grantMinutesMax = 60
    public static let grantMinutes = Array(1...grantMinutesMax)

    public static func grant(minutes: Int) -> String { grantPrefix + String(minutes) }

    /// The "Allow N min" button's action identifier, which carries N (the response names the action, not the
    /// category).
    public static let grantActionPrefix = "asb.grant."

    public static func grantAction(minutes: Int) -> String { grantActionPrefix + String(minutes) }

    /// N from an "Allow N min" action identifier, or nil for any other action.
    public static func grantMinutes(fromAction action: String) -> Int? {
        guard action.hasPrefix(grantActionPrefix) else { return nil }
        let digits = action.dropFirst(grantActionPrefix.count)
        guard !digits.isEmpty, digits.count <= 3, digits.allSatisfy({ $0.isASCII && $0.isNumber }),
              let m = Int(digits), (1...grantMinutesMax).contains(m) else { return nil }
        return m
    }
}

/// What this app can show, sent when it registers (`features`, approver API version 4).
public enum DeviceFeatures {
    public static let grant = "grant"
    /// The first approver API version that takes `features`.
    public static let minimumAPIVersion = 4
}

extension APIClient {
    /// `POST /v1/approver/devices` with this iPhone's APNs token -> the broker's id for it. The same token again
    /// updates its entry (and returns the same id).
    public func registerDevice(token: Data, environment: APNsEnvironment, name: String,
                               features: [String] = []) async throws -> String {
        let body = try JSONSerialization.data(withJSONObject: Self.deviceBody(token: token, environment: environment,
                                                                              name: name, features: features))
        let base = baseURL
        let (data, resp) = try await authorized { bearer in
            Self.makeRequest(baseURL: base, method: "POST", path: "/v1/approver/devices", token: bearer, body: body)
        }
        guard (200..<300).contains(resp.statusCode) else { throw Self.failure(resp) }
        struct Answer: Decodable { var id: String }
        return try Self.decode(Answer.self, from: data).id
    }

    /// `POST /v1/approver/devices/remove`: the broker stops pushing to that iPhone. True if it knew it.
    public func removeDevice(id: String) async throws -> Bool {
        let body = try JSONSerialization.data(withJSONObject: ["id": id])
        let base = baseURL
        let (data, resp) = try await authorized { token in
            Self.makeRequest(baseURL: base, method: "POST", path: "/v1/approver/devices/remove", token: token,
                             body: body)
        }
        guard (200..<300).contains(resp.statusCode) else { throw Self.failure(resp) }
        struct Answer: Decodable { var removed: Bool }
        return try Self.decode(Answer.self, from: data).removed
    }

    /// `GET /v1/approver/devices`.
    public func devices() async throws -> [RegisteredDevice] {
        let base = baseURL
        let (data, resp) = try await authorized { token in
            Self.makeRequest(baseURL: base, method: "GET", path: "/v1/approver/devices", token: token)
        }
        guard (200..<300).contains(resp.statusCode) else { throw Self.failure(resp) }
        struct Answer: Decodable { var devices: [RegisteredDevice] }
        return try Self.decode(Answer.self, from: data).devices
    }

    /// `POST /v1/approver/receipt`, from the Notification Service Extension: no bearer token (the nonce came in the
    /// push). True when the broker matched it. A short timeout: the extension has about 30 s in all.
    public static func postReceipt(baseURL: URL, prompt: PushPrompt, alert: ReceiptAlert,
                                   session: URLSession = .shared, timeout: TimeInterval = 8) async throws -> Bool {
        let body = try JSONSerialization.data(withJSONObject: ["id": prompt.requestID, "device": prompt.deviceID,
                                                               "receipt": prompt.receipt, "alert": alert.rawValue])
        let req = makeRequest(baseURL: baseURL, method: "POST", path: "/v1/approver/receipt", body: body,
                              timeout: timeout)
        let (_, resp) = try await send(req, session: session)
        switch resp.statusCode {
        case 200..<300: return true
        case 404: return false
        default: throw failure(resp)
        }
    }

    /// `features` is sent only when non-empty: a broker older than API version 4 refuses an unknown key.
    static func deviceBody(token: Data, environment: APNsEnvironment, name: String,
                           features: [String] = []) -> [String: Any] {
        var body: [String: Any] = ["token": hex(token), "environment": environment.rawValue,
                                   "name": String(name.prefix(64))]
        if !features.isEmpty {
            body["features"] = features
        }
        return body
    }

    /// An APNs device token as the broker wants it: lowercase hex.
    public static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
