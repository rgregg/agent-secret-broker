import Foundation

// The broker's approver API, as `secret_broker/approver_api.py` emits it. Keys are snake_case on
// the wire; decode with `JSONDecoder.approverAPI()` (`.convertFromSnakeCase`).

extension JSONDecoder {
    /// A decoder for broker and identity-provider JSON: snake_case keys become camelCase.
    /// Note: this also rewrites the keys of free-form objects (`PendingRequest.details`).
    public static func approverAPI() -> JSONDecoder {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return d
    }
}

/// `GET /v1/approver/config`: `{"issuer", "client_id", "scopes", "api_version", "web_url", "apns_topic"}`.
public struct ApproverConfig: Codable, Equatable, Sendable {
    public var issuer: URL
    public var clientId: String
    public var scopes: [String]
    public var apiVersion: Int
    /// The approval site's address (`approve_base_url`), for "Open broker"; older brokers leave it
    /// out. A string, checked by `BrokerLink.webURL`, so an odd value can't fail the whole config.
    public var webUrl: String?
    /// The iOS app's bundle id when the broker sends APNs prompts (its `apns` transport); nil when it does not, and
    /// the iOS app then registers no device.
    public var apnsTopic: String?

    public init(issuer: URL, clientId: String, scopes: [String], apiVersion: Int, webUrl: String? = nil,
                apnsTopic: String? = nil) {
        self.issuer = issuer
        self.clientId = clientId
        self.scopes = scopes
        self.apiVersion = apiVersion
        self.webUrl = webUrl
        self.apnsTopic = apnsTopic
    }
}

/// What a timed grant keeps approving (API level 3; docs/proposals/approval-options.md): this exact request
/// again, anything of this kind of use up to this request's rating, every remote command (or SSH login) on this
/// server as this account (`host`, on a remote command or an SSH login, with its own longer durations), or anything
/// with the credential; on a root command only `root`: every root command from that machine. Narrowest first.
public enum GrantKind: String, Hashable, Sendable, Codable, CaseIterable {
    case exact
    case ceiling
    case host
    case `any`
    case root
}

/// One way to keep approving a request (see `PendingRequest.grantOptions`).
public struct GrantOption: Hashable, Sendable, Identifiable {
    public let kind: GrantKind?
    public let label: String
    public let minutes: [Int]
    public let confirm: String?
    public var id: String { kind?.rawValue ?? "rating" }

    public init(kind: GrantKind?, label: String, minutes: [Int], confirm: String?) {
        self.kind = kind
        self.label = label
        self.minutes = minutes
        self.confirm = confirm
    }
}

/// A decision the app may offer and send. On the wire (a request's `actions` and `banner_actions`)
/// these are the action ids `approve`, `deny`, `grant:<minutes>` (API levels 1-2: up to this rating),
/// `grant:<kind>:<minutes>` (level 3), `always` and `always_script`.
public enum Decision: Hashable, Sendable, Codable {
    case approve
    case deny
    /// A timed grant: its kind (nil for a level 1-2 `grant:<minutes>`) and minutes.
    case grant(kind: GrantKind? = nil, minutes: Int)
    case always
    case alwaysScript

    /// Parses an action id; nil for anything this version does not know.
    public init?(actionID: String) {
        switch actionID {
        case "approve": self = .approve
        case "deny": self = .deny
        case "always": self = .always
        case "always_script": self = .alwaysScript
        default:
            let prefix = "grant:"
            guard actionID.hasPrefix(prefix) else { return nil }
            let parts = actionID.dropFirst(prefix.count).split(separator: ":", omittingEmptySubsequences: false)
            func minutes(_ s: Substring) -> Int? {
                guard !s.isEmpty, s.allSatisfy({ $0.isASCII && $0.isNumber }), let m = Int(s), m > 0 else {
                    return nil
                }
                return m
            }
            if parts.count == 1, let m = minutes(parts[0]) {
                self = .grant(minutes: m)
            } else if parts.count == 2, let k = GrantKind(rawValue: String(parts[0])), let m = minutes(parts[1]) {
                self = .grant(kind: k, minutes: m)
            } else {
                return nil
            }
        }
    }

    /// The wire action id.
    /// A timed approval (any kind).
    public var isGrant: Bool {
        if case .grant = self { return true }
        return false
    }

    public var actionID: String {
        switch self {
        case .approve: return "approve"
        case .deny: return "deny"
        case .grant(let kind, let minutes):
            if let k = kind {
                return "grant:\(k.rawValue):\(minutes)"
            }
            return "grant:\(minutes)"
        case .always: return "always"
        case .alwaysScript: return "always_script"
        }
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        let raw = try c.decode(String.self)
        guard let d = Decision(actionID: raw) else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "unknown action id")
        }
        self = d
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(actionID)
    }
}

/// `POST /v1/approver/decide` outcome. Statuses other than these throw (`APIError`).
public enum DecideResult: Equatable, Sendable {
    case ok             // 200
    case alreadyDecided // 410: decided elsewhere (phone, dashboard) or expired
    case notFound       // 404: unknown id
    case refused        // 400: malformed, or an action that request does not offer
    case changed        // 409: the request's review changed (or it can no longer be approved here) since shown
}

/// What the app must show before it may approve a request the notifications cannot decide (API level 2):
/// the exact text the approval page shows, plain text with every hidden character as `<U+XXXX>`. An
/// approval echoes `digest`; when `confirm` is set the app asks that question first.
public struct Review: Codable, Equatable, Sendable {
    public var text: String
    public var approveLabel: String
    public var confirm: String?
    public var digest: String

    public init(text: String, approveLabel: String = "Approve", confirm: String? = nil, digest: String) {
        self.text = text
        self.approveLabel = approveLabel
        self.confirm = confirm
        self.digest = digest
    }

    /// The question to ask before approving, nil when there is none (an empty one counts as none on screen; the
    /// approval still says `confirmed`, as `PendingRequest.reviewed` sends it whenever `confirm` is set).
    public var question: String? {
        guard let q = confirm, !q.isEmpty else { return nil }
        return q
    }

    enum CodingKeys: String, CodingKey {
        case text, approveLabel, confirm, digest
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        text = try c.decode(String.self, forKey: .text)
        let label = try c.decodeIfPresent(String.self, forKey: .approveLabel) ?? ""
        approveLabel = label.isEmpty ? "Approve" : label
        confirm = try c.decodeIfPresent(String.self, forKey: .confirm)
        digest = try c.decode(String.self, forKey: .digest)
    }
}

/// What a banner offers: decisions, and the button that opens the review or the value-entry page.
public enum BannerButtons: Equatable, Sendable {
    case approveDeny
    case deny
    /// No button (the banner still opens the app on the request).
    case empty
    /// Review… (opens the popover on the request), and Deny when `deny`.
    case review(deny: Bool)
    /// Open to enter value, and Deny when `deny`.
    case enterValue(deny: Bool)
}

/// The review an approval was made after: sent with the decision.
public struct Reviewed: Equatable, Sendable {
    public var digest: String
    /// The app asked the review's `confirm` question and the user said yes.
    public var confirmed: Bool

    public init(digest: String, confirmed: Bool) {
        self.digest = digest
        self.confirmed = confirmed
    }
}

/// Any JSON value (for the free-form `details` view).
public enum JSONValue: Codable, Equatable, Sendable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self = .null
        } else if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? c.decode(Double.self) {
            self = .number(n)
        } else if let s = try? c.decode(String.self) {
            self = .string(s)
        } else if let a = try? c.decode([JSONValue].self) {
            self = .array(a)
        } else if let o = try? c.decode([String: JSONValue].self) {
            self = .object(o)
        } else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "not a JSON value")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .number(let n): try c.encode(n)
        case .string(let s): try c.encode(s)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        }
    }

    public subscript(key: String) -> JSONValue? {
        if case .object(let o) = self { return o[key] }
        return nil
    }
}

/// One pending request as `request_view` builds it. Every text field is attacker-influenced:
/// the broker strips control characters and caps lengths, and the app must show it as plain
/// `Text` only (never Markdown, attributed or HTML).
public struct PendingRequest: Codable, Identifiable, Equatable, Sendable {
    public struct Client: Codable, Equatable, Sendable {
        public var name: String?
        public var id: String?

        public init(name: String?, id: String?) {
            self.name = name
            self.id = id
        }
    }

    public struct Risk: Codable, Equatable, Sendable {
        public var level: String?
        public var reasons: [String]

        public init(level: String?, reasons: [String]) {
            self.level = level
            self.reasons = reasons
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            level = try c.decodeIfPresent(String.self, forKey: .level)
            reasons = try c.decodeIfPresent([String].self, forKey: .reasons) ?? []
        }
    }

    public var id: String
    public var mode: String
    /// Unix seconds.
    public var created: Double
    /// Unix seconds.
    public var expires: Double
    public var credentials: [String]
    public var client: Client
    public var summary: String?
    /// `"model"`, `"deterministic"` or nil.
    public var summarySource: String?
    public var risk: Risk?
    /// What the dashboard shows: method and URL, host, or argv.
    public var target: String?
    /// True when `target` is all of it (the broker cut nothing: a command line is kept to 200 characters, every
    /// target to 2000, control characters removed); nil from an older broker.
    public var targetComplete: Bool?
    /// The masked request-details view, or nil. Free-form; its object keys went through
    /// `.convertFromSnakeCase` like everything else (e.g. `headers_total` -> `headersTotal`).
    public var details: JSONValue?
    /// True once a human is really being asked (the moment to post a banner).
    public var notified: Bool
    /// The actions the banner offered (unknown ids are dropped).
    public var bannerActions: [Decision]
    /// The decisions the app may offer, in the broker's order (unknown ids are dropped).
    public var actions: [Decision]
    public var browserUrl: URL?
    /// For a session offering Always: what the stored rule lets later sessions open (plain text), else nil.
    public var alwaysScope: String?
    /// API level 2: what to show before Approve (requests only a page could decide before).
    public var review: Review?
    /// API level 2: why this request cannot be approved in the app right now (plain text), if it cannot.
    public var hold: String?
    /// API level 2: the approval page where the human types a value (a credential request).
    public var entryUrl: URL?
    /// API level 3: what each offered grant kind covers, in the broker's (and the approval card's) words.
    public var grantLabels: [String: String]
    /// API level 3: the question to ask before a grant of that kind (`any`), plain text.
    public var grantConfirm: [String: String]
    /// API level 3 (design v2): the four facts an approver decides on, or nil from an older broker.
    public var prompt: Prompt?
    /// API level 3: the approver's last "Allow for" duration (or the broker's default), nil from an older broker.
    public var defaultMinutes: Int?
    /// API level 3: what the main "Allow for N min" choice sends (option 3, else 2, at `defaultMinutes`), when a
    /// timed approval is offered; never option 4. Only ever one of `actions`.
    public var defaultGrant: Decision?

    /// The four facts (design v2). Plain text, attacker-influenced like every other field.
    public struct Prompt: Codable, Equatable, Sendable {
        public var credential: String
        /// What the agent is trying to do: model-written when `ai`, else built from the request.
        public var description: String
        /// The same, cut for a notification or a list row.
        public var short: String
        /// The description was written by a model from agent-influenced text: label it, never trust it.
        public var ai: Bool
        /// "low", "medium", "high", or nil (not rated yet, or a plan).
        public var risk: String?
        /// The machine asking: the client, and the machine list's name for its address when that differs.
        public var machine: String

        public init(credential: String, description: String, short: String, ai: Bool, risk: String?,
                    machine: String) {
            self.credential = credential
            self.description = description
            self.short = short
            self.ai = ai
            self.risk = risk
            self.machine = machine
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            credential = try c.decodeIfPresent(String.self, forKey: .credential) ?? ""
            description = try c.decodeIfPresent(String.self, forKey: .description) ?? ""
            short = try c.decodeIfPresent(String.self, forKey: .short) ?? ""
            ai = try c.decodeIfPresent(Bool.self, forKey: .ai) ?? false
            risk = try c.decodeIfPresent(String.self, forKey: .risk)
            machine = try c.decodeIfPresent(String.self, forKey: .machine) ?? ""
        }
    }

    enum CodingKeys: String, CodingKey {
        case id, mode, created, expires, credentials, client, summary, summarySource, risk, target, targetComplete,
             details, notified, bannerActions, actions, browserUrl, alwaysScope, review, hold, entryUrl,
             grantLabels, grantConfirm, prompt, defaultMinutes, defaultGrant
    }

    public init(id: String, mode: String, created: Double, expires: Double, credentials: [String],
                client: Client, summary: String? = nil, summarySource: String? = nil, risk: Risk? = nil,
                target: String? = nil, details: JSONValue? = nil, notified: Bool = false,
                bannerActions: [Decision] = [], actions: [Decision] = [.deny], browserUrl: URL? = nil,
                review: Review? = nil, hold: String? = nil, entryUrl: URL? = nil,
                grantLabels: [String: String] = [:], grantConfirm: [String: String] = [:], prompt: Prompt? = nil,
                defaultMinutes: Int? = nil, defaultGrant: Decision? = nil, targetComplete: Bool? = nil) {
        self.id = id
        self.mode = mode
        self.created = created
        self.expires = expires
        self.credentials = credentials
        self.client = client
        self.summary = summary
        self.summarySource = summarySource
        self.risk = risk
        self.target = target
        self.targetComplete = targetComplete
        self.details = details
        self.notified = notified
        self.bannerActions = bannerActions
        self.actions = actions
        self.browserUrl = browserUrl
        self.review = review
        self.hold = hold
        self.entryUrl = entryUrl
        self.grantLabels = grantLabels
        self.grantConfirm = grantConfirm
        self.prompt = prompt
        self.defaultMinutes = defaultMinutes
        self.defaultGrant = defaultGrant
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        mode = try c.decode(String.self, forKey: .mode)
        created = try c.decode(Double.self, forKey: .created)
        expires = try c.decode(Double.self, forKey: .expires)
        credentials = try c.decodeIfPresent([String].self, forKey: .credentials) ?? []
        client = try c.decodeIfPresent(Client.self, forKey: .client) ?? Client(name: nil, id: nil)
        summary = try c.decodeIfPresent(String.self, forKey: .summary)
        summarySource = try c.decodeIfPresent(String.self, forKey: .summarySource)
        risk = try c.decodeIfPresent(Risk.self, forKey: .risk)
        target = try c.decodeIfPresent(String.self, forKey: .target)
        // Absent (an older broker): nil. Present but not a Bool (null, a string): false, never "complete".
        targetComplete = c.contains(.targetComplete)
            ? ((try? c.decode(Bool.self, forKey: .targetComplete)) ?? false) : nil
        details = try c.decodeIfPresent(JSONValue.self, forKey: .details)
        notified = try c.decodeIfPresent(Bool.self, forKey: .notified) ?? false
        // Lossy: an action id a newer broker adds is skipped, not a decoding failure.
        bannerActions = (try c.decodeIfPresent([String].self, forKey: .bannerActions) ?? [])
            .compactMap(Decision.init(actionID:))
        actions = (try c.decodeIfPresent([String].self, forKey: .actions) ?? [])
            .compactMap(Decision.init(actionID:))
        browserUrl = try c.decodeIfPresent(URL.self, forKey: .browserUrl)
        alwaysScope = try c.decodeIfPresent(String.self, forKey: .alwaysScope)
        review = try c.decodeIfPresent(Review.self, forKey: .review)
        hold = try c.decodeIfPresent(String.self, forKey: .hold)
        entryUrl = try c.decodeIfPresent(URL.self, forKey: .entryUrl)
        grantLabels = try c.decodeIfPresent([String: String].self, forKey: .grantLabels) ?? [:]
        grantConfirm = try c.decodeIfPresent([String: String].self, forKey: .grantConfirm) ?? [:]
        prompt = try? c.decodeIfPresent(Prompt.self, forKey: .prompt)
        defaultMinutes = try? c.decodeIfPresent(Int.self, forKey: .defaultMinutes)
        // Lossy, and only an offered grant: a default the request does not offer is no default.
        let grant = (try? c.decodeIfPresent(String.self, forKey: .defaultGrant)).flatMap(Decision.init(actionID:))
        if let grant, case .grant = grant, actions.contains(grant) {
            defaultGrant = grant
        } else {
            defaultGrant = nil
        }
    }

    /// The decision a notification's "Allow N min" button sends: the default grant when it is for `minutes`, else
    /// option 3 (then 2) at `minutes` when offered; nil when none is (the app then asks to open the request).
    public func notificationGrant(minutes: Int) -> Decision? {
        if let g = defaultGrant, case .grant(_, let m) = g, m == minutes {
            return g
        }
        for kind in [GrantKind.ceiling, GrantKind.exact] where actions.contains(.grant(kind: kind, minutes: minutes)) {
            return .grant(kind: kind, minutes: minutes)
        }
        return nil
    }

    /// The ways to keep approving this request offers, narrowest first: its kind (nil: a level 1-2 "up to this
    /// rating"), what it covers in the broker's words, the minutes (each kind its own: a host grant has longer ones)
    /// and, for `any`, `host` and `root`, the question to ask first.
    public var grantOptions: [GrantOption] {
        let kinds: [GrantKind?] = [nil] + GrantKind.allCases.map { Optional($0) }
        return kinds.compactMap { kind -> GrantOption? in
            let minutes = actions.compactMap { d -> Int? in
                if case .grant(let k, let m) = d, k == kind {
                    return m
                }
                return nil
            }
            guard !minutes.isEmpty else { return nil }
            let key = kind?.rawValue ?? GrantKind.ceiling.rawValue
            let fallback: String
            switch kind {
            case .some(.exact): fallback = "this exact request again"
            case .some(.any): fallback = "anything with this credential"
            case .some(.root): fallback = "every root command from this machine"
            case .some(.host): fallback = "every remote command on this server as this account"
            default: fallback = "requests like this, up to this risk rating"
            }
            let label = (grantLabels[key]?.isEmpty == false ? grantLabels[key] : nil) ?? fallback
            var confirm = grantConfirm[key]
            if kind == GrantKind.any && confirm == nil {
                confirm = "Approve \(label) for the chosen time? Every matching request from this machine is approved "
                    + "without asking until then, whatever its risk rating."
            }
            if kind == GrantKind.host && confirm == nil {
                confirm = "Approve \(label) for the chosen time? Every one this machine asks for is approved "
                    + "without asking until then, whatever its risk rating."
            }
            if kind == GrantKind.root && confirm == nil {
                confirm = "Approve \(label) for the chosen time? Every root command from this machine is approved "
                    + "without asking until then, whatever the command."
            }
            return GrantOption(kind: kind, label: label, minutes: minutes, confirm: confirm)
        }
    }

    /// The review an approval of this request is sent with (nil for a deny, or a request without one).
    public func reviewed(for decision: Decision, confirmed: Bool) -> Reviewed? {
        guard decision != .deny, let r = review else { return nil }
        return Reviewed(digest: r.digest, confirmed: confirmed && r.confirm != nil)
    }

    /// The text of the Approve button: the review's label (for example "Run as root"), else "Approve".
    public var approveLabel: String { review?.approveLabel ?? "Approve" }

    /// The buttons a banner for this request has. Deny only when `banner_actions` has it (so a banner Deny is
    /// always one the app then sends); never Approve for a request with a review or a value to type.
    public var bannerButtons: BannerButtons {
        let deny = bannerActions.contains(.deny)
        if entryUrl != nil {
            return .enterValue(deny: deny)
        }
        if review != nil, actions.contains(.approve) {
            return .review(deny: deny)
        }
        if review == nil, bannerActions.contains(.approve), deny {
            return .approveDeny
        }
        return deny ? .deny : .empty
    }

    public var createdDate: Date { Date(timeIntervalSince1970: created) }
    public var expiresDate: Date { Date(timeIntervalSince1970: expires) }
}

/// YOLO mode as the broker reports it (`"yolo"` on the pending page; absent or null when it is off). While
/// it is on the broker approves every request without asking. The app can only turn it off
/// (`APIClient.yoloOff`); turning it on is the approval site's alone.
public struct YoloMode: Codable, Equatable, Sendable {
    /// When it ends by itself (Unix seconds).
    public var until: Int
    /// Seconds left when the page was sent.
    public var remainingS: Int

    // `remaining_s` arrives as `remainingS`: `JSONDecoder.approverAPI()` converts from snake case.
    enum CodingKeys: String, CodingKey {
        case until, remainingS
    }

    public init(until: Int, remainingS: Int) {
        self.until = until
        self.remainingS = remainingS
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        until = try c.decode(Int.self, forKey: .until)
        remainingS = try c.decodeIfPresent(Int.self, forKey: .remainingS) ?? 0
    }

    public var untilDate: Date { Date(timeIntervalSince1970: TimeInterval(until)) }
}

/// An active timed approval (`"grants"` on the pending page, API version 5): an "Allow for N min" of any kind, a
/// root grant or a host grant. The app lists it with what it covers and when it ends, and can revoke it
/// (`APIClient.revokeGrant`). Every string is the broker's plain text: show it with `Text(verbatim:)`.
public struct ActiveGrant: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    /// `exact`, `ceiling`, `any`, `root`, `host`, or a kind a newer broker adds.
    public var kind: String
    /// What it approves without asking, in the Policies page's words.
    public var covers: String
    public var credentials: [String]
    /// The client it is for (`*`: any client), and its name.
    public var client: String
    public var clientName: String
    public var minutes: Int
    /// When it ends (Unix seconds).
    public var until: Int

    // `client_name` arrives as `clientName`: `JSONDecoder.approverAPI()` converts from snake case.
    enum CodingKeys: String, CodingKey {
        case id, kind, covers, credentials, client, clientName, minutes, until
    }

    public init(id: String, kind: String, covers: String, credentials: [String] = [], client: String = "",
                clientName: String = "", minutes: Int = 0, until: Int) {
        self.id = id
        self.kind = kind
        self.covers = covers
        self.credentials = credentials
        self.client = client
        self.clientName = clientName
        self.minutes = minutes
        self.until = until
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        covers = try c.decode(String.self, forKey: .covers)
        until = try c.decode(Int.self, forKey: .until)
        kind = (try? c.decodeIfPresent(String.self, forKey: .kind)) ?? ""
        credentials = (try? c.decodeIfPresent([String].self, forKey: .credentials)) ?? []
        client = (try? c.decodeIfPresent(String.self, forKey: .client)) ?? ""
        clientName = (try? c.decodeIfPresent(String.self, forKey: .clientName)) ?? ""
        minutes = (try? c.decodeIfPresent(Int.self, forKey: .minutes)) ?? 0
    }

    public var untilDate: Date { Date(timeIntervalSince1970: TimeInterval(until)) }

    /// The second line under what it covers: its credentials, its client and when it ends (local time).
    public var detail: String {
        var parts: [String] = []
        if !credentials.isEmpty {
            parts.append(credentials.joined(separator: ", "))
        }
        if !clientName.isEmpty {
            parts.append("client \(clientName)")
        }
        parts.append("ends " + untilDate.formatted(date: .omitted, time: .shortened))
        return parts.joined(separator: " · ")
    }
}

/// Decodes one element of a list, or nil when it is malformed (an entry a newer broker shapes differently is
/// skipped, not a failure of the whole page).
private struct Lossy<T: Decodable>: Decodable {
    let value: T?

    init(from decoder: Decoder) throws {
        value = try? T(from: decoder)
    }
}

/// `GET /v1/approver/pending`: `{"version": n, "requests": [...], "yolo": {...}|null, "grants": [...]}`, oldest
/// first.
public struct PendingPage: Codable, Equatable, Sendable {
    public var version: Int
    public var requests: [PendingRequest]
    /// Requests this app was notified of that settled lately, with how they ended (`expired`, `approved`,
    /// `denied`, ...). Older brokers omit it.
    public var settled: [SettledRequest]
    /// YOLO mode, when it is on (an older broker never sends it).
    public var yolo: YoloMode?
    /// Every active timed approval, soonest to end first (API version 5; an older broker never sends it).
    public var grants: [ActiveGrant]
    /// The response's `Retry-After` (seconds), when the broker asked the app to back off before
    /// polling again (the long-poll waiter cap). Not part of the JSON body.
    public var retryAfter: TimeInterval?

    enum CodingKeys: String, CodingKey {
        case version, requests, settled, yolo, grants
    }

    public init(version: Int, requests: [PendingRequest], settled: [SettledRequest] = [], yolo: YoloMode? = nil,
                grants: [ActiveGrant] = [], retryAfter: TimeInterval? = nil) {
        self.version = version
        self.requests = requests
        self.settled = settled
        self.yolo = yolo
        self.grants = grants
        self.retryAfter = retryAfter
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decode(Int.self, forKey: .version)
        requests = try c.decode([PendingRequest].self, forKey: .requests)
        settled = try c.decodeIfPresent([SettledRequest].self, forKey: .settled) ?? []
        yolo = try c.decodeIfPresent(YoloMode.self, forKey: .yolo)
        let lossy = try? c.decodeIfPresent([Lossy<ActiveGrant>].self, forKey: .grants)
        grants = (lossy ?? []).compactMap(\.value)
        retryAfter = nil
    }
}

/// One entry of `PendingPage.settled`.
public struct SettledRequest: Codable, Equatable, Sendable {
    public var id: String
    public var status: String

    public init(id: String, status: String) {
        self.id = id
        self.status = status
    }
}
