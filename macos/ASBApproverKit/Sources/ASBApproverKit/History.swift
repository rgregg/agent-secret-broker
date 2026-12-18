import Foundation

// The approval site's History list and detail pop-over, as the broker's approver API serves them to the apps
// (`secret_broker/approver_history.py`): `GET /v1/approver/history?limit=` and `GET /v1/approver/history/request?id=`.
// Every string is client-influenced plain text: show it verbatim, never as Markdown or HTML.

/// One finished request in the History list.
public struct HistoryEntry: Decodable, Identifiable, Equatable, Sendable {
    public var id: String
    public var mode: String
    /// The mode in words ("web request", "remote command").
    public var modeLabel: String?
    public var credentials: [String]
    /// One line: the method and URL (without its query string), the command, the host.
    public var what: String?
    /// approved, auto-approved, denied, expired, failed, unreachable, unknown.
    public var outcome: String
    public var error: String?
    public var risk: String?
    public var client: ClientInfo?
    public var summary: String?
    /// Unix seconds.
    public var requested: Double
    public var decided: Double?
    /// A person ("app:alice"), a rule, a grant, YOLO mode; nil when nobody decided.
    public var decidedBy: String?
    /// Where the person decided ("the approver app", "the approval site").
    public var channel: String?
    /// What the approval covered ("once", "for 15 min: this exact request", "always (a standing rule)").
    public var scope: String?

    public init(id: String, mode: String, modeLabel: String? = nil, credentials: [String], what: String? = nil,
                outcome: String, error: String? = nil, risk: String? = nil, client: ClientInfo? = nil,
                summary: String? = nil, requested: Double, decided: Double? = nil, decidedBy: String? = nil,
                channel: String? = nil, scope: String? = nil) {
        self.id = id
        self.mode = mode
        self.modeLabel = modeLabel
        self.credentials = credentials
        self.what = what
        self.outcome = outcome
        self.error = error
        self.risk = risk
        self.client = client
        self.summary = summary
        self.requested = requested
        self.decided = decided
        self.decidedBy = decidedBy
        self.channel = channel
        self.scope = scope
    }

    public struct ClientInfo: Decodable, Equatable, Sendable {
        public var name: String?
        public var id: String?

        public init(name: String? = nil, id: String? = nil) {
            self.name = name
            self.id = id
        }
    }

    public var requestedDate: Date { Date(timeIntervalSince1970: requested) }
    public var decidedDate: Date? { decided.map { Date(timeIntervalSince1970: $0) } }

    /// How it ended, as a family: drives the badge's colour. Failed is `other` (grey): nobody decided it, the broker
    /// could not finish (the approval site's colours).
    public var outcomeKind: OutcomeKind {
        switch outcome {
        case "approved", "auto-approved": return .approved
        case "denied": return .denied
        case "expired", "unreachable": return .missed
        default: return .other
        }
    }

    public enum OutcomeKind: Sendable {
        case approved, denied, missed, other
    }
}

/// `GET /v1/approver/history`.
public struct HistoryPage: Decodable, Equatable, Sendable {
    public var requests: [HistoryEntry]
    /// Finished requests the broker's history holds in all.
    public var total: Int
}

/// One labelled fact about a finished request. `code`: a command, script, URL or path, worth a monospaced block.
public struct HistoryField: Decodable, Equatable, Sendable, Identifiable {
    public var label: String
    public var value: String
    public var code: Bool?

    public var id: String { label + "\u{0}" + value }
    public var isCode: Bool { code == true }

    public init(label: String, value: String, code: Bool? = nil) {
        self.label = label
        self.value = value
        self.code = code
    }
}

/// `GET /v1/approver/history/request?id=`: the entry, its facts, the request details the broker still keeps, and
/// the audit timeline.
public struct HistoryDetail: Decodable, Equatable, Sendable {
    public var entry: HistoryEntry
    public var fields: [HistoryField]
    /// The masked request (http), the scripts (run-with-secret) or the remote command and its output, in the pending
    /// list's `details` shape; nil when there is none or it is no longer kept.
    public var details: JSONValue?
    /// Why `details` is missing, when it is.
    public var detailsNote: String?
    public var timeline: [TimelineEvent]

    public struct TimelineEvent: Decodable, Equatable, Sendable {
        public var event: String
        public var ts: Double?

        public var date: Date? { ts.map { Date(timeIntervalSince1970: $0) } }
    }

    private enum CodingKeys: String, CodingKey {
        case fields, details, detailsNote, timeline
    }

    public init(from decoder: Decoder) throws {
        entry = try HistoryEntry(from: decoder)
        let c = try decoder.container(keyedBy: CodingKeys.self)
        fields = try c.decodeIfPresent([HistoryField].self, forKey: .fields) ?? []
        details = try c.decodeIfPresent(JSONValue.self, forKey: .details)
        detailsNote = try c.decodeIfPresent(String.self, forKey: .detailsNote)
        timeline = try c.decodeIfPresent([TimelineEvent].self, forKey: .timeline) ?? []
    }
}

/// `GET /v1/approver/history/request` that did not return a request.
public enum HistoryDetailError: Error, Equatable, Sendable {
    /// 404: the broker's history no longer holds it.
    case notFound
    /// 409: it is still waiting (it is in the pending list).
    case stillWaiting
}

extension APIClient {
    /// The History list's default length.
    public static let historyLimit = 25

    /// `GET /v1/approver/history?limit=`: the newest finished requests, newest first.
    public func history(limit: Int = APIClient.historyLimit) async throws -> HistoryPage {
        let items = [URLQueryItem(name: "limit", value: String(max(1, limit)))]
        let base = baseURL
        let (data, resp) = try await authorized { token in
            Self.makeRequest(baseURL: base, method: "GET", path: "/v1/approver/history", query: items, token: token)
        }
        guard (200..<300).contains(resp.statusCode) else { throw Self.failure(resp) }
        return try Self.decode(HistoryPage.self, from: data)
    }

    /// `GET /v1/approver/history/request?id=`. Throws `HistoryDetailError` for 404 and 409.
    public func historyDetail(id: String) async throws -> HistoryDetail {
        let items = [URLQueryItem(name: "id", value: id)]
        let base = baseURL
        let (data, resp) = try await authorized { token in
            Self.makeRequest(baseURL: base, method: "GET", path: "/v1/approver/history/request", query: items,
                             token: token)
        }
        switch resp.statusCode {
        case 200..<300: return try Self.decode(HistoryDetail.self, from: data)
        case 404: throw HistoryDetailError.notFound
        case 409: throw HistoryDetailError.stillWaiting
        default: throw Self.failure(resp)
        }
    }
}
