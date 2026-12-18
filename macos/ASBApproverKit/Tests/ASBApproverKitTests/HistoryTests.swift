import XCTest
@testable import ASBApproverKit

final class HistoryTests: XCTestCase {
    private var servers: [StubServer] = []

    override func tearDown() {
        servers.forEach { $0.close() }
        servers = []
        super.tearDown()
    }

    private func server(_ handler: @escaping StubHandler) -> StubServer {
        let s = StubServer(handler)
        servers.append(s)
        return s
    }

    static var entry: [String: Any] { [
        "id": "r1", "mode": "http", "mode_label": "web request", "credentials": ["github"],
        "what": "GET https://api.github.com/user?...", "outcome": "approved", "error": NSNull(), "risk": "low",
        "client": ["name": "laptop", "id": "c1"], "summary": "Reads the user.", "requested": 1_700_000_000.5,
        "decided": 1_700_000_012.0, "decided_by": "app:alice", "channel": "the approver app",
        "scope": "for 15 min: this exact request",
    ] }

    func testListQueryAndDecode() async throws {
        let body = try JSONSerialization.data(withJSONObject: ["requests": [Self.entry], "total": 7] as [String: Any])
        let s = server { _ in .raw(200, body) }
        let api = APIClient(baseURL: s.baseURL, tokens: StaticTokens(), session: s.session)
        let page = try await api.history(limit: 10)
        XCTAssertEqual(page.total, 7)
        let e = try XCTUnwrap(page.requests.first)
        XCTAssertEqual(e.id, "r1")
        XCTAssertEqual(e.modeLabel, "web request")
        XCTAssertEqual(e.credentials, ["github"])
        XCTAssertEqual(e.decidedBy, "app:alice")
        XCTAssertEqual(e.scope, "for 15 min: this exact request")
        XCTAssertEqual(e.client?.name, "laptop")
        XCTAssertEqual(e.outcomeKind, .approved)
        XCTAssertEqual(e.requestedDate, Date(timeIntervalSince1970: 1_700_000_000.5))
        let rec = try XCTUnwrap(s.recorded(path: "/v1/approver/history").first)
        XCTAssertEqual(rec.query, ["limit": "10"])
        XCTAssertEqual(rec.authorization, "Bearer tok")
        XCTAssertEqual(rec.request.httpMethod, "GET")
    }

    func testOutcomeKinds() {
        func kind(_ o: String) -> HistoryEntry.OutcomeKind {
            HistoryEntry(id: "x", mode: "http", credentials: [], outcome: o, requested: 0).outcomeKind
        }
        XCTAssertEqual(kind("auto-approved"), .approved)
        XCTAssertEqual(kind("denied"), .denied)
        XCTAssertEqual(kind("failed"), .other)            // grey: nobody decided it
        XCTAssertEqual(kind("expired"), .missed)
        XCTAssertEqual(kind("unknown"), .other)
    }

    func testDetailDecodeAndErrors() async throws {
        var detail = Self.entry
        let request: [String: Any] = ["label": "Request", "value": "GET https://api.github.com/user?...", "code": true]
        let source: [String: Any] = ["label": "Source (claimed by the client)", "value": "claude"]
        let header: [String] = ["Accept", "*/*"]
        let details: [String: Any] = ["method": "GET", "headers": [header]]
        let t1: [String: Any] = ["event": "requested", "ts": 1_700_000_000.5]
        let t2: [String: Any] = ["event": "decided", "ts": 1_700_000_012.0]
        detail["fields"] = [request, source]
        detail["details"] = details
        detail["details_note"] = NSNull()
        detail["timeline"] = [t1, t2]
        let body = try JSONSerialization.data(withJSONObject: detail)
        let s = server { rec in
            switch rec.query["id"] {
            case "r1": return .raw(200, body)
            case "gone": return .json(404, ["error": "not found"])
            case "open": return .json(409, ["error": "still waiting"])
            default: return .json(500, ["error": "boom"])
            }
        }
        let api = APIClient(baseURL: s.baseURL, tokens: StaticTokens(), session: s.session)
        let got = try await api.historyDetail(id: "r1")
        XCTAssertEqual(got.entry.id, "r1")
        XCTAssertEqual(got.fields.count, 2)
        XCTAssertTrue(got.fields[0].isCode)
        XCTAssertFalse(got.fields[1].isCode)
        XCTAssertEqual(got.timeline.map(\.event), ["requested", "decided"])
        XCTAssertNotNil(got.details)
        XCTAssertNil(got.detailsNote)
        XCTAssertEqual(s.recorded(path: "/v1/approver/history/request").first?.query, ["id": "r1"])
        for (id, want) in [("gone", HistoryDetailError.notFound), ("open", .stillWaiting)] {
            do {
                _ = try await api.historyDetail(id: id)
                XCTFail("\(id) should throw")
            } catch {
                XCTAssertEqual(error as? HistoryDetailError, want)
            }
        }
        do {
            _ = try await api.historyDetail(id: "x")
            XCTFail("500 should throw")
        } catch {
            XCTAssertEqual(error as? APIError, .http(status: 500))
        }
    }
}
