import XCTest
@testable import ASBApproverKit

final class PushTests: XCTestCase {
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

    // MARK: - Payload

    private func prompt(_ asb: [String: Any]) -> PushPayload {
        PushPayload(userInfo: ["aps": ["alert": ["title": "t"]], "asb": asb])
    }

    func testParsesAPrompt() {
        let got = prompt(["v": 1, "id": "Rid_1-x", "dev": "dev12345", "rc": "abcdefghijklmnop_-", "risk": "high"])
        XCTAssertEqual(got, .prompt(PushPrompt(requestID: "Rid_1-x", deviceID: "dev12345",
                                               receipt: "abcdefghijklmnop_-", risk: "high")))
        if case .prompt(let p) = prompt(["v": 1, "id": "r", "dev": "dev12345", "rc": String(repeating: "a", count: 22),
                                         "risk": "extreme"]) {
            XCTAssertNil(p.risk)        // an unknown level is not passed on
        } else {
            XCTFail("should parse")
        }
    }

    func testRefusesOddPrompts() {
        let good: [String: Any] = ["v": 1, "id": "r1", "dev": "dev12345", "rc": String(repeating: "a", count: 22)]
        XCTAssertEqual(PushPayload(userInfo: ["aps": [:]]), .other)
        XCTAssertEqual(prompt(good.merging(["v": 2]) { $1 }), .other)
        XCTAssertEqual(prompt(good.merging(["id": "../x"]) { $1 }), .other)
        XCTAssertEqual(prompt(good.merging(["id": String(repeating: "a", count: 65)]) { $1 }), .other)
        XCTAssertEqual(prompt(good.merging(["dev": "short"]) { $1 }), .other)
        XCTAssertEqual(prompt(good.merging(["rc": "tooshort"]) { $1 }), .other)
        XCTAssertEqual(prompt(good.merging(["rc": String(repeating: "ä", count: 20)]) { $1 }), .other)
        XCTAssertEqual(prompt(good.filter { $0.key != "rc" }), .other)
    }

    func testParsesResolved() {
        XCTAssertEqual(prompt(["v": 1, "id": "r1", "tag": "secret-r1", "resolved": "approved"]),
                       .resolved(PushResolved(requestID: "r1", status: "approved")))
        XCTAssertEqual(prompt(["v": 1, "id": "r1", "resolved": "pwned"]), .other)
        XCTAssertEqual(prompt(["v": 1, "notice": true]), .other)        // YOLO mode, an enrollment: no request
    }

    /// Requests settled since (`gone`): the extension and the app remove their notifications too.
    func testParsesGone() {
        let rc = String(repeating: "a", count: 22)
        guard case .prompt(let p) = prompt(["v": 1, "id": "r3", "dev": "dev12345", "rc": rc,
                                            "gone": ["r1", "../x", 7, "r2", "r3"]]) else {
            return XCTFail("should parse")
        }
        XCTAssertEqual(p.gone, ["r1", "r2", "r3"])                  // odd entries are skipped
        XCTAssertEqual(p.staleRequestIDs, ["r1", "r2"])             // never the prompt itself
        guard case .prompt(let q) = prompt(["v": 1, "id": "r3", "dev": "dev12345", "rc": rc, "gone": "r1"]) else {
            return XCTFail("a malformed list must not drop the prompt")
        }
        XCTAssertEqual(q.gone, [])
        guard case .resolved(let r) = prompt(["v": 1, "id": "r1", "resolved": "denied", "gone": ["r0"]]) else {
            return XCTFail("should parse")
        }
        XCTAssertEqual(r.staleRequestIDs, ["r0", "r1"])
        let many = (0..<100).map { "r\($0)" }
        if case .resolved(let big) = prompt(["v": 1, "id": "r1", "resolved": "denied", "gone": many]) {
            XCTAssertEqual(big.gone.count, 64)
        } else {
            XCTFail("should parse")
        }
    }

    /// The quick prompt's main button (`asb.q`, apns.payload): an approve or a timed approval, with the review's
    /// digest and whether the tap answers its question; anything odd is no main button, never a malformed prompt.
    func testParsesTheQuickButton() {
        let rc = String(repeating: "a", count: 22)
        let digest = String(repeating: "ab", count: 32)
        func quick(_ q: Any) -> PushQuick? {
            guard case .prompt(let p) = prompt(["v": 1, "id": "r1", "dev": "dev12345", "rc": rc, "q": q]) else {
                XCTFail("the prompt must parse whatever its q")
                return nil
            }
            return p.quick
        }
        XCTAssertEqual(quick(["a": "grant:risk:30"]), PushQuick(action: .grant(kind: .risk, minutes: 30)))
        XCTAssertEqual(quick(["a": "approve", "r": digest, "c": true]),
                       PushQuick(action: .approve, reviewed: digest, confirmed: true))
        XCTAssertEqual(quick(["a": "approve", "r": digest, "c": true])?.review, Reviewed(digest: digest, confirmed: true))
        XCTAssertEqual(quick(["a": "approve", "c": true])?.confirmed, false)        // nothing to confirm
        XCTAssertNil(quick(["a": "approve"])?.review)
        for bad: Any in [["a": "deny"], ["a": "always:any"], ["a": "enter"], ["a": "grant:exact:15"], ["a": "grant:any:30"], ["x": 1], "approve",
                         ["a": "approve", "r": "short"], ["a": "approve", "r": String(repeating: "G", count: 64)]] {
            XCTAssertNil(quick(bad), "\(bad)")
        }
    }

    /// The quick categories (apns.quick_category): one per main button, each with a twin without Deny.
    func testQuickCategories() {
        XCTAssertEqual(QuickCategory.id(QuickCategory.grant(minutes: 30), deny: true), "ASB_Q_GRANT_30")
        XCTAssertEqual(QuickCategory.id(QuickCategory.approve, deny: false), "ASB_Q_APPROVE_ND")
        XCTAssertEqual(QuickCategory.id(QuickCategory.enter, deny: true), "ASB_Q_ENTER")
        XCTAssertEqual(QuickCategory.id(QuickCategory.none, deny: false), "ASB_Q_NONE_ND")
        XCTAssertEqual(QuickCategory.all.count, (60 + 3) * 2)
        XCTAssertEqual(Set(QuickCategory.all).count, QuickCategory.all.count)
        XCTAssertEqual(DeviceFeatures.quick, "quick")
    }

    // MARK: - Categories

    func testCategories() {
        XCTAssertEqual(Set(PromptCategory.all).count, 7)
        XCTAssertFalse(PromptCategory.all.contains("ASB_APPROVE_DENY_CONFIRM"))
    }

    /// "Allow N min": the broker's ASB_GRANT_DENY_<N> (apns.grant_category, 1-60), and an action id that carries N.
    func testGrantCategoriesAndActions() {
        XCTAssertEqual(PromptCategory.grant(minutes: 30), "ASB_GRANT_DENY_30")
        XCTAssertEqual(PromptCategory.grantMinutes.first, 1)
        XCTAssertEqual(PromptCategory.grantMinutes.last, 60)
        XCTAssertEqual(PromptCategory.grantAction(minutes: 15), "asb.grant.15")
        XCTAssertEqual(PromptCategory.grantMinutes(fromAction: "asb.grant.15"), 15)
        for bad in ["asb.grant.", "asb.grant.0", "asb.grant.61", "asb.grant.1a", "asb.grant.-5", "asb.grant.١٥",
                    "approve", "asb.grant.0015"] {
            XCTAssertNil(PromptCategory.grantMinutes(fromAction: bad), bad)
        }
    }

    func testReceiptAlert() {
        XCTAssertEqual(ReceiptAlert.classify(authorized: false, alertsEnabled: true, timeSensitiveEnabled: true),
                       .silenced)
        XCTAssertEqual(ReceiptAlert.classify(authorized: true, alertsEnabled: false, timeSensitiveEnabled: true),
                       .silenced)
        XCTAssertEqual(ReceiptAlert.classify(authorized: true, alertsEnabled: true, timeSensitiveEnabled: true),
                       .breaksFocus)
        XCTAssertEqual(ReceiptAlert.classify(authorized: true, alertsEnabled: true, timeSensitiveEnabled: false),
                       .unknown)
        XCTAssertEqual(ReceiptAlert.classify(authorized: true, alertsEnabled: true, timeSensitiveEnabled: nil),
                       .unknown)
        XCTAssertEqual(ReceiptAlert.breaksFocus.rawValue, "breaks_focus")
    }

    func testEnvironmentFromProfile() {
        func profile(_ env: String) -> Data {
            Data("junk<plist><dict><key>Entitlements</key><dict><key>aps-environment</key>\n\t<string>\(env)</string>"
                .utf8) + Data([0xff, 0x00])
        }
        XCTAssertEqual(APNsEnvironment.detect(provisioningProfile: profile("development")), .sandbox)
        XCTAssertEqual(APNsEnvironment.detect(provisioningProfile: profile("production")), .production)
        XCTAssertEqual(APNsEnvironment.detect(provisioningProfile: Data("no key".utf8)), .production)
        XCTAssertEqual(APNsEnvironment.detect(provisioningProfile: nil), .production)
    }

    // MARK: - API

    func testRegisterRemoveAndList() async throws {
        let s = server { rec in
            switch rec.path {
            case "/v1/approver/devices" where rec.request.httpMethod == "POST":
                return .json(200, ["ok": true, "id": "dev12345"])
            case "/v1/approver/devices":
                return .json(200, ["devices": [["id": "dev12345", "name": "iPhone", "environment": "sandbox",
                                                "created": 1, "last_ok": 2, "last_error": NSNull(),
                                                "last_receipt": 3]]])
            case "/v1/approver/devices/remove":
                return .json(200, ["ok": true, "removed": true])
            default:
                return .json(404, ["error": "not found"])
            }
        }
        let api = APIClient(baseURL: s.baseURL, tokens: StaticTokens(), session: s.session)
        let id = try await api.registerDevice(token: Data([0x0a, 0xff, 0x00]), environment: .sandbox,
                                              name: String(repeating: "n", count: 80))
        XCTAssertEqual(id, "dev12345")
        let reg = try XCTUnwrap(s.recorded(path: "/v1/approver/devices").first)
        XCTAssertEqual(reg.authorization, "Bearer tok")
        XCTAssertEqual(reg.json["token"] as? String, "0aff00")
        XCTAssertEqual(reg.json["environment"] as? String, "sandbox")
        XCTAssertEqual((reg.json["name"] as? String)?.count, 64)
        XCTAssertNil(reg.json["features"])                  // none: an older broker refuses the key
        _ = try await api.registerDevice(token: Data([1]), environment: .sandbox, name: "x",
                                         features: [DeviceFeatures.grant])
        XCTAssertEqual(s.recorded(path: "/v1/approver/devices").last?.json["features"] as? [String], ["grant"])
        let devices = try await api.devices()
        XCTAssertEqual(devices, [RegisteredDevice(id: "dev12345", name: "iPhone", environment: "sandbox", created: 1,
                                                  lastOk: 2, lastError: nil, lastReceipt: 3)])
        let removed = try await api.removeDevice(id: "dev12345")
        XCTAssertTrue(removed)
        XCTAssertEqual(s.recorded(path: "/v1/approver/devices/remove").first?.json["id"] as? String, "dev12345")
    }

    func testRegisterErrors() async {
        let s = server { _ in .json(409, ["ok": false, "error": "too many devices"]) }
        let api = APIClient(baseURL: s.baseURL, tokens: StaticTokens(), session: s.session)
        do {
            _ = try await api.registerDevice(token: Data([1]), environment: .production, name: "x")
            XCTFail("409 should throw")
        } catch {
            XCTAssertEqual(error as? APIError, .http(status: 409))
        }
    }

    func testReceiptHasNoTokenAndMapsStatuses() async throws {
        let p = PushPrompt(requestID: "r1", deviceID: "dev12345", receipt: String(repeating: "a", count: 22),
                           risk: "low")
        let ok = server { _ in .json(200, ["ok": true]) }
        let matched = try await APIClient.postReceipt(baseURL: ok.baseURL, prompt: p, alert: .breaksFocus,
                                                      session: ok.session)
        XCTAssertTrue(matched)
        let rec = try XCTUnwrap(ok.recorded(path: "/v1/approver/receipt").first)
        XCTAssertNil(rec.authorization)
        XCTAssertEqual(rec.request.httpMethod, "POST")
        XCTAssertEqual(rec.json["id"] as? String, "r1")
        XCTAssertEqual(rec.json["device"] as? String, "dev12345")
        XCTAssertEqual(rec.json["alert"] as? String, "breaks_focus")
        XCTAssertEqual(Set(rec.json.keys), ["id", "device", "receipt", "alert"])
        let unknown = server { _ in .json(404, ["ok": false]) }
        let missed = try await APIClient.postReceipt(baseURL: unknown.baseURL, prompt: p, alert: .unknown,
                                                     session: unknown.session)
        XCTAssertFalse(missed)
        let busy = server { _ in .json(429, ["error": "rate limited"], headers: ["Retry-After": "60"]) }
        do {
            _ = try await APIClient.postReceipt(baseURL: busy.baseURL, prompt: p, alert: .unknown, session: busy.session)
            XCTFail("429 should throw")
        } catch {
            XCTAssertEqual(error as? APIError, .rateLimited(retryAfter: 60))
        }
    }

    func testConfigCarriesAPNsTopic() throws {
        let json = #"{"issuer":"https://idp.test/","client_id":"c","scopes":[],"api_version":3,"apns_topic":"a.b.ios"}"#
        let cfg = try JSONDecoder.approverAPI().decode(ApproverConfig.self, from: Data(json.utf8))
        XCTAssertEqual(cfg.apnsTopic, "a.b.ios")
        let old = #"{"issuer":"https://idp.test/","client_id":"c","scopes":[],"api_version":3}"#
        XCTAssertNil(try JSONDecoder.approverAPI().decode(ApproverConfig.self, from: Data(old.utf8)).apnsTopic)
    }
}
