import XCTest
@testable import ASBApproverKit

final class ModelsTests: XCTestCase {
    /// Fixtures/pending.json is a real `/v1/approver/pending` body, dumped from the broker's
    /// `request_view` (an http low-risk notified request, a credential request, and an http
    /// request offering grants and Always).
    func testDecodesRecordedPending() throws {
        let page = try JSONDecoder.approverAPI().decode(PendingPage.self, from: Fixtures.data("pending"))
        XCTAssertEqual(page.version, 3)
        XCTAssertNil(page.retryAfter)
        XCTAssertEqual(page.requests.count, 3)

        let low = page.requests[0]
        XCTAssertEqual(low.id, "Kj1GZvGJdOU3JxoV_aTa2g")
        XCTAssertEqual(low.mode, "http")
        XCTAssertEqual(low.credentials, ["svc"])
        XCTAssertEqual(low.client, PendingRequest.Client(name: "dev-box", id: "c-1a2b3c4d"))
        XCTAssertEqual(low.summary, "Lists the files in a bucket")
        XCTAssertNil(low.summarySource)
        XCTAssertEqual(low.risk?.level, "low")
        XCTAssertEqual(low.risk?.reasons, ["model rated it low"])
        XCTAssertEqual(low.target, "GET http://api.example.test/v1/files")
        XCTAssertTrue(low.notified)
        XCTAssertEqual(low.bannerActions, [.deny, .approve])
        XCTAssertEqual(low.actions, [.deny, .approve, .grant(minutes: 15), .grant(minutes: 60), .always(kind: .risk)])
        XCTAssertEqual(low.browserUrl, URL(string: "https://secrets.example/a/j4pdMDApbb-zmWQOJ4pfquJFfgqXbJ8b"))
        XCTAssertEqual(low.created, 1795719249.4102335, accuracy: 0.001)
        XCTAssertGreaterThan(low.expiresDate, low.createdDate)
        guard case .array(let headers)? = low.details?["headers"] else {
            return XCTFail("details.headers should be a list")
        }
        XCTAssertEqual(headers.first, .array([.string("Authorization"), .string("Bearer {{SVC_TOKEN}}")]))

        let cred = page.requests[1]
        XCTAssertEqual(cred.mode, "credential")
        XCTAssertEqual(cred.credentials, ["newapi"])
        XCTAssertNil(cred.summary)
        XCTAssertNil(cred.details)
        XCTAssertEqual(cred.risk?.level, "high")
        XCTAssertTrue(cred.notified)
        XCTAssertEqual(cred.bannerActions, [])
        XCTAssertEqual(cred.actions, [.deny])           // browser-only: deny plus browser_url
        XCTAssertNotNil(cred.browserUrl)

        let medium = page.requests[2]
        XCTAssertEqual(medium.risk?.level, "medium")
        XCTAssertTrue(medium.actions.contains(.always(kind: .risk)))
        XCTAssertTrue(medium.actions.contains(.grant(minutes: 60)))
    }

    func testDecisionParsesActionIDs() {
        XCTAssertEqual(Decision(actionID: "approve"), .approve)
        XCTAssertEqual(Decision(actionID: "deny"), .deny)
        XCTAssertEqual(Decision(actionID: "grant:15"), .grant(minutes: 15))
        XCTAssertEqual(Decision(actionID: "always:risk"), .always(kind: .risk))
        XCTAssertEqual(Decision(actionID: "always:any"), .always(kind: GrantKind.any))
        XCTAssertEqual(Decision(actionID: "grant:risk:15"), .grant(kind: .risk, minutes: 15))
        XCTAssertEqual(Decision(actionID: "grant:any:60"), .grant(kind: GrantKind.any, minutes: 60))
        for bad in ["grant:", "grant:x", "grant:-5", "grant:0", "grant:1.5", "grant: 5", "Approve", "", "ssh_rule",
                    "grant:all:15", "grant:any:", "grant:any:0", "grant::15", "grant:any:15:x",
                    // the ids of before 2026-12-30, which the broker no longer offers at this level
                    "always", "always_script", "grant:exact:15", "grant:ceiling:15", "grant:host:15", "grant:root:15",
                    "always:", "always:exact", "always:any:1"] {
            XCTAssertNil(Decision(actionID: bad), bad)
        }
        for d: Decision in [.approve, .deny, .grant(minutes: 240), .grant(kind: .risk, minutes: 5),
                            .always(kind: .risk), .always(kind: .any)] {
            XCTAssertEqual(Decision(actionID: d.actionID), d)
        }
    }

    func testGrantOptionsGroupByKindWithTheBrokersWords() throws {
        var row = Fixtures.row("g", notified: true,
                               actions: ["deny", "approve", "grant:any:15", "grant:risk:15", "grant:risk:60",
                                         "always:risk", "always:any"])
        row["grant_labels"] = ["risk": "web requests rated medium or lower", "any": "everything on this credential"]
        row["grant_confirm"] = ["any": "Approve everything? Really."]
        row["always_labels"] = ["risk": "always: rated medium or lower", "any": "always: everything"]
        row["always_confirm"] = ["risk": "Always approve these?", "any": "Always approve everything?"]
        let data = try JSONSerialization.data(withJSONObject: Fixtures.page(3, [row]))
        let r = try JSONDecoder.approverAPI().decode(PendingPage.self, from: data).requests[0]
        XCTAssertEqual(r.grantLabels["risk"], "web requests rated medium or lower")    // dictionary keys stay as sent
        let o = r.grantOptions
        XCTAssertEqual(o.map(\.kind), [.risk, GrantKind.any])
        XCTAssertEqual(o[0].label, "web requests rated medium or lower")
        XCTAssertEqual(o[0].minutes, [15, 60])
        XCTAssertNil(o[0].confirm)
        XCTAssertEqual(o[1].confirm, "Approve everything? Really.")
        // Always, with the broker's words for its question (the app composes none).
        let a = r.alwaysOptions
        XCTAssertEqual(a.map(\.kind), [.risk, GrantKind.any])
        XCTAssertEqual(a.map(\.label), ["always: rated medium or lower", "always: everything"])
        XCTAssertEqual(a.map(\.confirm), ["Always approve these?", "Always approve everything?"])
    }

    func testGrantOptionsFromAnOlderBrokerAndAnyAlwaysAsks() {
        let r = PendingRequest(id: "x", mode: "http", created: 0, expires: 1, credentials: ["svc"],
                               client: .init(name: nil, id: nil),
                               actions: [.grant(minutes: 15), .grant(kind: GrantKind.any, minutes: 5)])
        let o = r.grantOptions
        XCTAssertNil(o[0].kind)
        XCTAssertEqual(o[0].label, "requests like this, up to this risk rating")
        XCTAssertNil(o[0].confirm)
        XCTAssertTrue(o[1].confirm?.contains("whatever its risk rating") ?? false)
    }

    /// The quick prompt (level 4): decoded as sent; one this version cannot read is none, never a decoding failure.
    func testDecodesTheQuickPrompt() throws {
        var row = Fixtures.row("q1", notified: true, actions: ["deny", "approve", "grant:risk:30"])
        row["quick"] = ["primary": ["action": "approve", "label": "Approve", "reviewed": "d1", "confirm": "Run as root?"],
                        "deny": "Deny", "more": "More options"] as [String: Any]
        var bad = Fixtures.row("q2", notified: true, actions: ["deny"])
        bad["quick"] = ["primary": "nonsense"]
        var noDeny = Fixtures.row("q3", notified: true, actions: ["deny", "approve"])
        noDeny["quick"] = ["primary": NSNull(), "deny": NSNull(), "more": "More options"] as [String: Any]
        let data = try JSONSerialization.data(withJSONObject: Fixtures.page(4, [row, bad, noDeny]))
        let page = try JSONDecoder.approverAPI().decode(PendingPage.self, from: data)
        XCTAssertEqual(page.requests[0].quick,
                       Quick(primary: .init(action: "approve", label: "Approve", reviewed: "d1", confirm: "Run as root?")))
        XCTAssertEqual(page.requests[1].quick, Quick(primary: nil, deny: nil))     // unreadable: fails closed
        XCTAssertEqual(page.requests[2].quick, Quick(primary: nil, deny: nil))
    }

    func testDecodesReviewHoldAndEntryURL() throws {
        var sudo = Fixtures.row("s", notified: true, actions: ["deny", "approve"])
        sudo["mode"] = "sudo"
        sudo["review"] = ["text": "Run as root on h:\n\nls /root", "approve_label": "Run as root",
                          "confirm": "Run this command as root on h?", "digest": "ab"]
        var held = Fixtures.row("e", notified: true, actions: ["deny"])
        held["review"] = NSNull()
        held["hold"] = "The host key is still being checked."
        var cred = Fixtures.row("c", notified: true, actions: ["deny"])
        cred["entry_url"] = "https://approve.example/credential/c"
        let data = try JSONSerialization.data(withJSONObject: Fixtures.page(2, [sudo, held, cred]))
        let page = try JSONDecoder.approverAPI().decode(PendingPage.self, from: data)
        let s = page.requests[0]
        XCTAssertEqual(s.review?.approveLabel, "Run as root")
        XCTAssertEqual(s.review?.confirm, "Run this command as root on h?")
        XCTAssertEqual(s.approveLabel, "Run as root")
        XCTAssertEqual(s.reviewed(for: .approve, confirmed: true), Reviewed(digest: "ab", confirmed: true))
        XCTAssertNil(s.reviewed(for: .deny, confirmed: true))
        XCTAssertNil(page.requests[1].review)
        XCTAssertEqual(page.requests[1].hold, "The host key is still being checked.")
        XCTAssertEqual(page.requests[1].approveLabel, "Approve")
        XCTAssertEqual(page.requests[2].entryUrl, URL(string: "https://approve.example/credential/c"))
    }

    /// Security review fix 1: a banner has Deny exactly when `banner_actions` has it (so the app never drops a
    /// banner Deny), and never Approve for a request with a review or a value to type.
    func testBannerButtons() {
        func req(banner: [Decision], actions: [Decision] = [.deny, .approve], review: Review? = nil,
                 entry: URL? = nil) -> PendingRequest {
            PendingRequest(id: "r", mode: "sudo", created: 0, expires: 60, credentials: [],
                           client: .init(name: "a", id: "c"), notified: true, bannerActions: banner,
                           actions: actions, review: review, entryUrl: entry)
        }
        let rv = Review(text: "t", digest: String(repeating: "a", count: 64))
        let url = URL(string: "https://approve.example/credential/r")
        XCTAssertEqual(req(banner: [.deny], review: rv).bannerButtons, .review(deny: true))
        XCTAssertEqual(req(banner: [], review: rv).bannerButtons, .review(deny: false))
        XCTAssertEqual(req(banner: [.deny, .approve], review: rv).bannerButtons, .review(deny: true))
        XCTAssertEqual(req(banner: [.deny], actions: [.deny], entry: url).bannerButtons, .enterValue(deny: true))
        XCTAssertEqual(req(banner: [], actions: [.deny], entry: url).bannerButtons, .enterValue(deny: false))
        XCTAssertEqual(req(banner: [.deny], actions: [.deny]).bannerButtons, .deny)        // a hold: deny only
        XCTAssertEqual(req(banner: [.deny, .approve]).bannerButtons, .approveDeny)
        XCTAssertEqual(req(banner: []).bannerButtons, BannerButtons.empty)
    }

    func testUnknownActionsAreSkippedNotFatal() throws {
        var row = Fixtures.row("r1", notified: false, actions: ["deny", "approve", "teleport", "grant:30"])
        row["summary"] = NSNull()
        row["risk"] = NSNull()
        let data = try JSONSerialization.data(withJSONObject: Fixtures.page(7, [row]))
        let page = try JSONDecoder.approverAPI().decode(PendingPage.self, from: data)
        let r = try XCTUnwrap(page.requests.first)
        XCTAssertEqual(r.actions, [.deny, .approve, .grant(minutes: 30)])
        XCTAssertFalse(r.notified)
        XCTAssertEqual(r.bannerActions, [])
        XCTAssertNil(r.risk)
        XCTAssertNil(r.summary)
        XCTAssertEqual(r.summarySource, "model")
    }

    /// Design v2 (level 3): the four facts, the remembered duration and the default grant; a default the request
    /// does not offer is dropped, and a malformed `prompt` is no prompt (not a decoding failure).
    func testDecodesThePromptFactsAndTheDefaultGrant() throws {
        var row = Fixtures.row("r1", notified: true, actions: ["deny", "approve", "grant:risk:15", "grant:risk:30"])
        row["prompt"] = ["credential": "github-token", "description": "Lists open pull requests.",
                         "short": "Lists open pull requests.", "ai": true, "risk": "low",
                         "machine": "laptop (agent-box)"] as [String: Any]
        row["default_minutes"] = 30
        row["default_grant"] = "grant:risk:30"
        var bad = Fixtures.row("r2", notified: true, actions: ["deny", "approve", "grant:risk:15"])
        bad["prompt"] = "not an object"
        bad["default_grant"] = "grant:any:60"
        let data = try JSONSerialization.data(withJSONObject: Fixtures.page(7, [row, bad]))
        let page = try JSONDecoder.approverAPI().decode(PendingPage.self, from: data)
        let r = page.requests[0]
        XCTAssertEqual(r.prompt, PendingRequest.Prompt(credential: "github-token",
                                                       description: "Lists open pull requests.",
                                                       short: "Lists open pull requests.", ai: true, risk: "low",
                                                       machine: "laptop (agent-box)"))
        XCTAssertEqual(r.defaultMinutes, 30)
        XCTAssertEqual(r.defaultGrant, .grant(kind: .risk, minutes: 30))
        XCTAssertEqual(r.notificationGrant(minutes: 30), .grant(kind: .risk, minutes: 30))
        XCTAssertEqual(r.notificationGrant(minutes: 15), .grant(kind: .risk, minutes: 15))
        XCTAssertNil(r.notificationGrant(minutes: 60))
        let b = page.requests[1]
        XCTAssertNil(b.prompt)
        XCTAssertNil(b.defaultGrant)                // not offered
        XCTAssertNil(b.notificationGrant(minutes: 60))
    }

    func testConfigDecodes() throws {
        let json = #"{"issuer": "https://idp.example.test/application/o/asb-approver/", "client_id": "abc", "scopes": ["openid", "profile", "offline_access"], "api_version": 1}"#
        let cfg = try JSONDecoder.approverAPI().decode(ApproverConfig.self, from: Data(json.utf8))
        XCTAssertEqual(cfg, ApproverConfig(issuer: URL(string: "https://idp.example.test/application/o/asb-approver/")!,
                                           clientId: "abc", scopes: ["openid", "profile", "offline_access"],
                                           apiVersion: 1))
        XCTAssertNil(cfg.webUrl)
    }

    func testConfigWebURLDecodes() throws {
        let json = #"{"issuer": "https://idp.example.test/", "client_id": "abc", "scopes": ["openid"], "api_version": 3, "web_url": "https://broker.example"}"#
        let cfg = try JSONDecoder.approverAPI().decode(ApproverConfig.self, from: Data(json.utf8))
        XCTAssertEqual(cfg.webUrl, "https://broker.example")
        // An odd value is the broker's mistake, not a reason to refuse the config.
        let odd = json.replacingOccurrences(of: "https://broker.example", with: "not a url")
        XCTAssertEqual(try JSONDecoder.approverAPI().decode(ApproverConfig.self, from: Data(odd.utf8)).webUrl,
                       "not a url")
    }

    func testGrantsAreReadLossilyAndEmptyFromAnOlderBroker() throws {
        let json = #"""
        {"version": 5, "requests": [], "grants": [
          {"id": "ab12cd34", "kind": "host", "covers": "every remote command on ryan@nas", "credentials": ["k"],
           "client": "c-1", "client_name": "laptop", "minutes": 240, "until": 1900000000, "remaining_s": 5},
          {"id": 7}, "junk"]}
        """#
        let page = try JSONDecoder.approverAPI().decode(PendingPage.self, from: Data(json.utf8))
        XCTAssertEqual(page.grants.count, 1)
        let g = page.grants[0]
        XCTAssertEqual(g.id, "ab12cd34")
        XCTAssertEqual(g.kind, "host")
        XCTAssertEqual(g.clientName, "laptop")
        XCTAssertEqual(g.minutes, 240)
        XCTAssertEqual(g.untilDate, Date(timeIntervalSince1970: 1_900_000_000))
        XCTAssertTrue(g.detail.hasPrefix("k · client laptop · ends "))
        let older = #"{"version": 4, "requests": []}"#
        XCTAssertEqual(try JSONDecoder.approverAPI().decode(PendingPage.self, from: Data(older.utf8)).grants, [])
        let null = #"{"version": 5, "requests": [], "grants": null}"#
        XCTAssertEqual(try JSONDecoder.approverAPI().decode(PendingPage.self, from: Data(null.utf8)).grants, [])
    }

    func testYoloModeIsReadWhenOnAndNilOtherwise() throws {
        let on = #"{"version": 4, "requests": [], "yolo": {"until": 1900000000, "remaining_s": 120}}"#
        let page = try JSONDecoder.approverAPI().decode(PendingPage.self, from: Data(on.utf8))
        XCTAssertEqual(page.yolo, YoloMode(until: 1_900_000_000, remainingS: 120))
        XCTAssertEqual(page.yolo?.untilDate, Date(timeIntervalSince1970: 1_900_000_000))
        let off = #"{"version": 4, "requests": [], "yolo": null}"#
        XCTAssertNil(try JSONDecoder.approverAPI().decode(PendingPage.self, from: Data(off.utf8)).yolo)
        let older = #"{"version": 4, "requests": []}"#
        XCTAssertNil(try JSONDecoder.approverAPI().decode(PendingPage.self, from: Data(older.utf8)).yolo)
    }
}
