import XCTest
@testable import ASBApproverKit

/// API level 5: the page's other choices in the full view (secret_broker/appchoices.py).
final class PageChoicesTests: XCTestCase {
    private func decode(_ choices: Any) throws -> PendingRequest {
        var row = Fixtures.row("c1", notified: true, actions: ["deny", "approve"])
        row["choices"] = choices
        let data = try JSONSerialization.data(withJSONObject: Fixtures.page(5, [row]))
        return try JSONDecoder.approverAPI().decode(PendingPage.self, from: data).requests[0]
    }

    func testDecodesEveryKindLossily() throws {
        let r = try decode([
            "exec_host": ["options": [["value": "once", "label": "Approve once"],
                                      ["value": "replace", "label": "Approve and replace the pinned key"]],
                          "not_offered": NSNull(), "replace_confirm": "Replace it and run this command?"],
            "session_limits": ["ttl_s": ["min": 60, "max": 900], "max_calls": ["min": 1, "max": 50]],
            "plan_durations": [["seconds": 3600, "label": "1h"], ["seconds": 900, "label": "15m"]],
            "entries": [["index": 0, "label": "alpha (http): reads"], ["index": 1, "label": "Guidance for beta"]],
            "apply_confirm": "Apply only the entries you picked?",
            "rules_expiry": [["value": "", "label": "As proposed"], ["value": "30", "label": "At most 30 days"]],
        ] as [String: Any])
        let c = try XCTUnwrap(r.choices)
        XCTAssertEqual(c.execHost?.options.map(\.value), ["once", "replace"])
        XCTAssertEqual(c.execHost?.replaceConfirm, "Replace it and run this command?")
        XCTAssertEqual(c.sessionLimits, .init(ttlS: .init(min: 60, max: 900), maxCalls: .init(min: 1, max: 50)))
        XCTAssertEqual(c.planDurations?.map(\.seconds), [3600, 900])
        XCTAssertEqual(c.entries?.map(\.index), [0, 1])
        XCTAssertEqual(c.rulesExpiry?.map(\.value), ["", "30"])
        XCTAssertFalse(c.isEmpty)
        XCTAssertTrue(try XCTUnwrap(try decode([String: Any]()).choices).isEmpty)
        XCTAssertNil(try decode(["entries": "nonsense"]).choices)            // unreadable: none
    }

    /// Only what differs from the page's most literal choice is sent, and only what the request offers.
    func testOnlyWhatDiffersIsSent() {
        let c = PageChoices(
            execHost: .init(options: [.init(value: "once", label: "Once"), .init(value: "remember", label: "Remember")]),
            sessionLimits: .init(ttlS: .init(min: 60, max: 900), maxCalls: .init(min: 1, max: 50)),
            planDurations: [.init(seconds: 3600, label: "1h"), .init(seconds: 900, label: "15m")],
            entries: [.init(index: 0, label: "a"), .init(index: 1, label: "b")], applyConfirm: "Only these?",
            rulesExpiry: [.init(value: "", label: "As proposed"), .init(value: "30", label: "30 days")])
        var p = ChoicePicks(c)
        XCTAssertTrue(p.wire(c).isEmpty)
        XCTAssertEqual(p.ttlS, 900)
        XCTAssertEqual(p.planGrantedS, 3600)
        XCTAssertEqual(p.apply, [0, 1])
        p.execHost = "remember"
        p.ttlS = 300
        p.maxCalls = 51                                 // past the request's own: never sent
        p.planGrantedS = 900
        p.apply = [1]
        p.rulesExpiry = "30"
        let w = p.wire(c)
        XCTAssertEqual(w["exec_host"] as? String, "remember")
        XCTAssertNil(w["confirm_replace"])
        XCTAssertEqual(w["session_limits"] as? [String: Int], ["ttl_s": 300])
        XCTAssertEqual(w["plan_granted_s"] as? Int, 900)
        XCTAssertEqual(w["apply"] as? [Int], [1])
        XCTAssertEqual(w["rules_expiry"] as? String, "30")
        p.execHost = "replace"                          // not offered here
        XCTAssertNil(p.wire(c)["exec_host"])
        p.apply = []
        XCTAssertFalse(p.valid(c))
        XCTAssertNil(p.wire(c)["apply"])
    }

    /// Replacing a pinned key asks the broker's replace question, and picking only some entries asks the broker's
    /// partial question, in place of the review's own.
    func testTheQuestionsFollowThePicks() {
        let review = Review(text: "t", confirm: "The host key CHANGED. Approve once anyway?", digest: "d")
        let ex = PageChoices(execHost: .init(options: [.init(value: "once", label: "Once"),
                                                       .init(value: "replace", label: "Replace")],
                                             replaceConfirm: "Replace it and run this command?"))
        var p = ChoicePicks(ex)
        XCTAssertEqual(p.questions(ex, review: review), ["The host key CHANGED. Approve once anyway?"])
        p.execHost = "replace"
        XCTAssertEqual(p.questions(ex, review: review), ["Replace it and run this command?"])
        XCTAssertEqual(p.wire(ex)["confirm_replace"] as? Bool, true)
        let props = PageChoices(entries: [.init(index: 0, label: "a"), .init(index: 1, label: "b")],
                                applyConfirm: "Apply only the entries you picked?")
        var q = ChoicePicks(props)
        let all = Review(text: "t", confirm: "Apply all 2?", digest: "d")
        XCTAssertEqual(q.questions(props, review: all), ["Apply all 2?"])
        q.apply = [0]
        XCTAssertEqual(q.questions(props, review: all), ["Apply only the entries you picked?"])
        XCTAssertEqual(ChoicePicks(nil).questions(nil, review: nil), [])
    }

    func testTheDecideBodyCarriesChoicesWithAnApprovalOnly() {
        let body = APIClient.decideBody(id: "r1", .approve, device: "mac-1",
                                        reviewed: Reviewed(digest: "d", confirmed: true), choices: ["apply": [1]])
        XCTAssertEqual(body["choices"] as? [String: [Int]], ["apply": [1]])
        XCTAssertNil(APIClient.decideBody(id: "r1", .deny, device: "mac-1", choices: ["apply": [1]])["choices"])
        XCTAssertNil(APIClient.decideBody(id: "r1", .approve, device: "mac-1")["choices"])
        XCTAssertEqual(APIClient.apiLevel, 5)
    }
}
