import XCTest
@testable import ASBApproverKit

final class ApprovalChoicesTests: XCTestCase {
    private func request(_ actions: [String], labels: [String: String] = [:],
                         confirm: [String: String] = [:]) -> PendingRequest {
        PendingRequest(id: "r1", mode: "http", created: 0, expires: 60, credentials: ["github-token"],
                       client: .init(name: "laptop", id: "c1"), notified: true,
                       actions: actions.compactMap(Decision.init(actionID:)), grantLabels: labels,
                       grantConfirm: confirm)
    }

    func testDurationsAndCovers() {
        let r = request(["deny", "approve", "grant:exact:15", "grant:exact:60", "grant:ceiling:15", "grant:any:15",
                         "always"],
                        labels: ["exact": "this exact request", "ceiling": "up to low", "any": "anything"])
        let c = ApprovalChoices(request: r)
        XCTAssertEqual(c.durations, [.once, .minutes(15), .minutes(60), .always])
        XCTAssertEqual(c.covers(for: .minutes(15)).map(\.kind), [.exact, .ceiling, .any])
        XCTAssertEqual(c.covers(for: .minutes(60)).map(\.kind), [.exact])
        XCTAssertEqual(c.covers(for: .once), [])
        XCTAssertEqual(c.covers(for: .always), [])
        let any = c.covers(for: .minutes(15))[2]
        XCTAssertEqual(c.decision(.minutes(15), cover: any), .grant(kind: .any, minutes: 15))
        XCTAssertNil(c.decision(.minutes(60), cover: any))          // not offered for that long
        XCTAssertNil(c.decision(.minutes(15), cover: nil))
        XCTAssertEqual(c.decision(.once, cover: nil), .approve)
        XCTAssertEqual(c.decision(.always, cover: nil), .always)
        XCTAssertNil(c.decision(.alwaysScript, cover: nil))
        XCTAssertEqual(c.buttonTitle(.minutes(60), cover: nil), "Approve for 1 hour")
        XCTAssertEqual(c.buttonTitle(.once, cover: nil), "Approve once")
        XCTAssertEqual(c.explanation(.minutes(15), cover: any),
                       "Approves this request, and for 15 minutes also anything, without asking.")
        XCTAssertNotNil(any.confirm)        // option 4 asks first
    }

    func testDenyOnly() {
        let c = ApprovalChoices(request: request(["deny"]))
        XCTAssertEqual(c.durations, [])
        XCTAssertNil(c.decision(.once, cover: nil))
    }

    func testLabels() {
        XCTAssertEqual(ApprovalChoices.Duration.minutes(5).label, "5 min")
        XCTAssertEqual(ApprovalChoices.Duration.minutes(120).label, "2 hr")
        XCTAssertEqual(ApprovalChoices.Duration.minutes(1440).label, "1 d")
        XCTAssertEqual(ApprovalChoices.long(1), "1 minute")
        XCTAssertEqual(ApprovalChoices.long(2880), "2 days")
    }

    func testSharedSettings() throws {
        let name = "asb-test-\(UUID().uuidString)"
        let d = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { d.removePersistentDomain(forName: name) }
        let s = SharedSettings(defaults: d)
        XCTAssertNil(s.brokerURL)
        XCTAssertEqual(s.faceIDPolicy, .highRisk)
        s.brokerURL = URL(string: "https://secrets-api.example.test")
        s.deviceID = "dev12345"
        s.faceIDPolicy = .everyApproval
        let again = SharedSettings(defaults: d)
        XCTAssertEqual(again.brokerURL?.absoluteString, "https://secrets-api.example.test")
        XCTAssertEqual(again.deviceID, "dev12345")
        XCTAssertEqual(again.faceIDPolicy, .everyApproval)
        XCTAssertNil(SharedSettings(bundle: Bundle(for: Self.self)))      // no ASBAppGroup key
    }
}
