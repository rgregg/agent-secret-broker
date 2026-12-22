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
        XCTAssertEqual(c.buttonTitle(.minutes(60), cover: nil), "Allow for 1 hour")
        XCTAssertEqual(c.buttonTitle(.minutes(15), cover: c.covers(for: .minutes(15))[1]), "Allow for 15 minutes")
        XCTAssertEqual(c.buttonTitle(.minutes(15), cover: c.covers(for: .minutes(15))[0]),
                       "Approve this request for 15 minutes")
        XCTAssertEqual(c.buttonTitle(.minutes(15), cover: any), "Approve anything for 15 minutes")
        XCTAssertEqual(c.buttonTitle(.once, cover: nil), "Approve once")
        XCTAssertEqual(c.explanation(.minutes(15), cover: any),
                       "Approves this request, and for 15 minutes also anything, without asking.")
        XCTAssertNotNil(any.confirm)        // option 4 asks first
    }

    /// A root command offers only a root grant (every root command from that machine): it always asks first, says
    /// so on its button, and is never the card's default pick.
    func testRootGrant() {
        let r = request(["deny", "approve", "grant:root:15", "grant:root:30"],
                        labels: ["root": "every root command from nas, whatever the command, until it expires"])
        let c = ApprovalChoices(request: r)
        XCTAssertEqual(c.durations, [.once, .minutes(15), .minutes(30)])
        XCTAssertEqual(c.initialSelection.duration, .once)
        let root = c.covers(for: .minutes(30))[0]
        XCTAssertEqual(root.kind, .root)
        XCTAssertEqual(c.decision(.minutes(30), cover: root), .grant(kind: .root, minutes: 30))
        XCTAssertEqual(c.buttonTitle(.minutes(30), cover: root), "Approve every root command for 30 minutes")
        XCTAssertTrue(root.confirm?.contains("Every root command from this machine") ?? false)
        XCTAssertEqual(Decision(actionID: "grant:root:15"), .grant(kind: .root, minutes: 15))
    }

    /// A remote command's host grant (every command on that server, this client) has its own longer durations, sits
    /// between option 3 and option 4, always asks first and is offered only at its own durations.
    func testHostGrant() {
        let r = request(["deny", "approve", "grant:exact:15", "grant:exact:60", "grant:host:15", "grant:host:60",
                         "grant:host:240", "grant:any:15"],
                        labels: ["host": "every remote command on ryan@nas with this credential"])
        let c = ApprovalChoices(request: r)
        XCTAssertEqual(c.durations, [.once, .minutes(15), .minutes(60), .minutes(240)])
        XCTAssertEqual(c.covers(for: .minutes(15)).map(\.kind), [.exact, .host, .any])
        XCTAssertEqual(c.covers(for: .minutes(240)).map(\.kind), [.host])
        let host = c.covers(for: .minutes(240))[0]
        XCTAssertEqual(c.decision(.minutes(240), cover: host), .grant(kind: .host, minutes: 240))
        XCTAssertEqual(c.buttonTitle(.minutes(240), cover: host), "Approve every command on this host for 4 hours")
        XCTAssertTrue(host.confirm?.contains("whatever its risk rating") ?? false)
        XCTAssertEqual(ApprovalChoices.Duration.minutes(240).label, "4 hr")
        XCTAssertEqual(Decision(actionID: "grant:host:60"), .grant(kind: .host, minutes: 60))
    }

    /// Design v2: the card opens on "Allow for N min" (the broker's default grant), else Once.
    func testInitialSelection() {
        var r = request(["deny", "approve", "grant:exact:15", "grant:exact:30", "grant:ceiling:30", "grant:any:30"])
        XCTAssertEqual(ApprovalChoices(request: r).initialSelection.duration, .once)       // an older broker
        r.defaultGrant = .grant(kind: .ceiling, minutes: 30)
        var pick = ApprovalChoices(request: r).initialSelection
        XCTAssertEqual(pick.duration, .minutes(30))
        XCTAssertEqual(pick.coverID, "ceiling")
        r.defaultGrant = .grant(kind: .exact, minutes: 15)
        pick = ApprovalChoices(request: r).initialSelection
        XCTAssertEqual(pick.duration, .minutes(15))
        XCTAssertEqual(pick.coverID, "exact")
        r.defaultGrant = .grant(kind: .ceiling, minutes: 15)      // not offered: no default
        XCTAssertEqual(ApprovalChoices(request: r).initialSelection.duration, .once)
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
        s.brokerURL = URL(string: "https://secrets-api.example.test")
        s.deviceID = "dev12345"
        let again = SharedSettings(defaults: d)
        XCTAssertEqual(again.brokerURL?.absoluteString, "https://secrets-api.example.test")
        XCTAssertEqual(again.deviceID, "dev12345")
        XCTAssertNil(SharedSettings(bundle: Bundle(for: Self.self)))      // no ASBAppGroup key
    }
}
