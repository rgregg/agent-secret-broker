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
        var r = request(["deny", "approve", "grant:risk:15", "grant:risk:60", "grant:any:15", "always:risk",
                         "always:any"],
                        labels: ["risk": "up to low", "any": "everything"], confirm: ["any": "Everything? Sure?"])
        r.alwaysLabels = ["risk": "always up to low", "any": "always everything"]
        r.alwaysConfirm = ["risk": "Always up to low?", "any": "Always everything?"]
        let c = ApprovalChoices(request: r)
        XCTAssertEqual(c.durations, [.once, .minutes(15), .minutes(60), .always])
        XCTAssertEqual(c.covers(for: .minutes(15)).map(\.kind), [.risk, .any])
        XCTAssertEqual(c.covers(for: .minutes(60)).map(\.kind), [.risk])
        XCTAssertEqual(c.covers(for: .once), [])
        XCTAssertEqual(c.covers(for: .always).map(\.kind), [.risk, .any])
        let any = c.covers(for: .minutes(15))[1]
        XCTAssertEqual(c.decision(.minutes(15), cover: any), .grant(kind: .any, minutes: 15))
        XCTAssertNil(c.decision(.minutes(60), cover: any))          // not offered for that long
        XCTAssertNil(c.decision(.minutes(15), cover: nil))
        XCTAssertEqual(c.decision(.once, cover: nil), .approve)
        let alwaysAny = c.covers(for: .always)[1]
        XCTAssertEqual(c.decision(.always, cover: alwaysAny), .always(kind: .any))
        XCTAssertNil(c.decision(.always, cover: nil))
        XCTAssertEqual(c.buttonTitle(.minutes(60), cover: nil), "Allow for 1 hour")
        XCTAssertEqual(c.buttonTitle(.minutes(15), cover: c.covers(for: .minutes(15))[0]), "Allow for 15 minutes")
        XCTAssertEqual(c.buttonTitle(.minutes(15), cover: any), "Approve everything for 15 minutes")
        XCTAssertEqual(c.buttonTitle(.always, cover: c.covers(for: .always)[0]), "Always allow…")
        XCTAssertEqual(c.buttonTitle(.always, cover: alwaysAny), "Always approve everything…")
        XCTAssertEqual(c.buttonTitle(.once, cover: nil), "Approve once")
        XCTAssertEqual(c.explanation(.minutes(15), cover: any),
                       "Approves this request, and for 15 minutes also everything, without asking.")
        XCTAssertEqual(c.explanation(.always, cover: alwaysAny),
                       "Approves this request, and from now on also always everything, without asking, until you "
                           + "revoke it.")
        // The questions are the broker's.
        XCTAssertEqual(c.question(.minutes(15), cover: any), "Everything? Sure?")
        XCTAssertEqual(c.question(.always, cover: alwaysAny), "Always everything?")
        XCTAssertEqual(c.question(.always, cover: c.covers(for: .always)[0]), "Always up to low?")
        XCTAssertNil(c.question(.once, cover: nil))
        XCTAssertNil(c.question(.minutes(15), cover: c.covers(for: .minutes(15))[0]))
    }

    /// A root command offers only `risk` (every root command from that machine), timed only, never as the card's
    /// default pick (the broker sends no default for it).
    func testRootGrant() {
        let r = request(["deny", "approve", "grant:risk:15", "grant:risk:30"],
                        labels: ["risk": "every root command from nas, whatever the command, until it expires"],
                        confirm: ["risk": "Approve every root command from nas?"])
        let c = ApprovalChoices(request: r)
        XCTAssertEqual(c.durations, [.once, .minutes(15), .minutes(30)])
        XCTAssertEqual(c.initialSelection.duration, .once)
        let root = c.covers(for: .minutes(30))[0]
        XCTAssertEqual(c.decision(.minutes(30), cover: root), .grant(kind: .risk, minutes: 30))
        XCTAssertEqual(c.question(.minutes(30), cover: root), "Approve every root command from nas?")
    }

    /// The card opens on "Allow for N min" (the broker's default grant), else Once.
    func testInitialSelection() {
        var r = request(["deny", "approve", "grant:risk:15", "grant:risk:30", "grant:any:30"])
        XCTAssertEqual(ApprovalChoices(request: r).initialSelection.duration, .once)       // no default grant (unrated, a root command)
        r.defaultGrant = .grant(kind: .risk, minutes: 30)
        let pick = ApprovalChoices(request: r).initialSelection
        XCTAssertEqual(pick.duration, .minutes(30))
        XCTAssertEqual(pick.coverID, "risk")
        r.defaultGrant = .grant(kind: .risk, minutes: 60)      // not offered: no default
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
