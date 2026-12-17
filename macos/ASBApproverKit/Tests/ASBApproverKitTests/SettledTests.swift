import XCTest
@testable import ASBApproverKit

final class SettledTests: XCTestCase {
    private func req(_ id: String, notified: Bool = true, expires: Double = 0) -> PendingRequest {
        PendingRequest(id: id, mode: "http", created: 0, expires: expires, credentials: ["svc"],
                       client: .init(name: "bot", id: nil), notified: notified)
    }

    func testOutcomeFromStatus() {
        XCTAssertEqual(SettledOutcome.from(status: "expired", expires: 9e9, now: 0), .expired)
        XCTAssertEqual(SettledOutcome.from(status: "approved", expires: 0, now: 9), .approvedElsewhere)
        XCTAssertEqual(SettledOutcome.from(status: "denied", expires: 0, now: 9), .deniedElsewhere)
        XCTAssertEqual(SettledOutcome.from(status: "failed", expires: 0, now: 9), .closed)
        XCTAssertEqual(SettledOutcome.from(status: nil, expires: 10, now: 9), .expired)
        XCTAssertEqual(SettledOutcome.from(status: nil, expires: 100, now: 9), .closed)
        XCTAssertTrue(SettledOutcome.expired.missed)
        XCTAssertFalse(SettledOutcome.approvedElsewhere.missed)
    }

    func testRowsThatLeftSayHowTheyEnded() {
        let previous = [req("a"), req("b"), req("c", notified: false), req("d"), req("e")]
        let page = PendingPage(version: 2, requests: [req("e")],
                               settled: [.init(id: "a", status: "expired"), .init(id: "b", status: "approved")])
        let got = SettledBanner.settled(previous: previous, page: page, deciding: ["d"], now: 50)
        // c had no banner; d is being decided here (its banner is just removed); e is still pending
        XCTAssertEqual(got.map(\.id), ["a", "b"])
        XCTAssertEqual(got[0].title, "Expired: svc")
        XCTAssertEqual(got[0].body, "svc from bot")
        XCTAssertEqual(got[1].title, "Approved elsewhere: svc")
        XCTAssertEqual(got[1].at, 50)
    }

    func testMissedListKeepsExpiredNewestFirstBounded() {
        var list = MissedList()
        list.add([SettledBanner(request: req("x"), outcome: .approvedElsewhere, at: 1)])
        XCTAssertEqual(list.items, [])
        for i in 0..<(MissedList.limit + 3) {
            list.add([SettledBanner(request: req("r\(i)"), outcome: .expired, at: Double(i))])
        }
        XCTAssertEqual(list.items.count, MissedList.limit)
        XCTAssertEqual(list.items.first?.id, "r\(MissedList.limit + 2)")
        list.add([SettledBanner(request: req("r5"), outcome: .expired, at: 99)])
        XCTAssertEqual(list.items.first?.id, "r5")
        XCTAssertEqual(list.items.filter { $0.id == "r5" }.count, 1)
        list.clear()
        XCTAssertEqual(list.items, [])
    }

    func testSettledDecodesAndIsOptional() throws {
        let d = JSONDecoder.approverAPI()
        let old = try d.decode(PendingPage.self, from: Data(#"{"version": 1, "requests": []}"#.utf8))
        XCTAssertEqual(old.settled, [])
        let new = try d.decode(PendingPage.self, from: Data(
            #"{"version": 1, "requests": [], "settled": [{"id": "a", "status": "expired"}]}"#.utf8))
        XCTAssertEqual(new.settled, [SettledRequest(id: "a", status: "expired")])
    }
}
