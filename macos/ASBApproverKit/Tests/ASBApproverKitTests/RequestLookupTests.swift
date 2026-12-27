import XCTest
@testable import ASBApproverKit

/// The request screen opened from a notification on a slow network: "loading" until a list fetched after it opened
/// has arrived (and been applied), "gone" only then, "failed" (with a retry) when that fetch failed.
final class RequestLookupTests: XCTestCase {
    private func req(_ id: String) -> PendingRequest {
        PendingRequest(id: id, mode: "http", created: 0, expires: 60, credentials: ["svc"],
                       client: .init(name: "bot", id: nil), notified: true)
    }

    func testLoadingUntilAFetchedListArrives() {
        // A cold launch from the notification: no list at all yet, the fetch running.
        XCTAssertEqual(ListFetch.running(slow: false).screen(for: "a", requests: [], shownVersion: nil),
                       .loading(slow: false))
        // An old list (before the app went to the background) without the new request: still loading, not gone.
        XCTAssertEqual(ListFetch.running(slow: false).screen(for: "a", requests: [req("b")], shownVersion: 3),
                       .loading(slow: false))
        XCTAssertEqual(ListFetch.running(slow: true).screen(for: "a", requests: [], shownVersion: nil),
                       .loading(slow: true))
    }

    func testARequestInTheListShowsAtOnce() {
        let a = req("a")
        XCTAssertEqual(ListFetch.running(slow: false).screen(for: "a", requests: [a], shownVersion: 3), .loaded(a))
        XCTAssertEqual(ListFetch.failed("x").screen(for: "a", requests: [a], shownVersion: 3), .loaded(a))
        XCTAssertEqual(ListFetch.done(version: 9).screen(for: "a", requests: [req("b"), a], shownVersion: 9),
                       .loaded(a))
    }

    func testGoneOnlyOnceTheFetchedListIsShown() {
        // The fetch answered v9 without it, but the app still shows v8: not gone yet (no flash of "expired").
        XCTAssertEqual(ListFetch.done(version: 9).screen(for: "a", requests: [], shownVersion: 8),
                       .loading(slow: false))
        XCTAssertEqual(ListFetch.done(version: 9).screen(for: "a", requests: [], shownVersion: nil),
                       .loading(slow: false))
        XCTAssertEqual(ListFetch.done(version: 9).screen(for: "a", requests: [], shownVersion: 9), .gone)
        XCTAssertEqual(ListFetch.done(version: 9).screen(for: "a", requests: [req("b")], shownVersion: 10), .gone)
    }

    func testFailedOffersARetryInsteadOfGone() {
        XCTAssertEqual(ListFetch.failed("Can't reach the broker.").screen(for: "a", requests: [], shownVersion: 4),
                       .failed("Can't reach the broker."))
    }

    func testOpenedFromTheList() {
        // The list shown is the one to go by: a row that leaves it is gone at once.
        XCTAssertEqual(ListFetch.fromList.screen(for: "a", requests: [], shownVersion: 1), .gone)
        XCTAssertEqual(ListFetch.fromList.screen(for: "a", requests: [req("a")], shownVersion: 1), .loaded(req("a")))
        XCTAssertFalse(ListFetch.fromList.isRunning)
        XCTAssertTrue(ListFetch.running(slow: true).isRunning)
    }

    func testListPlaceholder() {
        XCTAssertEqual(ListPlaceholder.of(rowCount: 0, loaded: false, reachable: true), .loading)
        XCTAssertEqual(ListPlaceholder.of(rowCount: 0, loaded: false, reachable: false), .unreachable)
        XCTAssertEqual(ListPlaceholder.of(rowCount: 0, loaded: true, reachable: false), .empty)
        XCTAssertEqual(ListPlaceholder.of(rowCount: 0, loaded: true, reachable: true), .empty)
        XCTAssertEqual(ListPlaceholder.of(rowCount: 2, loaded: false, reachable: true), .none)
    }

    /// A Mac banner clicked before the list's first page (or before launch: it relaunched the app) waits for that
    /// page; once launched without a session, or after the first page, it is handled at once.
    func testBannerFocus() {
        XCTAssertEqual(BannerFocus.when(launched: false, hasFeed: false, receivedFirstPage: false), .afterFirstPage)
        XCTAssertEqual(BannerFocus.when(launched: true, hasFeed: true, receivedFirstPage: false), .afterFirstPage)
        XCTAssertEqual(BannerFocus.when(launched: true, hasFeed: true, receivedFirstPage: true), .now)
        XCTAssertEqual(BannerFocus.when(launched: true, hasFeed: false, receivedFirstPage: false), .now)
    }
}
