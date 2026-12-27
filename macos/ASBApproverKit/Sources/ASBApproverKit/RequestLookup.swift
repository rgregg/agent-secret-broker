import Foundation

/// What the screen of one pending request shows: the request, or why it can't (yet).
///
/// A screen opened from a notification often opens before the app has the broker's list (a cold launch, a slow
/// network, Tailscale coming up), and a list the app already holds may be minutes old. A request missing from such a
/// list says nothing about it, so "expired or already handled" waits for a list fetched after the screen opened.
public enum RequestScreen: Equatable, Sendable {
    /// No list fetched since the screen opened has arrived yet. `slow`: the fetch has been running a while.
    case loading(slow: Bool)
    case loaded(PendingRequest)
    /// A list fetched after the screen opened does not have it: decided elsewhere, or expired.
    case gone
    /// That fetch failed (unreachable, timed out, an HTTP error): the message says why; the screen offers a retry.
    case failed(String)
}

/// The fetch a request screen waits on: the broker's list, asked for after the screen opened.
public enum ListFetch: Equatable, Sendable {
    /// Asked for, no answer yet. `slow`: longer than `ListFetch.slowAfter`.
    case running(slow: Bool)
    /// Answered with the list at this version (`PendingPage.version`).
    case done(version: Int)
    case failed(String)

    /// A screen opened from the list itself: that list is the one to go by, so a row that leaves it is gone.
    public static let fromList = ListFetch.done(version: .min)

    /// After this long a fetch counts as slow, and the screen says so (seconds).
    public static let slowAfter: TimeInterval = 4

    /// The screen of request `id`, given the list the app shows (`requests`, at `shownVersion`; nil before the
    /// first page). A request in that list is shown even while a fetch runs or after one failed (deciding it checks
    /// with the broker anyway). It is gone only once the list shown is at least as new as the fetch's answer: the
    /// fetch's page can come back before the app has applied it.
    public func screen(for id: String, requests: [PendingRequest], shownVersion: Int?) -> RequestScreen {
        if let request = requests.first(where: { $0.id == id }) {
            return .loaded(request)
        }
        switch self {
        case .running(let slow):
            return .loading(slow: slow)
        case .done(let version):
            guard let shown = shownVersion, shown >= version else { return .loading(slow: false) }
            return .gone
        case .failed(let message):
            return .failed(message)
        }
    }

    public var isRunning: Bool {
        if case .running = self { return true }
        return false
    }
}

/// What a list of pending requests shows when it has no rows: nothing waiting, or that it does not know yet.
public enum ListPlaceholder: Equatable, Sendable {
    /// Rows to show: no placeholder.
    case none
    /// No page yet since sign-in or launch.
    case loading
    /// No page yet, and the broker can't be reached.
    case unreachable
    /// A page came and it is empty.
    case empty

    /// `loaded`: a page has arrived since sign-in or launch. `reachable`: the feed's last attempt got through.
    public static func of(rowCount: Int, loaded: Bool, reachable: Bool) -> ListPlaceholder {
        if rowCount > 0 { return .none }
        if loaded { return .empty }
        return reachable ? .loading : .unreachable
    }
}

/// When a clicked banner focuses its row in the Mac popover. The click can arrive before the app has launched (it
/// relaunched the app) or before the list's first page: the row is focused once that page comes, and only a page
/// without it means the request is gone.
public enum BannerFocus: Equatable, Sendable {
    /// Focus the row now, or drop the banner when the list does not have it.
    case now
    /// Wait for the first page.
    case afterFirstPage

    /// `launched`: the model has launched. `hasFeed`: a session is installed (launched without one: signed out, no
    /// page will come). `receivedFirstPage`: the current feed has delivered a page.
    public static func when(launched: Bool, hasFeed: Bool, receivedFirstPage: Bool) -> BannerFocus {
        if launched && !hasFeed { return .now }
        return receivedFirstPage ? .now : .afterFirstPage
    }
}
