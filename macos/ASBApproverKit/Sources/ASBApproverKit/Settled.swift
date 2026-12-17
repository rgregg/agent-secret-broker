import Foundation

/// How a request this app posted a banner for ended, when it was not decided here. Mirrors
/// `asb-approver-core`'s `session::Outcome`.
public enum SettledOutcome: Equatable, Sendable {
    case expired
    case approvedElsewhere
    case deniedElsewhere
    /// Failed, released, or not known (an older broker that does not report `settled`).
    case closed

    /// From the broker's `settled` status, or (without one) from the request's expiry time.
    public static func from(status: String?, expires: Double, now: Double) -> SettledOutcome {
        switch status {
        case "expired": return .expired
        case "approved": return .approvedElsewhere
        case "denied": return .deniedElsewhere
        case .some: return .closed
        case .none: return expires <= now + 2 ? .expired : .closed
        }
    }

    public var label: String {
        switch self {
        case .expired: return "Expired"
        case .approvedElsewhere: return "Approved elsewhere"
        case .deniedElsewhere: return "Denied elsewhere"
        case .closed: return "No longer pending"
        }
    }

    /// Nobody answered it: it goes on the missed list.
    public var missed: Bool { self == .expired }
}

/// A banner whose request settled without a decision from this app: the banner is replaced by this one (no
/// buttons, not time-sensitive), and an expired one is kept on the missed list.
public struct SettledBanner: Equatable, Sendable, Identifiable {
    /// Seconds a "decided elsewhere" banner stays before it is removed. An expired one stays until dismissed.
    public static let decidedElsewhereSeconds = 10

    public var id: String
    public var outcome: SettledOutcome
    /// "Expired: <credentials>".
    public var title: String
    /// "<credentials> from <client>".
    public var body: String
    /// Unix seconds, when the app noticed.
    public var at: Double

    public init(request r: PendingRequest, outcome: SettledOutcome, at: Double) {
        let names = r.credentials.isEmpty ? r.mode : r.credentials.joined(separator: ", ")
        let client = r.client.name ?? r.client.id ?? "an unknown client"
        id = r.id
        self.outcome = outcome
        title = "\(outcome.label): \(names)"
        body = "\(names) from \(client)"
        self.at = at
    }

    /// The banners to replace when `page` arrives: rows of `previous` that had a banner (`notified`), left the
    /// list, and are not being decided by this app (`deciding`: those are just removed).
    public static func settled(previous: [PendingRequest], page: PendingPage, deciding: Set<String>,
                               now: Double) -> [SettledBanner] {
        let ids = Set(page.requests.map(\.id))
        return previous.compactMap { r in
            guard r.notified, !ids.contains(r.id), !deciding.contains(r.id) else { return nil }
            let status = page.settled.first { $0.id == r.id }?.status
            return SettledBanner(request: r, outcome: .from(status: status, expires: r.expires, now: now), at: now)
        }
    }
}

/// Requests that expired with a banner up and nobody answering, newest first, at most `limit`.
public struct MissedList: Equatable, Sendable {
    public static let limit = 20
    public private(set) var items: [SettledBanner] = []

    public init() {}

    /// Adds the ones that were missed (expired); others are ignored.
    public mutating func add(_ banners: [SettledBanner]) {
        for b in banners where b.outcome.missed {
            items.removeAll { $0.id == b.id }
            items.insert(b, at: 0)
        }
        if items.count > Self.limit {
            items.removeLast(items.count - Self.limit)
        }
    }

    public mutating func clear() {
        items = []
    }
}
