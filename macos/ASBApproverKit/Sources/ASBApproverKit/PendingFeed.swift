import Foundation

public enum FeedEvent: Equatable, Sendable {
    /// The pending list changed (new version or different rows). Also means "reachable again".
    case page(PendingPage)
    /// Requests whose `notified` turned true since the last page (or that arrived already
    /// notified): post one banner each. Each id is reported once.
    case newlyNotified([PendingRequest])
    /// The broker could not be reached (reported once per outage); the feed keeps retrying.
    case unreachable
    /// The session cannot be refreshed: show "Sign in again". The feed has stopped; call
    /// `start()` after signing in.
    case signInRequired
}

/// The long-poll loop over `GET /v1/approver/pending`. One consumer of `updates` only.
public actor PendingFeed {
    public typealias Sleeper = @Sendable (TimeInterval) async throws -> Void

    public static let defaultSleep: Sleeper = { seconds in
        try await Task.sleep(nanoseconds: UInt64(max(0, seconds) * 1_000_000_000))
    }

    /// The feed's events. Finished when the feed is deinitialized.
    public nonisolated let updates: AsyncStream<FeedEvent>
    private let continuation: AsyncStream<FeedEvent>.Continuation
    private let api: APIClient
    private let waitSeconds: Int
    private let sleeper: Sleeper

    private var loop: Task<Void, Never>?
    private var generation = 0
    private var lastPage: PendingPage?
    private var notifiedIDs: Set<String> = []
    private var reachable = true
    /// Counts the pages accepted (`lastPage` set by `accept`). A fetch notes it when it starts, to tell whether
    /// another fetch accepted a page while it was in flight (`isStale`).
    private var accepted = 0

    /// `wait` is the long-poll seconds (the broker caps it at 25); `sleep` is injectable for tests.
    public init(api: APIClient, wait: Int = 25, sleep: @escaping Sleeper = PendingFeed.defaultSleep) {
        self.api = api
        self.waitSeconds = wait
        self.sleeper = sleep
        let (stream, continuation) = AsyncStream.makeStream(of: FeedEvent.self)
        self.updates = stream
        self.continuation = continuation
    }

    deinit {
        loop?.cancel()
        continuation.finish()
    }

    /// Delay before retry number `attempt` (0-based): 1, 2, 4, 8, 16, then 30 s.
    public static func backoff(attempt: Int) -> TimeInterval {
        let exp = min(max(attempt, 0), 5)
        return min(30, TimeInterval(1 << exp))
    }

    /// Starts polling (no-op while running).
    public func start() {
        guard loop == nil else { return }
        generation += 1
        let gen = generation
        loop = Task { [weak self] in
            await self?.run(gen)
        }
    }

    /// Stops polling and returns once the loop has ended, so no request of it starts after this
    /// (its session may be invalidated next). `updates` stays open; `start()` resumes.
    public func stop() async {
        generation += 1
        let previous = loop
        loop = nil
        previous?.cancel()
        await previous?.value
    }

    public var isRunning: Bool { loop != nil }

    /// The last page (with local removals applied).
    public var currentPage: PendingPage? { lastPage }

    /// Decides through the API. When the request is settled either way (200, 410 decided
    /// elsewhere, 404 gone) the row is dropped at once and a `.page` without it is emitted, so the
    /// app removes the row and its banner without an error. On 409 (the review changed) the list is
    /// fetched again at once, so the new review (or its hold) shows without waiting for the long poll.
    @discardableResult
    public func decide(id: String, _ decision: Decision, device: String,
                       reviewed: Reviewed? = nil, choices: PickedChoices? = nil) async throws -> DecideResult {
        let result = try await api.decide(id: id, decision, device: device, reviewed: reviewed, choices: choices)
        switch result {
        case .ok, .alreadyDecided, .notFound:
            remove(id: id)
        case .refused:
            break
        case .changed:
            await refreshNow()      // the review changed: show the new one now, not after the long poll
        }
        return result
    }

    /// Turns YOLO mode off through the API, then fetches the list at once so the indicator goes.
    @discardableResult
    public func yoloOff() async throws -> Bool {
        let wasOn = try await api.yoloOff()
        await refreshNow()
        return wasOn
    }

    /// Revokes an active timed approval through the API, then fetches the list at once so it goes.
    @discardableResult
    public func revokeGrant(id: String) async throws -> Bool {
        let ended = try await api.revokeGrant(id: id)
        await refreshNow()
        return ended
    }

    /// Fetches the pending list at once (no wait) and emits it if it changed. Errors are left to the loop; a
    /// page older than the one shown (the long poll answered while this one was in flight) is dropped.
    public func refreshNow() async {
        _ = try? await fetchNow()
    }

    /// `refreshNow`, for a caller that waits on the answer: the page now current (the one fetched, or a newer one
    /// the long poll brought meanwhile), or the fetch's error. A request screen opened from a notification shows
    /// "expired or already handled" only after this answers.
    @discardableResult
    public func fetchNow() async throws -> PendingPage {
        let started = accepted
        let page = try await api.pending(since: nil, wait: 0)
        if let last = lastPage, isStale(page, startedAt: started) {
            return last
        }
        // After an outage the app hears it is reachable again at once, and the loop reports the next outage.
        let recovering = !reachable
        reachable = true
        accept(page, force: recovering)
        return lastPage ?? page
    }

    /// A page is stale when it is older than the one shown and that one was accepted while its fetch was in flight
    /// (a long poll and `fetchNow` overlapping). A lower version with nothing accepted meanwhile is a broker
    /// restart (it starts counting again at 0), and is taken.
    private func isStale(_ page: PendingPage, startedAt: Int) -> Bool {
        guard let last = lastPage else { return false }
        return page.version < last.version && accepted != startedAt
    }

    /// Drops a row locally and emits the page without it (no-op if it is not shown).
    public func remove(id: String) {
        guard var page = lastPage, page.requests.contains(where: { $0.id == id }) else { return }
        page.requests.removeAll { $0.id == id }
        lastPage = page
        notifiedIDs.remove(id)
        continuation.yield(.page(page))
    }

    // MARK: - Loop

    private func run(_ gen: Int) async {
        defer {
            if generation == gen {
                loop = nil
            }
        }
        var attempt = 0
        while !Task.isCancelled {
            do {
                // After an error, ask for an immediate answer so recovery shows at once.
                let recovering = !reachable
                let started = accepted
                let page = try await api.pending(since: lastPage?.version, wait: recovering ? 0 : waitSeconds)
                if Task.isCancelled || generation != gen { return }
                attempt = 0
                let wasReachable = reachable        // `fetchNow` may have reported the recovery meanwhile
                reachable = true
                if isStale(page, startedAt: started) {
                    continue        // `fetchNow` showed a newer page while this poll waited: poll again from it
                }
                accept(page, force: !wasReachable)  // "reachable again" even if nothing changed
                if let pause = page.retryAfter, pause > 0 {
                    try await sleeper(pause)          // waiter cap: the broker asked for a pause
                }
            } catch {
                if Task.isCancelled || generation != gen || error is CancellationError { return }
                if (error as? OIDCError) == .signInRequired {
                    continuation.yield(.signInRequired)
                    return
                }
                if reachable {
                    reachable = false
                    continuation.yield(.unreachable)
                }
                var delay = Self.backoff(attempt: attempt)
                attempt += 1
                if let asked = (error as? APIError)?.retryAfter {
                    delay = max(delay, asked)       // 429: 60 s, 503: 30 s
                }
                do {
                    try await sleeper(delay)
                } catch {
                    return
                }
            }
        }
    }

    /// Emits the page when it changed, or always with `force` (the first success after an outage).
    private func accept(_ incoming: PendingPage, force: Bool = false) {
        var page = incoming
        page.retryAfter = nil
        if !force, let last = lastPage, last.version == page.version, last.requests == page.requests {
            return
        }
        lastPage = page
        accepted += 1
        continuation.yield(.page(page))
        let newly = page.requests.filter { $0.notified && !notifiedIDs.contains($0.id) }
        notifiedIDs = Set(page.requests.filter { $0.notified }.map { $0.id })
        if !newly.isEmpty {
            continuation.yield(.newlyNotified(newly))
        }
    }
}
