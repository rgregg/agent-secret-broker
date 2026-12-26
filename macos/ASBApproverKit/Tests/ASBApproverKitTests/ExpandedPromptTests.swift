import XCTest
@testable import ASBApproverKit

/// The expanded notification's buttons, states and decisions (`ExpandedPrompt`).
final class ExpandedPromptTests: XCTestCase {
    private func http(_ actions: [String], defaultGrant: String? = nil, review: Review? = nil,
                      entry: URL? = nil, hold: String? = nil) -> PendingRequest {
        PendingRequest(id: "r1", mode: "http", created: 0, expires: 300, credentials: ["github-pat"],
                       client: .init(name: "laptop", id: "c1"),
                       target: "POST https://api.github.com/repos/o/r/issues", notified: true,
                       bannerActions: [.deny, .approve], actions: actions.compactMap(Decision.init(actionID:)),
                       review: review, hold: hold, entryUrl: entry,
                       grantLabels: ["ceiling": "web requests with github-pat rated medium or lower"],
                       defaultGrant: defaultGrant.flatMap(Decision.init(actionID:)))
    }

    private func exec(review: Review = Review(text: "Run on nas.lan as ryan:\nuptime", digest: "d1"),
                      grants: [Int] = [15, 60, 240]) -> PendingRequest {
        PendingRequest(id: "x1", mode: "exec", created: 0, expires: 300, credentials: ["agent-ssh"],
                       client: .init(name: "codex", id: "c2"), target: "run on nas.lan as ryan: uptime",
                       notified: true, bannerActions: [.deny],
                       actions: [.deny, .approve] + grants.map { .grant(kind: .host, minutes: $0) },
                       review: review, grantLabels: ["host": "every remote command on nas.lan as ryan"])
    }

    func testHTTPButtons() {
        let r = http(["deny", "approve", "grant:ceiling:15", "grant:ceiling:60", "grant:any:15", "always"],
                     defaultGrant: "grant:ceiling:15")
        let a = ExpandedPrompt.actions(for: r)
        XCTAssertEqual(a.map(\.title), ["Approve once", "Deny", "Allow 15 min", "Always approve"])
        XCTAssertEqual(a.map(\.id), ["asb.x.approve", "asb.x.deny", "asb.x.grant:ceiling:15", "asb.x.always"])
        // Everything but Deny needs the device unlocked; nothing opens the app.
        XCTAssertEqual(a.map(\.needsUnlock), [true, false, true, true])
        XCTAssertEqual(a.map(\.destructive), [false, true, false, false])
        XCTAssertFalse(a.contains(where: \.foreground))
        // Never "anything with this credential" from a notification.
        XCTAssertFalse(a.contains { $0.decision == .grant(kind: .any, minutes: 15) })
    }

    func testAlwaysOnlyWhereOffered() {
        let a = ExpandedPrompt.actions(for: http(["deny", "approve"]))
        XCTAssertEqual(a.map(\.title), ["Approve once", "Deny"])
        XCTAssertTrue(ExpandedPrompt.explanations(for: http(["deny", "approve"])).isEmpty)
    }

    func testRemoteCommandOffersHostDurations() {
        let r = exec()
        let a = ExpandedPrompt.actions(for: r)
        XCTAssertEqual(a.map(\.title), ["Approve once", "Deny", "Allow this host 15 min", "Allow this host 1 hr",
                                        "Allow this host 4 hr"])
        XCTAssertEqual(a[2].decision, .grant(kind: .host, minutes: 15))
        XCTAssertTrue(a.filter { $0.decision != .deny }.allSatisfy(\.needsUnlock))
        let lines = ExpandedPrompt.explanations(for: r)
        XCTAssertEqual(lines.count, 1)
        XCTAssertTrue(lines[0].contains("every remote command on nas.lan as ryan"))
    }

    func testReviewWithAQuestionIsDecidedInTheApp() {
        // A root command's "Run this as root?" is never answered by one tap on a notification.
        let r = exec(review: Review(text: "sudo reboot", approveLabel: "Run as root", confirm: "Run as root?",
                                    digest: "d2"), grants: [])
        XCTAssertFalse(ExpandedPrompt.approvable(r))
        let a = ExpandedPrompt.actions(for: r)
        XCTAssertEqual(a.map(\.id), ["asb.review", "asb.x.deny"])
        XCTAssertEqual(a.first?.kind, .open)
        XCTAssertTrue(a.first?.foreground ?? false)
        XCTAssertFalse(a.first?.needsUnlock ?? true)
    }

    func testReviewTooLongIsDecidedInTheApp() {
        let long = String(repeating: "x", count: ExpandedPrompt.reviewMaxCharacters + 1)
        XCTAssertFalse(ExpandedPrompt.approvable(exec(review: Review(text: long, digest: "d"))))
        let many = Array(repeating: "ls", count: ExpandedPrompt.reviewMaxLines + 1).joined(separator: "\n")
        XCTAssertFalse(ExpandedPrompt.approvable(exec(review: Review(text: many, digest: "d"))))
        XCTAssertTrue(ExpandedPrompt.approvable(exec()))
        // A command line the broker may cut (env: 200 characters of the argv) is always read in the app.
        func env(_ target: String) -> PendingRequest {
            PendingRequest(id: "e1", mode: "env", created: 0, expires: 60, credentials: ["openai"],
                           client: .init(name: "laptop", id: "c1"), target: target, actions: [.deny, .approve])
        }
        XCTAssertFalse(ExpandedPrompt.approvable(env("run: python3 job.py")))
        XCTAssertFalse(ExpandedPrompt.approvable(env("run: " + String(repeating: "a", count: 200))))
        XCTAssertEqual(ExpandedPrompt.actions(for: env("run: " + String(repeating: "a", count: 200))).map(\.title),
                       ["Review in app…", "Deny"])
    }

    func testValueEntryAndHold() {
        let entry = http(["deny"], entry: URL(string: "https://broker.example/enter"))
        XCTAssertEqual(ExpandedPrompt.actions(for: entry).map(\.title), ["Open to enter value", "Deny"])
        let held = http(["deny"], hold: "Too long for the app.")
        XCTAssertEqual(ExpandedPrompt.actions(for: held).map(\.title), ["Review in app…", "Deny"])
        // Deny only: no Open (nothing to approve).
        XCTAssertEqual(ExpandedPrompt.actions(for: http(["deny"])).map(\.title), ["Deny"])
    }

    func testStateFromPage() {
        let r = http(["deny", "approve"])
        let page = PendingPage(version: 3, requests: [r], settled: [SettledRequest(id: "gone", status: "denied")])
        XCTAssertEqual(ExpandedPrompt.state(requestID: "r1", page: page), .ready(r, ExpandedPrompt.actions(for: r)))
        XCTAssertEqual(ExpandedPrompt.state(requestID: "gone", page: page), .settled(status: "denied"))
        XCTAssertEqual(ExpandedPrompt.state(requestID: "other", page: page), .settled(status: nil))
        XCTAssertTrue(ExpandedState.settled(status: nil).disablesButtons)
        XCTAssertFalse(ExpandedState.loading.disablesButtons)
        XCTAssertEqual(ExpandedPrompt.settledText("expired"), "Expired.")
        XCTAssertEqual(ExpandedPrompt.settledText("approved"), "Already approved.")
    }

    func testFailuresAreNeverSettled() {
        let r = http(["deny", "approve"])
        XCTAssertEqual(ExpandedPrompt.state(error: URLError(.notConnectedToInternet), shown: r),
                       .failed(r, "Can't reach the broker. Away from home, connect Tailscale."))
        XCTAssertEqual(ExpandedPrompt.state(error: OIDCError.signInRequired, shown: nil), .signedOut)
        if case .failed = ExpandedPrompt.state(error: APIError.http(status: 500), shown: nil) {} else {
            XCTFail("a 500 is a failure, not settled")
        }
    }

    func testResolve() {
        let r = http(["deny", "approve", "grant:ceiling:15"], defaultGrant: "grant:ceiling:15")
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: r, fresh: r), .send(.approve, nil))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.deny", shown: r, fresh: r), .send(.deny, nil))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:ceiling:15", shown: r, fresh: r),
                       .send(.grant(kind: .ceiling, minutes: 15), nil))
        // Gone since: nothing is sent.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: r, fresh: nil), .settled)
        // No longer offered by the broker: shown again, not sent.
        let narrower = http(["deny"])
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: r, fresh: narrower), .changed(narrower))
        // Never offered here (option 4), even if the broker offers it.
        let any = http(["deny", "approve", "grant:any:15"])
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:any:15", shown: any, fresh: any), .changed(any))
        // The banner's own buttons and unknown ids are the app's.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "approve", shown: r, fresh: r), .forward)
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.review", shown: r, fresh: r), .forward)
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.nonsense", shown: r, fresh: r), .forward)
    }

    func testResolveSendsTheReviewThatWasShown() {
        let shown = exec()
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: shown),
                       .send(.approve, Reviewed(digest: "d1", confirmed: false)))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:host:60", shown: shown, fresh: shown),
                       .send(.grant(kind: .host, minutes: 60), Reviewed(digest: "d1", confirmed: false)))
        // Another review now: shown again, never approved unseen.
        let changed = exec(review: Review(text: "Run on nas.lan as ryan:\nrm -rf /tmp/x", digest: "d9"))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: changed),
                       .changed(changed))
        // Deny needs no review.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.deny", shown: shown, fresh: changed), .send(.deny, nil))
    }

    func testOutcome() {
        let approve = ExpandedAction(kind: .decide(.approve), title: "Approve once")
        let deny = ExpandedAction(kind: .decide(.deny), title: "Deny")
        XCTAssertEqual(ExpandedPrompt.outcome(.ok, approve).text, "Approved (Approve once).")
        XCTAssertEqual(ExpandedPrompt.outcome(.ok, deny).text, "Denied.")
        XCTAssertTrue(ExpandedPrompt.outcome(.alreadyDecided, approve).sent)
        XCTAssertFalse(ExpandedPrompt.outcome(.refused, approve).sent)
        XCTAssertFalse(ExpandedPrompt.outcome(.changed, approve).sent)
    }

    func testKindAndHost() {
        XCTAssertEqual(ExpandedPrompt.kindLabel("exec"), "Remote command (SSH)")
        XCTAssertEqual(ExpandedPrompt.kindLabel("sudo"), "Root command (sudo)")
        XCTAssertEqual(ExpandedPrompt.kindLabel("http"), "HTTP request")
        XCTAssertEqual(ExpandedPrompt.kindLabel("brand-new"), "brand-new")
        XCTAssertEqual(ExpandedPrompt.host(http(["deny"])), "api.github.com")
        XCTAssertNil(ExpandedPrompt.host(exec()))
    }
}

/// The session the iOS app shares with its extensions (`MigratingTokenStore`, the refresh lock).
final class SharedSessionTests: XCTestCase {
    final class Writable: WritableTokenStore, @unchecked Sendable {
        let inner = MemoryTokenStore()
        var accepts = true
        func load() -> Tokens? { inner.load() }
        func save(_ tokens: Tokens) { _ = write(tokens) }
        func write(_ tokens: Tokens) -> Bool {
            guard accepts else { return false }
            inner.save(tokens)
            return true
        }
        func clear() { inner.clear() }
    }

    func testTheAppsSessionMovesToTheSharedStore() {
        let shared = Writable()
        let legacy = MemoryTokenStore(Tokens(accessToken: "a", refreshToken: "r"))
        let store = MigratingTokenStore(shared: shared, legacy: legacy)
        XCTAssertEqual(store.load()?.refreshToken, "r")
        XCTAssertEqual(shared.load()?.refreshToken, "r")
        XCTAssertNil(legacy.load())
        store.clear()
        XCTAssertNil(store.load())
    }

    func testWithoutTheGroupTheAppKeepsItsOwn() {
        let shared = Writable()
        shared.accepts = false
        let legacy = MemoryTokenStore(Tokens(accessToken: "a", refreshToken: "r"))
        let store = MigratingTokenStore(shared: shared, legacy: legacy)
        XCTAssertEqual(store.load()?.refreshToken, "r")
        XCTAssertEqual(legacy.load()?.refreshToken, "r")
        store.save(Tokens(accessToken: "b", refreshToken: "r2"))
        XCTAssertEqual(legacy.load()?.refreshToken, "r2")
        XCTAssertNil(shared.load())
    }

    func testSharedRefreshUsesTheOtherProcesssTokens() async throws {
        let mine = Tokens(accessToken: "a1", refreshToken: "r1")
        let theirs = Tokens(accessToken: "a2", refreshToken: "r2", expiresAt: Date().addingTimeInterval(600))
        let store = MemoryTokenStore(theirs)
        let used = Locked<[String]>([])
        // Their access token is still good: no token request at all.
        let t = try await TokenState.sharedRefresh(store: store, known: mine, refreshToken: "r1",
                                                   usable: { _ in true }, perform: { rt in
                                                       used.mutate { $0.append(rt) }
                                                       return Tokens(accessToken: "x", refreshToken: "y")
                                                   })
        XCTAssertEqual(t, theirs)
        XCTAssertEqual(used.value, [])
        // Expiring: refreshed with their (rotated) refresh token, never the spent one, and stored at once.
        let t2 = try await TokenState.sharedRefresh(store: store, known: mine, refreshToken: "r1",
                                                    usable: { _ in false }, perform: { rt in
                                                        used.mutate { $0.append(rt) }
                                                        return Tokens(accessToken: "a3", refreshToken: "r3")
                                                    })
        XCTAssertEqual(used.value, ["r2"])
        XCTAssertEqual(t2.refreshToken, "r3")
        XCTAssertEqual(store.load()?.refreshToken, "r3")
    }

    func testSharedRefreshAfterSignOutElsewhere() async {
        let store = MemoryTokenStore()
        do {
            _ = try await TokenState.sharedRefresh(store: store, known: Tokens(accessToken: "a", refreshToken: "r"),
                                                   refreshToken: "r", usable: { _ in false },
                                                   perform: { _ in Tokens(accessToken: "x", refreshToken: "y") })
            XCTFail("signed out elsewhere: no refresh")
        } catch {
            XCTAssertEqual(error as? OIDCError, .signInRequired)
        }
        XCTAssertNil(store.load())      // and nothing brought back
    }

    func testSharedRefreshThatEndsAfterASignOutElsewhereIsDropped() async {
        let t = Tokens(accessToken: "a", refreshToken: "r")
        let store = MemoryTokenStore(t)
        do {
            _ = try await TokenState.sharedRefresh(store: store, known: t, refreshToken: "r", usable: { _ in false },
                                                   perform: { _ in
                                                       store.clear()       // the app signs out meanwhile
                                                       return Tokens(accessToken: "x", refreshToken: "y")
                                                   })
            XCTFail("the session ended: the refresh's result is dropped")
        } catch {
            XCTAssertEqual(error as? OIDCError, .signInRequired)
        }
        XCTAssertNil(store.load())
    }

    #if canImport(Darwin)
    func testFileLockSerializes() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("asb-lock-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: url) }
        let a = FileRefreshLock(url: url)
        let b = FileRefreshLock(url: url, timeout: 0.2)
        let order = Locked<[String]>([])
        try await a.withLock {
            order.mutate { $0.append("a") }
            // Another holder (another open file description, as another process would have) cannot get it.
            do {
                try await b.withLock { order.mutate { $0.append("b") } }
                XCTFail("b got the lock while a held it")
            } catch {
                XCTAssertEqual((error as? URLError)?.code, .timedOut)
            }
        }
        try await b.withLock { order.mutate { $0.append("b") } }
        XCTAssertEqual(order.value, ["a", "b"])
    }
    #endif
}

/// A value behind a lock, for closures the tests share.
final class Locked<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var v: T
    init(_ v: T) { self.v = v }
    var value: T {
        lock.lock()
        defer { lock.unlock() }
        return v
    }
    func mutate(_ f: (inout T) -> Void) {
        lock.lock()
        defer { lock.unlock() }
        f(&v)
    }
}
