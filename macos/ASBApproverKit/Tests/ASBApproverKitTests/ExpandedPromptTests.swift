import XCTest
@testable import ASBApproverKit

/// The quick prompt's buttons, states and decisions (`ExpandedPrompt`): the broker's `quick`, no owner check.
final class ExpandedPromptTests: XCTestCase {
    private static let grant30 = Quick(primary: .init(action: "grant:risk:30", label: "Allow for 30 min"))
    private static let approveOnce = Quick(primary: .init(action: "approve", label: "Approve"))

    private func http(_ actions: [String], quick: Quick? = ExpandedPromptTests.approveOnce, review: Review? = nil,
                      entry: URL? = nil, hold: String? = nil) -> PendingRequest {
        PendingRequest(id: "r1", mode: "http", created: 0, expires: 300, credentials: ["github-pat"],
                       client: .init(name: "laptop", id: "c1"),
                       target: "POST https://api.example.com/repos/o/r/issues", notified: true,
                       bannerActions: [.deny, .approve], actions: actions.compactMap(Decision.init(actionID:)),
                       review: review, hold: hold, entryUrl: entry,
                       grantLabels: ["risk": "web requests with github-pat rated medium or lower"],
                       targetComplete: true, quick: quick)
    }

    /// A root command: its review asks a question, which the quick prompt's tap answers.
    private func sudo(digest: String = "d1") -> PendingRequest {
        let review = Review(text: "Run as root on laptop:\n\nreboot", confirm: "Run this as root?", digest: digest)
        return PendingRequest(id: "x1", mode: "sudo", created: 0, expires: 300, credentials: [],
                              client: .init(name: "codex", id: "c2"), target: "run as root: reboot",
                              notified: true, bannerActions: [.deny],
                              actions: [.deny, .approve, .grant(kind: .risk, minutes: 15)], review: review,
                              quick: Quick(primary: .init(action: "approve", label: "Approve", reviewed: digest,
                                                          confirm: "Run this as root?")))
    }

    func testTheButtonsAreTheBrokersQuickPrompt() {
        // The main button, Deny, More options: whatever else the request offers (other kinds, Always).
        let r = http(["deny", "approve", "grant:risk:30", "grant:any:30", "always:risk"], quick: Self.grant30)
        XCTAssertEqual(ExpandedPrompt.actions(for: r).map(\.title), ["Allow for 30 min", "Deny", "More options"])
        XCTAssertEqual(ExpandedPrompt.actions(for: r).map(\.id),
                       ["asb.x.grant:risk:30", "asb.x.deny", "asb.review"])
        XCTAssertEqual(ExpandedPrompt.actions(for: r).first?.decision, .grant(kind: .risk, minutes: 30))
        // Approve where there is no quick timed approval (a root command, unrated, grants off: the broker decides).
        XCTAssertEqual(ExpandedPrompt.actions(for: http(["deny", "approve"])).map(\.title),
                       ["Approve", "Deny", "More options"])
        // An hour is "1 hr", as the broker says it.
        let hour = http(["deny", "approve", "grant:risk:60"],
                        quick: Quick(primary: .init(action: "grant:risk:60", label: "Allow for 1 hr")))
        XCTAssertEqual(ExpandedPrompt.actions(for: hour).first?.title, "Allow for 1 hr")
        // The broker's Deny off (the action policy): no Deny.
        let noDeny = http(["deny", "approve"], quick: Quick(primary: Self.approveOnce.primary, deny: nil))
        XCTAssertEqual(ExpandedPrompt.actions(for: noDeny).map(\.title), ["Approve", "More options"])
    }

    func testNoMainButtonUnlessTheBrokerOffersIt() {
        // No primary: Deny and More options.
        let none = http(["deny", "approve"], quick: Quick(primary: nil))
        XCTAssertEqual(ExpandedPrompt.actions(for: none).map(\.title), ["Deny", "More options"])
        XCTAssertFalse(ExpandedPrompt.approvable(none))
        // A primary the request does not offer (or one this version cannot read) is no button.
        let unoffered = http(["deny"], quick: Self.grant30)
        XCTAssertEqual(ExpandedPrompt.actions(for: unoffered).map(\.title), ["Deny", "More options"])
        let unknown = http(["deny", "approve"], quick: Quick(primary: .init(action: "always:risk", label: "Always")))
        XCTAssertEqual(ExpandedPrompt.actions(for: unknown).map(\.title), ["Deny", "More options"])
        // Past the "Allow for" buttons registered ahead: Approve once instead.
        let long = http(["deny", "approve", "grant:risk:240"],
                        quick: Quick(primary: .init(action: "grant:risk:240", label: "Allow for 4 hr")))
        XCTAssertEqual(ExpandedPrompt.actions(for: long).first?.decision, .approve)
    }

    func testAnOlderBrokerWithoutQuick() {
        // Approve when offered and not held, else Deny and More options.
        XCTAssertEqual(ExpandedPrompt.actions(for: http(["deny", "approve"], quick: nil)).map(\.title),
                       ["Approve", "Deny", "More options"])
        XCTAssertEqual(ExpandedPrompt.actions(for: http(["deny", "approve"], quick: nil, hold: "Not yet.")).map(\.title),
                       ["Deny", "More options"])
        XCTAssertEqual(ExpandedPrompt.actions(for: http(["deny"], quick: nil)).map(\.title), ["Deny", "More options"])
        // Its banner rule holds: a root command (banner Deny only) gets no Approve, whatever `actions` has.
        var root = sudo()
        root.quick = nil
        XCTAssertEqual(ExpandedPrompt.actions(for: root).map(\.title), ["Deny", "More options"])
        root.bannerActions = []
        XCTAssertEqual(ExpandedPrompt.actions(for: root).map(\.title), ["More options"])
    }

    /// A one-tap button is never wider than "Allow for N min" says: an `any` grant there is no main button.
    /// A banner button without a quick prompt (Deny, an older category's Approve or Allow for N min) sends only
    /// what the broker's quick prompt offers now.
    func testBannerOffersOnlyTheQuickPrompt() {
        let g30 = Decision.grant(kind: .risk, minutes: 30)
        let r = http(["deny", "approve", "grant:risk:30"], quick: Self.grant30)
        XCTAssertTrue(ExpandedPrompt.bannerOffers(r, .deny))
        XCTAssertTrue(ExpandedPrompt.bannerOffers(r, g30))
        XCTAssertTrue(ExpandedPrompt.bannerOffers(r, .approve))         // narrower than the timed approval
        XCTAssertFalse(ExpandedPrompt.bannerOffers(r, .grant(kind: .risk, minutes: 60)))
        // Approve does not stand in for a timed approval
        XCTAssertFalse(ExpandedPrompt.bannerOffers(http(["deny", "approve", "grant:risk:30"]), g30))
        // no main button (an identity warning) or an unreadable quick prompt: nothing approves; no Deny either
        XCTAssertFalse(ExpandedPrompt.bannerOffers(http(["deny", "approve"], quick: Quick(primary: nil)), .approve))
        let unreadable = http(["deny", "approve"], quick: Quick(primary: nil, deny: nil))
        XCTAssertFalse(ExpandedPrompt.bannerOffers(unreadable, .approve))
        XCTAssertFalse(ExpandedPrompt.bannerOffers(unreadable, .deny))
        // a reviewed kind or a question: not from a banner without the quick prompt
        XCTAssertFalse(ExpandedPrompt.bannerOffers(sudo(), .approve))
        XCTAssertTrue(ExpandedPrompt.bannerOffers(sudo(), .deny))
        // an older broker: its banner actions, never on a hold or a review
        XCTAssertTrue(ExpandedPrompt.bannerOffers(http(["deny", "approve"], quick: nil), .approve))
        XCTAssertFalse(ExpandedPrompt.bannerOffers(http(["deny", "approve"], quick: nil, hold: "Not yet."), .approve))
        let reviewed = http(["deny", "approve"], quick: nil, review: Review(text: "t", confirm: nil, digest: "d1"))
        XCTAssertFalse(ExpandedPrompt.bannerOffers(reviewed, .approve))
    }

    func testAQuickGrantIsOfTheRiskKindOnly() {
        let any = http(["deny", "approve", "grant:any:30"],
                       quick: Quick(primary: .init(action: "grant:any:30", label: "Allow for 30 min")))
        XCTAssertEqual(ExpandedPrompt.actions(for: any).map(\.title), ["Deny", "More options"])
    }

    func testValueEntryAndHold() {
        let entry = http(["deny"], quick: Quick(primary: .init(action: "enter", label: "Open to enter value")),
                         entry: URL(string: "https://broker.example/enter"))
        XCTAssertEqual(ExpandedPrompt.actions(for: entry).map(\.title), ["Open to enter value", "Deny", "More options"])
        // It opens the entry page, as the banner's button does.
        XCTAssertEqual(ExpandedPrompt.actions(for: entry).first?.id, "asb.enter_value")
        XCTAssertNotNil(ExpandedPrompt.appReason(entry))
        let held = http(["deny"], quick: Quick(primary: nil), hold: "Not yet.")
        XCTAssertEqual(ExpandedPrompt.actions(for: held).map(\.title), ["Deny", "More options"])
        XCTAssertEqual(ExpandedPrompt.appReason(held), "Not yet.")
        XCTAssertNil(ExpandedPrompt.appReason(http(["deny", "approve"])))
    }

    /// Ryan, 2026-12-31: how long a request is never hides Approve; the four facts are what a quick place decides
    /// on. A root command, a script, a long command line: the broker's primary is the card's.
    func testLengthNeverHidesApprove() {
        var r = sudo()
        r.review = Review(text: String(repeating: "x", count: 20_000) + "\u{202E}", confirm: "Run this as root?",
                          digest: "d1")
        r.targetComplete = false
        XCTAssertEqual(ExpandedPrompt.actions(for: r).map(\.title), ["Approve", "Deny", "More options"])
    }

    /// The Mac registers a notification category for every list of buttons the card can give.
    func testEveryButtonListHasACategory() {
        let registered = Set(ExpandedPrompt.actionSets.map(ExpandedPrompt.categoryID(for:)))
        XCTAssertEqual(registered.count, ExpandedPrompt.actionSets.count)
        var cases: [PendingRequest] = [sudo(), http(["deny"]), http(["approve"]), http(["deny", "approve"], quick: nil),
                                       http(["deny"], quick: Quick(primary: nil, deny: nil)),
                                       http(["deny"], entry: URL(string: "https://b.example/e"))]
        for m in [1, 15, 30, 60] {
            cases.append(http(["deny", "approve", "grant:risk:\(m)"],
                              quick: Quick(primary: .init(action: "grant:risk:\(m)", label: "x"))))
            cases.append(http(["approve", "grant:risk:\(m)"],
                              quick: Quick(primary: .init(action: "grant:risk:\(m)", label: "x"), deny: nil)))
        }
        for c in cases {
            XCTAssertTrue(registered.contains(ExpandedPrompt.categoryID(for: ExpandedPrompt.actions(for: c))), c.mode)
            XCTAssertEqual(ExpandedPrompt.actions(for: c).last?.id, "asb.review")
        }
        XCTAssertEqual(ExpandedPrompt.categoryID(for: ExpandedPrompt.actions(for: sudo())),
                       "ASB_CARD:asb.x.approve,asb.x.deny,asb.review")
    }

    /// The Mac's banner body: a review's question first (a cut banner still shows it), then the summary, then what
    /// is approved.
    func testCompactText() {
        var r = sudo()
        r.prompt = .init(credential: "root", description: "Reboots the laptop.", short: "Reboots", ai: true,
                         risk: "high", machine: "laptop")
        XCTAssertEqual(ExpandedPrompt.compactText(r),
                       "Run this as root? Approving answers yes.\n\nAI: Reboots the laptop.\n\n"
                           + "Run as root on laptop:\n\nreboot")
        // A summary without a prompt (an older broker), marked when a model wrote it.
        var old = http(["deny", "approve"], quick: nil)
        old.summary = "Files an issue."
        old.summarySource = "model"
        XCTAssertTrue(ExpandedPrompt.compactText(old).hasPrefix("AI: Files an issue.\n\nPOST https://"))
        // Nothing to approve here: why, not the text.
        let entry = http(["deny"], entry: URL(string: "https://b.example/e"))
        XCTAssertTrue(ExpandedPrompt.compactText(entry).hasSuffix("open the app to enter it."))
    }

    func testStateFromPage() {
        let r = http(["deny", "approve"])
        let page = PendingPage(version: 3, requests: [r], settled: [SettledRequest(id: "gone", status: "denied")])
        XCTAssertEqual(ExpandedPrompt.state(requestID: "r1", page: page), .ready(r, ExpandedPrompt.actions(for: r)))
        XCTAssertEqual(ExpandedPrompt.state(requestID: "gone", page: page), .settled(status: "denied"))
        XCTAssertEqual(ExpandedPrompt.state(requestID: "other", page: page), .settled(status: nil))
        XCTAssertTrue(ExpandedState.settled(status: nil).disablesButtons)
        // A decision under way is never reloaded over (a resend of the same notification).
        let tap = ExpandedAction(kind: .decide(.approve), title: "Approve")
        XCTAssertTrue(ExpandedState.sending(r, tap).decisionUnderway)
        XCTAssertTrue(ExpandedState.sending(r, tap).disablesButtons)
        XCTAssertTrue(ExpandedState.sent("Approved.").decisionUnderway)
        for idle: ExpandedState in [.loading, .ready(r, []), .settled(status: nil), .failed(r, "x"), .signedOut] {
            XCTAssertFalse(idle.decisionUnderway, "\(idle)")
        }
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
        let r = http(["deny", "approve", "grant:risk:30"], quick: Self.grant30)
        // No Face ID, Touch ID or passcode: the tap is the approval.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:risk:30", shown: r, fresh: r),
                       .send(.grant(kind: .risk, minutes: 30), nil))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.deny", shown: r, fresh: r), .send(.deny, nil))
        // Not the main button now (Approve once was never offered on this card): shown again.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: r, fresh: r), .changed(r))
        // Gone since: nothing is sent.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:risk:30", shown: r, fresh: nil), .settled)
        // No longer offered by the broker: shown again, not sent.
        let narrower = http(["deny"], quick: Quick(primary: nil))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:risk:30", shown: r, fresh: narrower),
                       .changed(narrower))
        // Not shown (a Mac banner from before a relaunch): shown again, never approved.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:risk:30", shown: nil, fresh: r), .changed(r))
        // The banner's own buttons, More options and unknown ids are the app's.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "approve", shown: r, fresh: r), .forward)
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.review", shown: r, fresh: r), .forward)
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.nonsense", shown: r, fresh: r), .forward)
    }

    func testResolveRefusesWhatChangedSinceShown() {
        let shown = http(["deny", "approve"])
        var rerated = shown
        rerated.risk = .init(level: "high", reasons: ["re-rated"])
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: rerated), .changed(rerated))
        var retargeted = shown
        retargeted.target = "DELETE https://api.example.com/repos/o/r"
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: retargeted),
                       .changed(retargeted))
        var rebodied = shown
        rebodied.details = .object(["body": .object(["kind": .string("text"), "text": .string("{\"x\": 2}")])])
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: rebodied),
                       .changed(rebodied))
        // The summary is what the card shows first: a new one is shown again too.
        var resummarized = shown
        resummarized.summary = "Deletes the repository."
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: resummarized),
                       .changed(resummarized))
        // Deny goes through whatever changed.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.deny", shown: shown, fresh: rerated), .send(.deny, nil))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: shown), .send(.approve, nil))
    }

    func testResolveSendsTheReviewTheBrokerNamed() {
        // The tap answers the review's question: its digest, and confirmed.
        let shown = sudo()
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: shown),
                       .send(.approve, Reviewed(digest: "d1", confirmed: true)))
        // Another review now: shown again, never approved unseen.
        let changed = sudo(digest: "d9")
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: changed), .changed(changed))
        // Deny needs no review.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.deny", shown: shown, fresh: changed), .send(.deny, nil))
        // A review without a question: its digest, not confirmed.
        var plain = sudo()
        plain.quick = Quick(primary: .init(action: "approve", label: "Approve", reviewed: "d1"))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: plain, fresh: plain),
                       .send(.approve, Reviewed(digest: "d1", confirmed: false)))
        // An older broker (no quick): its banner approves no reviewed kind, so the tap is not offered.
        var old = sudo()
        old.quick = nil
        guard case .changed = ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: old, fresh: old) else {
            return XCTFail("an older broker's reviewed kind must not be approved from the card")
        }
    }

    func testOutcome() {
        let approve = ExpandedAction(kind: .decide(.approve), title: "Approve")
        let allow = ExpandedAction(kind: .decide(.grant(kind: .risk, minutes: 30)), title: "Allow for 30 min")
        let deny = ExpandedAction(kind: .decide(.deny), title: "Deny")
        XCTAssertEqual(ExpandedPrompt.outcome(.ok, approve).text, "Approved.")
        XCTAssertEqual(ExpandedPrompt.outcome(.ok, allow).text, "Approved, and allowed for 30 minutes.")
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
        XCTAssertEqual(ExpandedPrompt.host(http(["deny"])), "api.example.com")
        XCTAssertNil(ExpandedPrompt.host(sudo()))
    }
}

/// The session the iOS app shares with its extensions (`MigratingTokenStore`, `KeychainTokenStore`, the refresh
/// lease).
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

    #if canImport(Security)
    /// The iOS Keychain's matching rule the stores must live with: an attribute a query leaves out matches any value,
    /// so a query without an access group reaches the item in every group the app may use (a delete too).
    final class FakeKeychain: KeychainBackend, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var items: [[String: Any]] = []
        static let defaultGroup = "TEAMID.com.example.app"
        private static let keys = [kSecClass as String, kSecAttrService as String, kSecAttrAccount as String,
                                   kSecAttrAccessGroup as String]

        private func matches(_ item: [String: Any], _ query: [String: Any]) -> Bool {
            Self.keys.allSatisfy { k in
                guard let want = query[k] else { return true }      // left out: any value
                return (item[k] as? String) == (want as? String) || (item[k] as AnyObject).isEqual(want)
            }
        }

        func copyData(_ query: [String: Any]) -> Data? {
            lock.lock()
            defer { lock.unlock() }
            return items.first { matches($0, query) }?[kSecValueData as String] as? Data
        }

        func update(_ query: [String: Any], _ attributes: [String: Any]) -> OSStatus {
            lock.lock()
            defer { lock.unlock() }
            var found = false
            for i in items.indices where matches(items[i], query) {
                found = true
                for (k, v) in attributes { items[i][k] = v }
            }
            return found ? errSecSuccess : errSecItemNotFound
        }

        func add(_ attributes: [String: Any]) -> OSStatus {
            lock.lock()
            defer { lock.unlock() }
            var item = attributes
            if item[kSecAttrAccessGroup as String] == nil {
                item[kSecAttrAccessGroup as String] = Self.defaultGroup
            }
            items.append(item)
            return errSecSuccess
        }

        func delete(_ query: [String: Any]) -> OSStatus {
            lock.lock()
            defer { lock.unlock() }
            let before = items.count
            items.removeAll { matches($0, query) }
            return items.count < before ? errSecSuccess : errSecItemNotFound
        }
    }

    /// The review's critical finding: moving the app's old session to the shared item, then saving a refresh, must
    /// leave the shared item in place (the old item's delete has no access group, so it must not match it).
    func testMigrationThenSaveKeepsTheSharedKeychainItem() {
        let keychain = FakeKeychain()
        let legacy = KeychainTokenStore(backend: keychain)
        legacy.save(Tokens(accessToken: "a1", refreshToken: "r1", sessionID: "s"))
        let shared = KeychainTokenStore.shared(group: "group.example", backend: keychain)
        let store = MigratingTokenStore(shared: shared, legacy: legacy)

        XCTAssertEqual(store.load()?.refreshToken, "r1")               // migrated
        XCTAssertEqual(shared.load()?.refreshToken, "r1")
        XCTAssertNil(legacy.load())
        store.save(Tokens(accessToken: "a2", refreshToken: "r2", sessionID: "s"))   // a refresh
        XCTAssertEqual(shared.load()?.refreshToken, "r2")
        XCTAssertEqual(KeychainTokenStore.shared(group: "group.example", backend: keychain).load()?.refreshToken, "r2")
        XCTAssertEqual(keychain.items.count, 1)
        // A new launch reads it back (what the extension reads too).
        XCTAssertEqual(MigratingTokenStore(shared: shared, legacy: legacy).load()?.refreshToken, "r2")
        store.clear()
        XCTAssertTrue(keychain.items.isEmpty)
    }

    func testTheOldItemsQueryCannotReachTheSharedOne() {
        let legacy = KeychainTokenStore()
        let shared = KeychainTokenStore.shared(group: "group.example")
        XCTAssertNil(legacy.query[kSecAttrAccessGroup as String])
        XCTAssertNotEqual(legacy.query[kSecAttrAccount as String] as? String,
                          shared.query[kSecAttrAccount as String] as? String)
    }
    #endif

    // MARK: - Refreshes of a shared session

    private func refresh(_ store: any TokenStore, _ lock: any RefreshLock, known: Tokens, usable: Bool = false,
                         holder: String = "me",
                         _ perform: @escaping @Sendable (String) async throws -> Tokens) async throws -> Tokens {
        try await TokenState.sharedRefresh(store: store, lock: lock, known: known, usable: { _ in usable },
                                           perform: perform, holder: holder)
    }

    func testSharedRefreshUsesTheOtherProcesssTokens() async throws {
        let mine = Tokens(accessToken: "a1", refreshToken: "r1", sessionID: "s")
        let theirs = Tokens(accessToken: "a2", refreshToken: "r2", sessionID: "s")
        let store = MemoryTokenStore(theirs)
        let used = Locked<[String]>([])
        let t = try await refresh(store, MemoryRefreshLock(), known: mine, usable: true) { rt in
            used.mutate { $0.append(rt) }
            return Tokens(accessToken: "x", refreshToken: "y")
        }
        XCTAssertEqual(t, theirs)
        XCTAssertEqual(used.value, [])
        // Expiring: refreshed with their (rotated) refresh token, never the spent one, and stored at once.
        let t2 = try await refresh(store, MemoryRefreshLock(), known: mine) { rt in
            used.mutate { $0.append(rt) }
            return Tokens(accessToken: "a3", refreshToken: "r3")
        }
        XCTAssertEqual(used.value, ["r2"])
        XCTAssertEqual(t2.refreshToken, "r3")
        XCTAssertEqual(t2.sessionID, "s")                   // the sign-in goes on
        XCTAssertEqual(store.load()?.refreshToken, "r3")
    }

    func testNeverAdoptsAnotherSignIn() async {
        // Signed out and in again (perhaps at another broker) since this process loaded its tokens.
        let store = MemoryTokenStore(Tokens(accessToken: "new", refreshToken: "rn", sessionID: "s2"))
        let used = Locked<[String]>([])
        do {
            _ = try await refresh(store, MemoryRefreshLock(),
                                  known: Tokens(accessToken: "old", refreshToken: "ro", sessionID: "s1"),
                                  usable: true) { rt in
                used.mutate { $0.append(rt) }
                return Tokens(accessToken: "x", refreshToken: "y")
            }
            XCTFail("another sign-in's tokens were adopted")
        } catch {
            XCTAssertEqual(error as? OIDCError, .signInRequired)
        }
        XCTAssertEqual(used.value, [])                      // its refresh token went nowhere
        XCTAssertEqual(store.load()?.accessToken, "new")    // and it is untouched
    }

    func testSharedRefreshAfterSignOutElsewhere() async {
        let store = MemoryTokenStore()
        do {
            _ = try await refresh(store, MemoryRefreshLock(),
                                  known: Tokens(accessToken: "a", refreshToken: "r", sessionID: "s")) { _ in
                Tokens(accessToken: "x", refreshToken: "y")
            }
            XCTFail("signed out elsewhere: no refresh")
        } catch {
            XCTAssertEqual(error as? OIDCError, .signInRequired)
        }
        XCTAssertNil(store.load())
    }

    func testARefreshThatEndsAfterASignOutElsewhereIsDropped() async {
        let t = Tokens(accessToken: "a", refreshToken: "r", sessionID: "s")
        let store = MemoryTokenStore(t)
        let lock = MemoryRefreshLock()
        do {
            _ = try await refresh(store, lock, known: t) { _ in
                try? lock.critical { store.clear() }        // the other process signs out meanwhile
                return Tokens(accessToken: "x", refreshToken: "y")
            }
            XCTFail("the session ended: the refresh's result is dropped")
        } catch {
            XCTAssertEqual(error as? OIDCError, .signInRequired)
        }
        XCTAssertNil(store.load())
        XCTAssertNil(lock.leaseHolder(now: lock.now()))     // and the lease is gone
    }

    func testARefreshThatEndsAfterANewSignInLeavesItAlone() async {
        let t = Tokens(accessToken: "a", refreshToken: "r", sessionID: "s")
        let store = MemoryTokenStore(t)
        let lock = MemoryRefreshLock()
        let newer = Tokens(accessToken: "n", refreshToken: "rn", sessionID: "s2")
        do {
            _ = try await refresh(store, lock, known: t) { _ in
                try? lock.critical { store.save(newer) }
                return Tokens(accessToken: "x", refreshToken: "y")
            }
            XCTFail("expected sign in again")
        } catch {
            XCTAssertEqual(error as? OIDCError, .signInRequired)
        }
        XCTAssertEqual(store.load(), newer)
    }

    func testALiveLeaseMeansWaitForTheOtherProcess() async throws {
        let t = Tokens(accessToken: "a", refreshToken: "r1", sessionID: "s")
        let store = MemoryTokenStore(t)
        let lock = MemoryRefreshLock()
        try lock.critical { lock.setLease("other", until: lock.now() + 10) }
        let used = Locked<[String]>([])
        // The other process finishes a moment later: stores its result, drops its lease.
        Task {
            try? await Task.sleep(nanoseconds: 300_000_000)
            try? lock.critical {
                store.save(Tokens(accessToken: "a2", refreshToken: "r2", sessionID: "s"))
                lock.setLease(nil, until: 0)
            }
        }
        let got = try await refresh(store, lock, known: t, usable: true) { rt in
            used.mutate { $0.append(rt) }
            return Tokens(accessToken: "x", refreshToken: "y")
        }
        XCTAssertEqual(got.refreshToken, "r2")
        XCTAssertEqual(used.value, [])                      // r1 was never sent twice
    }

    func testAnExpiredLeaseIsTakenOver() async throws {
        var now: TimeInterval = 1000
        let clock = Locked<TimeInterval>(now)
        let lock = MemoryRefreshLock(clock: { clock.value })
        try lock.critical { lock.setLease("dead", until: now + 30) }
        now += 31
        clock.mutate { $0 = now }
        let t = Tokens(accessToken: "a", refreshToken: "r1", sessionID: "s")
        let store = MemoryTokenStore(t)
        let got = try await refresh(store, lock, known: t) { rt in
            XCTAssertEqual(rt, "r1")
            return Tokens(accessToken: "a2", refreshToken: "r2")
        }
        XCTAssertEqual(got.refreshToken, "r2")
    }

    func testALateRefreshNeverDropsALeaseTakenOverSince() async throws {
        // This process is suspended past its lease; another takes the lease over meanwhile. When this one comes
        // back, it must leave the other's lease alone, whether its request worked or failed.
        let clock = Locked<TimeInterval>(1000)
        let lock = MemoryRefreshLock(clock: { clock.value })
        let t = Tokens(accessToken: "a", refreshToken: "r1", sessionID: "s")
        for fails in [false, true] {
            let store = MemoryTokenStore(t)
            try lock.critical { lock.setLease(nil, until: 0) }
            _ = try? await refresh(store, lock, known: t, holder: "me") { _ in
                clock.mutate { $0 += 31 }
                try lock.critical { lock.setLease("other", until: clock.value + 30) }
                if fails { throw URLError(.timedOut) }
                return Tokens(accessToken: "a2", refreshToken: "r2")
            }
            XCTAssertEqual(try lock.critical { lock.leaseHolder(now: lock.now()) }, "other", "fails: \(fails)")
        }
    }

    func testSignInAndSignOutDropAnOldSessionsLease() async throws {
        let lock = MemoryRefreshLock()
        let store = MemoryTokenStore(Tokens(accessToken: "a", refreshToken: "r1", sessionID: "s"))
        let state = TokenState(store: store, lock: lock)
        try lock.critical { lock.setLease("other", until: lock.now() + 30) }
        await state.signOut()
        XCTAssertNil(try lock.critical { lock.leaseHolder(now: lock.now()) })
        try lock.critical { lock.setLease("other", until: lock.now() + 30) }
        await state.signIn(Tokens(accessToken: "b", refreshToken: "n1", sessionID: "s2"))
        XCTAssertNil(try lock.critical { lock.leaseHolder(now: lock.now()) })
        XCTAssertEqual(store.load()?.sessionID, "s2")
    }

    func testTwoProcessesRefreshingAtOnceSpendTheTokenOnce() async throws {
        let t = Tokens(accessToken: "a", refreshToken: "r1", sessionID: "s")
        let store = MemoryTokenStore(t)
        let lock = MemoryRefreshLock()
        let used = Locked<[String]>([])
        let perform: @Sendable (String) async throws -> Tokens = { rt in
            used.mutate { $0.append(rt) }
            try await Task.sleep(nanoseconds: 200_000_000)
            return Tokens(accessToken: "a-" + rt, refreshToken: rt + "+")
        }
        // Their fresh tokens are usable once stored (`usable` true for anything but the spent original).
        async let a = TokenState.sharedRefresh(store: store, lock: lock, known: t, usable: { $0.refreshToken != "r1" },
                                               perform: perform, holder: "app")
        async let b = TokenState.sharedRefresh(store: store, lock: lock, known: t, usable: { $0.refreshToken != "r1" },
                                               perform: perform, holder: "extension")
        let (x, y) = try await (a, b)
        XCTAssertEqual(used.value, ["r1"])
        XCTAssertEqual(x, y)
        XCTAssertEqual(store.load()?.refreshToken, "r1+")
    }

    #if canImport(Darwin)
    func testFileLockAndLease() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("asb-lock-\(UUID().uuidString)")
        defer {
            try? FileManager.default.removeItem(at: url)
            try? FileManager.default.removeItem(at: url.appendingPathExtension("lease"))
        }
        let a = FileRefreshLock(url: url)
        let b = FileRefreshLock(url: url, timeout: 0.2)
        try a.critical {
            // Another holder (another open file description, as another process has) cannot enter meanwhile.
            XCTAssertThrowsError(try b.critical { }) { XCTAssertEqual(($0 as? URLError)?.code, .timedOut) }
            a.setLease("app", until: a.now() + 10)
        }
        try b.critical {
            XCTAssertEqual(b.leaseHolder(now: b.now()), "app")
            XCTAssertNil(b.leaseHolder(now: b.now() + 11))              // ended
            b.setLease(nil, until: 0)
            XCTAssertNil(b.leaseHolder(now: b.now()))
        }
        try a.critical { a.setLease("app", until: a.now() + 10_000) }
        XCTAssertNil(try b.critical { b.leaseHolder(now: b.now()) })    // longer than any lease: from before a reboot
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
