import UIKit
import UserNotifications
import XCTest
import ASBApproverKit
@testable import ASBApprover

@MainActor
final class ASBApproverTests: XCTestCase {
    func testEveryBrokerCategoryIsRegistered() {
        let ids = Set(PromptNotifications.categories().map(\.identifier))
        XCTAssertEqual(ids, Set(PromptCategory.all + PromptCategory.grantMinutes.map(PromptCategory.grant(minutes:))
                                    + QuickCategory.all))
    }

    /// The expanded notification (the Content extension) takes every prompt category, ASB_NONE too (a prompt with
    /// no banner button, and notices), and leaves taps to the app. Nothing in it asks for Face ID.
    func testContentExtensionCoversEveryPromptCategory() throws {
        let url = try XCTUnwrap(Bundle.main.builtInPlugInsURL?
            .appendingPathComponent("ASBApproverContent.appex/Info.plist"))
        let plist = try XCTUnwrap(NSDictionary(contentsOf: url) as? [String: Any])
        let ext = try XCTUnwrap(plist["NSExtension"] as? [String: Any])
        XCTAssertEqual(ext["NSExtensionPointIdentifier"] as? String, "com.apple.usernotifications.content-extension")
        let attrs = try XCTUnwrap(ext["NSExtensionAttributes"] as? [String: Any])
        let cats = Set(try XCTUnwrap(attrs["UNNotificationExtensionCategory"] as? [String]))
        let prompts = Set(PromptCategory.all + PromptCategory.grantMinutes.map(PromptCategory.grant(minutes:))
                              + QuickCategory.all)
        XCTAssertEqual(cats, prompts)
        XCTAssertNil(plist["NSFaceIDUsageDescription"])
        XCTAssertEqual(attrs["UNNotificationExtensionUserInteractionEnabled"] as? Bool, false)
        XCTAssertEqual(attrs["UNNotificationExtensionDefaultContentHidden"] as? Bool, true)
    }

    /// Its More options button is the banner's: the app opens the request for it.
    func testExpandedOpenIsTheBannersReview() {
        XCTAssertEqual(ExpandedPrompt.openAction, PromptNotifications.reviewAction)
        XCTAssertEqual(ExpandedPrompt.enterValueAction, PromptNotifications.enterValueAction)
    }

    func testTheExpandedDemosAreApprovable() {
        // The screenshots show the card's three buttons: the broker's main one, Deny, More options.
        for (r, main) in [(Demo.expandedHTTP, "Allow for 15 min"), (Demo.execRequest, "Approve")] {
            XCTAssertTrue(ExpandedPrompt.approvable(r))
            XCTAssertEqual(ExpandedPrompt.actions(for: r).map(\.title), [main, "Deny", "More options"])
        }
    }

    /// The card's buttons: nothing asks for the unlocked device or Face ID (Ryan, 2026-12-30), Deny is destructive,
    /// More options opens the app on the request (the banner's own, which the app's handler opens).
    func testTheCardsButtons() {
        let a = ExpandedPrompt.actions(for: Demo.execRequest)
        XCTAssertEqual(a.map(\.id), ["asb.x.approve", "asb.x.deny", PromptNotifications.reviewAction])
        XCTAssertEqual(a.map(\.destructive), [false, true, false])
        XCTAssertEqual(a.map(\.foreground), [false, false, true])
        for action in a.map(NotificationViewController.notificationAction) {
            XCTAssertFalse(action.options.contains(.authenticationRequired), action.identifier)
        }
    }

    @MainActor
    func testButtons() throws {
        let cats = Dictionary(uniqueKeysWithValues: PromptNotifications.categories().map { ($0.identifier, $0) })
        func actions(_ id: String) -> [UNNotificationAction] { cats[id]?.actions ?? [] }
        XCTAssertEqual(actions(PromptCategory.approveDeny).map(\.identifier), ["approve", "deny"])
        XCTAssertEqual(actions(PromptCategory.deny).map(\.identifier), ["deny"])
        XCTAssertEqual(actions(PromptCategory.none).map(\.identifier), [])
        XCTAssertEqual(actions(PromptCategory.review).map(\.identifier), ["asb.review", "deny"])
        XCTAssertEqual(actions(PromptCategory.enterValueOnly).map(\.identifier), ["asb.enter_value"])
        XCTAssertEqual(actions(PromptCategory.review).map(\.title), ["More options", "Deny"])
        // No button asks for the unlocked device or Face ID, whatever the risk (Ryan, 2026-12-30).
        for category in cats.values {
            for action in category.actions {
                XCTAssertFalse(action.options.contains(.authenticationRequired), category.identifier)
            }
        }
        let approve = try XCTUnwrap(actions(PromptCategory.approveDeny).first)
        XCTAssertFalse(approve.options.contains(.foreground))
        // A locked iPhone that hides previews shows this, never the credential names.
        XCTAssertEqual(Set(cats.values.map(\.hiddenPreviewsBodyPlaceholder)), [PromptNotifications.hiddenPreviewsPlaceholder])
        // "Allow N min" + Deny: the N in the title and in the action id.
        let allow = actions(PromptCategory.grant(minutes: 30))
        XCTAssertEqual(allow.map(\.identifier), ["asb.grant.30", "deny"])
        XCTAssertEqual(allow.first?.title, "Allow 30 min")
        XCTAssertEqual(actions(PromptCategory.grant(minutes: 60)).first?.title, "Allow 1 hr")
        XCTAssertFalse(try XCTUnwrap(allow.first).options.contains(.foreground))
        let deny = try XCTUnwrap(actions(PromptCategory.deny).first)
        XCTAssertTrue(deny.options.contains(.destructive))
        // The quick prompt: the main button (one action id, its title the category's), Deny, More options.
        let quick = actions(QuickCategory.id(QuickCategory.grant(minutes: 30), deny: true))
        XCTAssertEqual(quick.map(\.identifier), [PromptNotifications.quickAction, "deny", "asb.review"])
        XCTAssertEqual(quick.map(\.title), ["Allow for 30 min", "Deny", "More options"])
        XCTAssertEqual(actions(QuickCategory.id(QuickCategory.grant(minutes: 60), deny: true)).first?.title,
                       "Allow for 1 hr")
        XCTAssertEqual(actions(QuickCategory.id(QuickCategory.approve, deny: false)).map(\.title),
                       ["Approve", "More options"])
        XCTAssertEqual(actions(QuickCategory.id(QuickCategory.enter, deny: true)).map(\.identifier),
                       ["asb.enter_value", "deny", "asb.review"])
        XCTAssertEqual(actions(QuickCategory.id(QuickCategory.none, deny: true)).map(\.title), ["Deny", "More options"])
    }

    /// The quick prompt's main button sends what the push named, only while the broker's quick prompt still names it.
    func testTheQuickButtonSendsWhatThePushNamed() {
        let digest = String(repeating: "a", count: 64)
        var r = Demo.execRequest
        r.quick = Quick(primary: .init(action: "approve", label: "Approve", reviewed: digest))
        XCTAssertEqual(AppModel.quickDecision(r, PushQuick(action: .approve, reviewed: digest)), .approve)
        // Another review now, or none named: the request is opened instead.
        XCTAssertNil(AppModel.quickDecision(r, PushQuick(action: .approve, reviewed: String(repeating: "b", count: 64))))
        XCTAssertNil(AppModel.quickDecision(r, PushQuick(action: .approve)))
        // A timed approval the broker no longer names (or does not offer): nothing is sent.
        XCTAssertNil(AppModel.quickDecision(r, PushQuick(action: .grant(kind: .risk, minutes: 15), reviewed: digest)))
        r.quick = Quick(primary: .init(action: "grant:risk:15", label: "Allow for 15 min", reviewed: digest))
        XCTAssertEqual(AppModel.quickDecision(r, PushQuick(action: .grant(kind: .risk, minutes: 15), reviewed: digest)),
                       .grant(kind: .risk, minutes: 15))
        // Approve once where the broker's category could not name the grant (past 60 minutes).
        XCTAssertEqual(AppModel.quickDecision(r, PushQuick(action: .approve, reviewed: digest)), .approve)
        r.quick = Quick(primary: nil)
        XCTAssertNil(AppModel.quickDecision(r, PushQuick(action: .approve, reviewed: digest)))
        // A review with a second question: a banner cannot show it, so its tap never answers it.
        r.quick = Quick(primary: .init(action: "approve", label: "Approve", reviewed: digest,
                                       confirm: "The host key CHANGED. Approve this command once anyway?"))
        XCTAssertNil(AppModel.quickDecision(r, PushQuick(action: .approve, reviewed: digest)))
        r.quick = Quick(primary: .init(action: "approve", label: "Approve", reviewed: digest))
        XCTAssertNil(AppModel.quickDecision(r, PushQuick(action: .approve, reviewed: digest, confirmed: true)))
    }

    @MainActor
    func testBrokerURLRules() {
        XCTAssertEqual(try AppModel.parseBrokerURL("broker.example").get().absoluteString, "https://broker.example")
        XCTAssertEqual(try AppModel.parseBrokerURL(" https://broker.example/x?y=1#z ").get().absoluteString,
                       "https://broker.example/x")
        XCTAssertEqual(AppModel.parseBrokerURL("http://broker.example"), .failure(.insecureHTTP))
        XCTAssertEqual(AppModel.parseBrokerURL("http://127.0.0.1"), .failure(.insecureHTTP))
        XCTAssertEqual(AppModel.parseBrokerURL("https://u@broker.example"), .failure(.userInfo))
        XCTAssertEqual(AppModel.parseBrokerURL(""), .failure(.invalid))
        XCTAssertEqual(AppModel.parseBrokerURL("ftp://x"), .failure(.invalid))
    }

    @MainActor
    func testDeviceLabel() {
        XCTAssertEqual(AppModel.deviceLabel("Ryan’s iPhone"), "Ryan-s-iPhone")
        XCTAssertEqual(AppModel.deviceLabel("", fallback: "iphone"), "iphone")
        XCTAssertEqual(AppModel.deviceLabel("", fallback: "ipad"), "ipad")
        XCTAssertEqual(AppModel.deviceLabel("📱", fallback: "ipad"), "ipad")
        XCTAssertEqual(AppModel.deviceLabel(""), AppModel.deviceKind.lowercased())
        let vendor = UUID(uuidString: "ABCD1234-0000-0000-0000-000000000000")
        XCTAssertEqual(AppModel.deviceName(name: "iPhone", model: "iPhone", vendorID: vendor), "iPhone ABCD")
        XCTAssertEqual(AppModel.deviceName(name: "Ryan’s iPhone", model: "iPhone", vendorID: vendor), "Ryan’s iPhone")
        XCTAssertEqual(AppModel.deviceName(name: "iPhone", model: "iPhone", vendorID: nil), "iPhone")
        XCTAssertTrue(APIClient.isValidDevice("iphone:" + AppModel.deviceLabel(String(repeating: "x", count: 200))))
    }

    @MainActor
    func testDeviceLabelPrefixIsTheDeviceKind() {
        XCTAssertEqual(AppModel.deviceKind(for: .phone), "iPhone")
        XCTAssertEqual(AppModel.deviceKind(for: .pad), "iPad")
        XCTAssertEqual(AppModel.deviceKind, AppModel.deviceKind(for: UIDevice.current.userInterfaceIdiom))
        XCTAssertTrue(AppModel.shared.device.hasPrefix(AppModel.deviceKind.lowercased() + ":"))
        XCTAssertTrue(APIClient.isValidDevice("ipad:" + AppModel.deviceLabel(String(repeating: "x", count: 200))))
    }

    /// A wide screen keeps lists and forms at a readable width; a narrow one (Slide Over, a form sheet) keeps the
    /// system's margin (nil).
    func testReadableWidthMargins() {
        XCTAssertNil(ReadableWidth.margin(width: 0))
        XCTAssertNil(ReadableWidth.margin(width: 320))
        XCTAssertNil(ReadableWidth.margin(width: 540))
        XCTAssertNil(ReadableWidth.margin(width: ReadableWidth.maxWidth + 2 * ReadableWidth.minMargin))
        XCTAssertEqual(ReadableWidth.margin(width: ReadableWidth.maxWidth + 2 * ReadableWidth.minMargin + 2),
                       ReadableWidth.minMargin + 1)
        XCTAssertEqual(ReadableWidth.margin(width: 1366), 333)
        XCTAssertEqual(ReadableWidth.margin(width: 1024), 162)
    }

    @MainActor
    func testUnreachableSaysTailscale() {
        XCTAssertTrue(AppModel.describe(URLError(.cannotConnectToHost)).contains("Tailscale"))
    }

    @MainActor
    func testLocalNetworkDenialSaysWhereToAllowIt() {
        let denied = URLError(.notConnectedToInternet,
                              userInfo: ["_NSURLErrorNWPathKey": "unsatisfied (Local network prohibited), interface: en0"])
        XCTAssertEqual(AppModel.describe(denied), FirstConnect.localNetworkAdvice(for: denied))
        XCTAssertTrue(AppModel.describe(denied).contains("Settings > Privacy & Security > Local Network"))
    }

    func testChipsLayoutCompilesForAGrantCard() {
        let r = PendingRequest(id: "r1", mode: "http", created: 0, expires: 60, credentials: ["svc"],
                               client: .init(name: "laptop", id: "c1"), notified: true,
                               actions: [.deny, .approve, .grant(kind: .risk, minutes: 15), .always(kind: .risk)],
                               grantLabels: ["risk": "requests like this"])
        let c = ApprovalChoices(request: r)
        XCTAssertEqual(c.durations, [.once, .minutes(15), .always])
    }

    func testOversizeChipGetsTheRowWidth() {
        // A chip wider than the row is measured at the row's width (its text wraps) and sits on a row of its own.
        let fitted = FlowLayout.fitted(CGSize(width: 500, height: 30), maxWidth: 300) { w in CGSize(width: w, height: 60) }
        XCTAssertEqual(fitted, CGSize(width: 300, height: 60))
        XCTAssertEqual(FlowLayout.fitted(CGSize(width: 80, height: 30), maxWidth: 300) { _ in .zero },
                       CGSize(width: 80, height: 30))
        let rows = FlowLayout.rows(maxWidth: 300, spacing: 6, sizes: [CGSize(width: 80, height: 30), fitted,
                                                                       CGSize(width: 80, height: 30)])
        XCTAssertEqual(rows.map(\.indices), [[0], [1], [2]])
        XCTAssertTrue(rows.allSatisfy { $0.width <= 300 })
    }

    func testLongTextGetsShowAll() {
        XCTAssertFalse(CodeText.isLong("GET https://api.example/v1/files", lines: 6))
        XCTAssertTrue(CodeText.isLong(String(repeating: "a", count: 300), lines: 6))
        XCTAssertTrue(CodeText.isLong("1\n2\n3\n4\n5\n6\n7", lines: 6))
    }

    func testDetailGroupsForAWebRequest() {
        let details: JSONValue = .object([
            "headers": .array([.array([.string("Authorization"), .string("Bearer {{T}}")])]),
            "headersTotal": .number(40), "headersTruncated": .bool(true), "ctype": .string("application/json"),
            "body": .object(["kind": .string("text"), "text": .string("{}"), "total": .number(2),
                             "formatted": .bool(false), "truncated": .bool(false)]),
        ])
        let groups = DetailGroups.from(details)
        XCTAssertEqual(groups.map(\.title), ["Headers", "Body"])
        XCTAssertEqual(groups[0].items.first, .field("Authorization", "Bearer {{T}}"))
        XCTAssertEqual(groups[0].items.last, .note("40 headers in all; the first 1 are shown."))
        XCTAssertEqual(groups[1].items, [.field("Content type", "application/json"), .code("", "{}")])
    }

    func testDetailGroupsForScriptsAndRemoteCommands() {
        let scripts: JSONValue = .object(["scripts": .array([.object([
            "path": .string("deploy.sh"), "size": .number(12), "sha256": .string("abc"), "text": .string("echo hi"),
            "truncated": .bool(true)])])])
        XCTAssertEqual(DetailGroups.from(scripts), [DetailGroup(title: "Script", items: [
            .field("Path", "deploy.sh"), .field("File", "12 bytes, SHA-256 abc"), .code("", "echo hi"),
            .note("Only the start of this script is shown.")])])
        let exec: JSONValue = .object(["exec": .object([
            "host": .string("nas"), "port": .number(22), "shown": .string("uptime"),
            "result": .object(["exitCode": .number(0), "stdout": .string("up 3 days")])])])
        let groups = DetailGroups.from(exec)
        XCTAssertEqual(groups.map(\.title), ["Remote command", "Output"])
        XCTAssertEqual(groups[0].items, [.field("Host", "nas:22"), .code("Command", "uptime")])
        XCTAssertEqual(groups[1].items.prefix(2), [.field("Exit status", "0"), .code("Standard output", "up 3 days")])
        // anything else: one plain block
        XCTAssertEqual(DetailGroups.from(.object(["x": .string("y")])), [DetailGroup(title: "Details", items: [.code("", "x: y")])])
    }

    func testHistoryTimesAreLocal() {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = .current
        let now = Date()
        let earlier = now.addingTimeInterval(-60)
        XCTAssertEqual(HistoryText.short(earlier, now: now, calendar: cal), earlier.formatted(date: .omitted, time: .shortened))
        let yesterday = cal.date(byAdding: .day, value: -1, to: now)!
        XCTAssertTrue(HistoryText.short(yesterday, now: now, calendar: cal).hasPrefix("Yesterday, "))
    }

    func testHistoryRowLine() {
        let e = HistoryEntry(id: "h1", mode: "http", credentials: ["svc"], outcome: "approved", requested: 0,
                             decided: 10, decidedBy: "app:alice", channel: "the approver app",
                             scope: "for 15 min: this exact request")
        let line = HistoryText.rowLine(e, now: Date(timeIntervalSince1970: 20))
        XCTAssertTrue(line.hasSuffix(" · app:alice · for 15 min: this exact request"), line)
        XCTAssertEqual(HistoryText.decidedBy(e), "app:alice, on the approver app")
        let expired = HistoryEntry(id: "h2", mode: "http", credentials: ["svc"], outcome: "expired", requested: 0)
        XCTAssertTrue(HistoryText.rowLine(expired).hasSuffix("nobody answered"))
        XCTAssertEqual(HistoryText.decidedBy(expired), "Nobody (it expired unanswered)")
    }

    func testDecisionBarIsLeftOutWithoutButtons() {
        let denyOnly = PendingRequest(id: "r1", mode: "plan", created: 0, expires: 60, credentials: ["svc"],
                                      client: .init(name: nil, id: nil), actions: [.deny])
        let nothing = PendingRequest(id: "r2", mode: "plan", created: 0, expires: 60, credentials: ["svc"],
                                     client: .init(name: nil, id: nil), actions: [])
        func bar(_ r: PendingRequest) -> DecisionBar {
            DecisionBar(request: r, busy: false, error: nil, approveTitle: nil, approveEnabled: false, approve: {},
                        deny: {}, enterValue: {}, openSite: {})
        }
        XCTAssertTrue(bar(denyOnly).hasButtons)
        XCTAssertFalse(bar(nothing).hasButtons)
    }

    /// A request screen's fetch that timed out says so (with Try again), not "expired or already handled".
    func testFetchFailureMessages() {
        XCTAssertTrue(AppModel.describeFetch(URLError(.timedOut)).hasPrefix("The broker took too long to answer."))
        XCTAssertEqual(AppModel.describeFetch(URLError(.notConnectedToInternet)), AppModel.unreachableAdvice)
        XCTAssertEqual(AppModel.describeFetch(APIError.http(status: 502)), "The broker answered HTTP 502.")
    }

    func testNotificationPreview() {
        XCTAssertTrue(NotificationPreview(title: "", subtitle: "", body: "").isEmpty)
        XCTAssertFalse(NotificationPreview(title: "svc", subtitle: "", body: "").isEmpty)
    }

    // MARK: - A request opened from a notification (AppModel's lookups)

    private func pending(_ id: String) -> PendingRequest {
        PendingRequest(id: id, mode: "http", created: 0, expires: 60, credentials: ["svc"],
                       client: .init(name: "bot", id: nil), notified: true)
    }

    /// The shared model, signed in with a list shown (the test host has no broker: no feed).
    private func readyModel(requests: [PendingRequest] = [], version: Int? = 3) -> AppModel {
        let model = AppModel.shared
        model.handle(.signInRequired)       // clears the list state
        model.needsSignInAgain = false
        model.state = .ready
        model.requests = requests
        model.listVersion = version
        return model
    }

    override func tearDown() async throws {
        AppModel.shared.handle(.signInRequired)
        AppModel.shared.needsSignInAgain = false
        try await super.tearDown()
    }

    /// Tapping a notification with an old list shown (back from the background) says "Loading request…" at once,
    /// never "expired" until the fetch answers.
    func testOpenSaysLoadingAtOnce() async {
        let model = readyModel(requests: [pending("old")])
        XCTAssertEqual(model.requestScreen("new"), .gone)       // a screen opened from the list goes by the list
        let lookup = model.open("new", preview: NotificationPreview(title: "svc", subtitle: "", body: ""))
        XCTAssertEqual(model.path, [.request("new")])
        XCTAssertEqual(model.requestScreen("new"), .loading(slow: false))
        XCTAssertEqual(model.notificationPreviews["new"]?.title, "svc")
        // No broker here: the fetch fails, with a retry, never "expired".
        _ = await lookup.value
        XCTAssertEqual(model.requestScreen("new"), .failed("Sign in to ASB Approver to see this request."))
    }

    /// Opening another request mid-fetch drops the first one's lookup, and its late answer is not written back.
    func testOpeningAnotherRequestDropsTheEarlierLookup() async {
        let model = readyModel()
        let first = model.open("a")
        let second = model.open("b")
        XCTAssertEqual(Set(model.lookups.keys), ["b"])
        _ = await first.value
        _ = await second.value
        XCTAssertNil(model.lookups["a"])
        XCTAssertEqual(model.path, [.request("b")])
    }

    /// A page with the request answers a failed lookup: when the request later leaves the list it is "gone", not
    /// "Couldn't load this request" again.
    func testAPageWithTheRequestAnswersAFailedLookup() {
        let model = readyModel()
        model.path = [.request("a")]
        model.lookups["a"] = .failed("timed out")
        model.handle(.page(PendingPage(version: 5, requests: [pending("a")])))
        XCTAssertEqual(model.lookups["a"], .done(version: 5))
        XCTAssertEqual(model.requestScreen("a"), .loaded(pending("a")))
        model.handle(.page(PendingPage(version: 6, requests: [])))
        XCTAssertEqual(model.requestScreen("a"), .gone)
    }

    /// When the broker answers again, only the request screen still shown retries its failed lookup.
    func testOnlyTheOpenScreenRetriesAFailedLookup() {
        let model = readyModel()
        model.path = [.request("a")]
        model.lookups["a"] = .failed("timed out")
        model.lookups["b"] = .failed("timed out")       // its screen was closed
        model.handle(.page(PendingPage(version: 7, requests: [])))
        XCTAssertEqual(model.lookups["a"], .running(slow: false))
        XCTAssertEqual(model.lookups["b"], .failed("timed out"))
    }

    /// Before the first page the list says loading, not "Nothing is waiting"; a page answers it.
    func testListIsLoadingUntilTheFirstPage() {
        let model = readyModel(version: nil)
        XCTAssertNil(model.listVersion)
        XCTAssertFalse(model.isRefreshing)
        model.handle(.page(PendingPage(version: 2, requests: [])))
        XCTAssertEqual(model.listVersion, 2)
    }

    /// "Open to enter value" on the happy path: the feed applies the fetched page before the lookup's fetch resumes
    /// (that page answers the lookup, so the fetch returns nothing), and the request is still found in the list.
    func testEnterValueFindsTheRequestWhenThePageAnsweredTheLookupFirst() async {
        let model = readyModel()
        let lookup = model.open("a")
        // The feed's page arrives first (as `fetchNow` yields it before returning).
        model.handle(.page(PendingPage(version: 4, requests: [pending("a")])))
        XCTAssertEqual(model.lookups["a"], .done(version: 4))
        let page = await lookup.value
        XCTAssertNil(page)
        XCTAssertEqual(model.entryRequest("a", lookedUp: page)?.id, "a")
        // Not once its screen is no longer the one shown.
        model.path = []
        XCTAssertNil(model.entryRequest("a", lookedUp: page))
        model.path = [.request("a")]
        XCTAssertEqual(model.entryRequest("a", lookedUp: PendingPage(version: 4, requests: [pending("a")]))?.id, "a")
    }

    /// After a broker restart the list's version follows the feed down, so a lookup answered by the restarted
    /// broker still waits for its page before it can say "gone".
    func testListVersionFollowsABrokerRestart() {
        let model = readyModel(version: 9)
        model.handle(.page(PendingPage(version: 1, requests: [])))
        XCTAssertEqual(model.listVersion, 1)
        model.path = [.request("a")]
        model.lookups["a"] = .done(version: 2)
        XCTAssertEqual(model.requestScreen("a"), .loading(slow: false))
    }
}
