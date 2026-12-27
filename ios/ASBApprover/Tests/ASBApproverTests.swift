import UIKit
import UserNotifications
import XCTest
import ASBApproverKit
@testable import ASBApprover

@MainActor
final class ASBApproverTests: XCTestCase {
    func testEveryBrokerCategoryIsRegistered() {
        let ids = Set(PromptNotifications.categories().map(\.identifier))
        XCTAssertEqual(ids, Set(PromptCategory.all + PromptCategory.grantMinutes.map(PromptCategory.grant(minutes:))))
    }

    /// The expanded notification (the Content extension) takes every prompt category but ASB_NONE (notices), and
    /// leaves taps to the app.
    func testContentExtensionCoversEveryPromptCategory() throws {
        let url = try XCTUnwrap(Bundle.main.builtInPlugInsURL?
            .appendingPathComponent("ASBApproverContent.appex/Info.plist"))
        let plist = try XCTUnwrap(NSDictionary(contentsOf: url) as? [String: Any])
        let ext = try XCTUnwrap(plist["NSExtension"] as? [String: Any])
        XCTAssertEqual(ext["NSExtensionPointIdentifier"] as? String, "com.apple.usernotifications.content-extension")
        let attrs = try XCTUnwrap(ext["NSExtensionAttributes"] as? [String: Any])
        let cats = Set(try XCTUnwrap(attrs["UNNotificationExtensionCategory"] as? [String]))
        let prompts = Set(PromptCategory.all + PromptCategory.grantMinutes.map(PromptCategory.grant(minutes:)))
        XCTAssertEqual(cats, prompts.subtracting([PromptCategory.none]))
        XCTAssertEqual(attrs["UNNotificationExtensionUserInteractionEnabled"] as? Bool, false)
        XCTAssertEqual(attrs["UNNotificationExtensionDefaultContentHidden"] as? Bool, true)
    }

    /// Its Review button is the banner's: the app opens the request for it.
    func testExpandedOpenIsTheBannersReview() {
        XCTAssertEqual(ExpandedPrompt.openAction, PromptNotifications.reviewAction)
        XCTAssertEqual(ExpandedPrompt.enterValueAction, PromptNotifications.enterValueAction)
    }

    func testTheExpandedDemosAreApprovable() {
        // The screenshots show the Approve buttons: their requests must fit the notification whole.
        XCTAssertTrue(ExpandedPrompt.approvable(Demo.expandedHTTP))
        XCTAssertTrue(ExpandedPrompt.approvable(Demo.execRequest))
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
        // Approve needs an unlocked iPhone and nothing more, whatever the risk.
        let approve = try XCTUnwrap(actions(PromptCategory.approveDeny).first)
        XCTAssertTrue(approve.options.contains(.authenticationRequired))
        XCTAssertFalse(approve.options.contains(.foreground))
        // A locked iPhone that hides previews shows this, never the credential names.
        XCTAssertEqual(Set(cats.values.map(\.hiddenPreviewsBodyPlaceholder)), [PromptNotifications.hiddenPreviewsPlaceholder])
        // "Allow N min" + Deny: the N in the title and in the action id, unlocked like Approve.
        let allow = actions(PromptCategory.grant(minutes: 30))
        XCTAssertEqual(allow.map(\.identifier), ["asb.grant.30", "deny"])
        XCTAssertEqual(allow.first?.title, "Allow 30 min")
        XCTAssertEqual(actions(PromptCategory.grant(minutes: 60)).first?.title, "Allow 1 hr")
        XCTAssertTrue(try XCTUnwrap(allow.first).options.contains(.authenticationRequired))
        XCTAssertFalse(try XCTUnwrap(allow.first).options.contains(.foreground))
        let deny = try XCTUnwrap(actions(PromptCategory.deny).first)
        XCTAssertFalse(deny.options.contains(.authenticationRequired))
        XCTAssertTrue(deny.options.contains(.destructive))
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
                               actions: [.deny, .approve, .grant(kind: .exact, minutes: 15)],
                               grantLabels: ["exact": "this exact request"])
        let c = ApprovalChoices(request: r)
        XCTAssertEqual(c.durations, [.once, .minutes(15)])
        XCTAssertTrue(RequestDetailView.alwaysMessage(r, .always).contains("laptop"))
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
}
