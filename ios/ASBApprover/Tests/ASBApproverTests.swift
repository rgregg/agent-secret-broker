import UserNotifications
import XCTest
import ASBApproverKit
@testable import ASBApprover

@MainActor
final class ASBApproverTests: XCTestCase {
    func testEveryBrokerCategoryIsRegistered() {
        let ids = Set(PromptNotifications.categories().map(\.identifier))
        XCTAssertEqual(ids, Set(PromptCategory.all))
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
        XCTAssertEqual(AppModel.deviceLabel(""), "iphone")
        let vendor = UUID(uuidString: "ABCD1234-0000-0000-0000-000000000000")
        XCTAssertEqual(AppModel.deviceName(name: "iPhone", model: "iPhone", vendorID: vendor), "iPhone ABCD")
        XCTAssertEqual(AppModel.deviceName(name: "Ryan’s iPhone", model: "iPhone", vendorID: vendor), "Ryan’s iPhone")
        XCTAssertEqual(AppModel.deviceName(name: "iPhone", model: "iPhone", vendorID: nil), "iPhone")
        XCTAssertTrue(APIClient.isValidDevice("iphone:" + AppModel.deviceLabel(String(repeating: "x", count: 200))))
    }

    @MainActor
    func testUnreachableSaysTailscale() {
        XCTAssertTrue(AppModel.describe(URLError(.cannotConnectToHost)).contains("Tailscale"))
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
}
