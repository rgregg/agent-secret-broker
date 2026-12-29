import UIKit
import XCTest
import ASBApproverKit
@testable import ASBApprover

/// The expanded card laid out for real (`CardFit`, `ExpandedView`) at iPhone and iPad sizes, upright and on their
/// side, at the default and large text sizes: every usual request has Approve, Decline and More details whatever its
/// length, and a card too tall for the screen is held to the height that keeps those buttons on it.
@MainActor
final class CardFitTests: XCTestCase {
    /// A card `width` points wide (the notification's width) on a screen of `screen` points; the extension's
    /// window reports no safe area.
    struct Device {
        let name: String
        let width: CGFloat
        let screen: CGSize
        var idiom: UIUserInterfaceIdiom = .phone
    }

    static let iPhone16Pro = Device(name: "iPhone 16 Pro", width: 370, screen: CGSize(width: 402, height: 874))
    static let iPhone16ProLandscape = Device(name: "iPhone 16 Pro landscape", width: 370,
                                             screen: CGSize(width: 874, height: 402))
    static let iPhoneSE = Device(name: "iPhone SE", width: 343, screen: CGSize(width: 375, height: 667))
    static let iPhoneSELandscape = Device(name: "iPhone SE landscape", width: 343, screen: CGSize(width: 667, height: 375))
    static let iPadPro = Device(name: "iPad Pro 13-inch", width: 500, screen: CGSize(width: 1032, height: 1376),
                                idiom: .pad)
    static let iPadProLandscape = Device(name: "iPad Pro 13-inch landscape", width: 500,
                                         screen: CGSize(width: 1376, height: 1032), idiom: .pad)
    static let iPadMiniLandscape = Device(name: "iPad mini landscape", width: 500,
                                          screen: CGSize(width: 1133, height: 744), idiom: .pad)
    static let devices = [iPhone16Pro, iPhone16ProLandscape, iPhoneSE, iPhoneSELandscape, iPadPro, iPadProLandscape,
                          iPadMiniLandscape]
    static let textSizes: [UIContentSizeCategory] = [.large, .extraExtraExtraLarge, .accessibilityMedium,
                                                     .accessibilityExtraExtraExtraLarge]
    static let three = ["Approve", "Decline", "More details"]

    func available(on d: Device) -> CGFloat {
        CardFit.availableHeight(screen: d.screen, insets: .zero, idiom: d.idiom)
    }

    static let warning = "An agent asked the broker to run this on a remote host over SSH. The text shown is exactly "
        + "what will run. Approve only a command you recognise and meant to allow."

    func request(_ mode: String, review: String?, confirm: String? = nil, target: String = "x",
                 actions: [Decision] = [.deny, .approve], details: JSONValue? = nil,
                 complete: Bool? = nil) -> PendingRequest {
        PendingRequest(id: "r-" + mode, mode: mode, created: Date().timeIntervalSince1970,
                       expires: Date().timeIntervalSince1970 + 300, credentials: ["agent-ssh"],
                       client: .init(name: "sheridan-dev-box", id: "c1"), risk: .init(level: "low", reasons: []),
                       target: target, details: details, notified: true, bannerActions: [.deny], actions: actions,
                       review: review.map { Review(text: $0, confirm: confirm, digest: String(repeating: "a", count: 64)) },
                       grantLabels: ["host": "every remote command on 10.0.1.175 as ryan from sheridan-dev-box"],
                       prompt: .init(credential: "agent-ssh",
                                     description: "Running a script on a remote server over SSH. The script checks "
                                         + "the server's status and prints its hostname and current time.",
                                     short: "Runs a script", ai: true, risk: "low", machine: "sheridan-dev-box"),
                       targetComplete: complete)
    }

    func script(_ body: String) -> String {
        "Run on 10.0.1.175 as ryan (port 22, timeout 60s) for sheridan-dev-box:\n\n"
            + "bash script, SHA-256 " + String(repeating: "0f", count: 32) + ", every line after `| `:\n\n"
            + body.split(separator: "\n", omittingEmptySubsequences: false).map { "| " + $0 }.joined(separator: "\n")
            + "\n\n" + Self.warning
    }

    static let hostGrants: [Decision] = [.deny, .approve, .grant(kind: .host, minutes: 15),
                                         .grant(kind: .host, minutes: 60), .grant(kind: .host, minutes: 240)]

    /// TestFlight 1701's four-line script.
    func shortScript() -> PendingRequest {
        request("exec", review: script("echo \"host: $(hostname)\"\necho \"date: $(date)\"\nuptime\n"),
                target: "run on 10.0.1.175 as ryan: a script", actions: Self.hostGrants)
    }

    func longScript(_ lines: Int = 60) -> PendingRequest {
        request("exec", review: script((1...lines).map { "echo step \($0)" }.joined(separator: "\n")),
                actions: Self.hostGrants)
    }

    func usualKinds() -> [PendingRequest] {
        let exec = request("exec", review: "Run on 10.0.1.175 as ryan (port 22, timeout 60s) for sheridan-dev-box:\n\n"
                           + "systemctl status nginx --no-pager\n\n" + Self.warning, actions: Self.hostGrants)
        let sudo = request("sudo", review: "Run as root on sheridan-dev-box:\n\n/usr/sbin/resize2fs /dev/sda1\n\n"
                           + "A helper on the requesting machine asked to run this command as root. The command text "
                           + "is exactly what will run. Approve only a command you expected.",
                           confirm: "Run this command as root on sheridan-dev-box?")
        let body = "{\n  \"event\": \"REQUEST_CHANGES\",\n  \"body\": \"Please fix the failing test.\"\n}"
        let http = request("http", review: nil, target: "POST https://api.github.com/repos/example/app/pulls/12/reviews",
                           actions: [.deny, .approve, .grant(kind: .ceiling, minutes: 15), .always],
                           details: .object([
                               "headers": .array([.array([.string("Authorization"), .string("Bearer {{GITHUB_TOKEN}}")]),
                                                  .array([.string("Accept"), .string("application/vnd.github+json")])]),
                               "headersTruncated": .bool(false),
                               "body": .object(["kind": .string("text"), "text": .string(body),
                                                "truncated": .bool(false)]),
                           ]), complete: true)
        return [shortScript(), longScript(), longScript(400), exec, sudo, http]
    }

    /// TestFlight 1801: some cards still had no Approve. Now every usual kind has the three buttons, short or long
    /// (the buttons never depend on the screen or the text size: nothing here takes either).
    func testEveryUsualRequestHasTheThreeButtons() {
        for r in usualKinds() {
            XCTAssertTrue(ExpandedPrompt.approvable(r), "\(r.mode): \(ExpandedPrompt.appReason(r) ?? "")")
            XCTAssertEqual(ExpandedPrompt.actions(for: r).map(\.title), Self.three, r.mode)
        }
    }

    /// On every device, upright and on its side, at every text size: a card too tall for the screen with its three
    /// buttons is held to the budget (and measures no taller), so the buttons stay on screen.
    func testATallCardIsHeldToTheBudget() {
        for d in Self.devices {
            for size in Self.textSizes {
                let budget = CardFit.cardBudget(available: available(on: d), buttons: 3, contentSize: size)
                XCTAssertGreaterThanOrEqual(budget, CardFit.minCardHeight, "\(d.name) \(size.rawValue)")
                for r in usualKinds() {
                    let state = ExpandedState.ready(r, ExpandedPrompt.actions(for: r))
                    let natural = CardFit.height(of: state, width: d.width, contentSize: size)
                    guard natural > budget else { continue }
                    let held = CardFit.height(of: state, width: d.width, contentSize: size, maxHeight: budget)
                    XCTAssertLessThanOrEqual(held, budget + 0.5, "\(d.name) \(size.rawValue) \(r.mode)")
                }
            }
        }
    }

    /// The budget leaves room for the three buttons wherever there is any: card plus rows within what the screen
    /// has.
    func testTheBudgetLeavesRoomForTheButtons() {
        for d in Self.devices {
            for size in Self.textSizes {
                let room = available(on: d)
                let budget = CardFit.cardBudget(available: room, buttons: 3, contentSize: size)
                let rows = 3 * CardFit.buttonHeight(contentSize: size)
                if room - rows >= CardFit.minCardHeight {
                    XCTAssertLessThanOrEqual(budget + rows, room, "\(d.name) \(size.rawValue)")
                } else {
                    XCTAssertEqual(budget, CardFit.minCardHeight, "\(d.name) \(size.rawValue)")
                }
            }
        }
    }

    /// A review's question, which approving answers, fits the usual screens; where it cannot be shown whole (a
    /// budget smaller than the question), the controller withholds Approve.
    func testTheQuestionFitsOrApproveIsWithheld() {
        let sudo = usualKinds().first { $0.mode == "sudo" }!
        XCTAssertNotNil(ExpandedPrompt.questionLine(sudo))
        for d in [Self.iPhone16Pro, Self.iPhone16ProLandscape, Self.iPhoneSE, Self.iPadPro, Self.iPadProLandscape] {
            let budget = CardFit.cardBudget(available: available(on: d), buttons: CardFit.buttonRows, contentSize: .large)
            XCTAssertTrue(CardFit.questionFits(sudo, width: d.width, contentSize: .large, budget: budget), d.name)
        }
        XCTAssertFalse(CardFit.questionFits(sudo, width: Self.iPhoneSE.width, contentSize: .large,
                                            budget: CardFit.minCardHeight))
        // No question: nothing to fit.
        XCTAssertTrue(CardFit.questionFits(shortScript(), width: 343, contentSize: .large, budget: 0))
    }

    /// A short script fits an iPhone whole (nothing is cut); a 400-line one does not, on any device.
    func testShortFitsWholeLongIsCut() {
        let short = shortScript()
        let budget = CardFit.cardBudget(available: available(on: Self.iPhone16Pro), buttons: 3, contentSize: .large)
        XCTAssertLessThanOrEqual(CardFit.height(of: .ready(short, ExpandedPrompt.actions(for: short)),
                                                width: Self.iPhone16Pro.width, contentSize: .large), budget)
        let long = longScript(400)
        for d in Self.devices {
            let b = CardFit.cardBudget(available: available(on: d), buttons: 3, contentSize: .large)
            XCTAssertGreaterThan(CardFit.height(of: .ready(long, ExpandedPrompt.actions(for: long)), width: d.width,
                                                contentSize: .large), b, d.name)
        }
    }

    /// The height counted on: a Face ID iPhone's safe area upright and on its side, a Home button iPhone's status
    /// bar, an iPad's sheet whatever the screen.
    func testTheAvailableHeight() {
        let c = CardFit.chromeHeight
        XCTAssertEqual(available(on: Self.iPhone16Pro), 874 - 59 - 34 - c)
        XCTAssertEqual(available(on: Self.iPhone16ProLandscape), 402 - 20 - 21 - c)
        XCTAssertEqual(available(on: Self.iPhoneSE), 667 - 20 - c)
        // A window that does report its safe area: the larger of the two.
        XCTAssertEqual(CardFit.availableHeight(screen: Self.iPhone16Pro.screen,
                                               insets: UIEdgeInsets(top: 62, left: 0, bottom: 34, right: 0),
                                               idiom: .phone), 874 - 62 - 34 - c)
        // An iPad, upright, on its side, or a large external display under Stage Manager: capped alike.
        for screen in [CGSize(width: 1032, height: 1376), CGSize(width: 1376, height: 1032),
                       CGSize(width: 1920, height: 1080)] {
            XCTAssertEqual(CardFit.availableHeight(screen: screen, insets: .zero, idiom: .pad),
                           CardFit.padMaxHeight - c, "\(screen)")
        }
        // An iPad mini on its side is under the cap: its own height.
        XCTAssertEqual(available(on: Self.iPadMiniLandscape), 744 - 24 - 20 - c)
    }

    /// Larger text: the button rows grow with it, so the card's budget shrinks, and the card itself grows.
    func testTheTextSizeIsCounted() {
        XCTAssertEqual(CardFit.buttonHeight(contentSize: .large), CardFit.buttonHeight)
        let xxxl = CardFit.buttonHeight(contentSize: .extraExtraExtraLarge)
        XCTAssertGreaterThan(xxxl, CardFit.buttonHeight + 10)
        XCTAssertGreaterThan(CardFit.buttonHeight(contentSize: .accessibilityExtraExtraExtraLarge), xxxl)
        let room = available(on: Self.iPhone16Pro)
        XCTAssertGreaterThan(CardFit.cardBudget(available: room, buttons: 3, contentSize: .large),
                             CardFit.cardBudget(available: room, buttons: 3, contentSize: .extraExtraExtraLarge))
        let r = shortScript()
        let state = ExpandedState.ready(r, ExpandedPrompt.actions(for: r))
        XCTAssertGreaterThan(CardFit.height(of: state, width: Self.iPhone16Pro.width, contentSize: .extraExtraExtraLarge),
                             CardFit.height(of: state, width: Self.iPhone16Pro.width, contentSize: .large))
    }

    /// A notice (a refusal, a change) is part of the card's height, and is kept when the card is cut.
    func testANoticeIsMeasured() {
        let r = shortScript()
        let state = ExpandedState.ready(r, ExpandedPrompt.actions(for: r))
        let w = Self.iPhone16Pro.width
        let notice = "Not approved: Face ID or the passcode was not confirmed."
        let bare = CardFit.height(of: state, width: w, contentSize: .large)
        XCTAssertGreaterThan(CardFit.height(of: state, notice: notice, width: w, contentSize: .large), bare + 10)
        let budget: CGFloat = 200
        XCTAssertLessThanOrEqual(CardFit.height(of: state, notice: notice, width: w, contentSize: .large,
                                                maxHeight: budget), budget + 0.5)
    }
}
