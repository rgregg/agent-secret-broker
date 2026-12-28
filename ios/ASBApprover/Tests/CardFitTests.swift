import UIKit
import XCTest
import ASBApproverKit
@testable import ASBApprover

/// The expanded card laid out for real (`CardFit`) at iPhone sizes: the usual requests are approvable from it, and
/// what is really too tall is sent to the app with the true reason.
@MainActor
final class CardFitTests: XCTestCase {
    /// A card `width` points wide (the notification's width) on a screen `height` points tall; the extension's
    /// window reports no safe area.
    struct Phone {
        let name: String
        let width: CGFloat
        let screen: CGSize
        var idiom: UIUserInterfaceIdiom = .phone
    }

    static let iPhone16Pro = Phone(name: "iPhone 16 Pro", width: 370, screen: CGSize(width: 402, height: 874))  // 1701's
    static let iPhone16 = Phone(name: "iPhone 16", width: 361, screen: CGSize(width: 393, height: 852))
    static let iPhoneSE = Phone(name: "iPhone SE", width: 343, screen: CGSize(width: 375, height: 667))
    static let iPhone16ProLandscape = Phone(name: "iPhone 16 Pro landscape", width: 370,
                                            screen: CGSize(width: 874, height: 402))
    static let iPadPro = Phone(name: "iPad Pro 13-inch", width: 500, screen: CGSize(width: 1032, height: 1376),
                               idiom: .pad)

    func available(on p: Phone) -> CGFloat {
        CardFit.availableHeight(screen: p.screen, insets: .zero, idiom: p.idiom)
    }

    func layout(_ r: PendingRequest, on p: Phone, contentSize: UIContentSizeCategory = .large) -> CardLayout {
        CardFit.layout(for: r, width: p.width, available: available(on: p), contentSize: contentSize)
    }

    /// TestFlight 1701's script.
    func shortScript() -> PendingRequest {
        request("exec", review: script("echo \"host: $(hostname)\"\necho \"date: $(date)\"\nuptime\n"),
                target: "run on 10.0.1.175 as ryan: a script", actions: Self.hostGrants)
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

    /// TestFlight 1701: a four-line `asb exec --script` showed "a script" and "does not fit". It is approvable now
    /// (with Approve and Deny at least), its script on the card.
    func testAShortScriptIsApprovable() {
        let r = shortScript()
        for p in [Self.iPhone16Pro, Self.iPhone16] {
            let l = layout(r, on: p)
            XCTAssertTrue(ExpandedPrompt.approvable(r, layout: l),
                          "\(p.name): \(ExpandedPrompt.appReason(r, layout: l) ?? "")")
            let display = ExpandedPrompt.approvalDisplay(r, layout: l) ?? ""
            XCTAssertTrue(display.contains("| uptime"), p.name)
            // All of it, wrapped to the card: the script's SHA-256 and the warning under it too.
            let flat = display.filter { !$0.isWhitespace }
            XCTAssertTrue(flat.contains(String(repeating: "0f", count: 32)), p.name)
            XCTAssertTrue(flat.contains(Self.warning.filter { !$0.isWhitespace }), p.name)
            XCTAssertEqual(ExpandedPrompt.actions(for: r, layout: l).first?.decision, .approve, p.name)
        }
    }

    /// A script that really is too tall is the app's, and the card says why (its length), not something vaguer.
    func testALongScriptIsTheAppsWithTheTrueReason() {
        let body = (1...60).map { "echo step \($0)" }.joined(separator: "\n")
        let r = request("exec", review: script(body), actions: Self.hostGrants)
        for p in [Self.iPhone16Pro, Self.iPhoneSE] {
            let l = layout(r, on: p)
            XCTAssertFalse(ExpandedPrompt.approvable(r, layout: l), p.name)
            let reason = ExpandedPrompt.appReason(r, layout: l) ?? ""
            XCTAssertTrue(reason.contains("lines") && reason.contains("too tall"), "\(p.name): \(reason)")
            XCTAssertEqual(ExpandedPrompt.actions(for: r, layout: l).map(\.title), ["Open in app", "Deny"], p.name)
        }
    }

    /// The other kinds on an iPhone: a remote command, a root command with its question, an http request with
    /// headers and a body.
    func testTheUsualKindsAreApprovableOnAnIPhone() {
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
        // On an iPhone SE's short screen the 12-line http request (URL, two headers, a 4-line body) is too tall
        // even with Approve and Deny alone: it is the app's there, with its line count.
        let se = layout(http, on: Self.iPhoneSE)
        XCTAssertFalse(ExpandedPrompt.approvable(http, layout: se))
        let reason = ExpandedPrompt.appReason(http, layout: se) ?? ""
        XCTAssertTrue(reason.contains("lines") && reason.contains("too tall"), reason)
        for (p, kinds) in [(Self.iPhone16Pro, [exec, sudo, http]), (Self.iPhone16, [exec, sudo, http]),
                           (Self.iPhoneSE, [exec, sudo])] {
            for r in kinds {
                let l = layout(r, on: p)
                XCTAssertTrue(ExpandedPrompt.approvable(r, layout: l),
                              "\(p.name) \(r.mode): \(ExpandedPrompt.appReason(r, layout: l) ?? "")")
            }
        }
        // On a roomy screen the full card, timed and Always approvals included.
        XCTAssertFalse(layout(http, on: Self.iPhone16Pro).trimmed)
    }

    /// No width yet (not laid out): nothing is approvable, and the reason does not guess at a length.
    func testNoWidthApprovesNothing() {
        let r = request("sudo", review: "Run as root:\n\nreboot", confirm: "Run as root?")
        let l = CardFit.layout(for: r, width: 0, available: 800, contentSize: .large)
        XCTAssertFalse(ExpandedPrompt.approvable(r, layout: l))
        XCTAssertTrue(l.pending)
        XCTAssertFalse(ExpandedPrompt.appReason(r, layout: l)?.contains("lines") ?? true)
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
        XCTAssertEqual(CardFit.availableHeight(screen: CGSize(width: 1133, height: 744), insets: .zero, idiom: .pad),
                       744 - 24 - 20 - c)
    }

    /// On its side a phone has no room for a script with its buttons: the app's, with its length as the reason.
    func testALandscapePhoneSendsAScriptToTheApp() {
        let r = shortScript()
        let l = layout(r, on: Self.iPhone16ProLandscape)
        XCTAssertFalse(ExpandedPrompt.approvable(r, layout: l))
        let reason = ExpandedPrompt.appReason(r, layout: l) ?? ""
        XCTAssertTrue(reason.contains("lines") && reason.contains("too tall"), reason)
    }

    /// An iPad's tall screen does not make a long script approvable: its sheet is capped.
    func testAnIPadDoesNotCountItsWholeScreen() {
        let body = (1...50).map { "echo step \($0)" }.joined(separator: "\n")
        let r = request("exec", review: script(body), actions: Self.hostGrants)
        let l = layout(r, on: Self.iPadPro)
        XCTAssertFalse(ExpandedPrompt.approvable(r, layout: l))
        XCTAssertTrue((ExpandedPrompt.appReason(r, layout: l) ?? "").contains("too tall"))
        // The short one still is.
        XCTAssertTrue(ExpandedPrompt.approvable(shortScript(), layout: layout(shortScript(), on: Self.iPadPro)))
    }

    /// Larger text: the button rows grow with it, so a card is never approvable at a larger size where it was not
    /// at the default one; an accessibility size is the app's.
    func testTheTextSizeIsCounted() {
        XCTAssertEqual(CardFit.buttonHeight(contentSize: .large), CardFit.buttonHeight)
        let xxxl = CardFit.buttonHeight(contentSize: .extraExtraExtraLarge)
        XCTAssertGreaterThan(xxxl, CardFit.buttonHeight + 10)
        XCTAssertGreaterThanOrEqual(CardFit.buttonHeight(contentSize: .extraLarge), CardFit.buttonHeight)

        let r = shortScript()
        let p = Self.iPhone16Pro
        let large = layout(r, on: p)
        let big = layout(r, on: p, contentSize: .extraExtraExtraLarge)
        if ExpandedPrompt.approvable(r, layout: big) {
            // What it was approved with fits at that size, rows and all.
            XCTAssertTrue(ExpandedPrompt.approvable(r, layout: large))
            let buttons = ExpandedPrompt.actions(for: r, layout: big)
            let card = CardFit.height(of: r, buttons: buttons, layout: big, width: p.width,
                                      contentSize: .extraExtraExtraLarge)
            XCTAssertLessThanOrEqual(card + CGFloat(buttons.count) * xxxl, available(on: p))
        } else {
            XCTAssertTrue((ExpandedPrompt.appReason(r, layout: big) ?? "").contains("too tall"))
        }
        // The card itself is taller at the larger size.
        let buttons = ExpandedPrompt.actions(for: r, layout: large)
        XCTAssertGreaterThan(CardFit.height(of: r, buttons: buttons, layout: large, width: p.width,
                                            contentSize: .extraExtraExtraLarge),
                             CardFit.height(of: r, buttons: buttons, layout: large, width: p.width,
                                            contentSize: .large))
        // An accessibility size: the app's, saying so.
        let a11y = layout(r, on: p, contentSize: .accessibilityMedium)
        XCTAssertTrue(a11y.largeText)
        XCTAssertFalse(ExpandedPrompt.approvable(r, layout: a11y))
        XCTAssertTrue((ExpandedPrompt.appReason(r, layout: a11y) ?? "").contains("text size"))
    }

    /// A notice (a refusal, a change) is measured with the card that shows it.
    func testANoticeIsMeasured() {
        let r = shortScript()
        let p = Self.iPhone16Pro
        let l = layout(r, on: p)
        let buttons = ExpandedPrompt.actions(for: r, layout: l)
        let bare = CardFit.height(of: r, buttons: buttons, layout: l, width: p.width, contentSize: .large)
        let noticed = CardFit.height(of: r, buttons: buttons, layout: l, width: p.width, contentSize: .large,
                                     notice: "Not approved: Face ID or the passcode was not confirmed.")
        XCTAssertGreaterThan(noticed, bare + 10)
        // Too little room for the card with its notice: the app's, though it fits without.
        let room = bare + CGFloat(buttons.count) * CardFit.buttonHeight
        XCTAssertEqual(CardFit.layout(for: r, width: p.width, available: room, contentSize: .large), l)
        let tight = CardFit.layout(for: r, width: p.width, available: room, contentSize: .large,
                                   notice: "Not approved: Face ID or the passcode was not confirmed.")
        XCTAssertNotEqual(tight, l)
    }
}
