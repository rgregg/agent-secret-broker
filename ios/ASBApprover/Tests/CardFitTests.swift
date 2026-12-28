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
        let height: CGFloat
    }

    static let iPhone16Pro = Phone(name: "iPhone 16 Pro", width: 370, height: 874)   // TestFlight 1701's
    static let iPhone16 = Phone(name: "iPhone 16", width: 361, height: 852)
    static let iPhoneSE = Phone(name: "iPhone SE", width: 343, height: 667)

    func layout(_ r: PendingRequest, on p: Phone) -> CardLayout {
        CardFit.layout(for: r, width: p.width, available: CardFit.availableHeight(screenHeight: p.height, insets: .zero),
                       contentSize: .large)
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
        let r = request("exec", review: script("echo \"host: $(hostname)\"\necho \"date: $(date)\"\nuptime\n"),
                        target: "run on 10.0.1.175 as ryan: a script", actions: Self.hostGrants)
        for p in [Self.iPhone16Pro, Self.iPhone16] {
            let l = layout(r, on: p)
            XCTAssertTrue(ExpandedPrompt.approvable(r, layout: l),
                          "\(p.name): \(ExpandedPrompt.appReason(r, layout: l) ?? "")")
            XCTAssertTrue(ExpandedPrompt.approvalDisplay(r, layout: l)?.contains("| uptime") ?? false, p.name)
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
        XCTAssertTrue(ExpandedPrompt.approvable(http, layout: se)
                      || (ExpandedPrompt.appReason(http, layout: se) ?? "").contains("lines"))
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

    /// No width yet (not laid out): nothing is approvable.
    func testNoWidthApprovesNothing() {
        let r = request("sudo", review: "Run as root:\n\nreboot", confirm: "Run as root?")
        let l = CardFit.layout(for: r, width: 0, available: 800, contentSize: .large)
        XCTAssertFalse(ExpandedPrompt.approvable(r, layout: l))
    }
}
