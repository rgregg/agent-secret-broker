import UIKit
import XCTest
import ASBApproverKit
@testable import ASBApprover

/// The expanded notification's controller (`NotificationViewController`, the Content extension's principal class)
/// hosted as iOS hosts it: in its own window that takes the height the controller asks for
/// (`preferredContentSize`), at the notification's width. It must settle on a height the card and its buttons fit
/// in, and stop measuring.
@MainActor
final class ContentExtensionTests: XCTestCase {
    /// Stands in for the notification: resizes the extension's view (and its window) to the height it asks for.
    final class NotificationHost: UIViewController {
        let child: NotificationViewController
        var sizes: [CGSize] = []

        init(_ child: NotificationViewController) {
            self.child = child
            super.init(nibName: nil, bundle: nil)
        }

        required init?(coder: NSCoder) { nil }

        override func viewDidLoad() {
            super.viewDidLoad()
            addChild(child)
            view.addSubview(child.view)
            child.view.frame = CGRect(x: 0, y: 0, width: view.bounds.width, height: 200)
            child.didMove(toParent: self)
        }

        override func preferredContentSizeDidChange(forChildContentContainer container: any UIContentContainer) {
            super.preferredContentSizeDidChange(forChildContentContainer: container)
            let size = child.preferredContentSize
            sizes.append(size)
            child.view.frame = CGRect(origin: .zero, size: CGSize(width: view.bounds.width, height: size.height))
            view.window?.frame.size.height = max(size.height, 1)
        }
    }

    func host(width: CGFloat = 370) -> (NotificationHost, UIWindow) {
        let vc = NotificationViewController()
        let host = NotificationHost(vc)
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: width, height: 200))
        window.rootViewController = host
        window.makeKeyAndVisible()
        host.view.layoutIfNeeded()
        return (host, window)
    }

    func spin(_ seconds: TimeInterval) {
        RunLoop.main.run(until: Date().addingTimeInterval(seconds))
    }

    func request(_ mode: String, review: String, confirm: String? = nil) -> PendingRequest {
        PendingRequest(id: "r-" + mode, mode: mode, created: Date().timeIntervalSince1970,
                       expires: Date().timeIntervalSince1970 + 300, credentials: ["agent-ssh"],
                       client: .init(name: "sheridan-dev-box", id: "c1"), risk: .init(level: "low", reasons: []),
                       target: "run on 10.0.1.175 as ryan: a script", notified: true, bannerActions: [.deny],
                       actions: [.deny, .approve, .grant(kind: .risk, minutes: 15)],
                       review: Review(text: review, confirm: confirm, digest: String(repeating: "a", count: 64)),
                       prompt: .init(credential: "agent-ssh", description: "Runs a short script on 10.0.1.175.",
                                     short: "Runs a script", ai: true, risk: "low", machine: "sheridan-dev-box"),
                       quick: Quick(primary: .init(action: "approve", label: "Approve",
                                                   reviewed: String(repeating: "a", count: 64), confirm: confirm)))
    }

    /// Every state the card shows, a short and a long script, a question: the controller settles (a handful of
    /// measurements, not a loop) on a height above zero that leaves its buttons room.
    func testTheCardSettles() {
        let short = request("exec", review: "Run on 10.0.1.175 as ryan:\n\n| uptime\n| hostname")
        let long = request("exec", review: (1...200).map { "| echo \($0)" }.joined(separator: "\n"))
        let sudo = request("sudo", review: "Run as root:\n\nreboot", confirm: "Run this command as root?")
        let states: [(String, ExpandedState)] = [
            ("loading", .loading),
            ("short", .ready(short, ExpandedPrompt.actions(for: short))),
            ("long", .ready(long, ExpandedPrompt.actions(for: long))),
            ("question", .ready(sudo, ExpandedPrompt.actions(for: sudo))),
            ("settled", .settled(status: "approved")),
        ]
        for (name, state) in states {
            let (host, window) = host()
            let vc = host.child
            vc.model.header = .init(title: "agent-ssh", subtitle: "Low risk · sheridan-dev-box", body: "AI: Runs a script")
            vc.model.state = state
            spin(1.5)
            let settledAt = vc.resizes
            spin(1.5)
            XCTAssertEqual(vc.resizes, settledAt, "\(name): still measuring after 1.5 s (\(vc.resizes) times)")
            XCTAssertLessThan(settledAt, 20, "\(name): measured \(settledAt) times")
            XCTAssertGreaterThan(vc.preferredContentSize.height, 40, "\(name): \(vc.preferredContentSize)")
            XCTAssertEqual(vc.preferredContentSize.width, 370, name)
            // Never taller than its budget (the screen less the buttons): a card too tall for it is cut.
            XCTAssertLessThanOrEqual(vc.preferredContentSize.height, vc.cardBudget + 1, "\(name): \(vc.preferredContentSize)")
            if name == "long" {
                XCTAssertNotNil(vc.model.maxHeight, "the 200-line script was not cut to fit")
            }
            XCTAssertLessThan(host.sizes.count, 20, "\(name): asked for \(host.sizes.count) sizes: \(host.sizes.suffix(6))")
            window.isHidden = true
        }
    }
}
