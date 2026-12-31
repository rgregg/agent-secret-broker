import XCTest

/// The expanded notification really shows: the app posts a prompt notification (its Debug launch argument), the test
/// opens it from the Home Screen with a long press, and the Content extension's own text must be on screen. A
/// controller that iOS never shows (it falls back to the plain notification text) fails here, which no unit test of
/// the controller can see.
final class ExpandedNotificationUITests: XCTestCase {
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")

    private var app: XCUIApplication?

    override func setUp() {
        continueAfterFailure = false
    }

    /// Back to the Home Screen with the app gone, whatever the test did, so the next one starts clean.
    override func tearDown() {
        XCUIDevice.shared.press(.home)
        app?.terminate()
        app = nil
    }

    func testTheExpandedNotificationShowsTheCard() throws {
        try showsTheCard(fixture: nil, expect: "Restarts the nginx service")
    }

    /// A script for a remote host (`asb exec --script`, ASB_REVIEW), as the broker sends it: TestFlight 1901 showed
    /// only the notification's text and its Review… and Deny for this kind. Approve is there whatever its length.
    func testAnExecScriptShowsTheCard() throws {
        try showsTheCard(fixture: "exec-script", expect: "Does a thing")
    }

    /// The same with an 80-line script: taller than the screen, so the card is cut to fit.
    func testALongExecScriptShowsTheCardCut() throws {
        try showsTheCard(fixture: "exec-script-long", expect: "Does a thing", cut: true)
    }

    private func showsTheCard(fixture: String?, expect text: String, cut: Bool = false) throws {
        let app = XCUIApplication()
        self.app = app
        app.launchArguments = ["-asb-test-notification"] + (fixture.map { [$0] } ?? [])
        app.launch()

        // The notification permission alert (a fresh simulator asks once). The app posts the notification only
        // once it is in the background, so this wait never races it.
        let allow = springboard.alerts.buttons["Allow"]
        if allow.waitForExistence(timeout: 5) {
            allow.tap()
        }
        XCUIDevice.shared.press(.home)

        let banner = springboard.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS %@", "UI test prompt")).firstMatch
        XCTAssertTrue(banner.waitForExistence(timeout: 20), "the prompt notification was never shown")
        keep("banner")
        banner.press(forDuration: 1.5)

        // The card's own text, shown ready with the card's buttons.
        let card = springboard.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", text))
            .firstMatch
        let shown = card.waitForExistence(timeout: 15)
        keep("expanded")
        if !shown {
            print("springboard after the long press:\n\(springboard.debugDescription)")
        }
        XCTAssertTrue(shown, "the expanded notification did not show the card (the Content extension's view)")
        // Still there a moment later: not dropped after its first frame.
        sleep(3)
        keep("expanded-later")
        XCTAssertTrue(card.exists, "the card went away after it was shown")
        // The card's three buttons, on screen (not pushed off it by a card too tall for its budget).
        for title in ["Approve", "Deny", "More options"] {
            let button = springboard.buttons[title]
            XCTAssertTrue(button.exists, "the card's \(title) button is missing")
            XCTAssertTrue(button.isHittable, "the card's \(title) button is not on screen")
        }
        if cut {
            let more = springboard.descendants(matching: .any)
                .matching(NSPredicate(format: "label CONTAINS %@", "More options shows all of it")).firstMatch
            XCTAssertTrue(more.exists, "the long card was not cut to fit (no \"More options shows all of it\")")
        }
    }

    private func keep(_ name: String) {
        let shot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        shot.name = name
        shot.lifetime = .keepAlways
        add(shot)
    }
}
