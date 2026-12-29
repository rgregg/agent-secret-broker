import XCTest

/// The expanded notification really shows: the app posts a prompt notification (its Debug launch argument), the test
/// opens it from the Home Screen with a long press, and the Content extension's own text must be on screen. A
/// controller that iOS never shows (it falls back to the plain notification text) fails here, which no unit test of
/// the controller can see.
final class ExpandedNotificationUITests: XCTestCase {
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")

    override func setUp() {
        continueAfterFailure = false
    }

    func testTheExpandedNotificationShowsTheCard() throws {
        let app = XCUIApplication()
        app.launchArguments = ["-asb-test-notification"]
        app.launch()

        // The notification permission alert (a fresh simulator asks once).
        let allow = springboard.alerts.buttons["Allow"]
        if allow.waitForExistence(timeout: 8) {
            allow.tap()
        }
        XCUIDevice.shared.press(.home)

        let banner = springboard.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS %@", "UI test prompt")).firstMatch
        XCTAssertTrue(banner.waitForExistence(timeout: 20), "the prompt notification was never shown")
        keep("banner")
        banner.press(forDuration: 1.5)

        // The card's own text: the request the notification carries (the app's Debug fixture, a remote command),
        // shown ready with the card's buttons.
        let card = springboard.descendants(matching: .any).matching(NSPredicate(
            format: "label CONTAINS %@", "Restarts the nginx service")).firstMatch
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
        XCTAssertTrue(springboard.buttons["Approve"].exists, "the card's Approve button is missing")
        XCTAssertTrue(springboard.buttons["More details"].exists, "the card's More details button is missing")
    }

    private func keep(_ name: String) {
        let shot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        shot.name = name
        shot.lifetime = .keepAlways
        add(shot)
    }
}
