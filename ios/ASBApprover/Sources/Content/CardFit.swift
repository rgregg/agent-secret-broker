import SwiftUI
import UIKit
import ASBApproverKit

/// How tall the expanded card may be so its buttons (Approve, Decline, More details) stay on screen: the
/// notification cannot scroll, so the card shows what fits in this budget, AI summary first, and clips the rest
/// (`ExpandedView`). It never decides which buttons are offered. Compiled into the extension and the app (whose tests
/// lay the card out on the simulator at iPhone and iPad sizes).
@MainActor
enum CardFit {
    /// What the system takes besides the card and its buttons: the margin above the card, the gap to the button
    /// menu and the margin under it (a TestFlight build on an iPhone 16 Pro: about 18 + 15 + 20 points), with room
    /// to spare for the other places a notification expands (Notification Center, a banner pulled down).
    static let chromeHeight: CGFloat = 72
    /// One row of the button menu at the default text size (about 50 points on iOS 18), with room to spare. It
    /// grows with the text size (`buttonHeight(contentSize:)`).
    static let buttonHeight: CGFloat = 56
    /// The most an iPad's expanded notification is counted on, whatever the screen (it is a centered sheet, not
    /// the whole height, also on a large external display under Stage Manager).
    static let padMaxHeight: CGFloat = 720
    /// The least the card is given when the screen has no room for it and its buttons at all (an accessibility
    /// text size on a phone on its side): about its first line. Above that, the card always leaves the buttons
    /// their room.
    static let minCardHeight: CGFloat = 44
    /// The button rows the card leaves room for: always the three (Approve, Decline, More details), so its height
    /// does not jump while Face ID is asked (no buttons then) or after a button goes.
    static let buttonRows = 3

    /// A button row at `contentSize`: the menu's text is body text, so its rows grow with it (about 76 points at
    /// the largest non-accessibility size, room for a two-line title).
    static func buttonHeight(contentSize: UIContentSizeCategory) -> CGFloat {
        let traits = UITraitCollection(preferredContentSizeCategory: contentSize)
        return max(buttonHeight, UIFontMetrics(forTextStyle: .body).scaledValue(for: buttonHeight, compatibleWith: traits))
    }

    /// The height the card and its buttons may take on a `screen` (its size in the current orientation). The
    /// extension's own window often reports no safe area, so the device's is the least counted: a Face ID
    /// iPhone's (long edge 800 points or more) is 59 above and 34 below upright, a status bar's margin and the
    /// 21-point home indicator on its side; a status bar's on a Home button iPhone (an SE); an iPad's status bar
    /// and home indicator, capped at `padMaxHeight`.
    static func availableHeight(screen: CGSize, insets: UIEdgeInsets, idiom: UIUserInterfaceIdiom) -> CGFloat {
        let landscape = screen.width > screen.height
        let least: (top: CGFloat, bottom: CGFloat)
        if idiom == .pad {
            least = (24, 20)
        } else if max(screen.width, screen.height) >= 800 {
            least = landscape ? (20, 21) : (59, 34)
        } else {
            least = (20, 0)
        }
        var usable = screen.height - max(insets.top, least.top) - max(insets.bottom, least.bottom)
        if idiom == .pad {
            usable = min(usable, padMaxHeight)
        }
        return max(usable - chromeHeight, 0)
    }

    /// The card's height budget: `available` less a row for each of `buttons` at `contentSize`, never under
    /// `minCardHeight`.
    static func cardBudget(available: CGFloat, buttons: Int, contentSize: UIContentSizeCategory) -> CGFloat {
        max(available - CGFloat(buttons) * buttonHeight(contentSize: contentSize), minCardHeight)
    }

    /// Whether a review's question (`ExpandedPrompt.questionLine`) is on screen whole in a card held to `budget`:
    /// the question is the card's first line and gets its room before anything else, so a top-aligned clip keeps it
    /// whenever it, the card's padding and the "More details" line fit. No question: true.
    static func questionFits(_ r: PendingRequest, width: CGFloat, contentSize: UIContentSizeCategory,
                             budget: CGFloat) -> Bool {
        guard let line = ExpandedPrompt.questionLine(r) else { return true }
        let size = DynamicTypeSize(contentSize) ?? .large
        let probe = VStack(alignment: .leading, spacing: 12) {
            QuestionLine(text: line)
            StatusLine(symbol: "text.append", tint: .secondary, text: "More details shows all of it.")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .frame(maxWidth: 680, alignment: .leading)
        .dynamicTypeSize(...DynamicTypeSize.accessibility3)
        let host = UIHostingController(rootView: AnyView(probe.environment(\.dynamicTypeSize, size)))
        return host.sizeThatFits(in: CGSize(width: width, height: .greatestFiniteMagnitude)).height <= budget
    }

    /// The card's height as the extension draws it for `state` (with `notice`, if it shows one) at `contentSize`,
    /// `width` points wide: whole (`maxHeight` nil), or laid out held to `maxHeight` as the extension does once it
    /// is too tall (it then measures no taller).
    static func height(of state: ExpandedState, notice: String? = nil, header: ExpandedModel.Header = .init(),
                       width: CGFloat, contentSize: UIContentSizeCategory, maxHeight: CGFloat? = nil,
                       questionTooTall: Bool = false) -> CGFloat {
        let probe = ExpandedModel()
        probe.header = header
        probe.state = state
        probe.notice = notice
        probe.maxHeight = maxHeight
        probe.questionTooTall = questionTooTall
        let size = DynamicTypeSize(contentSize) ?? .large
        let host = UIHostingController(rootView: AnyView(ExpandedView(model: probe).environment(\.dynamicTypeSize, size)))
        return host.sizeThatFits(in: CGSize(width: width, height: .greatestFiniteMagnitude)).height
    }
}
