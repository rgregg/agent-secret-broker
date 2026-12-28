import SwiftUI
import UIKit
import ASBApproverKit

/// Whether a request's expanded card fits the screen with its buttons (the notification cannot scroll), measured by
/// laying the real `ExpandedView` out. Compiled into the extension and the app (whose tests measure it on the
/// simulator at iPhone sizes).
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

    /// A button row at `contentSize`: the menu's text is body text, so its rows grow with it (about 76 points at
    /// the largest non-accessibility size, room for a two-line title such as "Allow this host 15 min").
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

    /// The card's budget for `r` on a card `width` points wide with `available` points for it and its buttons:
    /// its columns from the width and the approval font, then the full card if it fits with all its buttons, else
    /// the card with Approve and Deny only (`trimmed`), else `lines` 0 (the request is the app's, and
    /// `ExpandedPrompt.appReason` says it is too tall). `notice` is a line the card will show above its buttons
    /// (a refusal, a change), measured with it. No width yet: nothing fits (`CardLayout.unmeasured`).
    static func layout(for r: PendingRequest?, width: CGFloat, available: CGFloat,
                       contentSize: UIContentSizeCategory, notice: String? = nil) -> CardLayout {
        let large = contentSize.isAccessibilityCategory
        guard width > 0 else { return .unmeasured(largeText: large) }
        let font = UIFont.monospacedSystemFont(ofSize: CGFloat(ExpandedPrompt.approvalFontSize), weight: .regular)
        let char = ("M" as NSString).size(withAttributes: [.font: font]).width
        let base = CardLayout(columns: CardLayout.fittingColumns(width: Double(width), charWidth: Double(char)),
                              lines: CardLayout.unlimitedLines, largeText: large)
        guard let r, ExpandedPrompt.approvable(r, layout: base) else { return base }
        var tiers = [base]
        if ExpandedPrompt.hasMoreChoices(r) {
            var trimmed = base
            trimmed.trimmed = true
            tiers.append(trimmed)
        }
        let row = buttonHeight(contentSize: contentSize)
        for layout in tiers {
            let buttons = ExpandedPrompt.actions(for: r, layout: layout)
            let card = height(of: r, buttons: buttons, layout: layout, width: width, contentSize: contentSize,
                              notice: notice)
            if card + CGFloat(buttons.count) * row <= available {
                return layout
            }
        }
        var none = tiers.last ?? base
        none.lines = 0
        return none
    }

    /// The card's height as the extension draws it, at `contentSize`, with `notice` if it shows one.
    static func height(of r: PendingRequest, buttons: [ExpandedAction], layout: CardLayout, width: CGFloat,
                       contentSize: UIContentSizeCategory, notice: String? = nil) -> CGFloat {
        let probe = ExpandedModel()
        probe.layout = layout
        probe.state = .ready(r, buttons)
        probe.notice = notice
        let size = DynamicTypeSize(contentSize) ?? .large
        let host = UIHostingController(rootView: AnyView(ExpandedView(model: probe).environment(\.dynamicTypeSize, size)))
        return host.sizeThatFits(in: CGSize(width: width, height: .greatestFiniteMagnitude)).height
    }
}
