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
    /// to spare.
    static let chromeHeight: CGFloat = 60
    /// One row of the button menu (about 50 points on iOS 18), with room to spare.
    static let buttonHeight: CGFloat = 56

    /// The height the card and its buttons may take on a screen `screenHeight` points tall. The extension's own
    /// window often reports no safe area, so a Face ID iPhone's (59 above, 34 below) is the least counted on a tall
    /// screen, and a status bar's on a short one (an iPhone SE).
    static func availableHeight(screenHeight: CGFloat, insets: UIEdgeInsets) -> CGFloat {
        let tall = screenHeight >= 800
        let top = max(insets.top, tall ? 59 : 20)
        let bottom = max(insets.bottom, tall ? 34 : 0)
        return screenHeight - top - bottom - chromeHeight
    }

    /// The card's budget for `r` on a card `width` points wide with `available` points for it and its buttons:
    /// its columns from the width and the approval font, then the full card if it fits with all its buttons, else
    /// the card with Approve and Deny only (`trimmed`), else `lines` 0 (the request is the app's, and
    /// `ExpandedPrompt.appReason` says it is too tall). No width yet: nothing fits.
    static func layout(for r: PendingRequest?, width: CGFloat, available: CGFloat,
                       contentSize: UIContentSizeCategory) -> CardLayout {
        let large = contentSize.isAccessibilityCategory
        guard width > 0 else { return CardLayout(columns: CardLayout.minColumns, lines: 0, largeText: large) }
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
        for layout in tiers {
            let buttons = ExpandedPrompt.actions(for: r, layout: layout)
            let card = height(of: r, buttons: buttons, layout: layout, width: width, contentSize: contentSize)
            if card + CGFloat(buttons.count) * buttonHeight <= available {
                return layout
            }
        }
        var none = tiers.last ?? base
        none.lines = 0
        return none
    }

    /// The card's height as the extension draws it, at `contentSize`.
    static func height(of r: PendingRequest, buttons: [ExpandedAction], layout: CardLayout, width: CGFloat,
                       contentSize: UIContentSizeCategory) -> CGFloat {
        let probe = ExpandedModel()
        probe.layout = layout
        probe.state = .ready(r, buttons)
        let size = DynamicTypeSize(contentSize) ?? .large
        let host = UIHostingController(rootView: AnyView(ExpandedView(model: probe).environment(\.dynamicTypeSize, size)))
        return host.sizeThatFits(in: CGSize(width: width, height: .greatestFiniteMagnitude)).height
    }
}
