import Foundation

// The iOS app's expanded notification (its Notification Content Extension, `ios/ASBApprover/Sources/Content`): a
// long press or pull-down on a prompt fetches the request from the broker, shows all of it, and replaces the banner's
// buttons with the decisions the request offers now. Foundation only, so the macOS tests cover it too.

/// What the expanded notification shows.
public enum ExpandedState: Equatable, Sendable {
    /// Fetching the request (the banner's own buttons stay until it is known).
    case loading
    /// The request is pending: show it, with these buttons.
    case ready(PendingRequest, [ExpandedAction])
    /// The broker's list no longer has it: decided elsewhere or expired (`status` when the broker said which).
    case settled(status: String?)
    /// Asking for Face ID, Touch ID or the passcode for this approval (nothing is sent yet).
    case confirming(PendingRequest, ExpandedAction)
    /// A decision from these buttons is on its way.
    case sending(PendingRequest, ExpandedAction)
    /// It went through: `text` says what was sent.
    case sent(String)
    /// Could not load or send: `request` is the one shown, if any; `text` is why. The banner's buttons come back
    /// (the app then tries itself and says "Not sent" if it cannot).
    case failed(PendingRequest?, String)
    /// The app holds no session the extension can use (signed out, or not opened since this update).
    case signedOut

    /// A decision from the card is being confirmed, sent, or went through: a reload (the same notification
    /// delivered again) must leave it alone, never put the request's buttons back meanwhile.
    public var decisionUnderway: Bool {
        switch self {
        case .confirming, .sending, .sent: return true
        default: return false
        }
    }

    /// A settled request offers nothing: every button goes.
    public var disablesButtons: Bool {
        switch self {
        case .settled, .sent, .sending, .confirming: return true
        default: return false
        }
    }
}

/// One button of the expanded notification.
public struct ExpandedAction: Equatable, Sendable, Identifiable {
    public enum Kind: Equatable, Sendable {
        /// Sends this decision (from the extension, like the app's own buttons).
        case decide(Decision)
        /// Opens the app on the request (a hold, too much to show here, a value to type: `appReason`);
        /// `enterValue`: on its value-entry page (the banner's Open to enter value).
        case open(enterValue: Bool)
    }

    public let kind: Kind
    public let title: String

    public init(kind: Kind, title: String) {
        self.kind = kind
        self.title = title
    }

    /// The action identifier: `asb.x.<action id>` for a decision, the banner's Review… (Open in app) / Open to enter value for
    /// opening the app (the app's handler opens the request for those).
    public var id: String {
        switch kind {
        case .decide(let d): return ExpandedPrompt.actionPrefix + d.actionID
        case .open(let enterValue): return enterValue ? ExpandedPrompt.enterValueAction : ExpandedPrompt.openAction
        }
    }

    public var decision: Decision? {
        if case .decide(let d) = kind { return d }
        return nil
    }

    /// Everything but Deny and Open needs the device unlocked (Face ID, Touch ID or the passcode) before it runs.
    public var needsUnlock: Bool {
        switch kind {
        case .decide(let d): return d != .deny
        case .open: return false
        }
    }

    public var destructive: Bool { decision == .deny }

    /// Opening the app brings it to the foreground.
    public var foreground: Bool {
        if case .open = kind { return true }
        return false
    }
}

/// What a button press comes to, decided again against the broker's current list.
public enum ExpandedResolution: Equatable, Sendable {
    /// Send this decision (with the review that was shown, when the request has one).
    case send(Decision, Reviewed?)
    /// The request is no longer pending.
    case settled
    /// It changed since it was shown (another review, or the button is no longer offered): show it again.
    case changed(PendingRequest)
    /// Not one of the expanded buttons: leave it to the app's handler.
    case forward
    /// An approval the owner has not confirmed with Face ID, Touch ID or the passcode: nothing is sent.
    case unconfirmed
}

/// How much approval text the expanded notification shows whole: `columns` monospaced characters a line and at most
/// `lines` lines. The notification cannot scroll, so the extension sets both from the card itself: `columns` from its
/// width (`fittingColumns(width:charWidth:)`), and `lines` from a measurement of the whole card with its buttons against the
/// screen (it lays the card out and, when it does not fit, sets `lines` to 0, which sends the request to the app).
/// `.narrowest` (34 x 8: an iPhone SE's width with the rest of the card counted) is the default for tests and the
/// app's demo screen.
public struct CardLayout: Equatable, Sendable {
    public var columns: Int
    public var lines: Int
    /// An accessibility text size: nothing is approved from the card then (its fixed-size text would not match).
    public var largeText: Bool
    /// The card has room for Approve and Deny only: the timed and Always approvals (each a button row, with its
    /// line) are left to the app. The extension tries the full card first, then this one, before sending the
    /// request to the app.
    public var trimmed: Bool
    /// Not measured yet (the card has no width): nothing is approved, and the reason says so rather than
    /// guessing at a length.
    public var pending: Bool

    public init(columns: Int, lines: Int, largeText: Bool = false, trimmed: Bool = false, pending: Bool = false) {
        self.columns = max(columns, 0)
        self.lines = max(lines, 0)
        self.largeText = largeText
        self.trimmed = trimmed
        self.pending = pending
    }

    /// The card before it is laid out: no lines, so nothing fits, with the reason "not laid out yet".
    public static func unmeasured(largeText: Bool = false) -> CardLayout {
        CardLayout(columns: minColumns, lines: 0, largeText: largeText, pending: true)
    }

    /// Fewer columns than this is too narrow to show a command exactly (the card sends it to the app).
    public static let minColumns = 34
    public static let minLines = 8
    public static let narrowest = CardLayout(columns: minColumns, lines: minLines)
    public static let accessibility = CardLayout(columns: minColumns, lines: minLines, largeText: true)
    /// Lines with no limit of their own: for laying the card out before the screen says whether it fits.
    public static let unlimitedLines = 10_000

    /// The card's horizontal padding plus the text box's (16 + 16 + 10 + 10), and its widest layout.
    public static let reservedWidth = 52.0
    public static let maxCardWidth = 680.0

    /// The columns of a monospaced font whose characters are `charWidth` wide that fit a card `width` points wide:
    /// one less than fits (rounding). Never raised to a minimum: fewer than `minColumns` means too narrow, and
    /// a width or character width that is not positive (not measured) is 0, which is too narrow.
    public static func fittingColumns(width: Double, charWidth: Double) -> Int {
        guard width > 0, charWidth > 0, width.isFinite, charWidth.isFinite else { return 0 }
        return max(Int(((min(width, maxCardWidth) - reservedWidth) / charWidth).rounded(.down)) - 1, 0)
    }

    public var tooNarrow: Bool { columns < Self.minColumns }
}

/// How the owner's confirmation (Face ID, Touch ID or the passcode) of an approval from the card came out.
public enum OwnerCheck: Equatable, Sendable {
    case confirmed
    /// Cancelled or failed: nothing is sent; the buttons stay, to try again.
    case notConfirmed
    /// The system could not ask here (no passcode, locked out, not available in this view, any other error):
    /// nothing is sent; the card offers Open in app instead of approving.
    case unavailable
}

public enum ExpandedPrompt {
    public static let actionPrefix = "asb.x."
    /// The banner's Review… (`PromptNotifications.reviewAction`): the app opens the request.
    public static let openAction = "asb.review"
    /// The banner's Open to enter value (`PromptNotifications.enterValueAction`): the app opens its entry page.
    public static let enterValueAction = "asb.enter_value"

    /// The decision an expanded button stands for, from its identifier.
    public static func decision(fromAction id: String) -> Decision? {
        guard id.hasPrefix(actionPrefix) else { return nil }
        return Decision(actionID: String(id.dropFirst(actionPrefix.count)))
    }

    /// The state for a fresh page from the broker: the request when it is listed, else settled (with the status
    /// the page's `settled` list gives, when it does).
    public static func state(requestID: String, page: PendingPage, layout: CardLayout = .narrowest) -> ExpandedState {
        if let r = page.requests.first(where: { $0.id == requestID }) {
            return .ready(r, actions(for: r, layout: layout))
        }
        return .settled(status: page.settled.first(where: { $0.id == requestID })?.status)
    }

    /// The state when the fetch failed: never "settled" (only the broker's list can say that).
    public static func state(error: Error, shown: PendingRequest?) -> ExpandedState {
        if (error as? OIDCError) == .signInRequired {
            return .signedOut
        }
        return .failed(shown, describe(error))
    }

    /// Whether the request may be approved from the notification: the broker offers Approve and nothing sends it
    /// to the app (`appReason`). A review's question (a root command's "Run this as root?", a changed host key, a
    /// proposal's "Apply it?") is shown on the card above the buttons and answered by the approval itself, which
    /// Face ID (or the passcode) confirms first, as the app's dialog does.
    public static func approvable(_ r: PendingRequest, layout: CardLayout = .narrowest) -> Bool {
        r.actions.contains(.approve) && appReason(r, layout: layout) == nil
    }

    /// Why this request is decided in the app rather than on the card, in a line the card shows above its Open in
    /// app button; nil when the card can approve it (or it offers nothing but Deny). A value to type, a hold, an
    /// accessibility text size, and anything the card cannot show whole: an expanded notification shows only so much,
    /// so the text an approval is of (`approvalText`: the review, else the target with an http request's headers and
    /// body) must fit `layout`, and a command line or headers or body the broker cut are read in the app.
    public static func appReason(_ r: PendingRequest, layout: CardLayout = .narrowest) -> String? {
        if r.entryUrl != nil {
            return "A value has to be typed, which this card cannot take: open the app to enter it."
        }
        guard r.actions.contains(.approve) || r.hold != nil else { return nil }
        if let hold = r.hold {
            return hold.isEmpty ? "The broker cannot take an approval from here yet: open the app." : hold
        }
        if layout.largeText {
            return "At this text size the card cannot show the request exactly: open the app to decide."
        }
        if layout.pending {
            return "The card is still being laid out: open the app to decide, or wait a moment."
        }
        if layout.tooNarrow {
            return "The card is too narrow to show the request exactly: open the app to decide."
        }
        if r.review == nil {
            // Only what the broker says is all of it (an older broker does not say: the app decides those).
            guard r.targetComplete == true else {
                return "The card cannot show everything this approval covers: open the app to decide."
            }
            if httpDetails(r) == .notShown {
                return "Its headers or body are cut, binary or not shown on the card: open the app to read them."
            }
        }
        guard let text = approvalText(r), !text.isEmpty else {
            return "There is nothing here to show what an approval is of: open the app to decide."
        }
        guard let n = displayLines(text, columns: layout.columns)?.count else {
            return "It has characters the card cannot show exactly: open the app to read it."
        }
        if n > layout.lines {
            return layout.lines == 0
                ? "At \(n) lines it is too tall to show whole on this screen with Approve and Deny: open the app to "
                    + "read it."
                : "It is too long to show whole on the card (\(n) lines): open the app to read it."
        }
        return nil
    }

    /// The text the view shows as what an approval is of: the review when there is one (it has the command and
    /// where it runs), else the target, and under it an http request's headers and body (masked by the broker).
    public static func approvalText(_ r: PendingRequest) -> String? {
        if let review = r.review {
            return review.text
        }
        guard case .shown(let extra?) = httpDetails(r) else { return r.target }
        return (r.target ?? "") + "\n\n" + extra
    }

    /// `approvalText` cut into the lines the view shows (`displayLines`), when it can be approved.
    public static func approvalDisplay(_ r: PendingRequest, layout: CardLayout = .narrowest) -> String? {
        approvalText(r).flatMap { displayLines($0, columns: layout.columns) }?.joined(separator: "\n")
    }

    /// The keys of the broker's http details view (`request_details.build_view`, camel-cased by the decoder).
    static let knownDetailKeys: Set<String> = ["headers", "headersTotal", "headersTruncated", "ctype", "body"]

    enum DetailsCheck: Equatable {
        /// Nothing to add (nil), or the headers and body as the card shows them, whole.
        case shown(String?)
        /// Cut by the broker, binary or unreadable: the card cannot show it whole.
        case notShown
    }

    /// An http request's headers and body from its masked details (`request_details`): `headers` as
    /// `[[name, value]]` with `headersTruncated`, `body` as `{kind: "text", text, truncated}` or
    /// `{kind: "binary", total}`.
    static func httpDetails(_ r: PendingRequest) -> DetailsCheck {
        guard let d = r.details, d != .null else { return .shown(nil) }
        // Only the http view this version draws: anything else in it (another kind's details, a later broker's
        // additions) is not on the card, so the request is read in the app.
        guard case .object(let fields) = d, r.mode == "http" || fields.isEmpty,
              fields.keys.allSatisfy(knownDetailKeys.contains) else { return .notShown }
        var parts: [String] = []
        if let h = d["headers"], h != .null {
            guard case .array(let pairs) = h, d["headersTruncated"] != .bool(true) else { return .notShown }
            var lines: [String] = []
            for pair in pairs {
                guard case .array(let nv) = pair, nv.count == 2, case .string(let n) = nv[0],
                      case .string(let v) = nv[1] else { return .notShown }
                lines.append("\(n): \(v)")
            }
            if !lines.isEmpty {
                parts.append(lines.joined(separator: "\n"))
            }
        }
        if let b = d["body"], b != .null {
            // A body with a warning (duplicate JSON keys, unusual numbers: it may be read two ways) is the app's.
            guard b["kind"] == .string("text"), case .string(let text)? = b["text"],
                  b["truncated"] != .bool(true), b["warn"] == nil || b["warn"] == .null
                  || b["warn"] == .array([]) else { return .notShown }
            if !text.isEmpty {
                parts.append(text)
            }
        }
        return .shown(parts.isEmpty ? nil : parts.joined(separator: "\n\n"))
    }

    /// The least the view shows of that text (`CardLayout.narrowest`: an iPhone SE, 34 columns of
    /// `approvalFontSize` monospaced take about 265 of its about 300 points); the extension measures more.
    public static let textColumns = CardLayout.minColumns
    public static let textMaxLines = CardLayout.minLines
    /// The approval text's font size in the view: fixed (not Dynamic Type), so the measured columns always fit.
    public static let approvalFontSize: Double = 13

    /// Kinds whose `target` the broker may cut with no review to show instead (`env`: 200 characters of the argv,
    /// `text` as the view shows it when it can be approved: cut into lines of at most `columns` characters
    /// here, so the view never wraps it again and what is counted is what is drawn (the view uses a fixed-size
    /// monospaced font whose `columns` columns fit the card, `CardLayout.measured`). A line ends at every newline
    /// (LF, CR LF, U+2028, ...). Nil unless every other character is printable ASCII, the only text whose drawn
    /// width and order are known for certain (no wide or zero-width characters, no right-to-left runs, no tabs or
    /// bidi marks): any other text is read in the app. Commands, URLs and JSON almost always are.
    public static func displayLines(_ text: String, columns: Int = textColumns) -> [String]? {
        var out: [String] = []
        for raw in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            var line = ""
            var used = 0
            for u in raw.unicodeScalars {
                guard (0x20...0x7E).contains(u.value) else { return nil }
                if used == max(columns, 1) {
                    out.append(line)
                    line = ""
                    used = 0
                }
                line.unicodeScalars.append(u)
                used += 1
            }
            out.append(line)
        }
        return out
    }

    /// The lines `displayLines` cuts `text` into (Int.max when it cannot be shown).
    static func wrappedLines(_ text: String, columns: Int = textColumns) -> Int {
        displayLines(text, columns: columns)?.count ?? Int.max
    }

    /// The buttons, in order: Approve, Deny, the timed approvals (the default "Allow for N min", and on a remote
    /// command each "Allow this host" duration), Always where the broker offers it. A request this cannot approve
    /// gets Open in app in place of Approve (with `appReason` on the card saying why).
    public static func actions(for r: PendingRequest, layout: CardLayout = .narrowest) -> [ExpandedAction] {
        var out: [ExpandedAction] = []
        let ok = approvable(r, layout: layout)
        if ok {
            let label = r.approveLabel
            out.append(ExpandedAction(kind: .decide(.approve), title: label == "Approve" ? "Approve once" : label))
        } else if r.actions.contains(.approve) || r.entryUrl != nil || r.hold != nil {
            let entry = r.entryUrl != nil
            out.append(ExpandedAction(kind: .open(enterValue: entry),
                                      title: entry ? "Open to enter value" : "Open in app"))
        }
        if r.actions.contains(.deny) {
            out.append(ExpandedAction(kind: .decide(.deny), title: "Deny"))
        }
        guard ok, !layout.trimmed else { return out }
        for d in grants(for: r) {
            guard case .grant(let kind, let m) = d else { continue }
            let span = ApprovalChoices.Duration.short(m)
            let title = kind == .host ? "Allow this host \(span)" : "Allow \(span)"
            out.append(ExpandedAction(kind: .decide(d), title: title))
        }
        if r.actions.contains(.always) {
            out.append(ExpandedAction(kind: .decide(.always), title: "Always approve"))
        }
        if r.actions.contains(.alwaysScript) {
            out.append(ExpandedAction(kind: .decide(.alwaysScript), title: "Always approve this script"))
        }
        return out
    }

    /// Whether the full card would offer more than Approve and Deny (a timed or Always approval).
    public static func hasMoreChoices(_ r: PendingRequest) -> Bool {
        !grants(for: r).isEmpty || r.actions.contains(.always) || r.actions.contains(.alwaysScript)
    }

    /// The timed approvals offered here: the broker's default grant (option 3, else 2: what the banner's
    /// "Allow N min" sends), then every host-grant duration of a remote command (15 min, 1 hr, 4 hr by default),
    /// shortest first. Never "anything with this credential" or a root grant: those are the app's.
    static func grants(for r: PendingRequest) -> [Decision] {
        var out: [Decision] = []
        // The broker sends option 3 or 2 only; anything wider is the app's (with its question), whatever arrives.
        if let g = r.defaultGrant, r.actions.contains(g), case .grant(let kind, _) = g,
           kind == nil || kind == .ceiling || kind == .exact {
            out.append(g)
        }
        if r.mode == "exec" {
            let host = r.actions.compactMap { d -> Int? in
                if case .grant(.host, let m) = d { return m }
                return nil
            }
            out += Set(host).sorted().map { Decision.grant(kind: .host, minutes: $0) }
        }
        return out
    }

    /// What each timed or Always button covers, one line per kind of button, in the broker's words (the view shows
    /// them above the buttons, since a button title has no room).
    public static func explanations(for r: PendingRequest, layout: CardLayout = .narrowest) -> [String] {
        guard approvable(r, layout: layout) else { return [] }
        var out: [String] = []
        if let q = r.review?.question {
            // The app asks it in a dialog; here approving is the answer, and Face ID (or the passcode) confirms it.
            out.append("\(q) Approving answers yes; Face ID or your passcode confirms it.")
        }
        if layout.trimmed {
            let timed = !grants(for: r).isEmpty
            let always = r.actions.contains(.always) || r.actions.contains(.alwaysScript)
            let left = timed && always ? "Timed and Always approvals" : timed ? "Timed approvals"
                : always ? "Always approvals" : nil
            if let left {
                out.append("\(left) of this request are in the app: the card has room for Approve and Deny only.")
            }
            return out
        }
        let ds = grants(for: r)
        if let g = ds.first, case .grant(let kind, let m) = g, kind != .host,
           let cover = r.grantOptions.first(where: { $0.kind == kind }) {
            out.append("Allow \(ApprovalChoices.Duration.short(m)): approves this request, and for "
                + "\(ApprovalChoices.long(m)) also \(cover.label), without asking.")
        }
        if ds.contains(where: { if case .grant(.host, _) = $0 { return true } else { return false } }),
           let cover = r.grantOptions.first(where: { $0.kind == .host }) {
            // The broker's own question for it (the app asks it in a dialog): here it stands above the buttons.
            out.append("Allow this host: " + (cover.confirm ?? "approves this request, and for the time chosen also "
                + "\(cover.label), without asking, whatever its risk rating."))
        }
        if r.actions.contains(.always) {
            if r.mode == "session" {
                out.append("Always: approves this session, and opens later "
                    + "\(r.alwaysScope ?? "sessions on the same hosts and methods") without asking.")
            } else {
                let level = (r.prompt?.risk ?? r.risk?.level ?? "").lowercased()
                let warn = level == "high" || level == "critical"
                    ? " It is rated high risk: later matching ones are approved without asking even when they are "
                        + "rated high too." : ""
                out.append("Always: approves this request and every later matching one, without asking." + warn)
            }
        }
        if r.actions.contains(.alwaysScript) {
            out.append("Always (script): approves this request and every later one from this script, without asking.")
        }
        return out
    }

    /// A button press, checked against the request as the broker lists it now (`fresh`, nil when it is gone)
    /// and the one the view showed. The button must still be offered by the same rules, and an approval must be
    /// of the review that was shown (its digest goes with it, as from the app). The review's question, shown on the
    /// card, is answered yes by the approval (`confirmed`). Anything but Deny needs `ownerConfirmed`: the owner
    /// confirmed this approval with Face ID, Touch ID or the passcode (`OwnerCheck.confirmed`); without it nothing
    /// is sent (`.unconfirmed`).
    public static func resolve(actionID: String, shown: PendingRequest?, fresh: PendingRequest?,
                               layout: CardLayout = .narrowest, ownerConfirmed: Bool = false) -> ExpandedResolution {
        guard let decision = decision(fromAction: actionID) else { return .forward }
        guard let fresh else { return .settled }
        guard let shown, shown.id == fresh.id else { return .changed(fresh) }
        guard actions(for: fresh, layout: layout).contains(where: { $0.id == actionID }) else {
            return .changed(fresh)
        }
        if decision == .deny {
            return .send(.deny, nil)
        }
        guard ownerConfirmed else { return .unconfirmed }
        guard sameFacts(shown, fresh) else { return .changed(fresh) }
        return .send(decision, fresh.reviewed(for: decision, confirmed: true))
    }

    /// Nothing an approval depends on changed since the view showed it: the review, the target, the credentials,
    /// the risk (a re-rating widens what a ceiling grant covers), what each grant and Always cover, and the http
    /// headers and body shown.
    static func sameFacts(_ a: PendingRequest, _ b: PendingRequest) -> Bool {
        a.review == b.review && a.target == b.target && a.targetComplete == b.targetComplete && a.credentials == b.credentials
            && a.risk?.level == b.risk?.level && a.prompt?.risk == b.prompt?.risk
            && a.grantLabels == b.grantLabels && a.grantConfirm == b.grantConfirm && a.alwaysScope == b.alwaysScope
            && a.defaultGrant == b.defaultGrant && a.mode == b.mode && a.details == b.details
    }

    /// What the Face ID or passcode prompt says for an approval from the card: the review's question, else what a
    /// timed or Always approval covers (the broker's question for a host grant, the card's line for Always), else
    /// the button and the credential.
    public static func ownerReason(_ r: PendingRequest, _ action: ExpandedAction) -> String {
        if let q = r.review?.question {
            return q
        }
        let what = r.prompt.map(\.credential).flatMap { $0.isEmpty ? nil : $0 }
            ?? (r.credentials.isEmpty ? kindLabel(r.mode) : r.credentials.joined(separator: ", "))
        switch action.decision {
        case .grant(.host, _)?:
            if let q = r.grantOptions.first(where: { $0.kind == .host })?.confirm, !q.isEmpty {
                return "\(action.title): \(q)"
            }
        case .grant?, .always?, .alwaysScript?:
            let label: String
            switch action.decision {
            case .always?: label = "Always"
            case .alwaysScript?: label = "Always (script)"
            default: label = "Allow"
            }
            // The card's own lines (whatever its size: they are only words here).
            let any = CardLayout(columns: CardLayout.unlimitedLines, lines: CardLayout.unlimitedLines)
            if let line = explanations(for: r, layout: any).first(where: { $0.hasPrefix(label) }) {
                return line
            }
        default:
            break
        }
        return "\(action.title): \(what)"
    }

    /// The line the card shows when the owner's check did not confirm an approval (nil: it did; send it).
    public static func ownerRefusal(_ check: OwnerCheck) -> String? {
        switch check {
        case .confirmed: return nil
        case .notConfirmed: return "Not approved: Face ID or the passcode was not confirmed."
        case .unavailable:
            return "Not approved: Face ID or the passcode cannot be asked for here. Open the app to approve it."
        }
    }

    /// The buttons once the owner's check is unavailable on the card: Open in app (to approve it there), and Deny.
    public static func openInAppActions(for r: PendingRequest) -> [ExpandedAction] {
        var out = [ExpandedAction(kind: .open(enterValue: false), title: "Open in app")]
        if r.actions.contains(.deny) {
            out.append(ExpandedAction(kind: .decide(.deny), title: "Deny"))
        }
        return out
    }

    /// What a decision's result says in the view (and whether it went through).
    public static func outcome(_ result: DecideResult, _ action: ExpandedAction) -> (sent: Bool, text: String) {
        switch result {
        case .ok:
            return (true, action.decision == .deny ? "Denied." : "Approved (\(action.title)).")
        case .alreadyDecided, .notFound:
            return (true, settledText(nil))
        case .refused:
            return (false, "The broker refused that decision (it no longer offers it).")
        case .changed:
            return (false, "This request changed after it was shown. Read it again.")
        }
    }

    /// A settled request's line.
    public static func settledText(_ status: String?) -> String {
        switch status {
        case "approved": return "Already approved."
        case "denied": return "Already denied."
        case "expired": return "Expired."
        case "failed": return "Already handled (it failed)."
        default: return "Already decided or expired."
        }
    }

    /// The kind of request, in a few words.
    public static func kindLabel(_ mode: String) -> String {
        switch mode {
        case "http": return "HTTP request"
        case "http_session", "session": return "Session"
        case "exec": return "Remote command (SSH)"
        case "ssh_sign": return "SSH key signature"
        case "sudo": return "Root command (sudo)"
        case "env": return "Environment variables"
        case "store": return "Credential change"
        case "ws_message": return "WebSocket message"
        case "guidance": return "Guidance proposal"
        case "rules": return "Policy proposal"
        case "plan": return "Plan"
        case "credential": return "Credential request"
        default: return mode
        }
    }

    /// The host of an HTTP request's URL (its `target` is "METHOD URL"), nil for other kinds: theirs is in the
    /// target line.
    public static func host(_ r: PendingRequest) -> String? {
        guard r.mode == "http", let target = r.target else { return nil }
        let parts = target.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2, let host = URLComponents(string: String(parts[1]))?.host, !host.isEmpty else {
            return nil
        }
        return host
    }

    /// A short message for a failure (no detail from the network stack).
    public static func describe(_ error: Error) -> String {
        if let e = error as? APIError {
            switch e {
            case .rateLimited: return "The broker is rate-limiting this device. Try again in a minute."
            case .unavailable: return "The broker can't reach its identity provider right now."
            case .http(let status): return "The broker answered HTTP \(status)."
            case .invalidResponse: return "The broker's answer was not what this app expects."
            }
        }
        if error is URLError {
            return "Can't reach the broker. Away from home, connect Tailscale."
        }
        return "Something went wrong."
    }
}
