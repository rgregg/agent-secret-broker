import Foundation

// The approval card: the iOS app's expanded notification (its Notification Content Extension,
// `ios/ASBApprover/Sources/Content`: a long press or pull-down on a prompt fetches the request from the broker, shows
// as much of it as fits, and replaces the banner's buttons with Approve, Decline and More details), and the Mac app's
// banner, which offers the same three. Foundation only, so the macOS tests cover it too.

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
        /// Opens the app on the request (More details); `enterValue`: on its value-entry page (the banner's Open
        /// to enter value).
        case open(enterValue: Bool)
    }

    public let kind: Kind
    public let title: String

    public init(kind: Kind, title: String) {
        self.kind = kind
        self.title = title
    }

    /// The action identifier: `asb.x.<action id>` for a decision, the banner's Review… (More details) / Open to enter value for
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

/// How the owner's confirmation (Face ID, Touch ID or the passcode) of an approval from the card came out.
public enum OwnerCheck: Equatable, Sendable {
    case confirmed
    /// Cancelled or failed: nothing is sent; the buttons stay, to try again.
    case notConfirmed
    /// The system could not ask here (no passcode, locked out, not available in this view, any other error):
    /// nothing is sent; the card offers Decline and More details only.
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
    public static func state(requestID: String, page: PendingPage) -> ExpandedState {
        if let r = page.requests.first(where: { $0.id == requestID }) {
            return .ready(r, actions(for: r))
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

    /// Whether the request may be approved from the card (the iPhone's expanded notification, the Mac's banner):
    /// the broker offers Approve and nothing about the request itself sends it to the app (`appReason`). How much
    /// of it fits the screen never matters: the card shows what fits, AI summary first, and More details opens
    /// the rest in the app. A review's question (a root command's "Run this as root?", a changed host key, a
    /// proposal's "Apply it?") is on the card and answered by the approval itself, which Face ID, Touch ID or the
    /// passcode confirms first, as the app's dialog does.
    public static func approvable(_ r: PendingRequest) -> Bool {
        r.actions.contains(.approve) && appReason(r) == nil
    }

    /// Why this request cannot be approved from the card, in a line the card shows; nil when it can (or it offers
    /// nothing but Deny). Only what the request is, never its length or the screen: a value to type, a broker hold,
    /// a command line, headers or a body the broker cut (no review, and the broker does not say it sent all of the
    /// target), nothing to show as what is approved, or text with characters that could pass for others
    /// (`showable`).
    public static func appReason(_ r: PendingRequest) -> String? {
        if r.entryUrl != nil {
            return "A value has to be typed, which this card cannot take: open the app to enter it."
        }
        guard r.actions.contains(.approve) || r.hold != nil else { return nil }
        if let hold = r.hold {
            return hold.isEmpty ? "The broker cannot take an approval from here yet: open the app." : hold
        }
        if r.review == nil {
            // Only what the broker says is all of it (an older broker does not say: the app decides those).
            guard r.targetComplete == true else {
                return "The broker did not send everything this approval covers: open the app to decide."
            }
            if httpDetails(r) == .notShown {
                return "Its headers or body are cut, binary or not shown on the card: open the app to read them."
            }
        }
        guard let text = approvalText(r), !text.isEmpty else {
            return "There is nothing here to show what an approval is of: open the app to decide."
        }
        guard showable(text) else {
            return "It has characters the card cannot show exactly: open the app to read it."
        }
        return nil
    }

    /// The text the card shows as what an approval is of: the review when there is one (it has the command and
    /// where it runs), else the target, and under it an http request's headers and body (masked by the broker).
    public static func approvalText(_ r: PendingRequest) -> String? {
        if let review = r.review {
            return review.text
        }
        guard case .shown(let extra?) = httpDetails(r) else { return r.target }
        return (r.target ?? "") + "\n\n" + extra
    }

    /// The keys of the broker's http details view (`request_details.build_view`, camel-cased by the decoder).
    static let knownDetailKeys: Set<String> = ["headers", "headersTotal", "headersTruncated", "ctype", "body"]

    enum DetailsCheck: Equatable {
        /// Nothing to add (nil), or the headers and body as the card shows them.
        case shown(String?)
        /// Cut by the broker, binary or unreadable: the card cannot show it.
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

    /// Whether `text` is only printable ASCII, tabs and line breaks: the only text whose every character is what
    /// it looks like (no look-alike letters, no right-to-left runs, no wide or zero-width characters). Any other
    /// text is read in the app, which shows such characters for what they are. Commands, URLs and JSON almost
    /// always are.
    public static func showable(_ text: String) -> Bool {
        text.unicodeScalars.allSatisfy { u in
            (0x20...0x7E).contains(u.value) || u == "\t" || u == "\n" || u == "\r"
        }
    }

    /// The card's buttons, at most three, in order: Approve (when `approvable`; Open to enter value in its place
    /// for a value to type), Decline (when the broker offers Deny), More details (always: it opens the app on the
    /// request). A timed or Always approval is never a card button: those are chosen in the app.
    public static func actions(for r: PendingRequest) -> [ExpandedAction] {
        var out: [ExpandedAction] = []
        if r.entryUrl != nil {
            out.append(ExpandedAction(kind: .open(enterValue: true), title: enterValueTitle))
        } else if approvable(r) {
            out.append(ExpandedAction(kind: .decide(.approve), title: approveTitle))
        }
        if r.actions.contains(.deny) {
            out.append(ExpandedAction(kind: .decide(.deny), title: declineTitle))
        }
        out.append(moreDetails)
        return out
    }

    public static let approveTitle = "Approve"
    public static let declineTitle = "Decline"
    public static let moreDetailsTitle = "More details"
    public static let enterValueTitle = "Open to enter value"
    /// Opens the app on the request (the banner's Review…).
    public static let moreDetails = ExpandedAction(kind: .open(enterValue: false), title: moreDetailsTitle)

    /// Every list of buttons `actions(for:)` and `openInAppActions(for:)` can give, for a platform that has to
    /// register them ahead (the Mac's notification categories, `categoryID(for:)`).
    public static let actionSets: [[ExpandedAction]] = {
        let approve = ExpandedAction(kind: .decide(.approve), title: approveTitle)
        let enter = ExpandedAction(kind: .open(enterValue: true), title: enterValueTitle)
        let decline = ExpandedAction(kind: .decide(.deny), title: declineTitle)
        var out: [[ExpandedAction]] = []
        for first in [approve, enter, nil] as [ExpandedAction?] {
            for deny in [true, false] {
                out.append([first, deny ? decline : nil, moreDetails].compactMap { $0 })
            }
        }
        return out
    }()

    /// A notification category's identifier for a list of card buttons (the Mac registers one per `actionSets`).
    public static func categoryID(for actions: [ExpandedAction]) -> String {
        "ASB_CARD:" + actions.map(\.id).joined(separator: ",")
    }

    /// The card's line for a review's question (nil without one): approving is the answer, and the owner's check
    /// (`owner`: "Face ID or your passcode" on an iPhone, "Touch ID or your password" on a Mac) confirms it.
    public static func questionLine(_ r: PendingRequest, owner: String = "Face ID or your passcode") -> String? {
        guard approvable(r), let q = r.review?.question else { return nil }
        return "\(q) Approving answers yes; \(owner) confirms it."
    }

    /// The card's text as one string, for a platform that shows plain text and cuts what does not fit (the Mac's
    /// banner body): what the request does first (the AI's summary is enough on its own, "AI: " in front when a
    /// model wrote it), then a review's question, then what an approval is of, else the target.
    public static func compactText(_ r: PendingRequest, owner: String = "Touch ID or your password") -> String {
        var parts: [String] = []
        if let p = r.prompt, !p.description.isEmpty {
            parts.append((p.ai ? "AI: " : "") + p.description)
        } else if let s = r.summary, !s.isEmpty {
            parts.append((r.summarySource == "model" ? "AI: " : "") + s)
        } else {
            let names = r.credentials.isEmpty ? kindLabel(r.mode) : r.credentials.joined(separator: ", ")
            parts.append("\(names) from \(r.client.name ?? r.client.id ?? "an unknown client")")
        }
        if let q = questionLine(r, owner: owner) {
            parts.append(q)
        }
        if approvable(r), let text = approvalText(r), !text.isEmpty {
            parts.append(text)
        } else if let reason = appReason(r) {
            parts.append(reason)
        }
        return parts.joined(separator: "\n\n")
    }

    /// A button press, checked against the request as the broker lists it now (`fresh`, nil when it is gone)
    /// and the one the card showed. The button must still be offered by the same rules, and an approval must be
    /// of the review that was shown (its digest goes with it, as from the app). The review's question, shown on the
    /// card, is answered yes by the approval (`confirmed`). Anything but Deny needs `ownerConfirmed`: the owner
    /// confirmed this approval with Face ID, Touch ID or the passcode (`OwnerCheck.confirmed`); without it nothing
    /// is sent (`.unconfirmed`).
    public static func resolve(actionID: String, shown: PendingRequest?, fresh: PendingRequest?,
                               ownerConfirmed: Bool = false) -> ExpandedResolution {
        guard let decision = decision(fromAction: actionID) else { return .forward }
        guard let fresh else { return .settled }
        guard let shown, shown.id == fresh.id else { return .changed(fresh) }
        guard actions(for: fresh).contains(where: { $0.id == actionID }) else {
            return .changed(fresh)
        }
        if decision == .deny {
            return .send(.deny, nil)
        }
        // Changed first: never ask the owner to confirm what is already known to be stale.
        guard sameFacts(shown, fresh) else { return .changed(fresh) }
        guard ownerConfirmed else { return .unconfirmed }
        return .send(decision, fresh.reviewed(for: decision, confirmed: true))
    }

    /// Nothing an approval depends on changed since the card showed it: the review, the target, the credentials,
    /// the risk, the summary shown first, and the http headers and body.
    static func sameFacts(_ a: PendingRequest, _ b: PendingRequest) -> Bool {
        a.review == b.review && a.target == b.target && a.targetComplete == b.targetComplete && a.credentials == b.credentials
            && a.risk?.level == b.risk?.level && a.prompt?.risk == b.prompt?.risk
            && a.prompt?.description == b.prompt?.description && a.summary == b.summary
            && a.mode == b.mode && a.details == b.details && a.entryUrl == b.entryUrl && a.hold == b.hold
    }

    /// What the Face ID, Touch ID or passcode prompt says for an approval from the card: the review's question,
    /// else "Approve: " and the credential.
    public static func ownerReason(_ r: PendingRequest, _ action: ExpandedAction) -> String {
        if let q = r.review?.question {
            return q
        }
        return "\(action.title): \(subject(r))"
    }

    /// What a request is for, in a few words: its credential, else its credentials, else its kind.
    public static func subject(_ r: PendingRequest) -> String {
        r.prompt.map(\.credential).flatMap { $0.isEmpty ? nil : $0 }
            ?? (r.credentials.isEmpty ? kindLabel(r.mode) : r.credentials.joined(separator: ", "))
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

    /// The buttons once the owner's check is unavailable on the card: Decline and More details (to approve it in
    /// the app).
    public static func openInAppActions(for r: PendingRequest) -> [ExpandedAction] {
        var out: [ExpandedAction] = []
        if r.actions.contains(.deny) {
            out.append(ExpandedAction(kind: .decide(.deny), title: declineTitle))
        }
        out.append(moreDetails)
        return out
    }

    /// What a decision's result says in the view (and whether it went through).
    public static func outcome(_ result: DecideResult, _ action: ExpandedAction) -> (sent: Bool, text: String) {
        switch result {
        case .ok:
            return (true, action.decision == .deny ? "Declined." : "Approved.")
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
